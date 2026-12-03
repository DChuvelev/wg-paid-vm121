#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

WG_ACCESS_ROOT="/opt/wg-access"
LOG_DIR="$WG_ACCESS_ROOT/maintenance-logs"
LOCK="/run/wg-access-expire-subscriptions.lock"
MODE="${1:-run}"

case "$MODE" in
  run|--check-only) ;;
  *)
    echo "usage: $0 [--check-only]" >&2
    exit 64
    ;;
esac

mkdir -p "$LOG_DIR"
out="$LOG_DIR/expire-subscriptions.$(date +%Y%m%d).log"

{
  echo "== $(date -Is) domain-v2-expiry mode=$MODE =="
  flock -n 9 || {
    echo "RESULT=NOOP_DOMAIN_V2_EXPIRY_LOCKED"
    exit 0
  }

  cd "$WG_ACCESS_ROOT"
  test -f docker-compose.yml
  test -f docker-compose.override.yml

  if [[ "$MODE" == "--check-only" ]]; then
    EXPIRY_MODE=check
  else
    EXPIRY_MODE=run
  fi

  docker compose exec -T -e WG_ACCESS_EXPIRY_MODE="$EXPIRY_MODE" backend python - <<'PY'
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import os
import sys

from sqlalchemy import select

from app.agent_trigger import trigger_wg_access_agent_best_effort
from app.db.session import SessionLocal
from app.models import (
    AccessGrant,
    AuditEvent,
    BillingAccount,
    BillingPayment,
    BillingOffer,
    Plan,
    ConnectionProfile,
    ConnectionSlot,
    Invite,
    ProvisioningJob,
    User,
)
from app.services.domain_v2 import (
    DomainV2Error,
    record_audit_event,
    request_configuration_disable,
    terminalize_superseded_provision_jobs,
)
from app.services.billing import (
    apply_due_quantity_transitions,
    apply_one_earned_boundary,
    clear_earned_retirement_schedule,
    current_quantity_period_is_paid,
    settle_due_prepayment_receipts,
    reconcile_payment,
)
from app.services.commercial_transaction import lock_commercial_lifecycle
from app.services.commercial import active_referral_invite_predicates
from app.services.auth_v2 import issue_renewal_reminder_magic_link
from app.services.mail_delivery import deliver_renewal_reminder_email

EXPECTED_PROTOCOLS = {"wireguard", "amneziawg"}
MODE = os.environ.get("WG_ACCESS_EXPIRY_MODE", "run")
if MODE not in {"run", "check"}:
    raise SystemExit("invalid WG_ACCESS_EXPIRY_MODE")


def _fmt(value):
    return value.isoformat() if value is not None else "NULL"


def _validate_slot_mirror(db, *, grant, slot):
    if slot.expires_at != grant.valid_until:
        raise DomainV2Error(
            "expiry mirror drift "
            f"grant={grant.id} slot={slot.id} "
            f"grant_until={_fmt(grant.valid_until)} slot_until={_fmt(slot.expires_at)}"
        )

    profiles = db.execute(
        select(ConnectionProfile)
        .where(ConnectionProfile.connection_slot_id == slot.id)
        .order_by(ConnectionProfile.protocol.asc())
        .with_for_update()
    ).scalars().all()

    by_protocol = {profile.protocol: profile for profile in profiles}
    if set(by_protocol) != EXPECTED_PROTOCOLS:
        raise DomainV2Error(
            "configuration protocol pair drift "
            f"grant={grant.id} slot={slot.id} protocols={sorted(by_protocol)}"
        )

    for protocol in sorted(EXPECTED_PROTOCOLS):
        profile = by_protocol[protocol]
        if profile.access_grant_id != grant.id:
            raise DomainV2Error(
                "configuration grant linkage drift "
                f"grant={grant.id} slot={slot.id} profile={profile.id} protocol={protocol}"
            )
        if profile.expires_at != grant.valid_until:
            raise DomainV2Error(
                "profile expiry mirror drift "
                f"grant={grant.id} slot={slot.id} profile={profile.id} protocol={protocol} "
                f"grant_until={_fmt(grant.valid_until)} profile_until={_fmt(profile.expires_at)}"
            )

    return profiles


def _expire_commercial_state(db, *, grant, now):
    account = db.execute(
        select(BillingAccount)
        .where(BillingAccount.access_grant_id == grant.id)
        .with_for_update()
    ).scalar_one_or_none()

    if account is None:
        return {"account_expired": 0, "referrals_revoked": 0}

    active_referrals = db.execute(
        select(Invite)
        .where(*active_referral_invite_predicates(user_id=account.user_id, now=now))
        .order_by(Invite.created_at.asc(), Invite.id.asc())
        .with_for_update()
    ).scalars().all()

    clear_earned_retirement_schedule(db, account=account)
    account.status = "expired"
    account.updated_at = now
    for invite in active_referrals:
        invite.revoked_at = now
    db.flush()

    return {
        "account_expired": 1,
        "referrals_revoked": len(active_referrals),
    }


def _check_finite_grant_integrity(db):
    grants = db.execute(
        select(AccessGrant)
        .where(AccessGrant.status == "active")
        .where(AccessGrant.valid_until.is_not(None))
        .order_by(AccessGrant.valid_until.asc(), AccessGrant.id.asc())
    ).scalars().all()

    slots_checked = 0
    for grant in grants:
        slots = db.execute(
            select(ConnectionSlot)
            .where(ConnectionSlot.access_grant_id == grant.id)
            .where(ConnectionSlot.disabled_at.is_(None))
            .order_by(ConnectionSlot.created_at.asc(), ConnectionSlot.id.asc())
        ).scalars().all()
        for slot in slots:
            _validate_slot_mirror(db, grant=grant, slot=slot)
            slots_checked += 1

    return len(grants), slots_checked


def _process_due_grant(db, *, grant_id, now):
    lock_commercial_lifecycle(db)
    grant = db.execute(
        select(AccessGrant)
        .where(AccessGrant.id == grant_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).scalar_one_or_none()

    if (
        grant is None
        or grant.status != "active"
        or grant.valid_until is None
        or grant.valid_until > now
    ):
        return None

    slots = db.execute(
        select(ConnectionSlot)
        .where(ConnectionSlot.access_grant_id == grant.id)
        .where(ConnectionSlot.disabled_at.is_(None))
        .order_by(ConnectionSlot.created_at.asc(), ConnectionSlot.id.asc())
        .with_for_update()
    ).scalars().all()

    grant_slot_details = []
    grant_slots_retired = 0
    grant_disable_jobs_created = 0
    grant_superseded_provision_jobs = 0

    for slot in slots:
        profiles = _validate_slot_mirror(db, grant=grant, slot=slot)
        grant_superseded_provision_jobs += terminalize_superseded_provision_jobs(
            db, profile_ids=[profile.id for profile in profiles], now=now,
            reason="superseded by access-grant expiry",
        )

        if all(profile.status == "disabled" for profile in profiles):
            raise DomainV2Error(
                "slot terminal-state drift: both profiles disabled while slot remains live "
                f"grant={grant.id} slot={slot.id}"
            )

        disable_results = request_configuration_disable(db, slot_id=slot.id)
        if any(job.status not in {"pending", "running"} for _, job, _ in disable_results):
            raise DomainV2Error(
                "configuration disable intent is not actionable "
                f"grant={grant.id} slot={slot.id}"
            )

        created_here = sum(int(created) for _, _, created in disable_results)
        grant_disable_jobs_created += created_here
        grant_slots_retired += 1
        grant_slot_details.append(
            {
                "connection_slot_id": str(slot.id),
                "disable_jobs_created": created_here,
                "protocols": [profile.protocol for profile, _, _ in disable_results],
            }
        )

    commercial = _expire_commercial_state(db, grant=grant, now=now)

    grant.status = "expired"
    grant.updated_at = now
    record_audit_event(
        db,
        event_type="access_grant.expired",
        actor_kind="system",
        object_type="access_grant",
        object_id=str(grant.id),
        payload={
            "valid_until": _fmt(grant.valid_until),
            "expired_at": _fmt(now),
            "configuration_count": len(slots),
            "configurations": grant_slot_details,
        },
    )

    return {
        "grant_id": str(grant.id),
        "valid_until": _fmt(grant.valid_until),
        "slot_count": len(slots),
        "slots_retired": grant_slots_retired,
        "disable_jobs_created": grant_disable_jobs_created,
        "superseded_provision_jobs": grant_superseded_provision_jobs,
        "commercial_accounts_expired": commercial["account_expired"],
        "referrals_revoked": commercial["referrals_revoked"],
    }


# L3B: one serialized local decision per grant; no network calls here.
MAX_BOUNDARY_TRANSITIONS = 24


def _boundary_work_ids(db, *, now):
    due_grants = list(db.scalars(select(AccessGrant.id).where(
        AccessGrant.status == "active", AccessGrant.valid_until.is_not(None),
        AccessGrant.valid_until <= now).order_by(AccessGrant.valid_until, AccessGrant.id)))
    paid_grants = list(db.scalars(select(BillingAccount.access_grant_id).where(
        BillingAccount.pending_period_start.is_not(None),
        BillingAccount.pending_period_start <= now).order_by(BillingAccount.pending_period_start, BillingAccount.id)))
    return list(dict.fromkeys(paid_grants + due_grants))


def _advance_due_grant(db, *, grant_id, now, max_transitions=MAX_BOUNDARY_TRANSITIONS):
    if not 1 <= max_transitions <= MAX_BOUNDARY_TRANSITIONS:
        raise ValueError("invalid boundary transition budget")
    lock_commercial_lifecycle(db)
    grant = db.get(AccessGrant, grant_id, populate_existing=True, with_for_update=True)
    account = db.scalar(select(BillingAccount).where(BillingAccount.access_grant_id == grant_id)
                        .with_for_update().execution_options(populate_existing=True))
    paid = []
    earned = []
    def result(outcome, expired=None):
        return {"outcome": outcome, "paid": paid, "earned": earned, "expired": expired}
    if grant is None or grant.status != "active" or grant.valid_until is None:
        return result("not_due")
    if account is None:
        expired = _process_due_grant(db, grant_id=grant_id, now=now)
        return result("expired" if expired else "not_due", expired)
    for _ in range(max_transitions):
        if account.quantity_period_end > now and grant.valid_until > now:
            return result("covered" if paid or earned else "not_due")
        # Never change an unresolved payment's frozen account snapshot.
        if db.scalar(select(BillingPayment.id).where(
            BillingPayment.billing_account_id == account.id,
            BillingPayment.status.in_(("created", "pending"))).limit(1)) is not None:
            return result("settlement_blocked")
        # Existing purchased-successor path remains the only paid transition authority.
        if account.pending_period_start is not None and account.pending_period_start <= now:
            user = db.get(User, account.user_id, populate_existing=True)
            if (user is None or user.deletion_requested_at is not None
                    or account.status not in {"active_paid", "trial"}
                    or account.pending_period_start != account.quantity_period_end
                    or account.pending_period_end != account.current_period_end
                    or grant.valid_until != account.current_period_end):
                return result("review_required")
            previous_end = account.quantity_period_end
            transitions = apply_due_quantity_transitions(db, now=now, account_id=account.id)
            if len(transitions) != 1 or account.quantity_period_end <= previous_end:
                raise DomainV2Error("paid boundary failed to advance")
            paid.extend(transitions)
            continue
        if grant.valid_until > now:
            # Inconsistent due quantity boundary without a due paid successor.
            return result("review_required")
        decision = apply_one_earned_boundary(db, account_id=account.id, now=now)
        if decision.outcome == "consumed":
            earned.append(decision)
            continue
        if decision.outcome in {"ineligible", "uncovered"}:
            expired = _process_due_grant(db, grant_id=grant_id, now=now)
            return result("expired" if expired else "not_due", expired)
        if decision.outcome in {"review_required", "settlement_blocked"}:
            return result(decision.outcome)
        # Never expire on an unexpected or contradictory decision.
        return result("review_required")
    if account.quantity_period_end > now and grant.valid_until > now:
        return result("covered")
    return result("catchup_remaining")


def _process_boundary_batch(db, *, grant_ids, now, max_transitions=MAX_BOUNDARY_TRANSITIONS):
    outcomes, failures = [], []
    for grant_id in grant_ids:
        try:
            result = _advance_due_grant(db, grant_id=grant_id, now=now, max_transitions=max_transitions)
            db.commit()
            outcomes.append((grant_id, result))
        except Exception as exc:
            db.rollback()
            # Do not publish restored user data or SQL parameters.
            failures.append((grant_id, type(exc).__name__))
    return outcomes, failures


# No new settlement state machine: reuse the existing authoritative provider GET
# and frozen calculation. Only ordinary manual Commercial accounts at a due
# boundary; never create/cancel a charge or alter access on provider uncertainty.
SETTLEMENT_MAX_LOOKUPS = 8
SETTLEMENT_ESCALATE_SECONDS = 15 * 60
SETTLEMENT_CRITICAL_SECONDS = 24 * 60 * 60


def _settlement_report_line(grant_id, status, age_seconds, escalate):
    # Owner-approved diagnostic thresholds measured from the blocked service
    # period boundary. Neither threshold authorizes expiry, cancellation, a
    # fabricated extension, another charge, or consumption of earned credit.
    severity = "INFO"
    action = "none"
    if escalate:
        severity = "CRITICAL" if age_seconds >= SETTLEMENT_CRITICAL_SECONDS else "WARNING"
        action = "manual_review" if severity == "CRITICAL" else "operator_warning"
    return (f"BOUNDARY_SETTLEMENT grant={grant_id} status={status} "
            f"age_seconds={age_seconds} escalate={str(escalate).lower()} "
            f"severity={severity} action={action}")


def _reconcile_blocked_boundaries(db, *, outcomes, now, max_lookups=SETTLEMENT_MAX_LOOKUPS):
    if not 1 <= max_lookups <= SETTLEMENT_MAX_LOOKUPS:
        raise ValueError("invalid settlement lookup budget")
    blocked = sorted({gid for gid, result in outcomes if result["outcome"] == "settlement_blocked"}, key=str)
    if not blocked:
        return [], [], False
    # Rotate bounded batches across timer windows, with no new persistent queue.
    # All blocked grants receive a status each pass, even if not selected.
    offset = (int(now.timestamp()) // 300 * max_lookups) % len(blocked)
    selected = set((blocked[offset:] + blocked[:offset])[:max_lookups])
    retry, reports = [], []
    wake = False
    for gid in blocked:
        age = 0
        try:
            row = db.execute(select(BillingAccount.id, BillingAccount.quantity_period_end,
                BillingAccount.billing_mode, BillingAccount.status, BillingOffer.code,
                BillingAccount.user_id).join(BillingOffer, BillingOffer.id == BillingAccount.offer_id)
                .where(BillingAccount.access_grant_id == gid)).one_or_none()
            if row is None:
                db.rollback(); retry.append(gid); continue
            aid, boundary, mode, state, offer_code, uid = row
            age = max(0, int((now - boundary).total_seconds()))
            user = db.get(User, uid, populate_existing=True)
            review = db.scalar(select(AccessGrant.id).join(Plan, Plan.id == AccessGrant.plan_id)
                .where(AccessGrant.user_id == uid, Plan.code == "yookassa-review").limit(1))
            eligible = (mode == "manual" and state in {"active_paid", "trial"}
                and offer_code == "commercial-rub-v1" and boundary <= now
                and user is not None and user.deletion_requested_at is None and review is None)
            rows = list(db.execute(select(BillingPayment.id, BillingPayment.provider_payment_id)
                .where(BillingPayment.billing_account_id == aid,
                    BillingPayment.status.in_(("created", "pending"))).order_by(BillingPayment.id).limit(2)))
            # End read transaction before network I/O; reconcile_payment itself
            # fetches provider truth BEFORE the shared lifecycle lock.
            db.rollback()
            if not rows:
                retry.append(gid); status = "already_resolved"
            elif not eligible:
                status = "outside_manual_commercial_scope"
            elif len(rows) != 1:
                status = "multiple_inflight_review"
            elif not rows[0][1]:
                status = "unbound_intent_review"
            elif gid not in selected:
                status = "lookup_budget_deferred"
            else:
                reconciled = reconcile_payment(db, payment_id=rows[0][0])
                terminal = reconciled.payment.status in {"succeeded", "canceled"}
                created = reconciled.configuration is not None
                status = ("provider_" + reconciled.payment.status) if terminal else "provider_pending"
                db.commit()
                wake = wake or created
                if terminal:
                    retry.append(gid)
            reports.append((gid, status, age, age >= SETTLEMENT_ESCALATE_SECONDS and gid not in retry))
        except Exception as exc:
            db.rollback()
            reports.append((gid, "lookup_error_" + type(exc).__name__, age, age >= SETTLEMENT_ESCALATE_SECONDS))
    return retry, reports, wake


def _boundary_needs_wake(outcomes):
    return any(any(bool(item.agent_wakeup_needed) for item in r["paid"] + r["earned"])
        or (r["expired"] is not None and bool(r["expired"]["slots_retired"])) for _, r in outcomes)


def _process_due_with_settlement(db, *, grant_ids, now):
    # Commit and wake for unaffected users BEFORE contacting payment provider.
    outcomes, failures = _process_boundary_batch(db, grant_ids=grant_ids, now=now)
    if _boundary_needs_wake(outcomes):
        trigger_wg_access_agent_best_effort()
    retry, reports, wake = _reconcile_blocked_boundaries(db, outcomes=outcomes, now=now)
    retried, retry_failures = _process_boundary_batch(db, grant_ids=retry, now=now)
    # A failed retry keeps the original blocked outcome visible; committed
    # terminal payment truth is never undone by a subsequent boundary error.
    replaced = {gid for gid, _ in retried}
    outcomes = [(gid, r) for gid, r in outcomes if gid not in replaced] + retried
    if wake or _boundary_needs_wake(retried):
        trigger_wg_access_agent_best_effort()
    return outcomes, failures + retry_failures, reports


def _due_quantity_transition_ids(db, *, now):
    return db.execute(
        select(BillingAccount.id)
        .where(BillingAccount.pending_period_start.is_not(None))
        .where(BillingAccount.pending_period_start <= now)
        .order_by(BillingAccount.pending_period_start.asc(), BillingAccount.id.asc())
    ).scalars().all()


RENEWAL_REMINDER_WINDOW = timedelta(days=3)
RENEWAL_REMINDER_TTL_SECONDS = 7 * 24 * 60 * 60
RENEWAL_REMINDER_EVENT = "billing.renewal_reminder.sent"


def _renewal_reminder_marker(account):
    return f"{account.id}:{account.current_period_end.isoformat()}"


def _eligible_renewal_reminder_accounts(db, *, now):
    return db.execute(
        select(BillingAccount)
        .where(BillingAccount.status == "active_paid")
        .where(BillingAccount.current_period_end > now)
        .where(BillingAccount.current_period_end <= now + RENEWAL_REMINDER_WINDOW)
        .order_by(BillingAccount.current_period_end.asc(), BillingAccount.id.asc())
    ).scalars().all()


def _renewal_reminder_already_sent(db, *, account):
    marker = _renewal_reminder_marker(account)
    return db.execute(
        select(AuditEvent.id).where(
            AuditEvent.event_type == RENEWAL_REMINDER_EVENT,
            AuditEvent.object_type == "billing_account_period",
            AuditEvent.object_id == marker,
        )
    ).scalar_one_or_none() is not None


def _send_due_renewal_reminders(db, *, now):
    sent = 0
    skipped_unpaid = 0
    failures = []
    accounts = _eligible_renewal_reminder_accounts(db, now=now)
    for account in accounts:
        try:
            if _renewal_reminder_already_sent(db, account=account):
                db.rollback()
                continue
            if not current_quantity_period_is_paid(db, account=account, now=now):
                db.rollback()
                skipped_unpaid += 1
                continue
            user = db.get(User, account.user_id)
            if user is None or user.email_verified_at is None or user.deletion_requested_at is not None:
                raise DomainV2Error(f"renewal reminder user unavailable account={account.id}")
            issued = issue_renewal_reminder_magic_link(
                db,
                user=user,
                ttl_seconds=RENEWAL_REMINDER_TTL_SECONDS,
                request_id=f"renewal-reminder:{account.id}:{account.current_period_end.isoformat()}",
            )
            if issued.row is None or issued.token is None:
                raise DomainV2Error(f"renewal reminder magic link unavailable account={account.id}")
            deliver_renewal_reminder_email(
                to_email=user.email,
                token=issued.token,
                period_end=account.current_period_end,
            )
            record_audit_event(
                db,
                event_type=RENEWAL_REMINDER_EVENT,
                actor_kind="system",
                actor_user_id=user.id,
                object_type="billing_account_period",
                object_id=_renewal_reminder_marker(account),
                payload={
                    "billing_account_id": str(account.id),
                    "current_period_end": account.current_period_end.isoformat(),
                    "magic_link_expires_at": issued.row.expires_at.isoformat(),
                },
            )
            db.commit()
            sent += 1
            print(
                "RENEWAL_REMINDER_SENT="
                f"account={account.id} period_end={account.current_period_end.isoformat()}"
            )
        except Exception as exc:
            db.rollback()
            failures.append((str(account.id), type(exc).__name__, str(exc)))
    return len(accounts), sent, skipped_unpaid, failures


def main():
    now = datetime.now(timezone.utc)
    db = SessionLocal()
    try:
        if MODE == "check":
            finite_grants, finite_slots = _check_finite_grant_integrity(db)
            due_quantity_ids = _due_quantity_transition_ids(db, now=now)
            renewal_candidates = _eligible_renewal_reminder_accounts(db, now=now)
            db.rollback()
            print(f"FINITE_ACTIVE_GRANTS={finite_grants}")
            print(f"FINITE_ACTIVE_SLOTS_CHECKED={finite_slots}")
            print(f"DUE_QUANTITY_TRANSITIONS={len(due_quantity_ids)}")
            print(f"RENEWAL_REMINDER_CANDIDATES={len(renewal_candidates)}")

        due_ids = db.execute(
            select(AccessGrant.id)
            .where(AccessGrant.status == "active")
            .where(AccessGrant.valid_until.is_not(None))
            .where(AccessGrant.valid_until <= now)
            .order_by(AccessGrant.valid_until.asc(), AccessGrant.id.asc())
        ).scalars().all()
        db.rollback()
        print(f"DUE_ACTIVE_GRANTS={len(due_ids)}")
        if MODE == "check":
            print("RESULT=PASS_DOMAIN_V2_EXPIRY_CHECK")
            return 0

        work_ids = _boundary_work_ids(db, now=now)
        db.rollback()
        outcomes, boundary_failures, settlement_reports = _process_due_with_settlement(db, grant_ids=work_ids, now=now)
        for gid, status, age, escalate in settlement_reports:
            print(_settlement_report_line(gid, status, age, escalate), file=sys.stderr)
        failures = [(str(gid), typ, "boundary transaction rolled back") for gid, typ in boundary_failures]
        paid = [item for _, result in outcomes for item in result["paid"]]
        earned = [item for _, result in outcomes for item in result["earned"]]
        expired = [result["expired"] for _, result in outcomes if result["expired"] is not None]
        quantity_transitions_applied = len(paid)
        quantity_configurations_created = sum(int(item.configurations_created) for item in paid)
        quantity_retirements_requested = sum(int(item.retirements_requested) for item in paid + earned)
        grants_expired = len(expired)
        slots_retired = sum(item["slots_retired"] for item in expired)
        disable_jobs_created = sum(item["disable_jobs_created"] for item in expired)
        superseded_provision_jobs = sum(item["superseded_provision_jobs"] for item in expired)
        commercial_accounts_expired = sum(item["commercial_accounts_expired"] for item in expired)
        referrals_revoked = sum(item["referrals_revoked"] for item in expired)
        for item in paid:
            print("QUANTITY_TRANSITION=" f"{item.account_id} quantity={item.quantity_before}->{item.quantity_after} " f"created={item.configurations_created} retirements={item.retirements_requested}")
        for item in expired:
            print("EXPIRED_GRANT=" f"{item['grant_id']} configurations={item['slot_count']} " f"valid_until={item['valid_until']}")
        print(f"EARNED_TRANSITIONS_APPLIED={len(earned)}")
        blocked = [(gid, result["outcome"]) for gid, result in outcomes if result["outcome"] in {"settlement_blocked", "review_required", "catchup_remaining"}]
        for gid, reason in blocked:
            print(f"BOUNDARY_DEFERRED grant={gid} reason={reason}", file=sys.stderr)
        print(f"BOUNDARY_DEFERRED_COUNT={len(blocked)}")

        # All local entitlement decisions are committed before external I/O.
        prepayment_receipts_settled = 0
        fiscal_failed = False
        try:
            prepayment_receipts_settled = settle_due_prepayment_receipts(db, now=now)
            db.commit()
        except Exception as exc:
            db.rollback()
            fiscal_failed = True
            print(f"PREPAYMENT_RECEIPT_FAILURE type={type(exc).__name__}", file=sys.stderr)
        renewal_candidates = renewal_reminders_sent = renewal_reminders_skipped_unpaid = 0
        renewal_failures = []
        try:
            (renewal_candidates, renewal_reminders_sent, renewal_reminders_skipped_unpaid, renewal_failures) = _send_due_renewal_reminders(db, now=now)
        except Exception as exc:
            db.rollback()
            renewal_failures.append(("batch", type(exc).__name__, "reminder batch failed"))

        print(f"QUANTITY_TRANSITIONS_APPLIED={quantity_transitions_applied}")
        print(f"PREPAYMENT_RECEIPTS_SETTLED={prepayment_receipts_settled}")
        print(f"QUANTITY_CONFIGURATIONS_CREATED={quantity_configurations_created}")
        print(f"QUANTITY_RETIREMENTS_REQUESTED={quantity_retirements_requested}")
        print(f"GRANTS_EXPIRED={grants_expired}")
        print(f"SLOTS_RETIREMENT_REQUESTED={slots_retired}")
        print(f"DISABLE_JOBS_CREATED={disable_jobs_created}")
        print(f"SUPERSEDED_PROVISION_JOBS={superseded_provision_jobs}")
        print(f"COMMERCIAL_ACCOUNTS_EXPIRED={commercial_accounts_expired}")
        print(f"REFERRALS_REVOKED={referrals_revoked}")
        print(f"RENEWAL_REMINDER_CANDIDATES={renewal_candidates}")
        print(f"RENEWAL_REMINDERS_SENT={renewal_reminders_sent}")
        print(f"RENEWAL_REMINDERS_SKIPPED_UNPAID={renewal_reminders_skipped_unpaid}")
        print(f"RENEWAL_REMINDER_FAILURES={len(renewal_failures)}")
        for account_id, exc_type, message in renewal_failures:
            print(f"RENEWAL_REMINDER_FAILURE account={account_id} type={exc_type} detail={message}", file=sys.stderr)
        print(f"EXPIRY_FAILURES={len(failures)}")
        for grant_id, exc_type, message in failures:
            print(f"EXPIRY_FAILURE grant={grant_id} type={exc_type} detail={message}", file=sys.stderr)
        if renewal_failures or failures or blocked or fiscal_failed:
            print("RESULT=FAIL_DOMAIN_V2_EXPIRY")
            return 1
        print("RESULT=PASS_DOMAIN_V2_EXPIRY")
        return 0
    finally:
        db.close()


if __name__ == "__main__":
    raise SystemExit(main())
PY
} 9>"$LOCK" 2>&1 | tee -a "$out"
