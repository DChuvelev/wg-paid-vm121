"""L4B1 commercial eligibility/planning; no SMTP, tokens, CLI or timer binding.

Call only inside the existing Commercial lifecycle transaction guard. A caller
must acquire the program row lock before selecting/locking an outbox row.
No automatic send authorization: new kind flags default false. Legacy NEXT2
must be retired before enabling renewal in a separately authorized release.
"""
from dataclasses import dataclass
from datetime import datetime, timedelta
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.models import (AccessGrant, AuditEvent, BillingAccount, BillingOffer, Plan,
                        PersonalMailOutbox, PersonalMailSuppression, ReferralMonthGrant,
                        ReferralProgram, User)
from app.services.commercial_transaction import require_commercial_lifecycle_lock
from app.services.coverage_projection import (CoverageProjection, coverage_projection,
    legacy_renewal_boundary, renewal_dedupe_key, renewal_due)
from app.services.domain_v2 import record_audit_event
from app.services.referral_ledger import utc_point

KIND_FLAGS = {'pilot_monthly': 'pilot_send_enabled',
              'referral_reward': 'reward_send_enabled', 'renewal': 'renewal_send_enabled'}
MAX_ENQUEUE = 100


def kind_enabled(program, kind: str) -> bool:
    flag = KIND_FLAGS.get(kind)
    return bool(program is not None and flag and program.personal_send_enabled and getattr(program, flag, False))


def lock_program(db: Session):
    require_commercial_lifecycle_lock(db)
    return db.scalar(select(ReferralProgram).where(ReferralProgram.key == 1)
                     .with_for_update().execution_options(populate_existing=True))


@dataclass(frozen=True)
class Eligibility:
    state: str  # ready, defer, suppress
    reason: str
    projection: CoverageProjection | None = None


def _get(db, model, key):
    return db.get(model, key, populate_existing=True)


def _identity_reason(db, *, user_id, account):
    user = _get(db, User, user_id)
    if user is None or user.email_verified_at is None or user.deletion_requested_at is not None:
        return 'recipient_unavailable'
    if account is None or account.user_id != user_id:
        return 'account_unavailable'
    suppression = _get(db, PersonalMailSuppression, user_id)
    if suppression is not None and suppression.scope != 'pilot':
        return 'recipient_suppressed'
    if db.scalar(select(AccessGrant.id).join(Plan, Plan.id == AccessGrant.plan_id).where(
            AccessGrant.user_id == user_id, Plan.code == 'yookassa-review').limit(1)) is not None:
        return 'review_excluded'
    offer = _get(db, BillingOffer, account.offer_id)
    if offer is None or not offer.active or offer.code != 'commercial-rub-v1' or account.billing_mode != 'manual':
        return 'not_ordinary_commercial'
    return None


def legacy_renewal_status(db, *, account_id, boundary):
    """Return sent, unknown, or absent; match UTC instant, not string spelling.

    Invalid markers belonging to this account fail closed. No audit mutation.
    """
    markers = db.scalars(select(AuditEvent.object_id).where(
        AuditEvent.event_type == 'billing.renewal_reminder.sent',
        AuditEvent.object_type == 'billing_account_period',
        AuditEvent.object_id.startswith(f'{account_id}:', autoescape=True))).all()
    point = utc_point(boundary)
    unknown = False
    for marker in markers:
        parsed = legacy_renewal_boundary(marker, account_id)
        if parsed == point:
            return 'sent'
        if parsed is None:
            unknown = True
    return 'unknown' if unknown else 'absent'


def _context_uuid(context, name):
    if not isinstance(context, dict) or set(context) != {name}:
        return None
    try:
        value = UUID(context[name])
        return value if str(value) == context[name] else None
    except (ValueError, TypeError, AttributeError):
        return None


def reward_eligibility(db: Session, *, row, now: datetime) -> Eligibility:
    require_commercial_lifecycle_lock(db)
    grant_id = _context_uuid(row.context_json, 'grant_id')
    if row.kind != 'referral_reward' or grant_id is None or row.dedupe_key != f'reward:{grant_id}':
        return Eligibility('suppress', 'invalid_reward_context')
    grant = _get(db, ReferralMonthGrant, grant_id)
    if grant is None or grant.inviter_user_id != row.user_id or utc_point(grant.earned_at) > utc_point(now):
        return Eligibility('suppress', 'invalid_reward_grant')
    account = _get(db, BillingAccount, grant.inviter_account_id)
    reason = _identity_reason(db, user_id=row.user_id, account=account)
    if reason:
        return Eligibility('suppress', reason)
    projection = coverage_projection(db, account=account, now=now)
    if projection.settlement_blocked:
        return Eligibility('defer', 'settlement_pending')
    if account.status == 'expired' and projection.state == 'inactive':
        return Eligibility('ready', 'expired_reward', projection)
    if account.status == 'active_paid' and projection.state == 'covered':
        return Eligibility('ready', 'active_reward', projection)
    return Eligibility('defer', 'coverage_not_resolved')


def renewal_candidate(db: Session, *, account, now: datetime) -> Eligibility:
    require_commercial_lifecycle_lock(db)
    reason = _identity_reason(db, user_id=account.user_id, account=account)
    if reason:
        return Eligibility('suppress', reason)
    projection = coverage_projection(db, account=account, now=now)
    if not renewal_due(projection, now=now):
        return Eligibility('defer', 'coverage_not_due', projection)
    old = legacy_renewal_status(db, account_id=account.id, boundary=projection.next_payment_due_at)
    if old != 'absent':
        return Eligibility('suppress' if old == 'sent' else 'defer', 'legacy_' + old, projection)
    return Eligibility('ready', 'renewal_due', projection)


def renewal_eligibility(db: Session, *, row, now: datetime) -> Eligibility:
    require_commercial_lifecycle_lock(db)
    account_id = _context_uuid(row.context_json, 'account_id')
    if row.kind != 'renewal' or account_id is None:
        return Eligibility('suppress', 'invalid_renewal_context')
    prefix = f'renewal:{account_id}:'
    if not row.dedupe_key.startswith(prefix):
        return Eligibility('suppress', 'invalid_renewal_context')
    boundary = legacy_renewal_boundary(f'{account_id}:' + row.dedupe_key[len(prefix):], account_id)
    if boundary is None or row.dedupe_key != renewal_dedupe_key(account_id, boundary):
        return Eligibility('suppress', 'invalid_renewal_context')
    account = _get(db, BillingAccount, account_id)
    if account is None or account.user_id != row.user_id:
        return Eligibility('suppress', 'account_unavailable')
    decision = renewal_candidate(db, account=account, now=now)
    projection = decision.projection
    # A payment/award can move the due boundary after enqueue. Do not send the
    # obsolete claim. Only stale, never-attempted records may be reconsidered.
    if decision.state != 'suppress' and (utc_point(now) >= boundary or
            (projection is not None and projection.next_payment_due_at is not None
             and projection.next_payment_due_at != boundary)
            or (projection is not None and projection.state in {'inactive', 'trial', 'cancel_at_period_end'})):
        return Eligibility('suppress', 'stale_coverage', projection)
    return decision


def enqueue_due_renewal(db: Session, *, now: datetime, limit: int = MAX_ENQUEUE) -> int:
    require_commercial_lifecycle_lock(db)
    if type(limit) is not int or not 1 <= limit <= MAX_ENQUEUE:
        raise ValueError('invalid renewal enqueue limit')
    if not kind_enabled(lock_program(db), 'renewal'):
        return 0
    accounts = db.scalars(select(BillingAccount).where(BillingAccount.status == 'active_paid',
        BillingAccount.current_period_end > now,
        BillingAccount.current_period_end <= now + timedelta(days=3)).order_by(BillingAccount.current_period_end, BillingAccount.id)
        .execution_options(populate_existing=True)).all()
    count = 0
    for account in accounts:
        if count >= limit:
            break
        decision = renewal_candidate(db, account=account, now=now)
        if decision.state != 'ready':
            continue
        key = renewal_dedupe_key(account.id, decision.projection.next_payment_due_at)
        rid = db.scalar(insert(PersonalMailOutbox).values(id=uuid4(), kind='renewal', user_id=account.user_id,
            dedupe_key=key, state='queued', not_before=now, context_json={'account_id': str(account.id)})
            .on_conflict_do_nothing(index_elements=['dedupe_key']).returning(PersonalMailOutbox.id))
        if rid is None:
            row = db.scalar(select(PersonalMailOutbox).where(PersonalMailOutbox.dedupe_key == key)
                            .with_for_update().execution_options(populate_existing=True))
            if not (row and row.kind == 'renewal' and row.user_id == account.user_id
                    and row.context_json == {'account_id': str(account.id)} and row.state == 'suppressed'
                    and row.error_code == 'stale_coverage' and row.attempt_count == 0
                    and row.claimed_at is None and row.token_id is None):
                continue
            row.state, row.completed_at, row.error_code, row.not_before = 'queued', None, None, now
            rid = row.id
        record_audit_event(db, event_type='personal_mail.queued', actor_kind='system',
                           object_type='personal_mail', object_id=str(rid),
                           payload={'kind': 'renewal', 'attempt_count': 0})
        count += 1
    return count
