"""Noncash ledger primitives. Caller owns the transaction and policy checks.

Do not call from an endpoint/job until its complete Commercial lifecycle
transaction has acquired lock_commercial_lifecycle BEFORE any row locks.
L2A does not connect these primitives to production invite/payment/expiry paths.
"""
from datetime import datetime, timezone
import uuid

from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from app.models import ReferralAttribution, ReferralMonthGrant, ReferralMonthConsumption, ReferralProgram, PersonalMailOutbox


from app.services.commercial_transaction import require_commercial_lifecycle_lock


class ReferralLedgerConflict(RuntimeError):
    pass


def utc_point(point: datetime) -> datetime:
    if point.tzinfo is None or point.utcoffset() is None:
        raise ReferralLedgerConflict('timezone-aware timestamp required')
    return point.astimezone(timezone.utc)


def activation_cutoff(db: Session) -> datetime | None:
    # Read under the shared lifecycle transaction; activation caller must use it too.
    row = db.execute(select(ReferralProgram).where(ReferralProgram.key == 1)
                     .execution_options(populate_existing=True)).scalar_one_or_none()
    if row is None:
        raise ReferralLedgerConflict('missing referral program')
    return utc_point(row.activated_at) if row.new_awards_enabled and row.activated_at is not None else None


def mark_eligible_invite(db: Session, *, invite_id: uuid.UUID, inviter_user_id: uuid.UUID,
                         inviter_account_id: uuid.UUID, issued_at: datetime) -> bool:
    """Only original issue-time Commercial eligibility; caller uses existing policy."""
    require_commercial_lifecycle_lock(db)
    issued_at = utc_point(issued_at)
    cutoff = activation_cutoff(db)
    if cutoff is None or issued_at < cutoff:
        return False
    existing = db.get(ReferralAttribution, invite_id)
    if existing is not None:
        if (existing.inviter_user_id, existing.inviter_account_id, existing.issued_at) != (inviter_user_id, inviter_account_id, issued_at):
            raise ReferralLedgerConflict('invite attribution mismatch')
        return False
    db.add(ReferralAttribution(invite_id=invite_id, inviter_user_id=inviter_user_id,
                               inviter_account_id=inviter_account_id, issued_at=issued_at))
    db.flush()
    return True


def attach_original_registration(db: Session, *, invite_id: uuid.UUID, invitee_user_id: uuid.UUID,
                                 invitee_account_id: uuid.UUID, redemption_id: uuid.UUID,
                                 registered_at: datetime) -> bool:
    """Only original successful new-user registration; never reissue or login."""
    require_commercial_lifecycle_lock(db)
    registered_at = utc_point(registered_at)
    attribution = db.get(ReferralAttribution, invite_id, populate_existing=True)
    if attribution is None:
        return False
    if registered_at < attribution.issued_at or invitee_user_id == attribution.inviter_user_id or invitee_account_id == attribution.inviter_account_id:
        raise ReferralLedgerConflict('registration lineage invalid')
    values = dict(invitee_user_id=invitee_user_id, invitee_account_id=invitee_account_id,
                  redemption_id=redemption_id, registered_at=registered_at)
    if attribution.registered_at is not None:
        if any(getattr(attribution, k) != v for k, v in values.items()):
            raise ReferralLedgerConflict('registration attribution mismatch')
        return False
    result = db.execute(update(ReferralAttribution).where(ReferralAttribution.invite_id == invite_id,
                         ReferralAttribution.registered_at.is_(None)).values(**values))
    if result.rowcount != 1:
        raise ReferralLedgerConflict('registration attribution changed')
    db.flush()
    return True


def available_grants(db: Session, *, account_id: uuid.UUID, at: datetime | None = None):
    """Single anti-join query for balance and FIFO selection; no stored balance."""
    query = select(ReferralMonthGrant).where(
        ReferralMonthGrant.inviter_account_id == account_id,
        ~select(ReferralMonthConsumption.grant_id).where(
            ReferralMonthConsumption.grant_id == ReferralMonthGrant.id).exists(),
    )
    if at is not None:
        query = query.where(ReferralMonthGrant.earned_at <= utc_point(at))
    return query


def available_months(db: Session, *, account_id: uuid.UUID, at: datetime | None = None) -> int:
    return int(db.execute(select(func.count()).select_from(
        available_grants(db, account_id=account_id, at=at).subquery())).scalar_one())


def oldest_available_grant(db: Session, *, account_id: uuid.UUID, at: datetime):
    return db.execute(available_grants(db, account_id=account_id, at=at).order_by(
        ReferralMonthGrant.earned_at, ReferralMonthGrant.id).limit(1)).scalar_one_or_none()


def record_qualified_grant(db: Session, *, invite_id: uuid.UUID, invitee_user_id: uuid.UUID,
                           invitee_account_id: uuid.UUID, qualifying_payment_id: uuid.UUID,
                           captured_at: datetime, earned_at: datetime) -> ReferralMonthGrant | None:
    """Append one already-qualified award and its outbox event atomically.

    This is a persistence primitive, NOT a provider validator. The future sole
    caller is authoritative reconcile_payment after existing provider/amount,
    first-full-month, live identity and deletion checks under lifecycle guard.
    No commit, SMTP, provider or access mutation here. Never call for a replay
    of an old successful payment to backfill missing history.
    """
    require_commercial_lifecycle_lock(db)
    captured_at, earned_at = utc_point(captured_at), utc_point(earned_at)
    cutoff = activation_cutoff(db)
    if cutoff is None or captured_at < cutoff or earned_at < cutoff:
        return None
    if earned_at < captured_at:
        raise ReferralLedgerConflict('award timestamp order invalid')
    row = db.get(ReferralAttribution, invite_id, populate_existing=True)
    if row is None or row.registered_at is None:
        return None
    if row.issued_at < cutoff or row.registered_at < cutoff:
        return None
    if (row.invitee_user_id, row.invitee_account_id) != (invitee_user_id, invitee_account_id):
        raise ReferralLedgerConflict('award lineage mismatch')
    if captured_at < row.registered_at:
        raise ReferralLedgerConflict('payment predates registration')
    # The unique payment and invitee constraints are the final concurrency guard.
    same_payment = db.execute(select(ReferralMonthGrant).where(
        ReferralMonthGrant.qualifying_payment_id == qualifying_payment_id)).scalar_one_or_none()
    if same_payment is not None:
        if (same_payment.invite_id, same_payment.invitee_user_id, same_payment.invitee_account_id, same_payment.captured_at) != (invite_id, invitee_user_id, invitee_account_id, captured_at):
            raise ReferralLedgerConflict('payment award identity mismatch')
        return None
    same_invitee = db.execute(select(ReferralMonthGrant.id).where(
        ReferralMonthGrant.invitee_user_id == invitee_user_id)).scalar_one_or_none()
    if same_invitee is not None:
        return None
    grant = ReferralMonthGrant(id=uuid.uuid4(), invite_id=invite_id,
        inviter_user_id=row.inviter_user_id, inviter_account_id=row.inviter_account_id,
        invitee_user_id=invitee_user_id, invitee_account_id=invitee_account_id,
        qualifying_payment_id=qualifying_payment_id, captured_at=captured_at, earned_at=earned_at)
    db.add(grant)
    db.flush()
    db.add(PersonalMailOutbox(id=uuid.uuid4(), kind='referral_reward', user_id=row.inviter_user_id,
        dedupe_key=f'reward:{grant.id}', state='queued', not_before=earned_at,
        created_at=earned_at, context_json={'grant_id': str(grant.id)}))
    db.flush()
    return grant
