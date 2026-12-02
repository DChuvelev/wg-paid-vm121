"""Pilot eligibility and deterministic monthly planning. No SMTP or scheduler entrypoint."""
from datetime import datetime, timezone
import hashlib
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import AccessGrant, BillingAccount, PersonalMailOutbox, PersonalMailSuppression, Plan, ReferralProgram, User
from app.services.commercial import referral_capability, ReferralNotEligible
from app.services.domain_v2 import utcnow


def pilot_send_allowed(db: Session) -> bool:
    program = db.get(ReferralProgram, 1)
    return bool(program and program.personal_send_enabled and program.pilot_send_enabled)


def pilot_eligible(db: Session, *, user_id: uuid.UUID, now: datetime | None = None) -> bool:
    point = now or utcnow()
    user = db.get(User, user_id)
    if user is None or user.email_verified_at is None or user.deletion_requested_at is not None or not user.referrals_enabled:
        return False
    if db.get(PersonalMailSuppression, user_id) is not None:
        return False
    if db.execute(select(BillingAccount.id).where(BillingAccount.user_id == user_id).limit(1)).scalar_one_or_none() is not None:
        return False
    if db.execute(select(AccessGrant.id).join(Plan, Plan.id == AccessGrant.plan_id).where(
        AccessGrant.user_id == user_id, Plan.code == 'yookassa-review',
    ).limit(1)).scalar_one_or_none() is not None:
        return False
    try:
        return bool(referral_capability(db, user_id=user_id, now=point).can_create)
    except ReferralNotEligible:
        return False


def _utc(point: datetime) -> datetime:
    if point.tzinfo is None or point.utcoffset() is None:
        raise ValueError('UTC-aware timestamp required')
    return point.astimezone(timezone.utc)


def pilot_due_at(user_id: uuid.UUID, point: datetime) -> datetime:
    point = _utc(point)
    digest = hashlib.sha256(user_id.bytes).digest()
    day = 1 + int.from_bytes(digest[:4], 'big') % 28
    hour = 9 + int.from_bytes(digest[4:8], 'big') % 10
    return datetime(point.year, point.month, day, hour, tzinfo=timezone.utc)


def pilot_dedupe_key(user_id: uuid.UUID, point: datetime) -> str:
    return f'pilot:{user_id}:{_utc(point):%Y-%m}'


def pilot_due(db: Session, *, user_id: uuid.UUID, now: datetime) -> bool:
    # Preview only: no write, no token, no SMTP, no dependence on send flags.
    point = _utc(now)
    if point < pilot_due_at(user_id, point) or not pilot_eligible(db, user_id=user_id, now=point):
        return False
    return db.execute(select(PersonalMailOutbox.id).where(
        PersonalMailOutbox.dedupe_key == pilot_dedupe_key(user_id, point)
    ).limit(1)).scalar_one_or_none() is None
