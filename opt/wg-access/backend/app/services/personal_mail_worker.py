"""Shared personal outbox logic; no additional queue or scheduler.

The caller must supply the transport and safe-landing URL builder. Do not bind
real delivery before browser and policy acceptance. A separate host singleton
shared with B7 is required; the CLI also holds the shared DB queue lock.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Callable
from uuid import UUID, uuid4

from sqlalchemy import select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.services.commercial_transaction import lock_commercial_lifecycle
from app.models import AccessGrant, PersonalMailOutbox, Plan, ReferralProgram, ReferralMonthGrant, User
from app.services.referral_display import invitee_name
from app.services.auth_v2 import AuthV2Error, issue_referral_reminder_magic_link, issue_commercial_personal_magic_link
from app.services.personal_mail_commercial import KIND_FLAGS, kind_enabled, lock_program, reward_eligibility, renewal_eligibility
from app.services.commercial import referral_capability, ReferralNotEligible
from app.services.coverage_projection import CoverageProjection
from app.services.domain_v2 import InvalidIdentity, normalize_email, record_audit_event, utcnow
from app.services.personal_mail import pilot_dedupe_key, pilot_due, pilot_eligible
from app.services.queue_mail_budget import recent_queue_claims

MAX_PER_MINUTE = 10
MAX_ENQUEUE = 100
# PostgreSQL two-int advisory lock namespace, distinct from existing bigint
# allocation locks. ONLY dispatcher singleton, not a lifecycle/row lock.
WORKER_LOCK = (0x57474D4C, 1)


def _enabled(db: Session) -> bool:
    lock_commercial_lifecycle(db)
    program = db.scalar(select(ReferralProgram).where(ReferralProgram.key == 1)
                        .with_for_update().execution_options(populate_existing=True))
    return bool(program and program.personal_send_enabled and program.pilot_send_enabled)


def _audit(db: Session, row: PersonalMailOutbox, state: str) -> None:
    record_audit_event(db, event_type=f'personal_mail.{state}', actor_kind='system',
                       object_type='personal_mail', object_id=str(row.id),
                       payload={'kind': row.kind, 'attempt_count': row.attempt_count})


def enqueue_due_pilot(db: Session, *, now: datetime | None = None) -> int:
    """Caller owns transaction. No tokens/SMTP. Bounded durable inserts."""
    point = now or utcnow()
    if not _enabled(db):
        return 0
    ids = db.scalars(select(User.id).where(
        User.referrals_enabled.is_(True), User.deletion_requested_at.is_(None),
        User.email_verified_at.is_not(None),
        select(AccessGrant.id).join(Plan, Plan.id == AccessGrant.plan_id).where(
            AccessGrant.user_id == User.id, AccessGrant.status == 'active',
            AccessGrant.valid_from <= point,
            (AccessGrant.valid_until.is_(None) | (AccessGrant.valid_until > point)),
            Plan.code == 'trusted-pilot', Plan.active.is_(True),
        ).exists(),
    ).order_by(User.id)).all()
    count = 0
    for uid in ids:
        if count >= MAX_ENQUEUE:
            break
        if not pilot_due(db, user_id=uid, now=point):
            continue
        rid = db.scalar(insert(PersonalMailOutbox).values(
            id=uuid4(), kind='pilot_monthly', user_id=uid,
            dedupe_key=pilot_dedupe_key(uid, point), state='queued',
            not_before=point, context_json={},
        ).on_conflict_do_nothing(index_elements=['dedupe_key']).returning(PersonalMailOutbox.id))
        if rid is not None:
            _audit(db, db.get(PersonalMailOutbox, rid), 'queued')
            count += 1
    return count


@dataclass(frozen=True)
class PilotClaim:
    id: UUID
    recipient: str = field(repr=False)
    token: str = field(repr=False)
    kind: str = 'pilot_monthly'
    projection: CoverageProjection | None = field(default=None, repr=False)
    referral_allowed: bool = False
    invitee_display_name: str | None = field(default=None, repr=False)


def pilot_message(personal_url: str) -> tuple[str, str]:
    """Pure template. Safe landing URL contract belongs to browser integration."""
    return (
        'Secret Studio — пригласите друга / Invite a friend',
        'Здравствуйте!\n\nНаш сервис развивается благодаря вашим рекомендациям. '
        'Если среди ваших знакомых есть те, кому он может быть полезен, '
        'приглашайте их в Secret Studio!\n\n'
        'Как пригласить друга?\n\n'
        '1. Войдите в личный кабинет по ссылке ниже.\n'
        '2. Прокрутите страницу до раздела «Приглашения».\n'
        '3. Нажмите кнопку «Создать приглашение».\n'
        '4. Скопируйте появившуюся ссылку и отправьте её своему знакомому.\n\n'
        'Если хотите пригласить нескольких друзей, создайте отдельное приглашение для каждого.\n\n'
        'Войти в личный кабинет:\n\n' + personal_url +
        '\n\nСсылка действует 7 дней и предназначена только для вас. '
        'Если срок истёк, войдите в кабинет обычным способом.\n\n'
        'Спасибо, что пользуетесь Secret Studio и рекомендуете нас друзьям!\n\n'
        '----------------------------------------\n\n'
        'Hello!\n\nOur service grows through your recommendations. '
        'If you know someone who might find it useful, invite them to Secret Studio!\n\n'
        'How to invite a friend:\n\n'
        '1. Sign in to your account using the link below.\n'
        '2. Scroll down to the “Referrals” section.\n'
        '3. Click “Create invitation”.\n'
        '4. Copy the invitation link and send it to your friend.\n\n'
        'To invite several friends, create a separate invitation for each person.\n\n'
        'Sign in to your account:\n\n' + personal_url +
        '\n\nThis link is valid for 7 days and is for you only. '
        'If it expires, sign in as usual.\n\n'
        'Thank you for using Secret Studio and recommending us to your friends!\n'
    )

def _finish(db: Session, row: PersonalMailOutbox, state: str, now: datetime,
            error: str | None = None) -> None:
    row.state = state
    row.completed_at = now
    row.error_code = error
    _audit(db, row, state)


def _recover(engine: Engine) -> int:
    # Only under the exclusive worker lock. Never replay a claim after a crash.
    with Session(engine, autoflush=False) as db:
        rows = db.scalars(select(PersonalMailOutbox).where(
            PersonalMailOutbox.kind.in_(tuple(KIND_FLAGS)), PersonalMailOutbox.state == 'claimed',
        ).order_by(PersonalMailOutbox.id).with_for_update()).all()
        for row in rows:
            _finish(db, row, 'uncertain', utcnow(), 'interrupted_or_unknown')
        db.commit()
        return len(rows)


def _claim(engine: Engine, limit: int) -> tuple[str, PilotClaim | None]:
    with Session(engine, autoflush=False) as db:
        lock_commercial_lifecycle(db)
        program = lock_program(db)
        enabled = [kind for kind in KIND_FLAGS if kind_enabled(program, kind)]
        if not enabled:
            return 'disabled', None
        now = utcnow()
        used = recent_queue_claims(db, now)
        if used >= limit:
            return 'rate_limited', None
        row = db.scalar(select(PersonalMailOutbox).where(
            PersonalMailOutbox.kind.in_(enabled), PersonalMailOutbox.state == 'queued',
            PersonalMailOutbox.not_before <= now,
        ).order_by(PersonalMailOutbox.not_before, PersonalMailOutbox.id)
          .limit(1).with_for_update(skip_locked=True))
        if row is None:
            return 'idle', None
        projection = None
        referral_allowed = False
        if row.attempt_count != 0 or row.token_id is not None or row.claimed_at is not None:
            _finish(db, row, 'uncertain', now, 'unexpected_prior_attempt')
            db.commit()
            return 'uncertain', None
        if row.kind == 'pilot_monthly':
            if row.dedupe_key != pilot_dedupe_key(row.user_id, now):
                _finish(db, row, 'suppressed', now, 'stale_month')
                db.commit()
                return 'suppressed', None
            if not pilot_eligible(db, user_id=row.user_id, now=now):
                _finish(db, row, 'suppressed', now, 'no_longer_eligible')
                db.commit()
                return 'suppressed', None
        else:
            check = reward_eligibility if row.kind == 'referral_reward' else renewal_eligibility
            decision = check(db, row=row, now=now)
            if decision.state == 'suppress':
                _finish(db, row, 'suppressed', now, decision.reason)
                db.commit()
                return 'suppressed', None
            if decision.state != 'ready':
                row.not_before = now + timedelta(minutes=5)
                db.commit()
                return 'deferred', None
            projection = decision.projection
            if row.kind == 'renewal' and program.new_awards_enabled and program.activated_at is not None:
                try:
                    referral_allowed = bool(referral_capability(db, user_id=row.user_id, now=now).can_create)
                except ReferralNotEligible:
                    pass
        user = db.get(User, row.user_id)
        try:
            recipient = normalize_email(user.email)
        except InvalidIdentity:
            _finish(db, row, 'failed', now, 'invalid_recipient')
            db.commit()
            return 'failed', None
        # Auth primitive repeats eligibility/flags. If a race invalidated it,
        # discard this transaction, never send, reconsider on next invocation.
        try:
            link = (issue_referral_reminder_magic_link(db, user=user) if row.kind == 'pilot_monthly'
                    else issue_commercial_personal_magic_link(db, user=user, outbox=row))
        except AuthV2Error:
            db.rollback()
            return 'eligibility_changed', None
        row.state = 'claimed'
        row.claimed_at = now
        row.attempt_count += 1
        row.token_id = link.row.id
        row.error_code = None
        _audit(db, row, 'claimed')
        name = None
        if row.kind == 'referral_reward':
            # Eligibility above validated grant identity and exact context/dedupe.
            grant = db.get(ReferralMonthGrant, UUID(row.context_json['grant_id']))
            if grant is not None and grant.inviter_user_id == row.user_id:
                name = invitee_name(db, grant.invitee_user_id)
        job = PilotClaim(row.id, recipient, link.token, row.kind, projection, referral_allowed, name)
        db.commit()  # Durable claim AND hashed token before transport.
        return 'claimed', job


def _settle(engine: Engine, claim: PilotClaim, *, accepted: bool) -> None:
    with Session(engine, autoflush=False) as db:
        row = db.scalar(select(PersonalMailOutbox).where(
            PersonalMailOutbox.id == claim.id).with_for_update())
        if row is None or row.state != 'claimed':
            raise RuntimeError('personal mail claim changed')
        _finish(db, row, 'accepted' if accepted else 'uncertain', utcnow(),
                None if accepted else 'smtp_result_unknown')
        db.commit()


def run_personal_batch(engine: Engine, *, deliver: Callable[[PilotClaim], None],
                    transport_ready: Callable[[], bool], limit: int = MAX_PER_MINUTE) -> dict:
    """Internal bounded runner. No default real transport; no automatic retry.

    Return only sanitized counts/status. Any exception after committed claim and
    transport invocation is uncertain, even if SMTP may not have received DATA.
    A BaseException/kill leaves durable claim for next singleton to recover.
    """
    if type(limit) is not int or not 1 <= limit <= MAX_PER_MINUTE:
        raise ValueError('personal mail cap must be 1..10')
    stats = {'accepted': 0, 'uncertain': 0, 'suppressed': 0, 'failed': 0, 'recovered': 0, 'deferred': 0, 'stop': 'limit'}
    # Dedicated DB connection holds a session-level singleton lock, never an
    # open transaction across transport. No global lifecycle lock is introduced.
    with engine.connect() as conn:
        params = {'ns': WORKER_LOCK[0], 'key': WORKER_LOCK[1]}
        try:
            locked = conn.execute(text('SELECT pg_try_advisory_lock(:ns,:key)'), params).scalar_one()
            conn.commit()
        except BaseException:
            conn.invalidate()
            raise
        if not locked:
            stats['stop'] = 'locked'
            return stats
        try:
            stats['recovered'] = _recover(engine)
            if stats['recovered']:
                stats['stop'] = 'recovered_uncertain'
                return stats
            with Session(engine, autoflush=False) as db:
                lock_commercial_lifecycle(db)
                program = lock_program(db)
                if not any(kind_enabled(program, kind) for kind in KIND_FLAGS):
                    stats['stop'] = 'disabled'
                    return stats
            for _ in range(limit):
                if not transport_ready():
                    stats['stop'] = 'transport_unavailable'
                    break
                state, claim = _claim(engine, limit)
                if state in {'suppressed', 'failed', 'deferred'}:
                    stats[state] += 1
                    continue
                if state != 'claimed':
                    if state == 'uncertain':
                        stats['uncertain'] += 1
                    stats['stop'] = state
                    break
                try:
                    deliver(claim)
                except Exception:
                    # No exception text or raw payload in DB/logs/results.
                    _settle(engine, claim, accepted=False)
                    stats['uncertain'] += 1
                    stats['stop'] = 'smtp_uncertain'
                    break
                _settle(engine, claim, accepted=True)
                stats['accepted'] += 1
            return stats
        finally:
            try:
                unlocked = conn.execute(text('SELECT pg_advisory_unlock(:ns,:key)'), params).scalar_one()
                conn.commit()
                if not unlocked:
                    conn.invalidate()
            except BaseException:
                conn.invalidate()
                raise
