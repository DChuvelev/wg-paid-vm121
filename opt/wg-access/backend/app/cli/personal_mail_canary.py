"""Explicit one-account Pilot acceptance while the whole program is dormant.
Never invoked by systemd. No global flag changes, recipient enumeration, or replay.
Uses the ordinary monthly key so a real test counts as this month's reminder.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import json
from uuid import uuid4

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.db.session import engine
from app.services.commercial_transaction import lock_commercial_lifecycle
from app.models import PersonalMailOutbox, ReferralProgram, User
from app.services.admin_broadcast_worker import rate_limit
from app.services.auth_v2 import issue_referral_reminder_magic_link
from app.services.domain_v2 import normalize_email, utcnow
from app.services.personal_mail import pilot_dedupe_key, pilot_eligible
from app.services.personal_mail_transport import deliver_pilot_claim, pilot_transport_ready
from app.services.personal_mail_worker import PilotClaim, WORKER_LOCK, _audit, _settle
from app.services.queue_mail_budget import queue_dispatch_lock, recent_queue_claims


@contextmanager
def _personal_lock(bind):
    with bind.connect() as conn:
        params = dict(ns=WORKER_LOCK[0], key=WORKER_LOCK[1])
        try:
            locked = conn.execute(text('SELECT pg_try_advisory_lock(:ns,:key)'), params).scalar_one()
            conn.commit()
        except BaseException:
            conn.invalidate()
            raise
        if not locked:
            yield False
            return
        try:
            yield True
        finally:
            try:
                released = conn.execute(text('SELECT pg_advisory_unlock(:ns,:key)'), params).scalar_one()
                conn.commit()
                if not released:
                    conn.invalidate()
                    raise RuntimeError('personal lock lost')
            except BaseException:
                conn.invalidate()
                raise


def run_canary(bind, *, email: str, deliver, transport_ready, limit: int) -> dict:
    if type(limit) is not int or not 1 <= limit <= 10:
        raise ValueError('invalid queue cap')
    recipient = normalize_email(email)
    with queue_dispatch_lock(bind) as shared:
        if not shared:
            return {'stop': 'shared_locked', 'attempted': 0}
        with _personal_lock(bind) as locked:
            if not locked:
                return {'stop': 'personal_locked', 'attempted': 0}
            with Session(bind, autoflush=False) as db:
                lock_commercial_lifecycle(db)
                program = db.scalar(select(ReferralProgram).where(ReferralProgram.key == 1).with_for_update())
                if (program is None or program.personal_send_enabled or program.pilot_send_enabled
                        or program.new_awards_enabled or program.activated_at is not None
                        or program.reward_send_enabled or program.renewal_send_enabled):
                    return {'stop': 'program_not_dormant', 'attempted': 0}
                now = utcnow()
                user = db.execute(select(User).where(User.email == recipient).with_for_update()).scalar_one_or_none()
                if user is None or not pilot_eligible(db, user_id=user.id, now=now):
                    return {'stop': 'recipient_not_eligible', 'attempted': 0}
                key = pilot_dedupe_key(user.id, now)
                if db.scalar(select(PersonalMailOutbox.id).where(PersonalMailOutbox.dedupe_key == key)) is not None:
                    return {'stop': 'already_recorded_this_month', 'attempted': 0}
                # Refuse to recover or touch unrelated outstanding claims in a canary.
                if db.scalar(select(PersonalMailOutbox.id).where(PersonalMailOutbox.state == 'claimed').limit(1)) is not None:
                    return {'stop': 'outstanding_claim', 'attempted': 0}
                if recent_queue_claims(db, now) >= limit:
                    return {'stop': 'rate_limited', 'attempted': 0}
                if not transport_ready():
                    return {'stop': 'transport_unavailable', 'attempted': 0}
                link = issue_referral_reminder_magic_link(db, user=user, canary_user_id=user.id)
                row = PersonalMailOutbox(id=uuid4(), kind='pilot_monthly', user_id=user.id,
                    dedupe_key=key, state='claimed', not_before=now, claimed_at=now,
                    attempt_count=1, token_id=link.row.id, context_json={})
                db.add(row)
                db.flush()
                _audit(db, row, 'claimed')
                claim = PilotClaim(row.id, recipient, link.token)
                db.commit()
            try:
                deliver(claim)
            except Exception:
                _settle(bind, claim, accepted=False)
                return {'stop': 'smtp_uncertain', 'attempted': 1}
            _settle(bind, claim, accepted=True)
            return {'stop': 'smtp_accepted', 'attempted': 1}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--email', required=True)
    parser.add_argument('--confirm-one-real-send', action='store_true', required=True)
    args = parser.parse_args()
    try:
        result = run_canary(engine, email=args.email, deliver=deliver_pilot_claim,
                            transport_ready=pilot_transport_ready, limit=rate_limit())
    except Exception:
        print('RESULT=STOP_PILOT_CANARY_UNKNOWN_STATE')
        raise SystemExit(1) from None
    print(json.dumps(result, sort_keys=True))
    if result['stop'] != 'smtp_accepted':
        print('RESULT=STOP_PILOT_CANARY')
        raise SystemExit(1)
    print('RESULT=PASS_PILOT_CANARY_SMTP_ACCEPTANCE_ONLY')


if __name__ == '__main__':
    main()
