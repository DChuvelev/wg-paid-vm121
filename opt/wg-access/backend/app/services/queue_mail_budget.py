"""Shared serialization and rolling claim budget for the two queued SMTP lanes.

Ordinary sign-in mail, NEXT2 and Admin test-mail are outside this queue budget.
Both dispatch entrypoints must hold this lock before invoking their workers.
No database transaction is held across SMTP.
"""
from contextlib import contextmanager
from datetime import timedelta

from sqlalchemy import func, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.models import AdminBroadcastRecipient, PersonalMailOutbox

# Distinct from personal_mail_worker.WORKER_LOCK (same namespace, key 1).
QUEUE_LOCK = (0x57474D4C, 2)


@contextmanager
def queue_dispatch_lock(engine: Engine):
    with engine.connect() as conn:
        params = dict(ns=QUEUE_LOCK[0], key=QUEUE_LOCK[1])
        try:
            locked = conn.execute(text("SELECT pg_try_advisory_lock(:ns,:key)"), params).scalar_one()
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
                released = conn.execute(text("SELECT pg_advisory_unlock(:ns,:key)"), params).scalar_one()
                conn.commit()
                if not released:
                    conn.invalidate()
                    raise RuntimeError("queue dispatch lock lost")
            except BaseException:
                conn.invalidate()
                raise


def recent_queue_claims(db: Session, now) -> int:
    cutoff = now - timedelta(seconds=60)
    # Both counts in a single statement/snapshot. Include uncertain claims.
    b7 = select(func.count(AdminBroadcastRecipient.id)).where(
        AdminBroadcastRecipient.claimed_at >= cutoff).scalar_subquery()
    personal = select(func.count(PersonalMailOutbox.id)).where(
        PersonalMailOutbox.claimed_at >= cutoff).scalar_subquery()
    return int(db.scalar(select(b7 + personal)))
