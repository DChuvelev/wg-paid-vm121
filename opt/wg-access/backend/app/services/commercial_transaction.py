"""Shared short transaction lock for the Commercial lifecycle.

Acquire before conflicting row locks, after any external I/O. Callers must
re-read authoritative state after acquisition. Never commit or roll back here.
Not yet wired into production callers in the dormant L2A foundation.
"""
from sqlalchemy import text
from sqlalchemy.orm import Session

# Two-int namespace separate from 0x57474D4C (mail), and from bigint locks.
COMMERCIAL_LIFECYCLE_LOCK = (0x5747434C, 1)
_LOCK_MARKER = "commercial_lifecycle_root_transaction"


def lock_commercial_lifecycle(db: Session) -> None:
    # Do not first acquire inside a savepoint: rolling that savepoint back may
    # release a lock even though the outer transaction continues.
    current = db.get_transaction()
    if current is not None and current is db.info.get(_LOCK_MARKER) and current.is_active:
        return
    if db.in_nested_transaction():
        raise RuntimeError('Commercial lifecycle guard must precede savepoints')
    db.execute(text('SELECT pg_advisory_xact_lock(:namespace, :key)'),
               {'namespace': COMMERCIAL_LIFECYCLE_LOCK[0], 'key': COMMERCIAL_LIFECYCLE_LOCK[1]})
    db.info[_LOCK_MARKER] = db.get_transaction()


def require_commercial_lifecycle_lock(db: Session) -> None:
    current = db.get_transaction()
    if current is None or current is not db.info.get(_LOCK_MARKER) or not current.is_active:
        raise RuntimeError('Commercial lifecycle transaction guard required')
