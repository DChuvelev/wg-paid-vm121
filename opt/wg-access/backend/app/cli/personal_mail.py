"""One bounded personal-mail tick, shared B7 lock and budget."""
from __future__ import annotations

import argparse
import json

from app.db.session import SessionLocal, engine
from app.services.admin_broadcast_worker import rate_limit
from app.services.commercial_transaction import lock_commercial_lifecycle
from app.services.personal_mail_commercial import KIND_FLAGS, kind_enabled, lock_program, enqueue_due_renewal
from app.services.domain_v2 import utcnow
from app.services.personal_mail_transport import deliver_personal_claim, pilot_transport_ready
from app.services.personal_mail_worker import enqueue_due_pilot, run_personal_batch
from app.services.queue_mail_budget import queue_dispatch_lock


def run() -> dict:
    # Do not recover claims, queue jobs, issue tokens or contact SMTP while off.
    # Check flags again inside the existing enqueue/claim primitives.
    with queue_dispatch_lock(engine) as locked:
        if not locked:
            return {"stop": "locked", "enqueued": 0}
        with SessionLocal() as db:
            lock_commercial_lifecycle(db)
            program = lock_program(db)
            if not any(kind_enabled(program, kind) for kind in KIND_FLAGS):
                return {"stop": "disabled", "enqueued": 0}
            limit = rate_limit()
            now = utcnow()
            enqueued = enqueue_due_pilot(db, now=now) + enqueue_due_renewal(db, now=now)
            db.commit()
        stats = run_personal_batch(engine, deliver=deliver_personal_claim,
                                transport_ready=pilot_transport_ready, limit=limit)
        return {"enqueued": enqueued, **stats}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check-only", action="store_true")
    args = parser.parse_args()
    if args.check_only:
        # Import/local cap validation only. No DB connection or SMTP.
        rate_limit()
        print("RESULT=PASS_PERSONAL_MAIL_DISPATCH_IMPORT_ONLY")
        return
    try:
        stats = run()
    except Exception:
        # No raw token, recipient, credentials or exception payload in journal.
        print("RESULT=STOP_PERSONAL_MAIL_DISPATCH")
        raise SystemExit(1) from None
    print(json.dumps(stats, sort_keys=True))
    print("RESULT=PASS_PERSONAL_MAIL_DISPATCH_BOUNDED")


if __name__ == "__main__":
    main()
