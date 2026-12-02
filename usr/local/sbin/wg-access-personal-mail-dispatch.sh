#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
MODE="${1:-run}"
case "$MODE" in run|--check-only) ;; *) echo INVALID_MODE >&2; exit 64;; esac
exec 9>/run/lock/wg-access-personal-mail-dispatch.lock
if ! flock -n 9; then echo RESULT=NOOP_PERSONAL_MAIL_DISPATCH_LOCKED; exit 0; fi
cd /opt/wg-access
test -r docker-compose.yml
if [[ "$MODE" == '--check-only' ]]; then
  exec docker compose exec -T backend python -m app.cli.personal_mail --check-only </dev/null
fi
exec docker compose exec -T backend python -m app.cli.personal_mail </dev/null
