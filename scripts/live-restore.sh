#!/usr/bin/env bash
# Живые тесты, которые сами роняют базу: процесс PostgreSQL убит посреди
# действия агента (PGINPUT_CRASH_DSN) и база поднята из копии своего каталога
# (PGINPUT_RESTORE_DSN, PGINPUT_RESTORE_DATA). Общий сервер для этого не дашь:
# скрипт заводит два своих кластера PostgreSQL 16 из пакетов Debian или Ubuntu,
# гоняет тесты и всё за собой убирает. Так их зовёт и CI (job live-restore).
#
#   go test -c -race -o /tmp/pginput.test ./internal/pginput
#   sudo scripts/live-restore.sh /tmp/pginput.test
#
# Root нужен самим тестам: они останавливают базу от имени postgres и убивают
# её процесс. Пропущенный тест — ошибка: молча пропущенные, они ничего не
# проверяли бы (P-1038).
set -euo pipefail
bin=$(readlink -f "${1:?the test binary: go test -c -o FILE ./internal/pginput}"); src=$(cd "$(dirname "$0")/.." && pwd)
pg=/usr/lib/postgresql/16/bin
[ "$(id -u)" = 0 ] || { echo "run it as root" >&2; exit 2; }
[ -x $pg/pg_ctl ] || { echo "no PostgreSQL 16 from packages here ($pg)" >&2; exit 2; }
work=$(mktemp -d /tmp/es-restore.XXXXXX); chmod 755 "$work"
cleanup() {
  for c in restore crash; do
    [ ! -f "$work/$c/data/postmaster.pid" ] || runuser -u postgres -- $pg/pg_ctl -D "$work/$c/data" -m immediate stop >/dev/null 2>&1 || true
  done
  rm -rf "${work:?}"
}
trap cleanup EXIT

cluster() { # cluster ИМЯ ПОРТ — кластер в $work/ИМЯ/data, сокет в $work/ИМЯ/sock, роли входят без пароля
  install -d -o postgres -g postgres "$work/$1" "$work/$1/sock"
  runuser -u postgres -- $pg/initdb -D "$work/$1/data" -U postgres -A trust -E UTF8 --locale=C >/dev/null
  cat >>"$work/$1/data/postgresql.conf" <<CONF
wal_level = logical
max_slot_wal_keep_size = 2GB
max_replication_slots = 10
max_wal_senders = 10
listen_addresses = ''
unix_socket_directories = '$work/$1/sock'
port = $2
CONF
  runuser -u postgres -- $pg/pg_ctl -D "$work/$1/data" -w -l "$work/$1/log" start >/dev/null
  runuser -u postgres -- $pg/createdb -h "$work/$1/sock" -p "$2" live
}
cluster restore 55452
cluster crash 55460

cd "$src/internal/pginput"
code=0
run() { # run ВЫРАЖЕНИЕ ПЕРЕМЕННАЯ=… — тесты по выражению; пропущенный — ошибка
  local re=$1 out="$work/out"; shift
  env "$@" "$bin" -test.run "$re" -test.v -test.timeout 10m >"$out" 2>&1 || code=1
  grep -E '^--- (PASS|FAIL|SKIP)' "$out" || { echo "no test matched $re"; code=1; }
  if grep -q '^--- SKIP' "$out"; then echo "a test was skipped: it has to run here"; code=1; fi
  [ $code = 0 ] || grep -vE 'level=(INFO|WARN)' "$out" | tail -60
}
run '^(TestLiveRestored.*|TestR2RevRestored.*|TestR2RevNoFalseRewind.*|TestR2RevRewindBlocks.*|TestR2Rev8(GatewayClock|RestartAfter|ClearedIndex).*)$' \
  PGINPUT_RESTORE_DSN="host=$work/restore/sock port=55452 dbname=live" PGINPUT_RESTORE_DATA="$work/restore/data"
run '^TestLiveFenceAfterACrash$' PGINPUT_CRASH_DSN="host=$work/crash/sock port=55460 dbname=live"
exit $code
