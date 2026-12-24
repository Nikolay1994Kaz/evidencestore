#!/usr/bin/env bash
# Потолок сборщика: он стоит, база пишет, потом он нагоняет — сколько транзакций в секунду.
. $HOME/es-load/stand/lib.sh; cd $W
fp() { curl -s 127.0.0.1:18767/metrics | awk '/^escollect_postgres_transactions_(finger|capt)/{s+=$2} END{print s+0}'; }
lagb() { q -c "select pg_current_wal_lsn()-confirmed_flush_lsn from pg_replication_slots where slot_name='evidence_tap'"; }
systemctl --user stop es-load-db; app ${1:-5000} ${2:-25} 80 2>&1 | grep -E "^tps|^number of trans.*proc"
b=$(lagb); echo "накоплено МБ: $((b/1000000))"; $S/up.sh >/dev/null & t0=$(date +%s.%N)
until [ "$(fp)" -gt 0 ] 2>/dev/null; do sleep 0.1; done; t1=$(date +%s.%N); f1=$(fp)
while [ "$(lagb)" -gt 3000000 ]; do sleep 0.3; done; t2=$(date +%s.%N); f2=$(fp)
python3 -c "print('нагнал за %.1f с: %d транзакций, %.0f в секунду; %.1f МБ/с'%($t2-$t1,$f2-$f1,($f2-$f1)/($t2-$t1),$b/1e6/($t2-$t1)))"
ps -o rss=,time= -C escollect | head -4
