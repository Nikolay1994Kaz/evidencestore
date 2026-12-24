#!/usr/bin/env bash
# Приложение с нами и без нас, вперемежку. Без нас: сборщик стоит, REPLICA IDENTITY обычная.
. $HOME/es-load/stand/lib.sh; cd $W; T="customers products orders order_items payments customer_notes"
ident() { for t in $T; do echo "alter table $t replica identity $1;"; done | q -q -f -; }
for r in "$@"; do for k in 1 2 3; do for m in without with; do
 if [ $m = with ]; then ident full; systemctl --user is-active -q es-load-db || { $S/up.sh >/dev/null; sleep 1; }; else systemctl --user stop es-load-db; ident default; fi
 echo "$r $m $(app $r 9 60 2>/dev/null | awk '/^latency average/{l=$4} /^tps/{t=$3} END{print l, t}')"
done; done; done
