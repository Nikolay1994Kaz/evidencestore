#!/usr/bin/env bash
# crash.sh ИМЯ TPS СЕКУНД АГЕНТОВ ПАУЗА СПОСОБ — авария на T/3, возврат узла на 2T/3.
# СПОСОБ: kill — основную убили; pause — замерла; switch — плановое переключение;
# collector, store, esmcp, all — убит (SIGKILL) сборщик, хранилище, шлюз, всё наше сразу.
. $HOME/es-load/stand/lib.sh; cd $W; n=$1; T=$3; how=$6; end=$(($(date +%s)+T))
leader() { for x in pg1 pg2 pg3; do dc exec -T $x patronictl -c /etc/patroni.yml list -f json 2>/dev/null | python3 -c 'import json,sys
for m in json.load(sys.stdin):
  if m["Role"]=="Leader": print(m["Member"])' && return; done; }
python3 -I $S/sampler.py out/$n.samples 1 & SP=$!
( while l=$((end-$(date +%s))); [ $l -gt 1 ]; do app $2 $l 40 >>out/$n.app 2>&1 || { docker kill es-load-app >/dev/null 2>&1; sleep 0.5; }; done ) & AP=$!
python3 -I $S/agents.py $4 $T $5 out/$n.told >out/$n.agents & GP=$!
sleep $((T/3)); L=$(leader); t0=$(date +%s.%N); date +%s.%N >out/$n.t; echo "$how: основная $L"
case $how in
kill) docker kill es-load-$L-1 >/dev/null;; pause) docker pause es-load-$L-1 >/dev/null;;
switch) dc exec -T $L patronictl -c /etc/patroni.yml switchover --leader $L --candidate $(dc exec -T $L patronictl -c /etc/patroni.yml list -f json | python3 -c 'import json,sys;print([m["Member"] for m in json.load(sys.stdin) if m["Role"]=="Sync Standby"][0])') --force 2>&1 | tail -n 2;;
collector) systemctl --user kill -s KILL es-load-db es-load-mcp;; store) systemctl --user kill -s KILL es-load-store;; esmcp) systemctl --user kill -s KILL es-load-esmcp;;
all) systemctl --user kill -s KILL es-load-db es-load-mcp es-load-store es-load-esmcp;;
esac
until [ "$(PGCONNECT_TIMEOUT=2 timeout 3 psql "$P" -XAtc "insert into tx_log(src,changes) values('probe',0) returning 1" 2>/dev/null | head -1)" = 1 ]; do sleep 0.3; done
python3 -c "print('база снова пишет через %.1f с'%($(date +%s.%N)-$t0))"
sleep $((T/3)); case $how in kill) docker start es-load-$L-1 >/dev/null;; pause) docker unpause es-load-$L-1 >/dev/null;; esac
wait $AP $GP; sleep 4; kill $SP; echo "теперь основная: $(leader)"
cat out/$n.agents; python3 -I $S/lag.py out/$n.samples
python3 - <<P
import json,collections
r=[json.loads(l) for l in open("out/$n.told")]; t=float(open("out/$n.t").read())
bad=[x for x in r if x["told"]!="committed"]; ok=sorted(x["t"]+x["ms"]/1000 for x in r if x["told"]=="committed" and x["t"]+x["ms"]/1000>t)
print("не выполнено:",collections.Counter((x["told"],x["say"].split(": ",1)[-1][:110]) for x in bad).most_common(5)); 
gaps=[(b-a,a-t) for a,b in zip([t]+ok,ok)]; print("самая долгая пауза агентов: %.1f с, на %.1f-й секунде"%max(gaps) if gaps else "после аварии действий нет")
P
python3 -c 'import json;import collections;print("тревоги:",dict(collections.Counter(s["kind"] for l in open("index/alerts.jsonl") for s in json.loads(l).get("signals",[]))))'
