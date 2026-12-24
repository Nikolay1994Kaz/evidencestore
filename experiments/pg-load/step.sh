#!/usr/bin/env bash
# step.sh ИМЯ TPS СЕКУНД АГЕНТОВ [ПАУЗА] — ступень нагрузки с замерами каждую секунду.
. $HOME/es-load/stand/lib.sh; cd $W; n=$1
python3 -I $S/sampler.py out/$n.samples 1 & SP=$!
[ "$2" = 0 ] || app $2 $3 ${CL:-60} >out/$n.app 2>&1 & AP=$!
[ "$4" = 0 ] || python3 -I $S/agents.py $4 $3 ${5:-0} out/$n.told >out/$n.agents
wait $AP; sleep ${TAIL:-3}; kill $SP
echo "== $n: приложение $2/с, агентов $4"
[ "$2" = 0 ] || grep -E "^tps|^latency average|^number of failed" out/$n.app | tr '\n' ';'; echo
[ "$4" = 0 ] || cat out/$n.agents
python3 -I $S/lag.py out/$n.samples
