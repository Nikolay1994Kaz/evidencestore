#!/usr/bin/env bash
# soak.sh ИМЯ ЧАСОВ TPS АГЕНТОВ ПАУЗА — долгий прогон кусками по 15 минут:
# приложение к основной, чтения к репликам, агенты через шлюз. Сам
# останавливается, если на диске меньше 40 ГБ или памяти меньше 1 ГБ.
. $HOME/es-load/stand/lib.sh; cd $W; n=$1; end=$(($(date +%s)+$2*3600)); C=900
date +%s >out/$n.from
python3 -I $S/sampler.py out/$n.samples 10 & SP=$!
trap 'kill $SP 2>/dev/null; docker kill es-soak-app es-soak-read >/dev/null 2>&1; date +%s >out/$n.to' EXIT
reads() { timeout -k 5 -s TERM $(($1+4)) docker run --rm --init --name es-soak-read --network es-load_default -v $S/app:/app:ro -e PGPASSWORD=stand --entrypoint pgbench es-pgha:17 \
  -h haproxy -p 5001 -U postgres -n -M prepared -c 8 -j 2 -R 100 -T $1 --max-tries=3 -f /app/read.sql shop; }
while l=$((end-$(date +%s))); [ $l -gt 20 ]; do
  [ $l -gt $C ] && l=$C
  free=$(df --output=avail -BG $W | tail -1 | tr -dc 0-9); mem=$(awk '/MemAvailable/{print int($2/1024)}' /proc/meminfo)
  echo "$(date '+%F %T') кусок $l с, диск $free ГБ, память $mem МБ"
  if [ $free -lt 40 ] || [ $mem -lt 1000 ]; then echo "СТОП: мало диска или памяти"; break; fi
  N=es-soak-app app $3 $l 20 >>out/$n.app 2>&1 & A=$!
  reads $l >>out/$n.read 2>&1 & R=$!
  python3 -I $S/agents.py $4 $l $5 out/$n.told >>out/$n.agents 2>&1 & G=$!
  wait $A $R $G
done
sleep 5; echo "$(date '+%F %T') конец"
