#!/usr/bin/env bash
# Стенд с нуля: кластер, база, хранилище, сборщики, шлюз. Прежний прогон — в ../old/ВРЕМЯ.
. $HOME/es-load/stand/lib.sh; cd $S
$S/down.sh 2>/dev/null; dc down -v -t 3 >/dev/null 2>&1; rm -rf /dev/shm/es-load-*
mkdir -p ../old; [ ! -d $W ] || mv $W ../old/$(date +%H%M%S)
dc up -d >/dev/null 2>&1
for i in $(seq 90); do [ "$(dc exec -T pg1 patronictl -c /etc/patroni.yml list 2>/dev/null | grep -c -E 'streaming|running')" = 3 ] && psql "host=127.0.0.1 port=55100 user=postgres dbname=postgres" -XAtqc "create database shop" 2>/dev/null && break; sleep 1; done
PGOPTIONS='-c client_min_messages=warning' q -q -f schema.sql >/dev/null; ./setup.sh && ./up.sh
