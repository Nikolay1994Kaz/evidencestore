S=$HOME/es-load/stand; W=$HOME/es-load/run; B=$HOME/es-load/dist
export PGPASSWORD=stand PGCONNECT_TIMEOUT=5
P="host=127.0.0.1 port=55100 user=postgres dbname=shop"
q() { psql "$P" -XAt -v ON_ERROR_STOP=1 "$@"; }
dc() { docker compose -f $S/compose.yaml "$@"; }
# app TPS СЕКУНД КЛИЕНТОВ — приложение: pgbench в своём контейнере, мимо шлюза, к основной базе.
# --max-tries: конфликт или обрыв не останавливает клиента.
app() { timeout -k 5 -s TERM $(($2+4)) docker run --rm --init --name ${N:-es-load-app} --network es-load_default -v $S/app:/app:ro -e PGPASSWORD=stand --entrypoint pgbench es-pgha:17 \
  -h haproxy -p 5000 -U postgres -n -M prepared -c $3 -j 4 -R $1 -T $2 -P 5 --failures-detailed --max-tries=3 -f /app/order.sql@4 -f /app/pay.sql@4 -f /app/touch.sql@2 shop; }
