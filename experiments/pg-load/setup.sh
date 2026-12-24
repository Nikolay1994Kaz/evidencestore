#!/usr/bin/env bash
# Хранилище, сборщик и шлюз базы на стенде: с нуля, в $W.
set -euo pipefail
. $HOME/es-load/stand/lib.sh
[ ! -e $W/store.json ] || { echo "уже настроено: $W"; exit 1; }
umask 077; mkdir -p $W && cd $W && mkdir -p mcp mcp-key undo keyring roots-mirror spool out
MP=$($B/esreceipt keygen -key mcp-key/esmcp.key | tail -1)
$B/evidencestore dev-pki -out pki -host 127.0.0.1 -source db -source mcp >/dev/null
cat >store.json <<E
{"data_dir":"data","roots_dir":"roots","listen":"127.0.0.1:18765","metrics_listen":"127.0.0.1:18766",
 "tls":{"cert":"pki/server.crt","key":"pki/server.key","client_ca":"pki/ca.crt"},
 "tsa":{"url":"local","every":"10m"},"demo":true,"keys":{"backup_dir":"keyring","roots_mirror_dir":"roots-mirror"},
 "sources":[{"name":"db","content_type":"pg/before-images-v1","subject_field":"xid","retention_months":1},
            {"name":"mcp","content_type":"receipt/v2","gateway_key":"$MP","subject_field":"action","retention_months":12}]}
E
$B/evidencestore init -config store.json | tail -1 >store.pub
T='"public.customers","public.products","public.orders","public.order_items","public.payments","public.customer_notes"'
cat >db.json <<E
{"server":"https://127.0.0.1:18765","ca":"pki/ca.crt","store_key":"$(cat store.pub)","cert":"pki/db.crt","key":"pki/db.key","spool_dir":"spool/db","metrics_listen":"127.0.0.1:18767",
 "postgres":{"dsn":"host=127.0.0.1 port=55100 user=evidence_tap password=stand dbname=shop sslmode=disable","dir":"index","mcp_roles":["esmcp_bot"],"undo_roles":["undo_op"],"tables":[$T],
  "receipts":{"files":["mcp/receipts.jsonl"],"gateway_keys":["$MP"],"source":"db"},"status_every":"1s"}}
E
cat >mcp.json <<E
{"server":"https://127.0.0.1:18765","ca":"pki/ca.crt","store_key":"$(cat store.pub)","cert":"pki/mcp.crt","key":"pki/mcp.key","spool_dir":"spool/mcp","metrics_listen":"127.0.0.1:18768","glob":"$W/mcp/receipts.jsonl*","from_start":true}
E
python3 -I - <<'P'
import json,hashlib,secrets
a,t=[],{}
for i in range(50):
    tok=secrets.token_hex(24); n="agent%02d"%i; t[n]=tok; a.append({"name":n,"token_sha256":hashlib.sha256(tok.encode()).hexdigest()})
json.dump(t,open("tokens.json","w"))
json.dump({"dsn":"host=127.0.0.1 port=56533 user=esmcp_bot password=stand dbname=shop sslmode=disable","pooler":True,"listen":"127.0.0.1:18444","agents":a,"service":"shop",
 "receipts":"mcp/receipts.jsonl","key":"mcp-key/esmcp.key","pg_source":"db","policy":"rules.json"},open("esmcp.json","w"),indent=1)
json.dump({"rules":[{"service":"shop","who":"*","access":"write","row_limit":500,"window_rows":100000000,"window":"24h","actions_per_minute":1000}]},open("rules.json","w"))
P
$B/escollect -config db.json -setup-sql >setup.sql
PGOPTIONS='-c client_min_messages=warning' q -q -f setup.sql
q -q -c "alter role evidence_tap password 'stand'; alter role esmcp_bot password 'stand'; alter role undo_op password 'stand'"
dc exec -T pg1 patronictl -c /etc/patroni.yml edit-config --force --set 'slots={evidence_tap: {type: logical, database: shop, plugin: pgoutput}}' >/dev/null 2>&1 ||
 echo '{"slots":{"evidence_tap":{"type":"logical","database":"shop","plugin":"pgoutput"}}}' | dc exec -T pg1 patronictl -c /etc/patroni.yml edit-config --force --apply - 
touch mcp/receipts.jsonl
