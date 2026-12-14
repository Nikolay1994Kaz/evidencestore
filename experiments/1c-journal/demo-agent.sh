#!/usr/bin/env bash
# Демо: ИИ-агент меняет данные 1С через esmcp, и его действие доказывается
# снаружи — квитанциями сервера и журналом регистрации самой 1С вместе.
#
#   1. новая база 1С (~/1c-stand/bases/agentdemo), расширение «Улики» и
#      пользователь esmcp — только для сервера агента; Иванов в клиенте
#      заводит товары и заказ;
#   2. хранилище и сборщик: два источника — квитанции esmcp и журнал
#      регистрации базы (вход onec, agent_user esmcp);
#   3. агент — клиент MCP по stdio — читает данные и действует через esmcp:
#      проводит заказ; пробует изменить проведённый — отказ; меняет его
#      правильно — отменой проведения, изменением и проведением одним
#      действием; действие больше предела — откат в 1С;
#   4. подчистка: из файла журнала 1С вырезаны все транзакции агента — 1С
#      этого не замечает;
#   5. расследование: два пакета по номеру действия из хранилища —
#      квитанции и транзакция 1С — и esverify -linked офлайн: VERIFIED;
#      записи транзакции — с пользователем, приложением и объектом до
#      изменения, хотя в журнале на диске их больше нет.
#
# Нужен стенд из README.md: образ es-1c-stand:22.04 и учебная платформа 1С в
# ~/1c-stand. Базу демо скрипт создаёт заново при каждом запуске; веб-сервер
# стенда (контейнер es1c-web) на время демо занят ею.
#
#   ./demo-agent.sh                     # всё с нуля, три-четыре минуты (две — ожидание метки времени)
#   WORK=/tmp/es-1c-agent ./demo-agent.sh
#   ES_BIN=/path/to/bin ./demo-agent.sh # готовые бинарники вместо сборки
#   PORT=19454 ./demo-agent.sh          # другой порт хранилища, если 18454 занят
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
export STAND="${STAND:-$HOME/1c-stand}"
export BASE=agentdemo
export WEB_PORT="${WEB_PORT:-18090}"
WORK=${WORK:-$(mktemp -d)}
BIN=${ES_BIN:-$WORK/bin}
PORT=${PORT:-18454}
ONEC="$HERE/run.sh"
LOGDIR="$STAND/bases/$BASE/1Cv8Log" # журнал регистрации: файловая база держит его рядом с собой
RESULT="$STAND/bases/out/result.log"
HS="http://127.0.0.1:$WEB_PORT/stand/hs/es"
mkdir -p "$BIN" "$STAND/bases/out"

step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
die() { echo "ОШИБКА: $*" >&2; exit 1; }

docker image inspect es-1c-stand:22.04 >/dev/null 2>&1 || die "нет образа es-1c-stand:22.04 — см. README.md стенда"
[ -x "$STAND/opt/x86_64/8.3.27.1508/1cv8t" ] || die "нет платформы 1С в $STAND/opt — см. README.md стенда"
[ ${#WORK} -le 60 ] || die "WORK=$WORK: путь длиннее 60 байт, а в нём лежит сокет хранилища (не больше 107 байт)"

# ent ПОЛЬЗОВАТЕЛЬ КОМАНДА — сценарий в 1С от имени пользователя; итог 1С
# дописывает в result.log, и не «ok» там — ошибка.
ent() {
  "$ONEC" ent "$1" "$2" >/dev/null 2>&1 || die "1С не выполнила «$2» от имени «${1:-без пользователя}»"
  tail -1 "$RESULT" | grep -qF "] ok $2" || die "1С: $(tail -1 "$RESULT")"
}

step "сборка"
if [ -n "${ES_BIN:-}" ]; then "$BIN/evidencestore" version; else (cd "$ROOT" && go build -o "$BIN/" ./cmd/...); fi

step "1С: новая база, расширение «Улики», пользователь esmcp (учебная платформа 8.3.27 в Docker)"
"$ONEC" web-stop >/dev/null 2>&1 || true
rm -rf "$STAND/bases/$BASE"
"$ONEC" sh "timeout 120 xvfb-run -a /opt/1cv8t/x86_64/8.3.27.1508/1cv8t CREATEINFOBASE File=/bases/$BASE /DisableStartupDialogs" >/dev/null ||
  die "база не создалась"
"$ONEC" designer /LoadConfigFromFiles /stand/cfg /UpdateDBCfg >/dev/null || die "конфигурация не загрузилась"
ent "" users
export DESIGNER_USER=Администратор
"$ONEC" designer /LoadConfigFromFiles /stand/ext -Extension Улики >/dev/null || die "расширение не загрузилось"
"$ONEC" designer /UpdateDBCfg -Extension Улики >/dev/null || die "расширение не применилось"
ent Администратор agentuser:esmcp
echo "расширение «Улики»: HTTP-сервис для сервера агента; основная конфигурация не изменена"
echo "пользователь esmcp: роль расширения Ули_Агент и роль данных ДанныеАгента — без прав администратора и без входа в клиент"
ent Иванов create:Молоко
ent Иванов create:Хлеб
ent Иванов order:Молоко
echo "Иванов в клиенте 1С завёл товары «Молоко» и «Хлеб» и заказ на 3 «Молока» (не проведён)"

step "хранилище и сборщик: квитанции сервера агента и журнал регистрации 1С"
"$BIN/evidencestore" dev-pki -out "$WORK/pki" -source 1c-journal -source esmcp-1c >/dev/null
mkdir -p "$WORK/k" "$WORK/r"
GW_KEY=$("$BIN/esreceipt" keygen -key "$WORK/k/esmcp.key" | tail -1)
cat >"$WORK/evidencestore.json" <<EOF
{
  "data_dir": "data",
  "roots_dir": "roots",
  "listen": "127.0.0.1:$PORT",
  "tls": {"cert": "pki/server.crt", "key": "pki/server.key", "client_ca": "pki/ca.crt"},
  "chain": {"tick": "200ms", "promise_mmd": "1m"},
  "tsa": {"url": "local", "every": "1h"},
  "demo": true,
  "keys": {"min_wait": "1s", "backup_dir": "keyring-backup", "roots_mirror_dir": "roots-mirror"},
  "sources": [
    {"name": "1c-journal", "content_type": "1c/eventlog", "subject_field": "action", "retention_months": 36},
    {"name": "esmcp-1c", "content_type": "receipt/v2", "gateway_key": "$GW_KEY", "subject_field": "action", "retention_months": 36}
  ]
}
EOF
CFG=$WORK/evidencestore.json
mkdir -p "$WORK/keyring-backup" "$WORK/roots-mirror" # в работе — другие диски; init их не создаёт
STORE_KEY=$("$BIN/evidencestore" init -config "$CFG" | tail -1)
"$BIN/evidencestore" serve -config "$CFG" 2>"$WORK/server.log" &
SERVER=$!
COLLECTOR=
trap 'kill $SERVER ${COLLECTOR:+$COLLECTOR} 2>/dev/null || true; "$ONEC" web-stop >/dev/null 2>&1 || true' EXIT
for _ in $(seq 50); do [ -S "$WORK/data/admin.sock" ] && break; sleep 0.1; done
[ -S "$WORK/data/admin.sock" ] || { echo "the store did not start; its log, $WORK/server.log:" >&2; cat "$WORK/server.log" >&2; exit 1; }
"$BIN/evidencestore" stamp -config "$CFG" >/dev/null # T1: метка до первой строки
"$BIN/evidencestore" tsa-root -config "$CFG" -out "$WORK/tsa-root.crt" >/dev/null 2>&1

# agent_user: метку действия дают только события «Улики.Действие» от
# пользователя сервера агента через HTTP-сервис; такое же событие от
# кого-то другого идёт как claimed_action.
cat >"$WORK/collector.json" <<EOF
{
  "server": "https://127.0.0.1:$PORT",
  "ca": "pki/ca.crt",
  "store_key": "$STORE_KEY",
  "sources": [
    {"cert": "pki/1c-journal.crt", "key": "pki/1c-journal.key", "spool_dir": "spool-1c", "flush_every": "200ms",
     "onec": {"dir": "$LOGDIR", "zone": "UTC", "agent_user": "esmcp", "from_start": true}},
    {"cert": "pki/esmcp-1c.crt", "key": "pki/esmcp-1c.key", "spool_dir": "spool-r", "flush_every": "200ms",
     "file": "r/receipts.jsonl", "from_start": true}
  ]
}
EOF
# Начало окна для пакетов в конце: больше чем через секунду после метки T1.
sleep 1.2
FROM=$(date -u +%FT%T.%NZ)
sleep 1.5
(cd "$WORK" && exec "$BIN/escollect" -config collector.json 2>collector.log) &
COLLECTOR=$!
echo "хранилище: 127.0.0.1:$PORT; сборщик: журнал $LOGDIR и квитанции r/receipts.jsonl"

# seqs — последние номера обоих источников, принятые хранилищем.
seqs() {
  "$BIN/evidencestore" status -config "$CFG" |
    python3 -I -c 'import json,sys; s={x["name"]: x["max_seq"] for x in json.load(sys.stdin)["sources"]}; print(s.get("1c-journal", 0), s.get("esmcp-1c", 0))'
}
# delivered — подождать, пока сборщик довезёт всё, что уже записано: номера
# перестали расти.
delivered() {
  local prev="" cur same=0
  for _ in $(seq 240); do
    cur=$(seqs)
    if [ "$cur" = "$prev" ] && [ "${cur%% *}" != 0 ]; then same=$((same + 1)); else same=0; fi
    [ "$same" -ge 8 ] && return 0
    prev=$cur
    sleep 0.25
  done
  die "сборщик не довёз до хранилища: $(tail -3 "$WORK/collector.log")"
}
delivered
read -r NJ NR <<<"$(seqs)"
echo "в хранилище уже $NJ записей журнала 1С: всё, что 1С записала, пока базу готовили"

step "сервер агента esmcp: 1С по HTTP, свои квитанции, пределы"
cat >"$WORK/mcp.json" <<EOF
{"system": "1c", "agent": "support-bot", "receipts": "r/receipts.jsonl", "key": "k/esmcp.key", "gateway": "esmcp-1c",
 "1c": {"url": "$HS", "user": "esmcp", "source": "1c-journal"},
 "service": "1c-buh", "policy": "rules.json"}
EOF
# Пределы агента — в файле правил (DECISIONS, п. 118): тот же файл читает шлюз.
cat >"$WORK/rules.json" <<'EOF'
{"rules": [{"service": "1c-buh", "who": "*", "access": "write", "row_limit": 6, "window_rows": 60, "window": "10m", "actions_per_minute": 30}]}
EOF
"$ONEC" web >/dev/null
for _ in $(seq 120); do # первая публикация базы поднимается несколько секунд
  curl -sf --noproxy '*' -u esmcp: "$HS/self" >/dev/null 2>&1 && break
  sleep 0.5
done
curl -sf --noproxy '*' -u esmcp: "$HS/self" | python3 -I -c 'import json,sys; m=json.load(sys.stdin); print("1С о пользователе сервера:", {k: m[k] for k in ("user", "admin", "interactive", "log_levels")})' ||
  die "HTTP-сервис расширения не ответил: $HS/self"
sed 's/^/  /' "$WORK/mcp.json"
echo "у агента нет логина 1С: он говорит только с esmcp; пароль и пользователь 1С — в настройках сервера"

step "агент (клиент MCP по stdio) работает с 1С через esmcp"
(cd "$WORK" && python3 -I - "$BIN/esmcp" mcp.json esmcp.log actions.json) <<'PY'
import json, re, subprocess, sys

esmcp, cfg, errlog, out = sys.argv[1:5]
p = subprocess.Popen([esmcp, "-config", cfg], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                     stderr=open(errlog, "w"), text=True, encoding="utf-8")
n = 0


def rpc(method, params=None, notify=False):
    global n
    m = {"jsonrpc": "2.0", "method": method}
    if params is not None:
        m["params"] = params
    if not notify:
        n += 1
        m["id"] = n
    p.stdin.write(json.dumps(m, ensure_ascii=False) + "\n")
    p.stdin.flush()
    if notify:
        return None
    line = p.stdout.readline()
    if not line:
        sys.exit("ОШИБКА: esmcp закрылся: " + open(errlog).read()[-500:])
    return json.loads(line)


def tool(name, args):
    r = rpc("tools/call", {"name": name, "arguments": args})
    if "error" in r:
        sys.exit(f"ОШИБКА: {name}: {r['error']}")
    return r["result"].get("isError", False), r["result"]["content"][0]["text"]


def short(s, n=150):
    return s if len(s) <= n else s[:n] + "…"


actions = {}


def act(key, what, ops, reason):
    print(f"\nагент → execute: {what}")
    print(f"        причина: {reason}")
    bad, text = tool("execute", {"ops": ops, "reason": reason})
    if bad:
        m = re.match(r"action (\S+)", text)
        print(f"esmcp ← {short(text, 260)}")
        actions[key] = m.group(1) if m else ""
    else:
        a = json.loads(text)
        print(f"esmcp ← {a['outcome']}, строк {a['rows']}, действие {a['action_id']}")
        actions[key] = a["action_id"]
    return bad, text


info = rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "demo-agent", "version": "1"}})
rpc("notifications/initialized", notify=True)
print("сервер:", info["result"]["serverInfo"]["name"], "| инструменты:", ", ".join(t["name"] for t in rpc("tools/list")["result"]["tools"]))

bad, text = tool("query", {"text": "ВЫБРАТЬ Ссылка, Номер, Проведен, Комментарий, Товары.(Товар, Количество) КАК Товары ИЗ Документ.Заказ"})
if bad:
    sys.exit("ОШИБКА: query: " + text)
row = json.loads(text)["rows"][0]
order, number, posted, lines = row[0]["ref"], row[1], row[2], row[4]
milk = lines[0]["Товар"]["ref"]
print(f"агент → query: заказ № {number}, проведён: {posted}, строки: " +
      ", ".join(f"{l['Товар']['presentation']} × {l['Количество']}" for l in lines))

act("post", f"провести заказ № {number}", [{"op": "post", "type": "Документ.Заказ", "ref": order}],
    "the customer confirmed the order")
bad, _ = act("update-posted", f"в проведённом заказе № {number} поменять количество на 5",
             [{"op": "update", "type": "Документ.Заказ", "ref": order, "fields": {"Товары": [{"Товар": milk, "Количество": 5}]}}],
             "the customer wants 5 instead of 3")
if not bad:
    sys.exit("ОШИБКА: 1С изменила проведённый документ без перепроведения")
print("        (проведённый документ так не меняют: его движения остались бы старыми)")
bad, _ = act("change", f"заказ № {number}: отменить проведение, поменять количество на 5, провести снова — одним действием",
             [{"op": "unpost", "type": "Документ.Заказ", "ref": order},
              {"op": "update", "type": "Документ.Заказ", "ref": order, "fields": {"Товары": [{"Товар": milk, "Количество": 5}]}},
              {"op": "post", "type": "Документ.Заказ", "ref": order}],
             "the customer wants 5 instead of 3")
if bad:
    sys.exit("ОШИБКА: изменение заказа не прошло")
bad, _ = act("too-big", "завести 7 товаров разом (предел одного действия — 6 строк)",
             [{"op": "create", "type": "Справочник.Товары", "fields": {"Наименование": f"Товар {i}"}} for i in range(1, 8)],
             "a new price list")
if not bad:
    sys.exit("ОШИБКА: действие больше предела прошло")

bad, text = tool("query", {"text": "ВЫБРАТЬ Проведен, Товары.(Товар, Количество) КАК Товары ИЗ Документ.Заказ"})
row = json.loads(text)["rows"][0]
print(f"\nагент → query: заказ проведён: {row[0]}, строки: " + ", ".join(f"{l['Товар']['presentation']} × {l['Количество']}" for l in row[1]))
bad, text = tool("query", {"text": "ВЫБРАТЬ КОЛИЧЕСТВО(*) ИЗ Справочник.Товары"})
print(f"агент → query: товаров в базе: {json.loads(text)['rows'][0][0]} (семь новых не появились: действие откатилось целиком)")
bad, text = tool("actions", {"limit": 10})
print("\nагент → actions: квитанции его действий")
for a in json.loads(text)["actions"]:
    print(f"  {a['action_id']}  {a['outcome']:<9} строк {a.get('rows', 0):<2} {a.get('cause', '')}")
json.dump(actions, open(out, "w"))
p.stdin.close()
p.wait(timeout=30)
PY
CHANGE=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["change"])' "$WORK/actions.json")

step "сборщик довозит квитанции и журнал 1С до хранилища"
delivered
read -r NJ NR <<<"$(seqs)"
echo "в хранилище: $NJ записей журнала 1С, $NR квитанций сервера агента"
"$BIN/evidencestore" stamp -config "$CFG" >/dev/null # метка: действия агента в цепи — до подчистки
# Конец окна: действия агента внутри, всё дальнейшее — после него.
sleep 1.5
TO=$(date -u +%FT%T.%NZ)
TO_AT=$(date +%s)
sleep 1.5

step "подчистка: из файла журнала 1С вырезаны все транзакции агента"
echo "(журнал — текстовый файл рядом с базой: кто может писать в каталог, может его и переписать)"
python3 -I "$HERE/lgp.py" cut --dir "$LOGDIR" --user esmcp --event Улики.Действие >"$WORK/cut.txt"
echo "вырезано записей: $(cat "$WORK/cut.txt")"
grep -c "$CHANGE" "$LOGDIR"/*.lgp | sed 's/^/записей с номером действия в журнале на диске: /' || true
# Сборщик видит, что прочитанный файл переписан: пропуск в нумерации и
# повторное чтение файла — подчистка сама становится событием в цепи.
for _ in $(seq 120); do
  [ "$(seqs | cut -d' ' -f1)" -gt "$NJ" ] && break
  sleep 0.5
done
delivered
grep -m1 -iE 'rewritten|cut|gap|read again' "$WORK/collector.log" | sed -E 's/^time=[^ ]+ level=([A-Z]+) msg="([^"]*)".*$/журнал сборщика: \1 \2/' || true

step "расследование: действие $CHANGE — из хранилища, проверено офлайн"
echo "окно (время приёма): $FROM – $TO"
# Пакет за окно хранилище выдаёт, когда окно закрыто меткой времени не
# раньше чем через две минуты после его конца: запись, принятая в окне,
# обязана попасть в цепь до этой метки.
REST=$((135 - ($(date +%s) - TO_AT)))
if [ "$REST" -gt 0 ]; then
  echo "ждём метку времени, закрывающую окно: $REST с"
  sleep "$REST"
fi
"$BIN/evidencestore" stamp -config "$CFG" >/dev/null # закрывающая метка
sleep 1.2
"$BIN/evidencestore" stamp -config "$CFG" >/dev/null # её хвосты — верхний край пакета
P=$WORK/proof
mkdir -p "$P"
"$BIN/evidencestore" proof -config "$CFG" -source esmcp-1c -subject "$CHANGE" -from "$FROM" -to "$TO" -out "$P/receipts.json"
"$BIN/evidencestore" proof -config "$CFG" -source 1c-journal -subject "$CHANGE" -from "$FROM" -to "$TO" -out "$P/tx.json"
echo "esverify -proof receipts.json -linked tx.json -store-key … -tsa-trust tsa-root.crt -gateway-key $GW_KEY -bodies bodies"
set +e
"$BIN/esverify" -proof "$P/receipts.json" -linked "$P/tx.json" -store-key "$STORE_KEY" -tsa-trust "$WORK/tsa-root.crt" \
  -gateway-key "$GW_KEY" -bodies "$P/bodies" >"$P/report.txt" 2>&1
RC=$?
set -e
# Отчёт целиком — в proof/report.txt; здесь — его начало: сделка и её проверки.
sed -n '1,/=== the receipts bundle/p' "$P/report.txt" | sed '$d' | sed 's/^/  /'
[ "$RC" = 0 ] || die "esverify: код $RC (отчёт: $P/report.txt)"

python3 -I - "$P/bodies" "$LOGDIR" "$CHANGE" <<'PY'
import glob, json, os, sys

d, logdir, action = sys.argv[1:4]
disk = "".join(open(f, encoding="utf-8-sig", errors="replace", newline="").read() for f in glob.glob(os.path.join(logdir, "*.lgp")))
print("\nквитанции сервера агента (подписаны его ключом):")
for f in sorted(glob.glob(os.path.join(d, "esmcp-1c-*")), key=lambda f: int(f.rsplit("-", 1)[1])):
    r = json.loads(open(f, encoding="utf-8").read())
    b = r.get("body", {})
    refs = ", ".join(f"{x['source']}:{x['subject']}" for x in r.get("refs", []))
    rows = f"строк {b.get('rows', 0)}" if r["step"] == "outcome" else ""
    print(f"  {r['step']:<8} {b.get('outcome', ''):<9} {rows:<8} {b.get('reason', '')}" + (f"  → {refs}" if refs else ""))
print("\nтранзакция действия в журнале регистрации 1С:")
gone = 0
recs = sorted(glob.glob(os.path.join(d, "1c-journal-*")), key=lambda f: int(f.rsplit("-", 1)[1]))
for f in recs:
    r = json.loads(open(f, encoding="utf-8").read())
    what = r.get("data_presentation") or r.get("metadata") or ""
    if r.get("event") == "Улики.ДоИзменения":
        what = f"объект до изменения ({len(r.get('comment', ''))} символов XML)"
    elif r.get("event") == "Улики.Действие":
        what = r.get("comment", "")
    tx = (r.get("transaction") or {}).get("outcome", "")
    on_disk = r.get("raw", "") in disk
    gone += 0 if on_disk else 1
    print(f"  {r.get('local_time', '')[11:19]} {r.get('event', ''):<28} {r.get('user', ''):<6} {r.get('application', ''):<22} {tx:<9} {what[:70]}"
          + ("" if on_disk else "   [на диске нет]"))
print(f"\nзаписей транзакции в пакете: {len(recs)}; из них в журнале 1С на диске сейчас нет: {gone}")
if not recs or not gone:
    sys.exit("ОШИБКА: ждали транзакцию действия в пакете, а на диске — без неё")
PY

step "итог"
echo "действие агента $CHANGE доказано офлайн: намерение и исход подписаны сервером агента,"
echo "транзакция 1С с номером этого действия — из хранилища, с объектом до изменения;"
echo "в журнале 1С на диске её больше нет, а пакет сходится (esverify: код 0)."
echo "каталог демо: $WORK"
