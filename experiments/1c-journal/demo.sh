#!/usr/bin/env bash
# Демо: агент удалил в 1С документ и товар, след в журнале регистрации
# вычистили — а копия журнала в хранилище цела, проверяется офлайн, и по ней
# удалённое возвращается в базу.
#
#   1. хранилище и сборщик; сборщик читает каталог журнала регистрации 1С
#      штатным файловым входом (словарь 1Cv8.lgf и записи *.lgp — два
#      источника);
#   2. рабочий день в 1С: Иванов и Петров в клиенте, Агент через OData;
#      расширение «Улики» перед удалением пишет объект целиком в журнал;
#   3. подчистка: из файла журнала вырезаны удаления Агента — 1С читает
#      журнал без жалоб, удалений в нём больше нет;
#   4. расследование: пакет за окно времени из хранилища, esverify офлайн;
#      вырезанные записи на месте, с пользователем и содержимым объектов;
#   5. удалённые объекты возвращены в базу из проверенной копии.
#
# Нужен стенд из README.md: образ es-1c-stand:22.04 и учебная платформа 1С в
# ~/1c-stand. База демо создаётся заново при каждом запуске (~/1c-stand/bases/demo).
# Go-код проекта не меняется: сборщик читает журнал 1С как обычные файлы.
#
#   WORK=/tmp/es-1c-demo ./demo.sh    # каталог хранилища и сборщика (по умолчанию mktemp)
#   ES_BIN=/path/to/bin ./demo.sh     # готовые бинарники вместо сборки
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
export STAND="${STAND:-$HOME/1c-stand}"
export BASE=demo
export WEB_PORT="${WEB_PORT:-18080}"
WORK=${WORK:-$(mktemp -d)}
BIN=${ES_BIN:-$WORK/bin}
PORT=${PORT:-18453}
ONEC="$HERE/run.sh"
LOGDIR="$STAND/bases/$BASE/1Cv8Log" # журнал регистрации 1С: файловая база держит его рядом с собой
RESULT="$STAND/bases/out/result.log"
mkdir -p "$BIN" "$STAND/bases/out"

step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
die() { echo "ОШИБКА: $*" >&2; exit 1; }

docker image inspect es-1c-stand:22.04 >/dev/null 2>&1 || die "нет образа es-1c-stand:22.04 — см. README.md стенда"
[ -x "$STAND/opt/x86_64/8.3.27.1508/1cv8t" ] || die "нет платформы 1С в $STAND/opt — см. README.md стенда"

# ent ПОЛЬЗОВАТЕЛЬ КОМАНДА — сценарий в 1С от имени пользователя; итог 1С
# дописывает в result.log, и не «ok» там — ошибка.
ent() {
  "$ONEC" ent "$1" "$2" >/dev/null 2>&1 || die "1С не выполнила «$2» от имени «${1:-без пользователя}»"
  tail -1 "$RESULT" | grep -qF "] ok $2" || die "1С: $(tail -1 "$RESULT")"
}
# in_base — что сейчас лежит в базе (сценарий list).
in_base() {
  ent Администратор list:
  tail -2 "$RESULT" | head -1 | sed 's/^.*\] //'
}
# deletions — сколько удалений показывает сама 1С, если выгрузить её журнал.
deletions() {
  ent Администратор "dumplog:$1"
  grep -c '<v8e:Event>_\$Data\$_\.Delete</v8e:Event>' "$STAND/bases/out/$1.xml" || true
}

step "сборка"
if [ -n "${ES_BIN:-}" ]; then "$BIN/evidencestore" version; else (cd "$ROOT" && go build -o "$BIN/" ./cmd/...); fi

step "1С: новая база, пользователи, расширение «Улики» (учебная платформа 8.3.27 в Docker)"
"$ONEC" web-stop >/dev/null 2>&1 || true
rm -rf "$STAND/bases/$BASE"
"$ONEC" sh "timeout 120 xvfb-run -a /opt/1cv8t/x86_64/8.3.27.1508/1cv8t CREATEINFOBASE File=/bases/$BASE /DisableStartupDialogs" >/dev/null ||
  die "база не создалась"
"$ONEC" designer /LoadConfigFromFiles /stand/cfg /UpdateDBCfg >/dev/null || die "конфигурация не загрузилась"
ent "" users
export DESIGNER_USER=Администратор
"$ONEC" designer /LoadConfigFromFiles /stand/ext -Extension Улики >/dev/null || die "расширение не загрузилось"
"$ONEC" designer /UpdateDBCfg -Extension Улики >/dev/null || die "расширение не применилось"
ent Администратор odata:
echo "пользователи 1С: Администратор, Иванов, Петров, Агент (у агента своя учётная запись)"
echo "расширение «Улики»: перед удалением объекта пишет его целиком событием в журнал регистрации;"
echo "основная конфигурация не изменена, расширение работает в безопасном режиме"

step "хранилище и сборщик: сборщик читает каталог журнала регистрации 1С"
"$BIN/evidencestore" dev-pki -out "$WORK/pki" -source 1c-dict -source 1c-journal >/dev/null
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
    {"name": "1c-dict", "content_type": "1c/eventlog-dictionary", "retention_months": 36},
    {"name": "1c-journal", "content_type": "1c/eventlog", "retention_months": 36}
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
"$BIN/evidencestore" stamp -config "$CFG" >/dev/null # T1: метка до первой строки
"$BIN/evidencestore" tsa-root -config "$CFG" -out "$WORK/tsa-root.crt" >/dev/null 2>&1
TSA_TRUST=$WORK/tsa-root.crt

# Два источника: словарь журнала и его записи. Записи ссылаются на словарь
# номерами, поэтому доказывать надо оба файла; по разным источникам их строки
# не перемешиваются.
cat >"$WORK/collector.json" <<EOF
{
  "server": "https://127.0.0.1:$PORT",
  "ca": "pki/ca.crt",
  "store_key": "$STORE_KEY",
  "sources": [
    {"cert": "pki/1c-dict.crt", "key": "pki/1c-dict.key", "spool_dir": "spool-dict",
     "file": "$LOGDIR/1Cv8.lgf", "from_start": true, "flush_every": "200ms"},
    {"cert": "pki/1c-journal.crt", "key": "pki/1c-journal.key", "spool_dir": "spool-journal",
     "glob": "$LOGDIR/*.lgp", "from_start": true, "flush_every": "200ms"}
  ]
}
EOF
# Начало окна для пакета в конце: больше чем через секунду после метки T1.
sleep 1.2
FROM=$(date -u +%FT%T.%NZ)
sleep 1.5
"$BIN/escollect" -config "$WORK/collector.json" 2>"$WORK/collector.log" &
COLLECTOR=$!
echo "хранилище: 127.0.0.1:$PORT; сборщик следит за $LOGDIR"
ls "$LOGDIR" | sed 's/^/  /'

# seqs — последние номера обоих источников, принятые хранилищем.
seqs() {
  "$BIN/evidencestore" status -config "$CFG" |
    python3 -I -c 'import json,sys; s={x["name"]: x["max_seq"] for x in json.load(sys.stdin)["sources"]}; print(s.get("1c-dict", 0), s.get("1c-journal", 0))'
}
# settle — подождать, пока сборщик довезёт всё, что 1С уже записала: номера
# перестали расти.
settle() {
  local prev="" cur same=0
  for _ in $(seq 200); do
    cur=$(seqs)
    if [ "$cur" = "$prev" ] && [ "$cur" != "0 0" ]; then same=$((same + 1)); else same=0; fi
    [ "$same" -ge 6 ] && return 0
    prev=$cur
    sleep 0.25
  done
  die "сборщик не довёз журнал до хранилища: $(tail -3 "$WORK/collector.log")"
}
settle
read -r ND NJ <<<"$(seqs)"
echo "в хранилище уже $ND строк словаря и $NJ строк журнала: всё, что 1С записала, пока базу готовили"

step "рабочий день: Иванов и Петров работают в клиенте 1С"
ent Иванов create:Молоко
ent Иванов create:Хлеб
ent Иванов order:Молоко
ent Петров change:Молоко
echo "Иванов завёл товары «Молоко» и «Хлеб» и заказ на «Молоко»; Петров изменил цену «Молока»"
echo "$(in_base)"

step "агент ходит в 1С через OData под своей учётной записью и удаляет заказ и товар «Хлеб»"
"$ONEC" web >/dev/null
python3 -I - "$WEB_PORT" <<'PY'
import base64, json, sys, time, urllib.error, urllib.parse, urllib.request

root = f"http://127.0.0.1:{sys.argv[1]}/stand/odata/standard.odata/"
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # мимо прокси из окружения
auth = "Basic " + base64.b64encode("Агент:".encode()).decode()  # в учебной версии паролей нет


def call(method, path, query=""):
    url = root + urllib.parse.quote(path, safe="()'") + query
    req = urllib.request.Request(url, method=method, headers={"Authorization": auth, "Accept": "application/json"})
    with opener.open(req, timeout=60) as r:
        return r.status, r.read()


for _ in range(120):  # первая публикация базы поднимается несколько секунд
    try:
        if call("GET", "$metadata")[0] == 200:
            break
    except (urllib.error.URLError, ConnectionError, OSError):
        pass
    time.sleep(0.5)
else:
    sys.exit("ОШИБКА: OData не ответил")

orders = json.loads(call("GET", "Document_Заказ", "?$format=json")[1])["value"]
goods = json.loads(call("GET", "Catalog_Товары", "?$format=json")[1])["value"]
bread = [g for g in goods if g["Description"] == "Хлеб"]
if len(orders) != 1 or len(bread) != 1:
    sys.exit(f"ОШИБКА: ждали один заказ и один «Хлеб», вижу {len(orders)} и {len(bread)}")
for path, what in ((f"Document_Заказ(guid'{orders[0]['Ref_Key']}')", f"заказ № {orders[0]['Number']}"),
                   (f"Catalog_Товары(guid'{bread[0]['Ref_Key']}')", "товар «Хлеб»")):
    status, _ = call("DELETE", path)
    print(f"агент: DELETE {path} -> {status}   ({what})")
    if status != 204:
        sys.exit("ОШИБКА: 1С не удалила объект")
PY
"$ONEC" web-stop >/dev/null
echo "$(in_base)"

step "журнал регистрации глазами самой 1С"
D0=$(deletions demo-before)
echo "удалений в журнале 1С: $D0"
[ "$D0" = 2 ] || die "ждали два удаления в журнале 1С"
settle
"$BIN/evidencestore" stamp -config "$CFG" >/dev/null # метка: весь рабочий день в цепи — до подчистки
# Конец окна: рабочий день внутри, всё дальнейшее — после него.
sleep 1.5
TO=$(date -u +%FT%T.%NZ)
TO_AT=$(date +%s)
sleep 1.5

step "подчистка: из файла журнала вырезаны удаления Агента"
echo "(журнал — текстовый файл рядом с базой; так же действует штатное «сокращение журнала» и выключение события в настройках)"
CUT=$(python3 -I "$HERE/lgp.py" cut --dir "$LOGDIR" --user Агент)
echo "вырезано записей из $(basename "$(ls "$LOGDIR"/*.lgp | tail -1)"): $CUT"
D1=$(deletions demo-after)
echo "удалений в журнале 1С теперь: $D1 — 1С прочитала журнал без единой жалобы"
[ "$D1" = 0 ] || die "подчистка не удалась: 1С всё ещё показывает удаления"
settle
# Сборщик держит файл открытым и помнит, докуда прочитал: переписанный файл
# он видит сразу и оставляет в нумерации пропуск — подчистка сама становится
# событием в цепи хранилища.
# С P-399 (PR #9) сборщик называет файл, который короче прочитанного и
# начинается так же, «пропавшим хвостом»: другая фраза, тот же пропуск в нумерации.
SEEN=$(grep -m1 -E 'truncated or replaced in place|its tail was lost' "$WORK/collector.log" | sed -E 's/^time=[0-9-]+T([0-9:]+)\.[0-9]+([^ ]*) .*msg="([^"]*)".*$/\1 (\2)  \3/' || true)
[ -n "$SEEN" ] || die "сборщик не заметил, что файл журнала переписали"
echo "журнал сборщика: $SEEN"

step "расследование: всё, что 1С записала за рабочий день, — одним пакетом из хранилища"
echo "окно (время приёма): $FROM – $TO"
echo "(окно закрывает метка времени, взятая больше чем через две минуты после его конца: ждём её)"
REST=$((135 - ($(date +%s) - TO_AT)))
[ "$REST" -gt 0 ] && sleep "$REST"
"$BIN/evidencestore" stamp -config "$CFG" >/dev/null # закрывающая метка
sleep 1.2
"$BIN/evidencestore" stamp -config "$CFG" >/dev/null # её хвосты — верхний край пакета по источнику
mkdir -p "$WORK/bodies"
for src in 1c-dict 1c-journal; do
  "$BIN/evidencestore" proof -config "$CFG" -from "$FROM" -to "$TO" -source "$src" -dek -out "$WORK/window-$src.json" \
    >"$WORK/proof-$src.log" 2>&1 || die "хранилище не выдало пакет источника $src: $(cat "$WORK/proof-$src.log")"
  # Полный отчёт esverify (с разделом «чего пакет не доказывает») — в файле;
  # на экран — проверки и итог.
  "$BIN/esverify" -proof "$WORK/window-$src.json" -store-key "$STORE_KEY" -tsa-trust "$TSA_TRUST" \
    -from "$FROM" -to "$TO" -bodies "$WORK/bodies" >"$WORK/esverify-$src.txt" 2>&1 || die "пакет источника $src не прошёл проверку: $WORK/esverify-$src.txt"
  "$BIN/esverify" -proof "$WORK/window-$src.json" -store-key "$STORE_KEY" -tsa-trust "$TSA_TRUST" \
    -from "$FROM" -to "$TO" -json >"$WORK/esverify-$src.json"
  python3 -I - "$WORK/esverify-$src.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
print(f"\nesverify, офлайн, с закреплённым ключом хранилища — источник {r['source']}: {'VERIFIED' if r['valid'] else 'NOT VERIFIED'}")
for c in r["checks"]:
    print(f"  {'✔' if c['OK'] else '✘'} {c['Name']}" + (f" — {c['Detail']}" if c.get("Detail") else ""))
print(f"  записей источника между метками времени: {r['records']}, принято в окне и открыто: {r['bodies_opened']}")
for h in r.get("holes") or []:
    n = str(h["from"]) if h["from"] == h["to"] else f"{h['from']}–{h['to']}"
    print(f"  пропуск в нумерации источника: {n} — здесь сборщик увидел, что файл переписали; записи после него — файл заново")
if not r["valid"]:
    sys.exit(1)
PY
done
echo
echo "(полные отчёты esverify, с разделом о том, чего пакет не доказывает: $WORK/esverify-*.txt)"

step "что было в журнале на самом деле: проверенная копия против журнала 1С на диске"
rm -f "$STAND/bases/out/"demo-restore-*
python3 -I "$HERE/lgp.py" report --bodies "$WORK/bodies" --dict-source 1c-dict --journal-source 1c-journal \
  --dir "$LOGDIR" --restore-dir "$STAND/bases/out" --prefix demo-restore- --expect-removed 2

step "возврат: удалённые объекты записаны обратно в 1С из проверенной копии"
while read -r name; do
  ent Администратор "restorexml:$name"
done <"$STAND/bases/out/demo-restore-files.txt"
NOW=$(in_base)
echo "$NOW"
case "$NOW" in *Хлеб*"№ "*) ;; *) die "объекты не вернулись" ;; esac

step "чего это демо не показывает"
echo "- база файловая, платформа учебная: на сервере 1С журнал лежит в каталоге сервера, и кто имеет к нему доступ,"
echo "  надо смотреть на настоящей установке; формат журнала должен быть текстовым (.lgp), а не SQLite (.lgd);"
echo "- сборщик здесь под Linux; для сервера 1С на Windows его надо переносить;"
echo "- строка журнала, вырезанная раньше, чем сборщик её прочитал (здесь 200 мс), в хранилище не попадёт;"
echo "  остановленный сборщик хранилище покажет как пропавший, но только через две минуты;"
echo "- расширение сохраняет два вида объектов этой тестовой конфигурации; типовая конфигурация и большие документы"
echo "  не проверялись;"
echo "- хранилище не запрещает удалять: оно доказывает, кто и что удалил, и хранит то, из чего удалённое возвращается."
echo
echo "каталог хранилища и сборщика: $WORK"
