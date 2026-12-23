#!/usr/bin/env bash
# Сервер MCP (esmcp) на офисном сервере Linux за один запуск: служба systemd
# под своим пользователем и источник на вкладке действий страницы
# руководителя, а с --approve-over — и страница, где крупные изменения
# одобряет человек (esapprove). То же, что deploy/windows/install-mcp.ps1
# делает на Windows (docs/postgres.md, «On Linux in one run»). Справка —
# install-mcp.sh --help.
set -euo pipefail

usage() {
	cat <<'EOF'
Installs an MCP server of evidencestore (esmcp) on the office server in one
run: the gateway between the employees' agents and one PostgreSQL database, one
1C base or one system with an HTTP API (a CRM, an issue tracker), with rules,
limits, receipts and undo, as a systemd service under its own user. It also
puts the server on the tab of the manager's page that shows what agents did in
the databases.

Run it as root on the machine where install-server.sh has run, in the folder
with esmcp from a release (esmcp or esmcp-linux-amd64).

  ./install-mcp.sh --name pg-shop --settings pg-shop.json --title "Warehouse (PostgreSQL)" --writers ivanov,petrova
  ./install-mcp.sh --name 1c-trade --settings 1c-trade.json --port 8445 --title "1C Trade"
  ./install-mcp.sh --name pg-shop --approve-over 50 --approvers petrova
  ./install-mcp.sh --name pg-shop --remove

  --name NAME
        the server's name: in the access of the users file, in the service
        and the user (esmcp-NAME) and in its folders. Lowercase letters,
        digits, '-' and '_', up to 26.
  --settings FILE
        a file with what only the office knows (JSON, UTF-8): the database
        ("dsn"), 1C ("system": "1c" and the section "1c") or a system with an
        HTTP API ("system": "http" and the section "http", docs/http.md):
          {"dsn": "host=127.0.0.1 user=esmcp_bot password=... dbname=shop sslmode=disable"}
          {"system": "http", "http": {"description": "amocrm.json",
            "base_url": "https://example.amocrm.ru", "secrets": {"token": "token.txt"}}}
        The files the section http names (their paths are taken from this
        file) are copied next to the server's settings, where only the service
        and root read them: the description as system.json, the key token as
        token.key. A new key goes into that file; the server reads it at every
        request.
        The script adds the rest: listen, the server's certificate and users
        file (those of install-server.sh), "service" (NAME), "policy" (the
        rules file), receipts, key.
  --writers NAMES
        who may change data through this server: their names on the users
        file, separated by commas. When the rules file has no rule of NAME
        yet, the script adds two: these people may change data, 100 rows an
        action, 1000 rows an hour, 10 actions a minute (the group
        NAME-writers; in a system with an HTTP API, a record an action and 50
        records an hour); everyone the server lets in may read, 200 rows a
        read.
        Without --writers everyone only reads. Rules of NAME already in the
        file are kept: change them there.
  --approve-over N
        a change of more than N rows waits for a person's approval: up to N
        rows an agent changes by itself, up to the row_limit of its rule with
        an approval, more not at all. The script writes approve_over to the
        rules of NAME that let people change data and have none (rules it adds
        itself get a row_limit of 1000 then, not 100), and sets up the page
        where people decide: esapprove, one for all the servers of this
        machine, a service of its own with a key of its own. It needs the
        program esapprove in the folder with esmcp. In a system with an HTTP
        API an action changes one record, so N is 0 there: every change waits.
  --approvers NAMES
        who decides: names on the users file, separated by commas. They get
        "approve" in their access, and those who see nobody's requests see all
        departments ("sees": "*"). A name that is not on the list is added to
        it, and the token is printed once. Nobody decides about their own
        agent, so an office needs somebody else than the agent's person.
  --approve-port N
        the port of that page, https://<server>:N/; 8097 by default.
  --port N
        the port employees' agents connect to, https://<server>:N/mcp; 8444
        by default, each server its own.
  --title TEXT
        how the manager's page calls the server; NAME by default.
  --loopback
        listen on 127.0.0.1 only, without TLS: for a trial with the agents on
        this same machine.
  --bin DIR
        the folder with the program; the folder of this script by default.
  --remove
        delete the service; the data, the user and the tab stay. With the last
        server the page of approvals is deleted too; its key and the decisions
        stay.

Employees come in with the personal tokens they have for the gateway: give a
person the server's name in their access (esgate users add ... -access
llm,NAME). What each of them may do there is in the rules file of the gateway
(/etc/evidencestore/rules.json, or the one the gateway's settings name): who
reads, who changes and with what limits. The server takes a change of the file
within 10 seconds, without a restart; check a new version first with
esmcp -config /etc/evidencestore/esmcp/NAME/mcp.json -check -rules NEW-FILE.
Run again without --settings, the script updates the program and keeps the
settings; with --settings it writes them anew from the file (--port and
--loopback are read then). The limits an earlier version kept in the settings
(action_row_limit, window_rows, window, actions_per_minute, max_rows) go to
the rules the script adds, or are dropped when the rules are there. Delete the
--settings file, and the files with keys it names, once the server runs: they
hold the password and the keys, and the script keeps its own copies. A server
set up for approvals stays so on later runs; to stop asking people, take
approve_over out of its rule. The logs go to the journal (journalctl -u
esmcp-NAME, journalctl -u esapprove). The firewall is not touched.
EOF
}

say() { printf '== %s\n' "$*"; }
die() {
	printf 'install-mcp.sh: %s\n' "$*" >&2
	exit 1
}

name="" settings="" port="" title="" writers="" loopback=0 remove=0
approve_over="" approvers="" approve_port=""
bin=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
need() { [ $# -ge 2 ] || die "$1 needs a value"; }
while [ $# -gt 0 ]; do
	case $1 in
	--name) need "$@"; name=$2; shift 2 ;;
	--settings) need "$@"; settings=$2; shift 2 ;;
	--port) need "$@"; port=$2; shift 2 ;;
	--title) need "$@"; title=$2; shift 2 ;;
	--writers) need "$@"; writers=$2; shift 2 ;;
	--approve-over) need "$@"; approve_over=$2; shift 2 ;;
	--approvers) need "$@"; approvers=$2; shift 2 ;;
	--approve-port) need "$@"; approve_port=$2; shift 2 ;;
	--bin) need "$@"; bin=$2; shift 2 ;;
	--loopback) loopback=1; shift ;;
	--remove) remove=1; shift ;;
	-h | --help) usage; exit 0 ;;
	*) die "unknown argument $1 (see --help)" ;;
	esac
done

[ "$(id -u)" -eq 0 ] || die "run this script as root"
for tool in systemctl useradd usermod install python3; do
	command -v "$tool" >/dev/null || die "no $tool on this machine: the script needs systemd, the shadow tools and python3"
done
# Имя — и имя пользователя (esmcp-NAME, до 32 знаков).
if ! printf '%s' "$name" | grep -Eq '^[a-z0-9][a-z0-9_-]{0,25}$'; then
	die "--name: the server's name, such as pg-shop: lowercase letters, digits, '-' and '_', up to 26. Employees get it in their access (esgate users add ... -access llm,pg-shop)"
fi

programs=/usr/local/bin
etc=/etc/evidencestore
var=/var/lib/evidencestore
units=/etc/systemd/system
service=esmcp-$name
users=$etc/users.json
conf=$etc/esmcp/$name/mcp.json
data=$var/esmcp/$name
key=$data/keys/esmcp.key
receipts=$data/receipts/receipts.jsonl
view_conf=$etc/esview/view.json
gate_conf=$etc/esgate/gate.json
default_rules=$etc/rules.json
server=$etc/server.json
# Страница одобрений (esapprove; DECISIONS, п. 127 и 129) — одна на машину.
page_conf=$etc/esapprove/approve.json
page_data=$var/esapprove
page_key=$page_data/keys/esapprove.key
decisions=$page_data/receipts/decisions.jsonl
# page_ours — служба esapprove поставлена этим скриптом. Поставленную руками
# (docs/postgres.md) он не трогает.
page_ours() { grep -qs 'deploy/linux/install-mcp.sh' "$units/esapprove.service"; }

if [ "$remove" -eq 1 ]; then
	if [ -e "$units/$service.service" ]; then
		systemctl disable --now "$service" >/dev/null 2>&1 || true
		rm -f "$units/$service.service"
		systemctl daemon-reload
		say "service $service deleted"
	else
		say "no service $service"
	fi
	if ! ls "$units"/esmcp-*.service >/dev/null 2>&1; then
		rm -f "$programs/esmcp"
		# Одобрять больше нечего: серверов на машине не осталось.
		if page_ours; then
			systemctl disable --now esapprove >/dev/null 2>&1 || true
			rm -f "$units/esapprove.service" "$programs/esapprove"
			systemctl daemon-reload
			say "service esapprove deleted: no server is left whose changes people approve; its key and the decisions stay in $page_data"
		fi
	fi
	say "the data stays in $data and $etc/esmcp/$name, and the manager's page goes on showing what the agents did"
	exit 0
fi

if [ ! -f "$users" ] || [ ! -x "$programs/esreceipt" ] || ! getent group esview >/dev/null; then
	die "no $users, $programs/esreceipt or group esview: run install-server.sh on this machine first. This script uses its users file, its certificate and its programs"
fi
if [ -n "$settings" ]; then
	[ -f "$settings" ] || die "--settings $settings: no such file"
	if [ "$loopback" -eq 0 ] && [ ! -f "$etc/tls/tls.key" ]; then
		die "no certificate in $etc/tls: run install-server.sh --tls-cert ... --tls-key ... on this machine first"
	fi
elif [ ! -f "$conf" ]; then
	die "--settings: the file with the database (\"dsn\"), 1C (\"system\": \"1c\" and \"1c\") or a system with an HTTP API (\"system\": \"http\" and \"http\"); docs/postgres.md, docs/1c.md and docs/http.md describe it"
elif [ "$loopback" -eq 1 ] || [ -n "$port" ]; then
	die "--port and --loopback are written to the server's settings together with --settings: name the file again"
fi
port_ok() { # параметр, порт
	case $2 in *[!0-9]*) die "$1 is a number: $2" ;; esac
	[ "$2" -ge 1 ] && [ "$2" -le 65535 ] || die "$1 is 1 to 65535: $2"
}
if [ -n "$port" ]; then port_ok --port "$port"; fi
if [ -n "$approve_port" ]; then port_ok --approve-port "$approve_port"; fi
people_ok() { # параметр, имена через запятую
	if [ -n "$2" ] && ! printf '%s' "$2" | grep -Eq '^[A-Za-z0-9._@-]+(,[A-Za-z0-9._@-]+)*$'; then
		die "$1: names on the users file separated by commas, such as ivanov,petrova (letters, digits and . _ @ -)"
	fi
}
writers=$(printf '%s' "$writers" | tr -d ' ')
people_ok --writers "$writers"
approvers=$(printf '%s' "$approvers" | tr -d ' ')
people_ok --approvers "$approvers"
case $approve_over in
*[!0-9]* | ??????????*) die "--approve-over is a number of rows, such as 50: $approve_over" ;;
esac

case $(uname -m) in
x86_64) arch=amd64 ;;
aarch64 | arm64) arch=arm64 ;;
*) arch=$(uname -m) ;;
esac
# program — файл программы $1 в папке: NAME или имя из выпуска; пусто — нет
# ни одного; обе, и они разные, — отказ.
program() {
	local a="$bin/$1" b="$bin/$1-linux-$arch"
	if [ -f "$a" ] && [ -f "$b" ] && ! cmp -s "$a" "$b"; then
		die "$1 and $1-linux-$arch in $bin are two different programs: keep the one to install"
	fi
	if [ -f "$a" ]; then printf '%s\n' "$a"; elif [ -f "$b" ]; then printf '%s\n' "$b"; fi
}
src=$(program esmcp) || exit 1
src_page=$(program esapprove) || exit 1
if [ -z "$src" ] && [ ! -x "$programs/esmcp" ]; then
	die "no esmcp (or esmcp-linux-$arch) in $bin: --bin names the folder with the program"
fi

as_user() {
	local user=$1
	shift
	if command -v runuser >/dev/null; then
		runuser -u "$user" -- "$@"
	else
		setpriv --reuid "$user" --regid "$user" --init-groups "$@"
	fi
}

py=$(mktemp) was=""
trap 'rm -rf "$py" ${was:+"$was"}' EXIT
cat >"$py" <<'PY'
import json, os, re, sys

def load(path):
    with open(path, "rb") as f:
        data = f.read()
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        sys.exit("%s is UTF-16: save it as UTF-8" % path)
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        sys.exit("%s is not UTF-8: save it as UTF-8" % path)
    try:
        return json.loads(text, object_pairs_hook=lambda pairs: unique(pairs, path))
    except ValueError as e:
        sys.exit("%s: not JSON: %s" % (path, e))

def unique(pairs, path):
    # Повтор ключа в объекте (и другим регистром: «who» и «WHO») читатели
    # JSON берут последним, и правило «читать» стало бы «писать всем»
    # (P-858). Такой файл шлюз и серверы баз не примут — и скрипт его не
    # переписывает молча, без повтора.
    seen = {}
    for k, _ in pairs:
        f = k.upper().lower()
        if f in seen:
            sys.exit("%s: the keys %s and %s in one object are one key for the gateway and the database servers, which take the last: keep one of them" % (path, json.dumps(seen[f], ensure_ascii=False), json.dumps(k, ensure_ascii=False)))
        seen[f] = k
    return dict(pairs)

def save(path, value):
    # На месте: владелец и права файла остаются.
    with open(path, "w", encoding="utf-8") as f:
        f.write(json.dumps(value, ensure_ascii=False, indent=2) + "\n")

OURS = ["listen", "tls_cert", "tls_key", "users_file", "service", "policy", "receipts", "key", "log"]
# Пределы, которые прежние версии держали в настройках сервера: теперь они
# в правилах (п. 118).
MOVED = ["action_row_limit", "window_rows", "window", "actions_per_minute", "max_rows"]

def moved(m, oldfile):
    # Прежние пределы уходят из настроек; что с ними — решает шаг правил.
    old = {k: m.pop(k) for k in MOVED if k in m}
    with open(oldfile, "w", encoding="utf-8") as f:
        json.dump(old, f)

def beside(m, src, dst):
    # Система с HTTP API (п. 130): описание, ключи и сертификаты центра —
    # копией рядом с настройками сервера, на их правах: читает служба, а не
    # каждый, кому видна папка офиса. Пути — от файла офиса. Сперва читаются
    # все: нет одного — не пишется ничего.
    h = m.get("http")
    if m.get("system") != "http" or not isinstance(h, dict):
        return
    keys = h.get("secrets") if isinstance(h.get("secrets"), dict) else {}
    found = []
    for holder, k, name in [(h, "description", "system.json"), (h, "ca", "ca.pem")] + [(keys, k, k + ".key") for k in keys]:
        if not isinstance(holder.get(k), str) or not holder[k]:
            continue # что не так, скажет esmcp -check
        if holder is keys and not re.fullmatch(r"[a-z][a-z0-9_]{0,31}", k):
            sys.exit("%s: http.secrets.%s: a name is small letters, digits and _" % (src, k))
        try:
            with open(os.path.join(os.path.dirname(os.path.abspath(src)), holder[k]), "rb") as f:
                found.append((name, f.read()))
        except OSError as e:
            sys.exit("%s: http: %s: %s" % (src, holder[k], e.strerror))
        holder[k] = name
    st = os.stat(dst)
    for name, data in found:
        fd = os.open(os.path.join(os.path.dirname(dst), name), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            os.fchown(fd, st.st_uid, st.st_gid)
            os.fchmod(fd, 0o640)
            f.write(data)
    if found:
        print("== the files of the system next to the server's settings: %s" % ", ".join(name for name, _ in found))

def loaded(path):
    # Файл правил, только что созданный пустым, — пустые правила.
    if os.path.getsize(path) == 0:
        return {}
    v = load(path)
    if not isinstance(v, dict):
        sys.exit('%s: a JSON object is expected, such as {"rules": [...]}' % path)
    return v

def mine(entry, files):
    return any(r in files for r in entry.get("receipts") or [])

# Предел строк в правиле, которое скрипт пишет сам, когда изменения больше
# approve_over одобряет человек.
NEW_LIMIT = 1000

def writing(v, service):
    # Правила файла v, по которым через службу меняют данные.
    return [r for r in v.get("rules") or [] if isinstance(r, dict) and r.get("service") == service and r.get("access") == "write"]

def limit(r):
    n = r.get("row_limit")
    return n if isinstance(n, int) else 0

def keys(entry):
    # Открытые ключи раздела: gateway_key или gateway_keys (со сроками).
    many = [k.get("key") if isinstance(k, dict) else k for k in entry.get("gateway_keys") or []]
    return many or [entry.get("gateway_key")]

def host_port(listen):
    h, _, p = (listen or "").rpartition(":")
    return h, p

def loopback(host):
    return host in ("localhost", "[::1]") or host.startswith("127.")

def ours(m, decisions):
    a = m.get("approvals")
    return isinstance(a, dict) and a.get("receipts") == decisions

cmd = sys.argv[1]
if cmd == "port":
    # Порт прежних настроек: остаётся, пока не назван другой.
    try:
        m = re.search(r":(\d+)$", load(sys.argv[2]).get("listen", ""))
        print(m.group(1) if m else "")
    except SystemExit:
        print("")
elif cmd == "mcp":
    src, dst, listen, cert, tlskey, users, service, receipts, key, rules, oldfile = sys.argv[2:13]
    m = load(src)
    if not isinstance(m, dict):
        sys.exit('%s: a JSON object is expected, such as {"dsn": "..."}' % src)
    replaced = [k for k in OURS if k in m]
    if replaced:
        print("== from %s, the script sets itself: %s" % (src, ", ".join(replaced)))
    for k in OURS:
        m.pop(k, None)
    # Одобрения — не из файла офиса: их настроил прежний запуск, и настройки,
    # написанные заново, их не теряют (правило с approve_over без них не годно).
    if "approvals" not in m and os.path.exists(dst) and os.path.getsize(dst):
        try:
            was = load(dst).get("approvals")
        except SystemExit:
            was = None  # прежние не читаются: их и пишут заново
        if was:
            m["approvals"] = was
    moved(m, oldfile)
    m["listen"] = listen
    if cert:
        m["tls_cert"], m["tls_key"] = cert, tlskey
    m.update({"users_file": users, "service": service, "policy": rules, "receipts": receipts, "key": key})
    beside(m, src, dst)
    save(dst, m)
elif cmd == "upgrade":
    # Прежние настройки (запуск без --settings): файл правил и имя службы,
    # если их нет; пределы — в правила.
    conf, rules, service, oldfile = sys.argv[2:6]
    m = load(conf)
    before = json.dumps(m, sort_keys=True)
    moved(m, oldfile)
    m.setdefault("policy", rules)
    m.setdefault("service", service)
    if json.dumps(m, sort_keys=True) != before:
        save(conf, m)
elif cmd == "has-policy":
    # exit 0 — в настройках сервера уже назван файл правил (п. 118): его
    # правила скрипт уже писал.
    sys.exit(0 if load(sys.argv[2]).get("policy") else 1)
elif cmd == "rulespath":
    # Файл правил сервера: прежний его настроек (запуск без --settings), а
    # нет — тот, что у шлюза, а нет и его — общий по умолчанию.
    # Путь в настройках — от их каталога, как его читают esmcp и esgate.
    conf, gate, default, keep = sys.argv[2:6]
    path = ""
    for f in ([conf] if keep == "1" else []) + [gate]:
        if not path and os.path.exists(f):
            p = load(f).get("policy") or ""
            path = os.path.join(os.path.dirname(f), p) if p else ""
    print(os.path.normpath(path or default))
elif cmd == "rules":
    # Правила службы, когда их в файле нет: --writers меняют (группа
    # NAME-writers), остальные читают; правила других служб — как были.
    # exit 3 — правила службы уже есть; exit 4 — их нет, а сервер уже
    # работал по файлу правил (first не 1) и --writers нет: их убрали, так
    # базу и закрывают (P-852), — скрипт их не возвращает.
    path, service, writers, oldfile, first, over, conf = sys.argv[2:9]
    v = loaded(path)
    # Система с HTTP API: действие меняет одну запись, и каждую человек потом
    # может проверить только сам, — предел окна другой (п. 130).
    http = load(conf).get("system") == "http"
    rules = v.get("rules") or []
    old = load(oldfile) if os.path.getsize(oldfile) else {}
    said = ", ".join("%s %s" % (k, json.dumps(x)) for k, x in old.items())
    if any(isinstance(r, dict) and r.get("service") == service for r in rules):
        if old:
            print("== the limits of the server's earlier settings (%s) are dropped: its rules in %s are there already" % (said, path))
        sys.exit(3)
    if first != "1" and not writers.strip():
        sys.exit(4)
    if old:
        where = "the rules of %s" % service if writers.strip() else "the rule to read (without --writers nobody changes data)"
        print("== the limits of the server's earlier settings (%s) go to %s" % (said, where))
    groups = v.get("groups") or []
    names = list(dict.fromkeys(w.strip() for w in writers.split(",") if w.strip()))
    add = []
    if names:
        name = service + "-writers"
        same = [g for g in groups if isinstance(g, dict) and g.get("name") == name]
        if same:
            same[0]["people"] = list(dict.fromkeys((same[0].get("people") or []) + names))
        else:
            groups.append({"name": name, "people": names})
        w = {"service": service, "who": name, "access": "write",
             # С одобрением больше предела агента решает человек, и общий
             # предел может быть выше: до окна в час. У системы с HTTP API
             # действие меняет одну запись и так.
             "row_limit": old.get("action_row_limit") or (1 if http else NEW_LIMIT if over else 100),
             # Окна в прежних настройках могло не быть, а строк действия —
             # больше 1000: окно не меньше действия, иначе правило не годно
             # и запуск не проходит (P-857).
             "window_rows": old.get("window_rows") or max(50 if http else 1000, old.get("action_row_limit") or 0),
             # Прежнее окно по умолчанию — 10 минут.
             "window": old.get("window") or ("10m" if old.get("window_rows") else "1h"),
             "actions_per_minute": old.get("actions_per_minute") or 10}
        if old.get("max_rows"):
            w["max_rows"] = old["max_rows"]
        add.append(w)
    r = {"service": service, "who": "*", "access": "read"}
    if old.get("max_rows"):
        r["max_rows"] = old["max_rows"]
    add.append(r)
    if groups or "groups" in v:
        v["groups"] = groups
    v["rules"] = rules + add
    save(path, v)
elif cmd == "approve-try":
    # До любой записи: есть ли правило, которому approve_over по силам. Нет ни
    # правила записи, ни --writers — одобрять было бы нечего.
    path, service, writers, over, conf = sys.argv[2:7]
    # Система с HTTP API меняет одной командой одну запись (п. 130): с числом
    # больше нуля человека не спросили бы никогда.
    http = load(conf).get("system") == "http"
    if http and int(over) > 0:
        sys.exit("--approve-over %d: in a system with an HTTP API an action changes one record, so nothing would ever wait for a person: with --approve-over 0 every change does" % int(over))
    v = loaded(path) if os.path.exists(path) else {}
    ws = writing(v, service)
    if any(r.get("approve_over") is not None for r in ws):
        sys.exit(0)
    # Правила службы есть — --writers к ним ничего не добавит.
    have = any(isinstance(r, dict) and r.get("service") == service for r in v.get("rules") or [])
    if not ws and (have or not writers):
        sys.exit("--approve-over: by the rules nobody changes data through %s, so there is nothing to approve: %s" % (
            service, "add a rule to write to %s" % path if have else "name those who may with --writers"))
    top = max(limit(r) for r in ws) if ws else 1 if http else NEW_LIMIT
    if int(over) >= top:
        sys.exit("--approve-over %d: the rule of %s allows up to %d rows an action (row_limit), and over that an action is refused whatever a person says: %s" % (
            int(over), service, top, "raise row_limit in %s, or name a smaller number" % path if ws else "name a smaller number"))
elif cmd == "approve-over":
    # approve_over — в правила записи службы, где его ещё нет; правило со своим
    # остаётся: скрипт пределов агента не расширяет.
    path, service, over = sys.argv[2], sys.argv[3], int(sys.argv[4])
    v = loaded(path)
    changed = False
    for r in writing(v, service):
        if r.get("approve_over") is not None:
            print("== the rule of %s for %s has approve_over %s already, and it is kept: change it in %s" % (service, r.get("who"), json.dumps(r["approve_over"]), path))
        elif limit(r) > over:
            items = list(r.items())
            r.clear()
            for k, x in items:
                r[k] = x
                if k == "row_limit":
                    r["approve_over"] = over
            changed = True
            print("== the rule of %s for %s: %s, up to %d with a person's approval (approve_over, row_limit in %s)" % (
                service, r.get("who"), "up to %d rows an agent changes by itself" % over if over else "an agent changes nothing by itself", limit(r), path))
        else:
            print("== the rule of %s for %s stays without approve_over: its row_limit %s is not more than %d" % (service, r.get("who"), json.dumps(r.get("row_limit")), over))
    if not any(r.get("approve_over") is not None for r in writing(v, service)):
        sys.exit("no rule of %s in %s takes approve_over %d" % (service, path, over))
    if changed:
        save(path, v)
elif cmd == "approvals-kind":
    # Чьим решениям верит сервер: пусто — раздела approvals нет, ours — страницы
    # этой установки, other — другой, её скрипт не трогает.
    m = load(sys.argv[2])
    print("" if not m.get("approvals") else "ours" if ours(m, sys.argv[3]) else "other")
elif cmd == "approvals":
    # Раздел approvals сервера: решения этой страницы, её ключ и адрес; прочее
    # в нём (wait) — как было. exit 3 — он уже такой.
    conf, decisions, pub, url = sys.argv[2:6]
    m = load(conf)
    was = m.get("approvals") or {}
    a = dict(was, receipts=decisions)
    if pub not in keys(a):
        a.pop("gateway_keys", None)
        a["gateway_key"] = pub
    if url:
        a["url"] = url
    if a == was:
        sys.exit(3)
    m["approvals"] = a
    save(conf, m)
elif cmd == "page":
    # Настройки страницы одобрений: свои поля, когда их ещё нет, и сервер в её
    # "servers". Страница, поставленная для пробы на петле, выходит в сеть с
    # первым сервером, который в сети, — с TLS. exit 3 — всё уже так.
    path, net, port, cert, tlskey, users, key, decisions, views, name, mask, exact, pub = sys.argv[2:15]
    v = load(path) if os.path.getsize(path) else {}
    before = json.dumps(v)
    host, p = host_port(v.get("listen"))
    host = host or ("0.0.0.0" if net == "1" else "127.0.0.1")
    if net == "1" and loopback(host) and not v.get("tls_cert"):
        host = "0.0.0.0"
    v["listen"] = "%s:%s" % (host, port or p or "8097")
    if not loopback(host) and not v.get("tls_cert"):
        v["tls_cert"], v["tls_key"] = cert, tlskey
    for k, x in (("users_file", users), ("service", "approve"), ("key", key), ("receipts", decisions), ("view_log", views)):
        v.setdefault(k, x)
    servers = v.get("servers") or []
    own = [s for s in servers if mine(s, (mask, exact))]
    entry = dict(own[0] if own else {}, name=name)
    entry.setdefault("receipts", [mask])
    if pub not in keys(entry):
        entry.pop("gateway_keys", None)
        entry["gateway_key"] = pub
    v["servers"] = [entry if own and s is own[0] else s for s in servers if s not in own[1:]] + ([] if own else [entry])
    if json.dumps(v) == before:
        sys.exit(3)
    save(path, v)
elif cmd == "page-url":
    # Адрес страницы, каким его зовут люди: первое имя сервера (server.json),
    # а на петле — сама эта машина. Имён не записано — пусто.
    v = load(sys.argv[2])
    host, p = host_port(v.get("listen"))
    names = (load(sys.argv[3]).get("names") or []) if os.path.exists(sys.argv[3]) else []
    if loopback(host):
        print("%s://127.0.0.1:%s/" % ("https" if v.get("tls_cert") else "http", p))
    elif names:
        print("https://%s:%s/" % ("[%s]" % names[0] if ":" in names[0] else names[0], p))
elif cmd == "server-name":
    # Каким именем этот сервер зовут люди: первое в server.json; IPv6 — в скобках.
    names = (load(sys.argv[2]).get("names") or []) if os.path.exists(sys.argv[2]) else []
    if names:
        print("[%s]" % names[0] if ":" in names[0] else names[0])
elif cmd == "page-moved":
    # Другие серверы этой страницы: новый адрес — в их настройки, чтобы агенты
    # давали верную ссылку; их имена — по строке.
    decisions, url = sys.argv[2:4]
    for conf in sys.argv[4:]:
        m = load(conf)
        if url and ours(m, decisions) and m["approvals"].get("url") != url:
            m["approvals"]["url"] = url
            save(conf, m)
            print(os.path.basename(os.path.dirname(conf)))
elif cmd == "person":
    # Запись списка: что ей доступно и чьи отделы она видит; exit 3 — её нет.
    # Агент (owner) и служба (vouches) не решают.
    for u in load(sys.argv[2]).get("users") or []:
        if u.get("name") == sys.argv[3]:
            if u.get("owner") or u.get("vouches"):
                sys.exit("--approvers: %s on the users file is %s, not a person: a person decides" % (sys.argv[3], "an agent" if u.get("owner") else "a service"))
            print(",".join(u.get("access") or []))
            print(",".join(u.get("sees") or []))
            sys.exit(0)
    sys.exit(3)
elif cmd == "object":
    if not isinstance(load(sys.argv[2]), dict):
        sys.exit('%s: a JSON object is expected, such as {"dsn": "..."}' % sys.argv[2])
elif cmd == "listen":
    print(load(sys.argv[2]).get("listen", ""))
elif cmd == "tab":
    # Как страница назовёт сервер; имя, занятое другим сервером, — отказ.
    path, title, name, mask, exact = sys.argv[2:7]
    actions = load(path).get("actions") or []
    own = [a for a in actions if mine(a, (mask, exact))]
    tab = title or (own[0].get("name") if own else "") or name
    if any(a.get("name") == tab for a in actions if not mine(a, (mask, exact))):
        sys.exit('the manager\'s page already has a server called "%s": give this one another name with --title' % tab)
    if len(tab) > 64 or tab != tab.strip() or any(ord(c) < 32 or ord(c) == 127 for c in tab):
        sys.exit("--title: how the manager's page calls the server, 1 to 64 characters")
    print(tab)
elif cmd == "actions":
    # Источник сервера в "actions" страницы; exit 3 — он уже такой.
    path, tab, mask, exact, pub = sys.argv[2:7]
    v = load(path)
    actions = v.get("actions") or []
    want = {"name": tab, "receipts": [mask], "gateway_key": pub}
    own = [a for a in actions if mine(a, (mask, exact))]
    if own == [want]:
        sys.exit(3)
    v["actions"] = [a for a in actions if not mine(a, (mask, exact))] + [want]
    save(path, v)
PY

# Настройки читаются и имя на странице решается до любой записи.
if [ -n "$settings" ]; then python3 "$py" object "$settings" || exit 1; fi
if [ -z "$port" ]; then
	if [ -n "$settings" ] && [ -f "$conf" ]; then port=$(python3 "$py" port "$conf"); fi
	[ -n "$port" ] || port=8444
fi
tab=""
if [ -f "$view_conf" ]; then
	tab=$(python3 "$py" tab "$view_conf" "$title" "$name" "$receipts*" "$receipts") || exit 1
fi
# Файл правил (п. 118): тот же, что у шлюза.
keep=1
[ -z "$settings" ] || keep=0
rules=$(python3 "$py" rulespath "$conf" "$gate_conf" "$default_rules" "$keep") || exit 1
case $rules in /*) ;; *) die "the rules file $rules: an absolute path is expected (policy of $gate_conf or $conf)" ;; esac

# Одобрения (п. 127, 129): чьим решениям сервер верит — по файлу офиса, а нет
# там раздела approvals — по прежним настройкам. Решения не этой страницы
# (other) скрипт не трогает: approve_over тогда — только в правила.
approvals=""
if [ -n "$settings" ]; then approvals=$(python3 "$py" approvals-kind "$settings" "$decisions") || exit 1; fi
if [ -z "$approvals" ] && [ -e "$conf" ]; then
	# Прежние настройки, которых не прочесть, --settings пишет заново.
	approvals=$(python3 "$py" approvals-kind "$conf" "$decisions" 2>/dev/null) || approvals=""
fi
page=0
if [ "$approvals" = ours ] || { [ -n "$approve_over" ] && [ -z "$approvals" ]; }; then page=1; fi
if [ "$page" -eq 0 ] && [ -n "$approvers$approve_port" ]; then
	if [ "$approvals" = other ]; then
		die "--approvers and --approve-port are for the page this script sets up, and this server follows the decisions of another one (approvals in its settings)"
	fi
	die "--approvers and --approve-port go with --approve-over N: changes of more than N rows wait for a person"
fi
if [ -n "$approve_over" ]; then python3 "$py" approve-try "$rules" "$name" "$writers" "$approve_over" "${settings:-$conf}" || exit 1; fi
net=1
if [ -n "$settings" ]; then
	[ "$loopback" -eq 0 ] || net=0
else
	case $(python3 "$py" listen "$conf") in 127.* | localhost:* | "[::1]:"*) net=0 ;; esac
fi
if [ "$page" -eq 1 ]; then
	if [ -e "$units/esapprove.service" ] && ! page_ours; then
		die "a service esapprove that this script did not set up is on this machine ($units/esapprove.service). Add this server to its settings by hand (docs/postgres.md, Approval by a person), or delete that service and run this script again"
	fi
	if [ -z "$src_page" ] && [ ! -x "$programs/esapprove" ]; then
		die "no esapprove (or esapprove-linux-$arch) in $bin: it is the page where people approve, from the same release as esmcp"
	fi
	if [ "$net" -eq 1 ] && [ ! -f "$etc/tls/tls.key" ]; then
		die "no certificate in $etc/tls for the page of approvals: run install-server.sh --tls-cert ... --tls-key ... on this machine first"
	fi
fi
for a in ${approvers//,/ }; do
	rc=0
	python3 "$py" person "$users" "$a" >/dev/null || rc=$?
	[ "$rc" -eq 0 ] || [ "$rc" -eq 3 ] || exit 1
done

# Те, кто решает: "approve" в их access, а кто не видит ничьих запросов — видит
# все отделы. Человека не из списка скрипт добавляет и печатает его токен.
give_approvers() {
	local a rc out access sees works args
	for a in ${approvers//,/ }; do
		rc=0
		out=$(python3 "$py" person "$users" "$a") || rc=$?
		if [ "$rc" -eq 3 ]; then
			out=$("$programs/esgate" users add -file "$users" -name "$a" -access approve -sees '*') || die "--approvers: $a is not added to $users (above)"
			printf '\nThe token of %s for the page of approvals, shown only now:\n%s\n\n' "$a" "$out"
			continue
		fi
		access=$(printf '%s\n' "$out" | sed -n 1p)
		sees=$(printf '%s\n' "$out" | sed -n 2p)
		args=()
		case ,$access, in *,approve,*) ;; *) args+=(-access "${access:+$access,}approve") ;; esac
		[ -n "$sees" ] || args+=(-sees '*')
		if [ ${#args[@]} -gt 0 ]; then
			out=$("$programs/esgate" users access -file "$users" -name "$a" "${args[@]}" 2>&1) || {
				printf '%s\n' "$out" | tail -n 3 | sed 's/^/   /' >&2
				die "--approvers: the access of $a is not changed. When the reason above is the command itself, $programs/esgate is of an earlier release: run install-server.sh of this one first"
			}
			say "$out"
		fi
		works=$(printf '%s' "$access" | tr ',' '\n' | grep -vx -e approve -e view | paste -sd, -) || true
		if [ -n "$works" ]; then
			say "NOTE: the token of $a opens $works too. An agent that holds it could decide for $a on other people's requests (never on its own). To rule that out, give the agent an entry of its own: esgate users add -name $a-agent -access $works -owner $a"
		fi
	done
	chown root:evidencestore "$users"
	chmod 0640 "$users"
}
if [ -n "$approvers" ]; then give_approvers; fi

# Программа у всех серверов этой установки одна: когда она меняется,
# останавливаются все и все потом запускаются.
stopped=()
new=0
if [ -n "$src" ] && ! cmp -s "$src" "$programs/esmcp" 2>/dev/null; then new=1; fi
for u in "$units"/esmcp-*.service; do
	[ -e "$u" ] || continue
	s=$(basename "$u" .service)
	if { [ "$new" -eq 1 ] || [ "$s" = "$service" ]; } && systemctl is-active --quiet "$s" 2>/dev/null; then
		say "stopping $s"
		systemctl stop "$s"
		stopped+=("$s")
	fi
done
if [ "$new" -eq 1 ]; then
	say "the program to $programs"
	install -m 0755 "$src" "$programs/esmcp"
fi
# Страница одобрений — того же выпуска, что серверы: стоит она — обновляется с
# ними, и без --approve-over.
page_restart=0
if { [ "$page" -eq 1 ] || page_ours; } && [ -n "$src_page" ] && ! cmp -s "$src_page" "$programs/esapprove" 2>/dev/null; then
	say "the program of the page of approvals to $programs"
	install -m 0755 "$src_page" "$programs/esapprove"
	page_restart=1
fi

# Файл правил по умолчанию читают все службы установки (группа evidencestore):
# шлюз и серверы баз. install-chat.sh до общих правил (п. 118) отдавал его
# группе esgate, и сервер базы такого файла не прочтёт (P-906).
shared_rules() {
	[ "$1" = "$default_rules" ] || return 0
	chown root:evidencestore "$1"
	chmod 0640 "$1"
}

# Программа сменилась: настройки других серверов прежнего вида (без policy)
# новая не примет (п. 118), и они не запустились бы. Их пределы уходят в
# правила, как у этого сервера, — правила, если у той службы их нет: читают
# все, меняет никто, пока в правилах нет правила записи (P-856). Запускаются
# потом те, что скрипт остановил.
upgrade_other() {
	local n=$1 c=$2 r o cb rb why rc=0
	r=$(python3 "$py" rulespath "$c" "$gate_conf" "$default_rules" 1) || return 1
	o=$(mktemp) cb=$(mktemp) rb=$(mktemp)
	cp -p "$c" "$cb"
	if [ -e "$r" ]; then shared_rules "$r"; else install -o root -g evidencestore -m 0640 /dev/null "$r"; fi
	cp -p "$r" "$rb"
	python3 "$py" upgrade "$c" "$r" "$n" "$o" && python3 "$py" rules "$r" "$n" "" "$o" 1 "" "$c" || rc=$?
	if [ "$rc" -eq 0 ] || [ "$rc" -eq 3 ]; then
		if why=$(as_user "esmcp-$n" "$programs/esmcp" -config "$c" -check 2>&1); then
			say "esmcp-$n: its settings name the rules file $r now, its limits are there; everyone it lets in reads, and nobody changes data until a rule to write is added there"
			rm -f "$o" "$cb" "$rb"
			return 0
		fi
		printf '%s\n' "$why" | sed 's/^/   /' >&2
	fi
	cat "$cb" >"$c"
	cat "$rb" >"$r"
	rm -f "$o" "$cb" "$rb"
	say "esmcp-$n: its earlier settings could not move to the rules file (the reason is above), and the new program does not take them: run ./install-mcp.sh --name $n"
	return 1
}
if [ "$new" -eq 1 ]; then
	for u in "$units"/esmcp-*.service; do
		[ -e "$u" ] || continue
		s=$(basename "$u" .service)
		n=${s#esmcp-}
		c=$etc/esmcp/$n/mcp.json
		{ [ "$s" != "$service" ] && [ -e "$c" ]; } || continue
		python3 "$py" has-policy "$c" 2>/dev/null && continue
		upgrade_other "$n" "$c" || true
	done
fi

if ! getent passwd "$service" >/dev/null; then
	useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$service"
	say "user $service"
fi
usermod -a -G evidencestore "$service"

say "settings in $etc/esmcp/$name, data in $data: the service reads its own and writes only its own folder"
install -d -o root -g root -m 0755 "$etc/esmcp" "$var/esmcp"
install -d -o root -g "$service" -m 0750 "$etc/esmcp/$name"
# Сам каталог сервера страница только проходит (к квитанциям): x для прочих.
install -d -o "$service" -g "$service" -m 0751 "$data"
install -d -o "$service" -g "$service" -m 0700 "$data/keys"
# Квитанции сервера читает страница: каталог — группы esview, и новые файлы
# берут группу у него (setgid).
install -d -o "$service" -g esview -m 2750 "$data/receipts"
if [ ! -e "$key" ]; then
	as_user "$service" "$programs/esreceipt" keygen -key "$key" >/dev/null
	say "the server's key $key"
fi

# Правила по умолчанию — серверу, у которого их ещё не было: новому или с
# прежними настройками без файла правил; с --writers — по просьбе. Правила,
# убранные потом, остаются убранными: так базу и закрывают (P-852).
first=1
if [ -e "$conf" ] && python3 "$py" has-policy "$conf" 2>/dev/null; then first=0; fi
# Папка настроек до этого запуска, с описанием и ключами системы с HTTP API:
# шаг правил не прошёл — всё в ней возвращается как было, с прежними пределами
# (P-857).
was=$(mktemp -d)
cp -a "$etc/esmcp/$name" "$was/conf"
# start_others — установка этого сервера не дошла до запуска: другие серверы,
# остановленные ради программы, снова запущены, а не остаются стоять. С all —
# и сам этот сервер, если он работал.
start_others() {
	local s again=()
	for s in ${stopped[@]+"${stopped[@]}"}; do
		if [ "$s" != "$service" ] || [ "${1:-}" = all ]; then again+=("$s"); fi
	done
	if [ ${#again[@]} -gt 0 ]; then
		systemctl restart "${again[@]}" || true
		say "started again: ${again[*]}"
	fi
}
# fail_back — шаг настроек или правил не прошёл: настройки сервера и страницы
# одобрений — как были (новых, которых не было, нет), и снова запущено всё, что
# работало: этот сервер — тоже, с прежними настройками (P-928).
page_before="" page_new=0
fail_back() {
	find "$etc/esmcp/$name" -mindepth 1 -delete
	cp -a "$was/conf/." "$etc/esmcp/$name/"
	if [ "$page_new" -eq 1 ]; then rm -f "$page_conf"; elif [ -n "$page_before" ]; then cat "$page_before" >"$page_conf"; fi
	rm -rf "$was" ${page_before:+"$page_before"}
	if [ ! -e "$conf" ]; then
		start_others
		die "$*. The service $service is not started"
	fi
	start_others all
	die "$@"
}
old=$(mktemp)
if [ -n "$settings" ]; then
	# В настройках пароль роли или пользователя 1С: читают служба и root.
	[ -e "$conf" ] || install -o root -g "$service" -m 0640 /dev/null "$conf"
	if [ "$loopback" -eq 1 ]; then
		python3 "$py" mcp "$settings" "$conf" "127.0.0.1:$port" "" "" "$users" "$name" "$receipts" "$key" "$rules" "$old" ||
			fail_back "the server's settings were not written (above): they are as they were"
	else
		python3 "$py" mcp "$settings" "$conf" "0.0.0.0:$port" "$etc/tls/tls.crt" "$etc/tls/tls.key" "$users" "$name" "$receipts" "$key" "$rules" "$old" ||
			fail_back "the server's settings were not written (above): they are as they were"
	fi
	say "the server's settings $conf"
else
	python3 "$py" upgrade "$conf" "$rules" "$name" "$old" || fail_back "the server's settings were not written (above): they are as they were"
fi

# Страница одобрений: пользователь, каталоги и ключ — свои. Она читает
# квитанции серверов (группа esview, как у страницы руководителя), серверы —
# её решения (группа evidencestore); писать в чужое не может никто. Настройки
# пишутся здесь, а служба запускается вместе с сервером, ниже.
page_url=""
if [ "$page" -eq 1 ]; then
	if ! getent passwd esapprove >/dev/null; then
		useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin esapprove
		say "user esapprove"
	fi
	usermod -a -G evidencestore,esview esapprove
	install -d -o root -g esapprove -m 0750 "$etc/esapprove"
	install -d -o esapprove -g esapprove -m 0751 "$page_data"
	install -d -o esapprove -g esapprove -m 0700 "$page_data/keys"
	install -d -o esapprove -g evidencestore -m 2750 "$page_data/receipts"
	if [ ! -e "$page_key" ]; then
		as_user esapprove "$programs/esreceipt" keygen -key "$page_key" >/dev/null || fail_back "the key of the page of approvals is not made (above)"
		say "the key of the page of approvals $page_key"
	fi
	page_pub=$(as_user esapprove "$programs/esreceipt" pubkey -key "$page_key") || fail_back "the key of the page of approvals $page_key is not read (above)"
	server_pub=$(as_user "$service" "$programs/esreceipt" pubkey -key "$key") || fail_back "the server's key $key is not read (above)"
	if [ ! -e "$page_conf" ]; then
		install -o root -g esapprove -m 0640 /dev/null "$page_conf"
		page_new=1
	fi
	page_before=$(mktemp)
	cp -p "$page_conf" "$page_before"
	rc=0
	python3 "$py" page "$page_conf" "$net" "$approve_port" "$etc/tls/tls.crt" "$etc/tls/tls.key" "$users" "$page_key" "$decisions" "$page_data/views.jsonl" \
		"${tab:-$name}" "$receipts*" "$receipts" "$server_pub" || rc=$?
	case $rc in
	0) page_restart=1; say "the settings of the page of approvals $page_conf" ;;
	3) ;;
	*) fail_back "the settings of the page of approvals were not written (above): they are as they were" ;;
	esac
	page_url=$(python3 "$py" page-url "$page_conf" "$server") || fail_back "$server is not read (above)"
	rc=0
	python3 "$py" approvals "$conf" "$decisions" "$page_pub" "$page_url" || rc=$?
	case $rc in
	0) say "the server follows the decisions of that page (approvals in $conf)" ;;
	3) ;;
	*) fail_back "the server's settings were not written (above): they are as they were" ;;
	esac
fi

# Правила службы: файл — общий с шлюзом, его читают все службы установки
# (группа evidencestore). Нет в нём правил этого сервера — дописываются:
# --writers меняют, остальные читают; чужие правила остаются. Версия, которую
# сервер не примет, возвращается к прежней.
if [ ! -e "$rules" ]; then
	install -o root -g evidencestore -m 0640 /dev/null "$rules"
	say "the rules file $rules"
else
	shared_rules "$rules"
fi
rules_before=$(mktemp)
cp -p "$rules" "$rules_before"
rc=0
python3 "$py" rules "$rules" "$name" "$writers" "$old" "$first" "$approve_over" "$conf" || rc=$?
case $rc in
0) say "the rules of $name in $rules: everyone the server lets in reads${writers:+; $writers change data (the group $name-writers)}" ;;
3)
	# approve_over в прежние правила пишет шаг ниже, и он об этом скажет.
	if [ -z "$approve_over" ] || [ -n "$writers" ]; then say "the rules of $name in $rules are kept${writers:+ (--writers adds nothing to them)}: change them there"; fi
	;;
4) say "no rules of $name in $rules: the server refuses every call until one is added there (the script writes its rules on the first install only, or with --writers)" ;;
*) rm -f "$old" "$rules_before"; fail_back "the rules step failed (above): $rules and the server's settings are as they were" ;;
esac
rm -f "$old"
if [ -n "$approve_over" ] && ! python3 "$py" approve-over "$rules" "$name" "$approve_over"; then
	cat "$rules_before" >"$rules"
	rm -f "$rules_before"
	fail_back "approve_over is not written (above): $rules and the server's settings are as they were"
fi
if ! check=$(as_user "$service" "$programs/esmcp" -config "$conf" -check 2>&1); then
	cat "$rules_before" >"$rules"
	rm -f "$rules_before"
	printf '%s\n' "$check" | sed 's/^/   /' >&2
	fail_back "the server does not take the rules in $rules (above): the file and the server's settings are as they were"
fi
# Страница — тем же, чем её проверяет запуск, и от имени её пользователя; кто
# решает, она говорит здесь же.
if [ "$page" -eq 1 ] && ! page_check=$(as_user esapprove "$programs/esapprove" -config "$page_conf" -check 2>&1); then
	cat "$rules_before" >"$rules"
	rm -f "$rules_before"
	printf '%s\n' "$page_check" | sed 's/^/   /' >&2
	fail_back "the page of approvals does not take its settings (above): $rules, the server's settings and the page's are as they were"
fi
rm -f "$rules_before" ${page_before:+"$page_before"}

# Открытый ключ сервера; заодно сервер читает настройки и говорит, что в них
# не так, до запуска службы.
pub=$(as_user "$service" "$programs/esmcp" -config "$conf" -pubkey | tail -n 1)
# Где сервер слушает — из его настроек: при запуске без --settings они прежние.
listen=$(python3 "$py" listen "$conf")
port=${listen##*:}
case $listen in
127.0.0.1:* | localhost:* | "[::1]:"*) address="http://127.0.0.1:$port/mcp" ;;
*)
	# Имя сервера записал install-server.sh; без него — место, куда его вписать.
	shown=$(python3 "$py" server-name "$server") || shown=
	if [ -z "$shown" ]; then shown="<this server's name>"; fi
	address="https://$shown:$port/mcp"
	;;
esac

say "service $service"
cat >"$units/$service.service" <<EOF
# Написано deploy/linux/install-mcp.sh; при следующем запуске пишется заново.
[Unit]
Description=esmcp: MCP server for AI agents ($name)
Documentation=https://github.com/Nikolay1994Kaz/evidencestore
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=300
StartLimitBurst=5

[Service]
User=$service
Group=$service
ExecStart=$programs/esmcp -config $conf
Restart=on-failure
RestartSec=5s
# Остановка ждёт действия, которые идут, чтобы они дописали исход.
TimeoutStopSec=5min
UMask=0027
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=$data
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes

[Install]
WantedBy=multi-user.target
EOF
if [ "$page" -eq 1 ]; then
	unit=$(mktemp)
	cat >"$unit" <<EOF
# Написано deploy/linux/install-mcp.sh; при следующем запуске пишется заново.
[Unit]
Description=esapprove: people approve what AI agents change
Documentation=https://github.com/Nikolay1994Kaz/evidencestore
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=300
StartLimitBurst=5

[Service]
User=esapprove
Group=esapprove
ExecStart=$programs/esapprove -config $page_conf
Restart=on-failure
RestartSec=5s
TimeoutStopSec=15s
UMask=0027
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=$page_data
# Группа esview — ради квитанций серверов баз. Запросы сотрудников к моделям,
# открытые той же группе, службе ни к чему.
InaccessiblePaths=-$var/esgate -$var/esview -$var/chat -$etc/esgate -$etc/esview -$etc/chat
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes

[Install]
WantedBy=multi-user.target
EOF
	if ! cmp -s "$unit" "$units/esapprove.service" 2>/dev/null; then
		install -o root -g root -m 0644 "$unit" "$units/esapprove.service"
		say "service esapprove"
		page_restart=1
	fi
	rm -f "$unit"
	# Адрес страницы сменился (порт, имя сервера) — ссылку в нём дают агентам и
	# другие её серверы.
	while IFS= read -r n; do
		[ -n "$n" ] || continue
		say "esmcp-$n: the page of approvals is at $page_url now"
		if systemctl is-active --quiet "esmcp-$n" 2>/dev/null; then stopped+=("esmcp-$n"); fi
	done < <(python3 "$py" page-moved "$decisions" "$page_url" "$etc"/esmcp/*/mcp.json)
fi
systemctl daemon-reload
systemctl enable "$service" >/dev/null 2>&1
if page_ours; then systemctl enable esapprove >/dev/null 2>&1; fi

# Вкладка действий страницы руководителя: сервер — источник в "actions" её
# настроек, по маске файла квитанций и открытому ключу. Страница, которая не
# поднялась с новым источником, получает прежние настройки.
if [ -n "$tab" ]; then
	before=$(mktemp)
	cp -p "$view_conf" "$before"
	rc=0
	python3 "$py" actions "$view_conf" "$tab" "$receipts*" "$receipts" "$pub" || rc=$?
	if [ "$rc" -eq 0 ]; then
		say "the manager's page shows the server as \"$tab\" ($view_conf)"
		if [ -e "$units/esview.service" ]; then
			say "restarting esview"
			# Счётчик частых запусков systemd считает и запуски установщика.
			systemctl reset-failed esview 2>/dev/null || true
			systemctl restart esview || true
			sleep 3
			if [ "$(systemctl is-active esview 2>/dev/null || true)" != active ]; then
				cat "$before" >"$view_conf"
				rm -f "$before"
				systemctl reset-failed esview 2>/dev/null || true
				systemctl restart esview || true
				start_others
				die "the manager's page did not start with the server \"$tab\" in its settings: $view_conf is as it was, and the reason is in journalctl -u esview. The service $service is installed and not started"
			fi
		fi
	elif [ "$rc" -ne 3 ]; then
		rm -f "$before"
		start_others
		exit 1
	fi
	rm -f "$before"
else
	say "no manager's page on this machine ($view_conf): the tab is not set"
fi

start=()
if page_ours && { [ "$page_restart" -eq 1 ] || ! systemctl is-active --quiet esapprove; }; then start+=(esapprove); fi
start+=("$service")
for s in ${stopped[@]+"${stopped[@]}"}; do [ "$s" = "$service" ] || start+=("$s"); done
say "starting ${start[*]}"
since=$(date '+%Y-%m-%d %H:%M:%S')
systemctl reset-failed "${start[@]}" 2>/dev/null || true
systemctl restart "${start[@]}" || true
# Сервер сперва пробует базу или 1С (до четверти минуты, если та молчит) и
# потом слушает: ждём строки об этом в его журнале или остановки службы.
for _ in $(seq 30); do
	sleep 1
	log=$(journalctl -u "$service" --since "$since" --no-pager -o cat 2>/dev/null || true)
	case $log in *"esmcp is listening"*) break ;; esac
	[ "$(systemctl is-active "$service" 2>/dev/null || true)" = active ] || break
done
failed=""
for s in "${start[@]}"; do
	state=$(systemctl is-active "$s" 2>/dev/null || true)
	printf '   %-28s %s\n' "$s" "$state"
	[ "$state" = active ] || failed="$failed $s"
	if [ "$s" = esapprove ] && [ "$state" != active ]; then
		journalctl -u esapprove --since "$since" --no-pager -o cat 2>/dev/null | tail -n 5 | sed 's/^/     /' || true
	fi
done
# Что сервер записал в журнал с этого запуска: не поднялся — там причина;
# поднялся — достал ли он до базы или до 1С.
if [ -n "$log" ]; then
	printf '   the server'"'"'s log (journalctl -u %s):\n' "$service"
	printf '%s\n' "$log" | tail -n 8 | sed 's/^/     /'
fi

# Codex бросает вызов через минуту, если ему не сказать иначе, а вызов с
# номером одобрения ждёт человека (п. 128).
codex=""
if [ "$page" -eq 1 ] || [ "$approvals" = other ]; then codex=', http_headers = { "x-es-wait" = "600" }, tool_timeout_sec = 900'; fi
cat <<EOF

MCP server:       $address   log: journalctl -u $service
An employee:      esgate users add -file $users -name ivanov -access llm,$name -department Sales
The rules:        $rules (esmcp -config $conf -check prints those of this server):
$(printf '%s\n' "$check" | sed 's/^/                  /')
Claude Code:      claude mcp add --transport http $name $address --header "Authorization: Bearer <their token>"
Codex:            [mcp_servers.$name] in config.toml: url = "$address", bearer_token_env_var = "ES_TOKEN"$codex
The server's key: $pub
EOF
if [ "$page" -eq 1 ]; then
	printf 'Approvals:        %s   log: journalctl -u esapprove\n' "${page_url:-the port of listen in $page_conf}"
	printf '%s\n' "$page_check" | grep -v -e '^server ' -e 'nobody on the users list may use' | sed 's/^/                  /' || true
	if [ -z "$page_url" ]; then
		say "WARNING: the agents cannot name this page to people: the office's name of this machine is not recorded. Run install-server.sh --name NAME, then this script again"
	fi
	case $page_check in *"nobody decides yet"*) say "WARNING: a change that waits for a person has nobody to decide on it: run this script again with --approvers NAMES" ;; esac
fi
if [ -n "$tab" ]; then printf 'Manager'"'"'s page:   the tab of actions in the databases, the server "%s"\n' "$tab"; fi
if [ -n "$settings" ]; then printf 'Delete %s, and the files with keys it names: the server keeps its own copies in %s\n' "$settings" "$etc/esmcp/$name"; fi
ports=""
case $address in https:*) ports=$port ;; esac
case $page_url in https:*) page_port=${page_url##*:}; ports="${ports:+$ports and }${page_port%/}" ;; esac
case $ports in
"") ;;
*" and "*) printf 'The firewall is not touched: open the ports %s to the office'"'"'s machines.\n' "$ports" ;;
*) printf 'The firewall is not touched: open the port %s to the office'"'"'s machines.\n' "$ports" ;;
esac
[ -z "$failed" ] || die "not running:$failed. The reason is in the journal: journalctl -u NAME"
