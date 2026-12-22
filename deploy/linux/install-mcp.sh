#!/usr/bin/env bash
# Сервер MCP (esmcp) на офисном сервере Linux за один запуск: служба systemd
# под своим пользователем и источник на вкладке действий страницы
# руководителя. То же, что deploy/windows/install-mcp.ps1 делает на Windows
# (docs/postgres.md, «On Linux in one run»). Справка — install-mcp.sh --help.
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
        delete the service; the data, the user and the tab stay.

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
hold the password and the keys, and the script keeps its own copies. The log
goes to the journal (journalctl -u esmcp-NAME).
The firewall is not touched.
EOF
}

say() { printf '== %s\n' "$*"; }
die() {
	printf 'install-mcp.sh: %s\n' "$*" >&2
	exit 1
}

name="" settings="" port="" title="" writers="" loopback=0 remove=0
bin=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
need() { [ $# -ge 2 ] || die "$1 needs a value"; }
while [ $# -gt 0 ]; do
	case $1 in
	--name) need "$@"; name=$2; shift 2 ;;
	--settings) need "$@"; settings=$2; shift 2 ;;
	--port) need "$@"; port=$2; shift 2 ;;
	--title) need "$@"; title=$2; shift 2 ;;
	--writers) need "$@"; writers=$2; shift 2 ;;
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

if [ "$remove" -eq 1 ]; then
	if [ -e "$units/$service.service" ]; then
		systemctl disable --now "$service" >/dev/null 2>&1 || true
		rm -f "$units/$service.service"
		systemctl daemon-reload
		say "service $service deleted"
	else
		say "no service $service"
	fi
	if ! ls "$units"/esmcp-*.service >/dev/null 2>&1; then rm -f "$programs/esmcp"; fi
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
if [ -n "$port" ]; then
	case $port in *[!0-9]*) die "--port is a number: $port" ;; esac
	[ "$port" -ge 1 ] && [ "$port" -le 65535 ] || die "--port is 1 to 65535: $port"
fi
writers=$(printf '%s' "$writers" | tr -d ' ')
if [ -n "$writers" ] && ! printf '%s' "$writers" | grep -Eq '^[A-Za-z0-9._@-]+(,[A-Za-z0-9._@-]+)*$'; then
	die "--writers: names on the users file separated by commas, such as ivanov,petrova (letters, digits and . _ @ -)"
fi

case $(uname -m) in
x86_64) arch=amd64 ;;
aarch64 | arm64) arch=arm64 ;;
*) arch=$(uname -m) ;;
esac
src=""
if [ -f "$bin/esmcp" ] && [ -f "$bin/esmcp-linux-$arch" ] && ! cmp -s "$bin/esmcp" "$bin/esmcp-linux-$arch"; then
	die "esmcp and esmcp-linux-$arch in $bin are two different programs: keep the one to install"
fi
if [ -f "$bin/esmcp" ]; then src=$bin/esmcp; elif [ -f "$bin/esmcp-linux-$arch" ]; then src=$bin/esmcp-linux-$arch; fi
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
    path, service, writers, oldfile, first, conf = sys.argv[2:8]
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
             "row_limit": old.get("action_row_limit") or (1 if http else 100),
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
	python3 "$py" upgrade "$c" "$r" "$n" "$o" && python3 "$py" rules "$r" "$n" "" "$o" 1 "$c" || rc=$?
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
# остановленные ради программы, снова запущены, а не остаются стоять.
start_others() {
	local s again=()
	for s in ${stopped[@]+"${stopped[@]}"}; do
		[ "$s" = "$service" ] || again+=("$s")
	done
	if [ ${#again[@]} -gt 0 ]; then
		systemctl restart "${again[@]}" || true
		say "started again: ${again[*]}"
	fi
}
# fail_back — шаг настроек или правил не прошёл: настройки сервера — как
# были (новых, которых не было, нет), другие серверы снова запущены.
fail_back() {
	find "$etc/esmcp/$name" -mindepth 1 -delete
	cp -a "$was/conf/." "$etc/esmcp/$name/"
	start_others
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
python3 "$py" rules "$rules" "$name" "$writers" "$old" "$first" "$conf" || rc=$?
case $rc in
0) say "the rules of $name in $rules: everyone the server lets in reads${writers:+; $writers change data (the group $name-writers)}" ;;
3) say "the rules of $name in $rules are kept${writers:+ (--writers adds nothing to them)}: change them there" ;;
4) say "no rules of $name in $rules: the server refuses every call until one is added there (the script writes its rules on the first install only, or with --writers)" ;;
*) rm -f "$old" "$rules_before"; fail_back "the rules step failed (above): $rules and the server's settings are as they were" ;;
esac
rm -f "$old"
if ! check=$(as_user "$service" "$programs/esmcp" -config "$conf" -check 2>&1); then
	cat "$rules_before" >"$rules"
	rm -f "$rules_before"
	printf '%s\n' "$check" | sed 's/^/   /' >&2
	fail_back "the server does not take the rules in $rules (above): the file and the server's settings are as they were. The service $service is installed and not started"
fi
rm -f "$rules_before"

# Открытый ключ сервера; заодно сервер читает настройки и говорит, что в них
# не так, до запуска службы.
pub=$(as_user "$service" "$programs/esmcp" -config "$conf" -pubkey | tail -n 1)
# Где сервер слушает — из его настроек: при запуске без --settings они прежние.
listen=$(python3 "$py" listen "$conf")
port=${listen##*:}
case $listen in
127.0.0.1:* | localhost:* | "[::1]:"*) address="http://127.0.0.1:$port/mcp" ;;
*) address="https://<this server's name>:$port/mcp" ;;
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
systemctl daemon-reload
systemctl enable "$service" >/dev/null 2>&1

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

start=("$service")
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
done
# Что сервер записал в журнал с этого запуска: не поднялся — там причина;
# поднялся — достал ли он до базы или до 1С.
if [ -n "$log" ]; then
	printf '   the server'"'"'s log (journalctl -u %s):\n' "$service"
	printf '%s\n' "$log" | tail -n 8 | sed 's/^/     /'
fi

cat <<EOF

MCP server:       $address   log: journalctl -u $service
An employee:      esgate users add -file $users -name ivanov -access llm,$name -department Sales
The rules:        $rules (esmcp -config $conf -check prints those of this server):
$(printf '%s\n' "$check" | sed 's/^/                  /')
Claude Code:      claude mcp add --transport http $name $address --header "Authorization: Bearer <their token>"
Codex:            [mcp_servers.$name] in config.toml: url = "$address", bearer_token_env_var = "ES_TOKEN"
The server's key: $pub
EOF
if [ -n "$tab" ]; then printf 'Manager'"'"'s page:   the tab of actions in the databases, the server "%s"\n' "$tab"; fi
if [ -n "$settings" ]; then printf 'Delete %s, and the files with keys it names: the server keeps its own copies in %s\n' "$settings" "$etc/esmcp/$name"; fi
case $address in https:*) printf 'The firewall is not touched: open the port %s to the office'"'"'s machines.\n' "$port" ;; esac
[ -z "$failed" ] || die "not running:$failed. The reason is in the journal: journalctl -u NAME"
