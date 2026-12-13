#!/usr/bin/env bash
# Сервер MCP (esmcp) на офисном сервере Linux за один запуск: служба systemd
# под своим пользователем и источник на вкладке действий страницы
# руководителя. То же, что deploy/windows/install-mcp.ps1 делает на Windows
# (docs/postgres.md, «On Linux in one run»). Справка — install-mcp.sh --help.
set -euo pipefail

usage() {
	cat <<'EOF'
Installs an MCP server of evidencestore (esmcp) on the office server in one
run: the gateway between the employees' agents and one PostgreSQL database or
one 1C base, with limits, receipts and undo, as a systemd service under its
own user. It also puts the server on the tab of the manager's page that shows
what agents did in the databases.

Run it as root on the machine where install-server.sh has run, in the folder
with esmcp from a release (esmcp or esmcp-linux-amd64).

  ./install-mcp.sh --name pg-shop --settings pg-shop.json --title "Warehouse (PostgreSQL)"
  ./install-mcp.sh --name 1c-trade --settings 1c-trade.json --port 8445 --title "1C Trade"
  ./install-mcp.sh --name pg-shop --remove

  --name NAME
        the server's name: in the access of the users file, in the service
        and the user (esmcp-NAME) and in its folders. Lowercase letters,
        digits, '-' and '_', up to 26.
  --settings FILE
        a file with what only the office knows (JSON, UTF-8): the database
        ("dsn") or 1C ("system": "1c" and the section "1c"), and the limits:
          {"dsn": "host=127.0.0.1 user=esmcp_bot password=... dbname=shop sslmode=disable",
           "action_row_limit": 500, "actions_per_minute": 30}
        The script adds the rest: listen, the server's certificate and users
        file (those of install-server.sh), "service" (NAME), receipts, key.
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
llm,NAME). Run again without --settings, the script updates the program and
keeps the settings; with --settings it writes them anew from the file (--port
and --loopback are read then). Delete the --settings file once the server
runs: it holds the password, and the script keeps its own copy. The log goes
to the journal (journalctl -u esmcp-NAME). The firewall is not touched.
EOF
}

say() { printf '== %s\n' "$*"; }
die() {
	printf 'install-mcp.sh: %s\n' "$*" >&2
	exit 1
}

name="" settings="" port="" title="" loopback=0 remove=0
bin=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
need() { [ $# -ge 2 ] || die "$1 needs a value"; }
while [ $# -gt 0 ]; do
	case $1 in
	--name) need "$@"; name=$2; shift 2 ;;
	--settings) need "$@"; settings=$2; shift 2 ;;
	--port) need "$@"; port=$2; shift 2 ;;
	--title) need "$@"; title=$2; shift 2 ;;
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
	die "--settings: the file with the database (\"dsn\") or 1C (\"system\": \"1c\" and \"1c\") and the limits; docs/postgres.md and docs/1c.md describe it"
elif [ "$loopback" -eq 1 ] || [ -n "$port" ]; then
	die "--port and --loopback are written to the server's settings together with --settings: name the file again"
fi
if [ -n "$port" ]; then
	case $port in *[!0-9]*) die "--port is a number: $port" ;; esac
	[ "$port" -ge 1 ] && [ "$port" -le 65535 ] || die "--port is 1 to 65535: $port"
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

py=$(mktemp)
trap 'rm -f "$py"' EXIT
cat >"$py" <<'PY'
import json, re, sys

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
        return json.loads(text)
    except ValueError as e:
        sys.exit("%s: not JSON: %s" % (path, e))

def save(path, value):
    # На месте: владелец и права файла остаются.
    with open(path, "w", encoding="utf-8") as f:
        f.write(json.dumps(value, ensure_ascii=False, indent=2) + "\n")

OURS = ["listen", "tls_cert", "tls_key", "users_file", "service", "receipts", "key", "log"]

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
    src, dst, listen, cert, tlskey, users, service, receipts, key = sys.argv[2:11]
    m = load(src)
    if not isinstance(m, dict):
        sys.exit('%s: a JSON object is expected, such as {"dsn": "..."}' % src)
    replaced = [k for k in OURS if k in m]
    if replaced:
        print("== from %s, the script sets itself: %s" % (src, ", ".join(replaced)))
    for k in OURS:
        m.pop(k, None)
    m["listen"] = listen
    if cert:
        m["tls_cert"], m["tls_key"] = cert, tlskey
    m.update({"users_file": users, "service": service, "receipts": receipts, "key": key})
    save(dst, m)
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

if [ -n "$settings" ]; then
	# В настройках пароль роли или пользователя 1С: читают служба и root.
	[ -e "$conf" ] || install -o root -g "$service" -m 0640 /dev/null "$conf"
	if [ "$loopback" -eq 1 ]; then
		python3 "$py" mcp "$settings" "$conf" "127.0.0.1:$port" "" "" "$users" "$name" "$receipts" "$key"
	else
		python3 "$py" mcp "$settings" "$conf" "0.0.0.0:$port" "$etc/tls/tls.crt" "$etc/tls/tls.key" "$users" "$name" "$receipts" "$key"
	fi
	say "the server's settings $conf"
fi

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
				die "the manager's page did not start with the server \"$tab\" in its settings: $view_conf is as it was, and the reason is in journalctl -u esview. The service $service is installed and not started"
			fi
		fi
	elif [ "$rc" -ne 3 ]; then
		rm -f "$before"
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
Claude Code:      claude mcp add --transport http $name $address --header "Authorization: Bearer <their token>"
Codex:            [mcp_servers.$name] in config.toml: url = "$address", bearer_token_env_var = "ES_TOKEN"
The server's key: $pub
EOF
if [ -n "$tab" ]; then printf 'Manager'"'"'s page:   the tab of actions in the databases, the server "%s"\n' "$tab"; fi
if [ -n "$settings" ]; then printf 'Delete %s: it holds the password, and the server keeps its own copy in %s\n' "$settings" "$conf"; fi
case $address in https:*) printf 'The firewall is not touched: open the port %s to the office'"'"'s machines.\n' "$port" ;; esac
[ -z "$failed" ] || die "not running:$failed. The reason is in the journal: journalctl -u NAME"
