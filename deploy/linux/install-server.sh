#!/usr/bin/env bash
# Офисный сервер evidencestore на Linux за один запуск: шлюз перед API моделей
# (esgate) и страница руководителя (esview) — службами systemd, каждая под
# своим пользователем. То же, что deploy/windows/install-server.ps1 делает на
# Windows (docs/llm-gateway.md, «On Linux»). Справка — install-server.sh --help.
set -euo pipefail

usage() {
	cat <<'EOF'
Installs the office server of evidencestore on Linux in one run: the gateway
in front of the model APIs (esgate) and the manager's page (esview), each a
systemd service under its own user.

Run it as root in the folder with the programs from a release: esgate, esview
and esreceipt, named either esgate or esgate-linux-amd64 (or -arm64).

  ./install-server.sh --tls-cert gate.crt --tls-key gate.key --manager director
  ./install-server.sh --tls-cert gate.crt --tls-key gate.key --manager director \
      --local-model http://127.0.0.1:4000 --local-model-key litellm.key --term "Romashka LLP"
  ./install-server.sh --remove

  --tls-cert FILE, --tls-key FILE
        the certificate (PEM) of this server's name, issued by a CA the
        office's machines trust, and its key; the gateway and the page both
        use them. Needed at the first run. An office without a CA of its own
        makes them with: ./esgate cert -name gate.office.example
  --manager NAME
        the first manager on the users file: sees every department. The
        script prints their token once.
  --local-model URL
        the office's local model for private requests (LiteLLM in front of
        Ollama): its address without a path, such as http://127.0.0.1:4000.
        Every route of the gateway then checks its requests and sends those
        with something private there instead of the cloud.
  --local-model-key FILE
        the file with the local model's key, one line.
  --term WORD
        a word of the company that makes a request private; give it once for
        each word.
  --gateway-port N (8443), --view-port N (8096)
  --bin DIR
        the folder with the programs; the folder of this script by default.
  --force
        write the settings anew (the servers install-mcp.sh put on the page
        stay).
  --remove
        delete the services and the programs; the data and the users stay.

The programs go to /usr/local/bin, the settings to /etc/evidencestore, the
key, the receipts and the view log to /var/lib/evidencestore; the logs go to
the journal (journalctl -u esgate). Before the services start, the script
checks the gateway's settings as a start does (esgate -check, as the service's
user) and stops with the reason if they are wrong. Run again, it updates the
programs and keeps the key, the users file and the settings. It does not open
ports in a firewall.
EOF
}

say() { printf '== %s\n' "$*"; }
die() {
	printf 'install-server.sh: %s\n' "$*" >&2
	exit 1
}

tls_cert="" tls_key="" manager="" local_model="" local_key="" force=0 remove=0
gateway_port=8443 view_port=8096
bin=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
terms=()
need() { [ $# -ge 2 ] || die "$1 needs a value"; }
while [ $# -gt 0 ]; do
	case $1 in
	--tls-cert) need "$@"; tls_cert=$2; shift 2 ;;
	--tls-key) need "$@"; tls_key=$2; shift 2 ;;
	--manager) need "$@"; manager=$2; shift 2 ;;
	--local-model) need "$@"; local_model=$2; shift 2 ;;
	--local-model-key) need "$@"; local_key=$2; shift 2 ;;
	--term) need "$@"; terms+=("$2"); shift 2 ;;
	--gateway-port) need "$@"; gateway_port=$2; shift 2 ;;
	--view-port) need "$@"; view_port=$2; shift 2 ;;
	--bin) need "$@"; bin=$2; shift 2 ;;
	--force) force=1; shift ;;
	--remove) remove=1; shift ;;
	-h | --help) usage; exit 0 ;;
	*) die "unknown argument $1 (see --help)" ;;
	esac
done

[ "$(id -u)" -eq 0 ] || die "run this script as root"
for tool in systemctl useradd groupadd usermod install python3; do
	command -v "$tool" >/dev/null || die "no $tool on this machine: the script needs systemd, the shadow tools and python3"
done

programs=/usr/local/bin
etc=/etc/evidencestore
var=/var/lib/evidencestore
units=/etc/systemd/system
users=$etc/users.json
gate_conf=$etc/esgate/gate.json
view_conf=$etc/esview/view.json
key=$var/esgate/keys/gate.key
receipts=$var/esgate/receipts/gate.jsonl

if [ "$remove" -eq 1 ]; then
	for s in esgate esview; do
		if [ -e "$units/$s.service" ]; then
			systemctl disable --now "$s" >/dev/null 2>&1 || true
			rm -f "$units/$s.service"
			say "service $s deleted"
		fi
	done
	systemctl daemon-reload
	rm -f "$programs/esgate" "$programs/esview" "$programs/esreceipt"
	say "the data stays in $etc and $var, and the users esgate and esview with it"
	exit 0
fi

# as_user — программа от имени пользователя службы: ключ, который она создаёт,
# — его, и проверка настроек видит те же права, что служба.
as_user() {
	local user=$1
	shift
	if command -v runuser >/dev/null; then
		runuser -u "$user" -- "$@"
	else
		setpriv --reuid "$user" --regid "$user" --init-groups "$@"
	fi
}

# Помощник для JSON: настройки читает и пишет python3, а не sed.
py=$(mktemp)
trap 'rm -f "$py"' EXIT
cat >"$py" <<'PY'
import json, os, sys
from urllib.parse import urlsplit

def load(path):
    with open(path, encoding="utf-8-sig") as f:
        return json.load(f)

def save(path, value):
    # На месте: владелец и права файла остаются.
    text = json.dumps(value, ensure_ascii=False, indent=2) + "\n"
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)

def local_model(url):
    u = urlsplit(url)
    if u.scheme not in ("http", "https") or not u.hostname or u.path not in ("", "/") or u.query or u.fragment or u.username:
        sys.exit("--local-model: the local model's address without a path, such as http://127.0.0.1:4000")
    if u.scheme == "http" and u.hostname not in ("localhost", "::1") and not u.hostname.startswith("127."):
        sys.exit("--local-model %s: plain HTTP only to a loopback address (127.0.0.1, localhost): private requests go there. A model on another machine needs https, or a tunnel to this one" % url)
    return "%s://%s" % (u.scheme, u.netloc)

# Три обычных маршрута шлюза — те, что он обслуживает без "routes"
# (llmgate.DefaultRoutes).
DEFAULT_ROUTES = [
    {"path": "/anthropic", "api": "anthropic", "upstream": "https://api.anthropic.com"},
    {"path": "/openai", "api": "openai", "upstream": "https://api.openai.com/v1"},
    {"path": "/chatgpt", "api": "openai", "upstream": "https://chatgpt.com/backend-api/codex"},
]

def with_local(g, base, key_file, terms):
    # Адрес локальной модели — у каждого маршрута: прежних, а нет их — трёх
    # обычных. У формата anthropic — сам адрес, у openai — адрес/v1 (LiteLLM).
    routes = g.get("routes") or [dict(r) for r in DEFAULT_ROUTES]
    for r in routes:
        r["private"] = base if r.get("api") == "anthropic" else base + "/v1"
    g["routes"] = routes
    private = dict(g.get("private") or {})
    if key_file:
        private["key"] = key_file
    if terms:
        private["terms"] = terms
    if private:
        g["private"] = private

cmd = sys.argv[1]
if cmd == "check-local":
    print(local_model(sys.argv[2]))
elif cmd == "gate":
    path, fresh, listen, cert, tlskey, users, receipts, key, base, key_file = sys.argv[2:12]
    terms = sys.argv[12:]
    if fresh == "1":
        g = {"listen": listen, "tls_cert": cert, "tls_key": tlskey, "users_file": users,
             "receipts": receipts, "key": key, "metrics_listen": "127.0.0.1:9466"}
    else:
        g = load(path)
    if base:
        with_local(g, base, key_file, terms)
    save(path, g)
elif cmd == "view":
    path, listen, cert, tlskey, users, mask, pub, view_log = sys.argv[2:10]
    actions = []
    if os.path.exists(path) and os.path.getsize(path) > 0:
        try:
            actions = load(path).get("actions") or []
        except (ValueError, AttributeError) as e:
            print("warning: %s is not read (it is written anew): %s" % (path, e), file=sys.stderr)
    v = {"listen": listen, "tls_cert": cert, "tls_key": tlskey, "receipts": [mask], "gateway_key": pub,
         "users_file": users, "view_log": view_log, "metrics_listen": "127.0.0.1:9467"}
    if actions:
        v["actions"] = actions
    save(path, v)
elif cmd == "listed":
    names = [u.get("name") for u in load(sys.argv[2]).get("users", [])]
    sys.exit(0 if sys.argv[3] in names else 1)
PY

# Параметры — до любой записи и до остановки служб.
if { [ -n "$tls_cert" ] && [ -z "$tls_key" ]; } || { [ -z "$tls_cert" ] && [ -n "$tls_key" ]; }; then
	die "--tls-cert and --tls-key go together"
fi
if [ -n "$tls_cert" ]; then
	for f in "$tls_cert" "$tls_key"; do [ -f "$f" ] || die "no file $f"; done
elif [ ! -e "$etc/tls/tls.key" ]; then
	die "--tls-cert and --tls-key: the certificate (PEM) of this server's name from a CA the office's machines trust, and its key (./esgate cert -name NAME makes them)"
fi
for p in "$gateway_port" "$view_port"; do
	case $p in '' | *[!0-9]*) die "a port is a number: $p" ;; esac
	[ "$p" -ge 1 ] && [ "$p" -le 65535 ] || die "a port is 1 to 65535: $p"
done
base=""
if [ -n "$local_model" ]; then
	base=$(python3 "$py" check-local "$local_model") || exit 1
	if [ -n "$local_key" ]; then
		[ -f "$local_key" ] || die "no file $local_key"
		# Одна строка с ключом: иное шлюз не примет, а службы к тому времени
		# уже остановлены.
		[ "$(grep -c . "$local_key")" -eq 1 ] || die "--local-model-key $local_key: one line with the local model's key is expected"
	fi
elif [ -n "$local_key" ] || [ ${#terms[@]} -gt 0 ]; then
	die "--local-model-key and --term go with --local-model, the local model's address"
fi

# Программы: NAME или имя из выпуска; обе, и они разные, — отказ.
case $(uname -m) in
x86_64) arch=amd64 ;;
aarch64 | arm64) arch=arm64 ;;
*) arch=$(uname -m) ;;
esac
program() {
	local name=$1 a="$bin/$1" b="$bin/$1-linux-$arch"
	if [ -f "$a" ] && [ -f "$b" ] && ! cmp -s "$a" "$b"; then
		die "$name and $name-linux-$arch in $bin are two different programs: keep the one to install"
	fi
	if [ -f "$a" ]; then printf '%s\n' "$a"; elif [ -f "$b" ]; then printf '%s\n' "$b"; else
		die "no $name (or $name-linux-$arch) in $bin: --bin names the folder with the programs"
	fi
}
src_esgate=$(program esgate)
src_esview=$(program esview)
src_esreceipt=$(program esreceipt)

# Службы прежней установки останавливаются: программы меняются.
for s in esview esgate; do
	if systemctl is-active --quiet "$s" 2>/dev/null; then
		say "stopping $s"
		systemctl stop "$s"
	fi
done

say "programs to $programs"
install -m 0755 "$src_esgate" "$programs/esgate"
install -m 0755 "$src_esview" "$programs/esview"
install -m 0755 "$src_esreceipt" "$programs/esreceipt"

# Пользователи служб и общая группа: список сотрудников и ключ TLS читают
# все службы установки, и больше никто.
getent group evidencestore >/dev/null || groupadd --system evidencestore
for u in esgate esview; do
	if ! getent passwd "$u" >/dev/null; then
		useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$u"
		say "user $u"
	fi
	usermod -a -G evidencestore "$u"
done

say "settings in $etc, data in $var: each service reads its own and writes only its own folders"
install -d -o root -g root -m 0755 "$etc" "$var"
install -d -o root -g evidencestore -m 0750 "$etc/tls"
install -d -o root -g esgate -m 0750 "$etc/esgate"
install -d -o root -g esview -m 0750 "$etc/esview"
# Сам каталог шлюза страница только проходит (к квитанциям): x для прочих.
install -d -o esgate -g esgate -m 0751 "$var/esgate"
install -d -o esgate -g esgate -m 0700 "$var/esgate/keys"
# Квитанции шлюза читает страница: каталог — группы esview, и новые файлы
# берут группу у него (setgid).
install -d -o esgate -g esview -m 2750 "$var/esgate/receipts"
install -d -o esview -g esview -m 0700 "$var/esview"

if [ -n "$tls_cert" ]; then
	install -o root -g evidencestore -m 0640 "$tls_cert" "$etc/tls/tls.crt"
	install -o root -g evidencestore -m 0640 "$tls_key" "$etc/tls/tls.key"
	say "the certificate in $etc/tls"
fi
if [ ! -e "$users" ]; then
	printf '{"users": []}\n' >"$users"
	say "the users file $users"
fi
chown root:evidencestore "$users"
chmod 0640 "$users"
if [ ! -e "$key" ]; then
	as_user esgate "$programs/esreceipt" keygen -key "$key" >/dev/null
	say "the gateway's key $key"
fi
local_key_file=""
if [ -n "$local_key" ]; then
	local_key_file=$etc/esgate/local-model.key
	install -o root -g esgate -m 0640 "$local_key" "$local_key_file"
fi

fresh=0
if [ "$force" -eq 1 ] || [ ! -e "$gate_conf" ]; then fresh=1; fi
if [ "$fresh" -eq 1 ] || [ -n "$base" ]; then
	[ -e "$gate_conf" ] || install -o root -g esgate -m 0640 /dev/null "$gate_conf"
	python3 "$py" gate "$gate_conf" "$fresh" "0.0.0.0:$gateway_port" "$etc/tls/tls.crt" "$etc/tls/tls.key" \
		"$users" "$receipts" "$key" "$base" "$local_key_file" ${terms[@]+"${terms[@]}"}
	if [ "$fresh" -eq 1 ]; then say "the gateway's settings $gate_conf"; fi
	if [ -n "$base" ]; then say "private requests go to the local model at $base (routes and private of $gate_conf)"; fi
fi

pub=$(as_user esgate "$programs/esgate" -config "$gate_conf" -pubkey | tail -n 1)

if [ "$force" -eq 1 ] || [ ! -e "$view_conf" ]; then
	[ -e "$view_conf" ] || install -o root -g esview -m 0640 /dev/null "$view_conf"
	python3 "$py" view "$view_conf" "0.0.0.0:$view_port" "$etc/tls/tls.crt" "$etc/tls/tls.key" \
		"$users" "$receipts*" "$pub" "$var/esview/views.jsonl"
	say "the page's settings $view_conf"
fi

if [ -n "$manager" ]; then
	if python3 "$py" listed "$users" "$manager"; then
		say "$manager is on the users file already (esgate users renew gives a new token)"
	else
		token=$("$programs/esgate" users add -file "$users" -name "$manager" -access view -sees '*')
		chown root:evidencestore "$users"
		chmod 0640 "$users"
		printf '\nThe token of %s for the manager'"'"'s page, shown only now:\n%s\n\n' "$manager" "$token"
	fi
fi

say "services"
unit() { # имя, описание, настройки, каталог записи, сколько ждать остановки
	cat >"$units/$1.service" <<EOF
# Написано deploy/linux/install-server.sh; при следующем запуске пишется заново.
[Unit]
Description=$2
Documentation=https://github.com/Nikolay1994Kaz/evidencestore
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=300
StartLimitBurst=5

[Service]
User=$1
Group=$1
ExecStart=$programs/$1 -config $3
Restart=on-failure
RestartSec=5s
TimeoutStopSec=$5
UMask=0027
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=$4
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
}
# Шлюз на остановке ждёт ответы, которые идут, до полминуты.
unit esgate "esgate: gateway in front of the model APIs" "$gate_conf" "$var/esgate" 40s
unit esview "esview: the manager's page of evidencestore" "$view_conf" "$var/esview" 15s
systemctl daemon-reload
systemctl enable esgate esview >/dev/null 2>&1

# Настройки шлюза — тем же, чем их проверяет запуск, и от имени его
# пользователя: отказ — здесь, с причиной на экране, а не в журнале службы.
say "the gateway's settings, checked as at a start (esgate -check)"
if ! as_user esgate "$programs/esgate" -config "$gate_conf" -check 2>&1 | sed 's/^/   /'; then
	die "the gateway does not start with $gate_conf: correct what is named above and run this script again (the services are not started)"
fi

say "starting esgate, esview"
# Счётчик частых запусков systemd считает и запуски установщика: несколько
# запусков скрипта подряд иначе кончаются отказом «start-limit-hit».
systemctl reset-failed esgate esview 2>/dev/null || true
systemctl restart esgate esview || true
sleep 3
failed=""
for s in esgate esview; do
	state=$(systemctl is-active "$s" 2>/dev/null || true)
	printf '   %-10s %s\n' "$s" "$state"
	if [ "$state" != active ]; then
		failed="$failed $s"
		journalctl -u "$s" -n 5 --no-pager 2>/dev/null | sed 's/^/     /' || true
	fi
done

cat <<EOF

Gateway:          https://<this server's name>:$gateway_port   log: journalctl -u esgate
Manager's page:   https://<this server's name>:$view_port   log: journalctl -u esview
Metrics:          http://127.0.0.1:9466/metrics, http://127.0.0.1:9467/metrics
An employee:      esgate users add -file $users -name ivanov -access llm -department Sales
A database, 1C:   ./install-mcp.sh --name pg-shop --settings pg-shop.json   (agents' actions with limits and undo)
The gateway's key:  $pub
The firewall is not touched: open the ports $gateway_port and $view_port to the office's machines.
EOF
[ -z "$failed" ] || die "not running:$failed. The reason is in the journal: journalctl -u NAME"
