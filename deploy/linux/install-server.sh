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

  ./install-server.sh --name gate.office.example --manager director
  ./install-server.sh --letsencrypt gate.office.example --manager director
  ./install-server.sh --tls-cert gate.crt --tls-key gate.key --name gate.office.example --manager director
  ./install-server.sh --name gate.office.example --manager director \
      --local-model http://127.0.0.1:11434 --private-model qwen3:8b --term "Romashka LLP"
  ./install-server.sh --name gate.office.example --manager director \
      --local-model http://127.0.0.1:4000 --local-model-key litellm.key
  ./install-server.sh --remove

The first run needs a certificate for the gateway and the page, one of three:

  --name NAME
        how the office's machines call this server: its DNS name or its
        address; give it once for each name they use. With nothing else about
        a certificate, the script makes one for these names itself, as esgate
        cert does: with a CA of its own, whose certificate reaches the
        employees' machines inside their files (esgate users add -setup).
        The first name is the one in the addresses the script prints and
        records for esgate users: the address in each employee's file. Put
        first a name or address every machine of the office reaches; the
        script warns when it is this machine's own name (localhost, a
        loopback address), a name without a domain or one this server cannot
        resolve, and esgate users add -gateway URL then names another.
  --letsencrypt NAME
        the certificate certbot keeps in /etc/letsencrypt/live/NAME, from
        Let's Encrypt or another public CA: the machines trust it already.
        Each renewal is handed to the services by a hook the script writes
        (/etc/letsencrypt/renewal-hooks/deploy/evidencestore); they take it
        without a restart. Without --name, NAME is the server's name.
  --tls-cert FILE, --tls-key FILE
        a certificate (PEM) of this server's name from a CA the office's
        machines trust already, and its key.
  --new-cert
        with --name: make a new certificate although one is installed. It
        comes with a new CA, which every employee's machine has to be given
        again (a new employee's file).

  --manager NAME
        the first manager on the users file: sees every department. The
        script prints their token once.
  --local-model URL
        the office's local model for private requests: its address without a
        path, such as http://127.0.0.1:11434 (Ollama) or http://127.0.0.1:4000
        (LiteLLM). The routes of the agents (Claude Code, Codex) then check
        their requests and send those with something private there instead of
        the cloud. Without it a request with something private goes to the
        cloud like any other and is only marked in its receipt and on the
        manager's page; the script says so at its end.
  --private-model ID
        with --local-model: the model that answers what is private, by its
        name at the local model, such as qwen3:8b. The gateway sends a private
        request there under this name instead of the cloud model's name the
        agent gave. A local model that answers only to its own names needs it:
        Ollama does. Without it the request leaves under the agent's name,
        which fits LiteLLM set to take every name. A run with --local-model
        and without --private-model takes the name off the routes. LiteLLM
        for the agents: configs/litellm.local.example.yaml (it drops what
        the local model does not take, such as Claude Code's thinking); the
        model's window, larger than an agent's request, and its answer's
        limit: configs/ollama.agent.Modelfile.example.
  --local-model-key FILE
        the file with the local model's key, one line.
  --local-when-down
        with a local model: while the cloud does not answer, the agents' other
        requests go to the local model too. The gateway first waits 20
        seconds for the cloud to come back. A conversation the local model has
        answered stays with it to its end; a new one starts in the cloud
        again. Without this the agents get an error until the cloud answers.
        The next runs keep it; --no-local-when-down turns it off.
  --local-requests N
        how many requests the local model answers at once: 1 for Ollama, unless
        OLLAMA_NUM_PARALLEL raises it. The others wait for their turn in the
        gateway: what is private first, then the questions, then the titles the
        chat writes for itself. A request that finds the queue full or has
        waited a minute is told that the model is busy. Without this the local
        model gets everything that comes. The next runs keep it; 0 takes it off.
  --term WORD
        a word of the company that makes a request private, at least 3
        letters; give it once for each word. These words take the place of
        the ones this script was given before; the chat's words
        (install-chat.sh) and words written into the gateway's settings by
        hand stay. Without --term the words given before stay, after --force
        too: the script keeps them in /etc/evidencestore/server-terms.json.
  --no-term
        takes off the words this script was given before; the chat's words
        and those written by hand stay.
  --gateway-port N (8443), --view-port N (8096)
  --bin DIR
        the folder with the programs; the folder of this script by default.
  --force
        write the settings anew, as this run names them: the local model, its
        key, its model's name, --local-when-down and --local-requests are given
        again. The words of --term given before, the chat's words and the
        servers install-mcp.sh put on the page stay; the chat's routes come back
        with a run of install-chat.sh.
  --remove
        delete the services and the programs; the data and the users stay.

The programs go to /usr/local/bin, the settings to /etc/evidencestore, the
key, the receipts and the view log to /var/lib/evidencestore; the logs go to
the journal (journalctl -u esgate). Before the services start, the script
checks the gateway's settings as a start does (esgate -check, as the service's
user) and stops with the reason if they are wrong. Run again, it updates the
programs and keeps the key, the users file, the certificate and the
settings. What esgate users needs in every command on this machine (the users
file, the gateway's address, the CA) the script records in
/etc/evidencestore/server.json. It does not open ports in a firewall.
EOF
}

say() { printf '== %s\n' "$*"; }
# state_of СЛУЖБА — как она идёт с последнего запуска. Та, что падает и тут же
# поднимается, мгновениями тоже active: её выдаёт счётчик перезапусков.
state_of() {
	local state again
	state=$(systemctl is-active "$1" 2>/dev/null || true)
	again=$(systemctl show -p NRestarts --value "$1" 2>/dev/null || true)
	case $state:$again in
	active: | active:0 | activating: | activating:0) ;;
	active:* | activating:*) state="keeps stopping" ;;
	esac
	printf '%s\n' "$state"
}
# list — слова через запятую: «gate.office.example, 10.0.0.5».
list() {
	local out="" w
	for w in "$@"; do out="${out:+$out, }$w"; done
	printf '%s' "$out"
}
die() {
	printf 'install-server.sh: %s\n' "$*" >&2
	exit 1
}

tls_cert="" tls_key="" manager="" local_model="" local_key="" private_model="" force=0 remove=0 no_term=0
letsencrypt="" new_cert=0 when_down="" local_requests=""
names=()
gateway_port=8443 view_port=8096
bin=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
terms=()
need() { [ $# -ge 2 ] || die "$1 needs a value"; }
while [ $# -gt 0 ]; do
	case $1 in
	--tls-cert) need "$@"; tls_cert=$2; shift 2 ;;
	--tls-key) need "$@"; tls_key=$2; shift 2 ;;
	--name) need "$@"; names+=("$2"); shift 2 ;;
	--letsencrypt) need "$@"; letsencrypt=$2; shift 2 ;;
	--new-cert) new_cert=1; shift ;;
	--manager) need "$@"; manager=$2; shift 2 ;;
	--local-model) need "$@"; local_model=$2; shift 2 ;;
	--local-model-key) need "$@"; local_key=$2; shift 2 ;;
	--private-model) need "$@"; private_model=$2; shift 2 ;;
	--local-when-down) when_down=1; shift ;;
	--no-local-when-down) when_down=0; shift ;;
	--local-requests) need "$@"; local_requests=$2; shift 2 ;;
	--term) need "$@"; terms+=("$2"); shift 2 ;;
	--no-term) no_term=1; shift ;;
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
# Файл сервера: что эта установка знает о себе и что esgate users берёт,
# когда в команде этого нет (cmd/esgate/serverfile.go; DECISIONS, п. 113).
server=$etc/server.json
office_ca=$etc/tls/office-ca.crt
# Крючок certbot: после продления сертификата кладёт новый службам.
hook=/etc/letsencrypt/renewal-hooks/deploy/evidencestore

if [ "$remove" -eq 1 ]; then
	for s in esgate esview; do
		if [ -e "$units/$s.service" ]; then
			systemctl disable --now "$s" >/dev/null 2>&1 || true
			rm -f "$units/$s.service" "$etc/monitoring/programs/$s.json"
			say "service $s deleted"
		fi
	done
	systemctl daemon-reload
	rm -f "$programs/esgate" "$programs/esview" "$programs/esreceipt"
	if [ -e "$hook" ]; then
		rm -f "$hook"
		say "the renewal hook $hook deleted"
	fi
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
# still_starts СЛУЖБА ПРОГРАММА НАСТРОЙКИ — до первой остановки: та программа,
# что стоит, примет файлы службы ещё раз. Опечатка, оставленная руками в
# настройках, правилах или списке сотрудников, работающей службе не мешает —
# она держит прочтённое раньше, — а остановленная уже не поднялась бы (P-1053).
# Программа выпуска, в котором проверки нет, пропускается.
still_starts() {
	local why
	systemctl is-active --quiet "$1" 2>/dev/null || return 0
	{ [ -x "$programs/$2" ] && [ -e "$3" ]; } || return 0
	why=$(as_user "$1" "$programs/$2" -config "$3" -check 2>&1) && return 0
	case $why in *"not defined: -check"*) return 0 ;; esac
	printf '%s\n' "$why" | tail -n 12 | sed 's/^/   /' >&2
	die "$1 works on what it read earlier, and would not start again with its files as they are now (the reason is above). Correct them and run this script again: nothing is stopped. To go on all the same, stop it first: systemctl stop $1"
}

# will_start СЛУЖБА ПРОГРАММА НАСТРОЙКИ — до первой остановки: и та программа, которую
# ставят, пойдёт с файлами службы. Прежний выпуск не знает настроек, которые записал
# новый: службы останавливались, программы менялись, и шлюз с ними уже не поднимался
# (P-1182). Спрашивается копия рядом с нынешней: папку выпуска пользователь службы может и
# не прочесть (/root).
asked=""
will_start() {
	local why rc=0
	systemctl is-active --quiet "$1" 2>/dev/null || return 0
	[ -e "$3" ] || return 0
	asked=$(mktemp "$programs/.$1.XXXXXX")
	install -m 0755 "$2" "$asked"
	why=$(as_user "$1" "$asked" -config "$3" -check 2>&1) || rc=$?
	rm -f "$asked"
	asked=""
	[ "$rc" -ne 0 ] || return 0
	case $why in *"not defined: -check"*) return 0 ;; esac
	printf '%s\n' "$why" | tail -n 12 | sed 's/^/   /' >&2
	die "$1 works, and the program this script brings would not start with its settings (the reason is above): nothing is stopped or changed. An earlier release does not know what a later one has written: docs/upgrade.md, \"Going back\", says what to take off first. To go on all the same, stop it: systemctl stop $1"
}

# Помощник для JSON: настройки читает и пишет python3, а не sed.
py=$(mktemp)
trap 'rm -f "$py" ${asked:+"$asked"}' EXIT
cat >"$py" <<'PY'
import ipaddress, json, os, re, socket, ssl, sys, threading, time, urllib.request
from urllib.parse import urlsplit

def local_host(host):
    # Адрес этой машины: имя localhost или адрес петли.
    h = (host or "").lower().rstrip(".")
    if h == "localhost" or h.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(h.split("%")[0]).is_loopback
    except ValueError:
        return False

def open_url(req, timeout, context=None):
    # К адресу этой машины — мимо прокси окружения (http_proxy, https_proxy):
    # иначе запрос с ключом локальной модели ушёл бы прокси офиса открытым
    # текстом, а ожидание чата — к прокси, который этой машины не знает
    # (P-876). К прочим адресам — как велит окружение.
    handlers = []
    if local_host(urlsplit(req.full_url).hostname):
        handlers.append(urllib.request.ProxyHandler({}))
    if context is not None:
        handlers.append(urllib.request.HTTPSHandler(context=context))
    return urllib.request.build_opener(*handlers).open(req, timeout=timeout)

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

# Маршруты чата — их пишет install-chat.sh (OURS там): у них своя локальная
# модель и своё имя для неё, этот скрипт их не трогает.
CHAT_ROUTES = ("/local", "/cloud")

def agents(routes):
    # Маршруты, которым этот скрипт задаёт локальную модель: все, кроме
    # маршрутов чата и маршрутов к своей модели (local): те личного не
    # проверяют, адрес локальной модели у них — ошибка настроек шлюза.
    return [r for r in routes if r.get("path") not in CHAT_ROUTES and not r.get("local")]

def term_key(w):
    # Слова сравниваются так же, как их ищет шлюз: без пробелов по краям и
    # без учёта регистра (llmgate, newScanner).
    return w.strip().lower()

def merge_terms(current, before, now, others):
    # Слова компании в настройках шлюза — одни на всех, кто их пишет: этот
    # скрипт, install-chat.sh и администратор руками. Скрипт убирает только
    # свои слова прошлого запуска (before), которых нет ни среди своих теперь
    # (now), ни у другого установщика (others), и дописывает свои; записанные
    # слова другого установщика возвращаются, если их в настройках нет
    # (настройки писались заново, --force); остальные остаются. Прежде каждый
    # установщик писал список целиком, и слова другого молча пропадали: запрос
    # с ними уходил в облако (P-865).
    key = term_key
    gone = {key(w) for w in before} - {key(w) for w in now} - {key(w) for w in others}
    out, seen = [], set()
    for w in list(current) + list(others) + list(now):
        if key(w) in gone or key(w) in seen:
            continue
        seen.add(key(w))
        out.append(w)
    return out

def terms_of(path):
    # Свои слова установщика из его файла (server-terms.json, chat.json);
    # нет файла, слов или файл не читается — никаких.
    # Слово короче трёх букв шлюз не примет (check_terms): такое не берётся
    # и в чужом списке, иначе один неверный файл остановил бы шлюз.
    v = state(path)
    return [w for w in (v.get("terms") or []) if isinstance(w, str) and len(w.strip()) >= 3]

def say_terms(words, mine, others, before, other):
    # Строка о словах проверки — чьи они на самом деле: этого скрипта, другого
    # установщика (other) или прочие в настройках (руками, прежней версией).
    # Своё слово, которое скрипт снял, а другой установщик держит, остаётся —
    # и это сказано.
    key = term_key
    m, o = {key(w) for w in mine}, {key(w) for w in others}
    parts = []
    for label, part in (("this script's", [w for w in words if key(w) in m]),
                        (other + "'s", [w for w in words if key(w) in o and key(w) not in m]),
                        ("others in the gateway's settings", [w for w in words if key(w) not in m and key(w) not in o])):
        if part:
            parts.append("%s: %s" % (label, ", ".join(part)))
    if words:
        print("== the private check looks for the words %s (%s)" % (", ".join(words), "; ".join(parts)), file=sys.stderr)
    kept = [w for w in before if key(w) not in m and key(w) in o]
    if kept:
        print("== %s: taken off this script's words, but %s has them too, and they stay in the check" % (", ".join(kept), other), file=sys.stderr)

def check_terms(terms):
    # Слова — по правилу шлюза (llmgate: не меньше трёх букв без пробелов по
    # краям) — до остановки служб: иначе -check откажет, когда службы уже
    # стоят (P-874).
    for w in terms:
        if len(w.strip()) < 3:
            sys.exit("--term %r: at least 3 letters" % w)

def with_local(g, base, key_file, terms, clear, model, state_path, chat_path):
    # Адрес локальной модели — у каждого маршрута агентов: прежних, а нет их
    # — трёх обычных. У формата anthropic — сам адрес, у openai — адрес/v1
    # (так слушают и LiteLLM, и Ollama). Имя модели — то, что названо в этот
    # раз: не названо — прежнее снимается, иначе оно ушло бы по новому адресу,
    # где такой модели может не быть (DECISIONS, п. 117).
    routes = g.get("routes") or [dict(r) for r in DEFAULT_ROUTES]
    for r in agents(routes):
        r["private"] = base if r.get("api") == "anthropic" else base + "/v1"
        if model:
            r["private_model"] = model
        else:
            r.pop("private_model", None)
    g["routes"] = routes
    private = dict(g.get("private") or {})
    if key_file:
        private["key"] = key_file
    # Свои слова — названные теперь (--term; --no-term — никаких), а не
    # названы — прежние свои, из server-terms.json (root, 0600: слова компании
    # не всем на машине); там же они и запоминаются. Слова install-chat.sh
    # (chat.json) остаются и после --force.
    before = terms_of(state_path)
    now = [] if clear else (list(terms) if terms else before)
    others = terms_of(chat_path)
    merged = merge_terms(private.get("terms") or [], before, now, others)
    if merged:
        private["terms"] = merged
    else:
        private.pop("terms", None)
    if private:
        g["private"] = private
    else:
        g.pop("private", None)
    # Файл пишется и без слов: есть файл — install-chat.sh знает, что слов
    # этого скрипта нет, и убирает свои (P-865).
    if not os.path.exists(state_path):
        os.close(os.open(state_path, os.O_WRONLY | os.O_CREAT, 0o600))
    save(state_path, {"terms": now})
    say_terms(merged, now, others, before, "install-chat.sh")

def with_when_down(g, on):
    # Облако маршрута не отвечает — к локальной модели идут и остальные запросы
    # агентов (when_down; DECISIONS, п. 148). Маршруту без неё идти некуда.
    for r in agents(g.get("routes") or []):
        if on and r.get("private"):
            r["when_down"] = "local"
        else:
            r.pop("when_down", None)

def own_model(routes):
    # Хоть один маршрут ведёт к модели офиса: с личным или весь, как /local чата.
    return any(r.get("private") or r.get("local") for r in routes or [])

def with_requests(g, n):
    # Сколько запросов модель офиса отвечает разом, остальные ждут в шлюзе
    # (max_local_requests; DECISIONS, п. 171). Ноль — без предела: очереди тогда нет,
    # и её размер со сроком ни к чему.
    for k in ("max_local_requests", "max_local_queue", "local_wait_seconds") if n == 0 else ():
        g.pop(k, None)
    if n:
        g["max_local_requests"] = n

def adopt_terms(gate_path, state_path):
    # server-terms.json ещё нет: установка старше него, или первая. Чьи слова
    # уже стоят в настройках шлюза, неизвестно — прежние установщики писали
    # список целиком, и слово сервера могло быть и в списке чата. Они
    # записываются как слова этого скрипта: иначе install-chat.sh снял бы
    # слово сервера вместе со своим, и запрос с ним ушёл бы в облако. --term
    # даёт новый список, --no-term снимает их.
    words = []
    if os.path.exists(gate_path) and os.path.getsize(gate_path) > 0:
        v = state(gate_path)
        private = v.get("private") if isinstance(v.get("private"), dict) else {}
        words = [w for w in (private.get("terms") or []) if isinstance(w, str)]
    fd = os.open(state_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(fd)
    save(state_path, {"terms": words})
    if words:
        print("== the words of the private check (%s) are kept as this script's words in %s: it had not recorded its own before. --term gives its list, --no-term takes them off" % (", ".join(words), state_path), file=sys.stderr)

def model_name(m):
    # Правило шлюза (llmgate.validModelName): одна строка печатных знаков.
    return m != "" and m.strip() == m and len(m) <= 200 and m.isprintable()

def model_check(base, key_file, model):
    # Имя модели сверяется со списком локальной (GET /v1/models), пока ничего
    # не тронуто: модель, которая отвечает только на свои имена (Ollama), на
    # чужое отвечает 404 — и каждый личный запрос кончался бы ошибкой. Списка
    # нет — имя не проверено, и это сказано; запись с «*» (LiteLLM, которому
    # велено брать любое имя) — годится любое.
    if model and not model_name(model):
        sys.exit("--private-model %r: the model's name as the local model lists it, such as qwen3:8b" % model)
    ids, why = None, ""
    try:
        req = urllib.request.Request(base + "/v1/models")
        if key_file:
            with open(key_file, encoding="utf-8-sig") as f:
                req.add_header("Authorization", "Bearer " + f.read().strip())
        with open_url(req, 20) as r:
            ids = [str(m.get("id", "")) for m in json.loads(r.read().decode("utf-8")).get("data", [])]
    except (OSError, ValueError, AttributeError, TypeError) as e:
        why = str(e)
    if ids is None:
        if model:
            print("the local model at %s does not give its list (%s): the name %s is not checked" % (base, why, model))
        else:
            print("the local model at %s does not give its list (%s)" % (base, why))
        return
    lists = ", ".join(ids) or "nothing"
    anything = any("*" in i for i in ids)
    if model:
        if model not in ids and not anything:
            sys.exit("--private-model %s: the local model at %s has no model of this name. It lists: %s." % (model, base, lists))
    elif not anything:
        print("note: the local model at %s lists %s. A private request of an agent reaches it under the name of the cloud's model the agent asked for; a local model that answers only to its own names (Ollama does) refuses it. --private-model ID sends such a request under the name given" % (base, lists))

def private_line(path):
    # Строка итога: проверяют ли маршруты агентов личное и куда оно уходит.
    # По настройкам, как они записаны, а не по параметрам этого запуска.
    conf = state(path)
    routes = agents(conf.get("routes") or [dict(r) for r in DEFAULT_ROUTES])
    off = [str(r.get("path")) for r in routes if not r.get("private")]
    # Без локальной модели шлюз личное находит и помечает, а запрос уходит
    # (DECISIONS, п. 132); "mark": false в разделе private выключает и это.
    marks = (conf.get("private") or {}).get("mark") is not False
    on = [r for r in routes if r.get("private")]
    how = "--local-model URL --private-model ID on a next run keeps it in the office (--help; docs/llm-gateway.md, Private requests to a local model)"
    if not routes:
        return "the gateway has no route for the agents"
    if not on and marks:
        return "marked, NOT stopped: what an agent (Claude Code, Codex) sends on %s goes to the cloud as it is; an IIN or a password in it is hidden in the receipts and shown on the manager's page. %s" % (", ".join(off), how)
    if not on:
        return "NOT checked: what an agent (Claude Code, Codex) sends on %s goes to the cloud as it is, an IIN or a password in it too. %s" % (", ".join(off), how)
    to = []
    for r in on:
        u = urlsplit(str(r["private"]))
        w = "%s://%s" % (u.scheme, u.netloc) + (" as %s" % r["private_model"] if r.get("private_model") else "")
        if w not in to:
            to.append(w)
    line = "the agents' requests are checked; what is private goes to the local model at %s instead of the cloud" % ", ".join(to)
    down = [str(r.get("path")) for r in on if r.get("when_down")]
    if len(down) == len(on):
        line += ". While the cloud does not answer, the rest goes there too"
    elif down:
        line += ". While the cloud does not answer, the rest goes there too on %s" % ", ".join(down)
    else:
        line += ". While the cloud does not answer, the rest gets an error (--local-when-down sends it there too)"
    if conf.get("max_local_requests"):
        line += ". It gets %s, and the others wait for their turn, what is private first" % ("one request at a time" if conf["max_local_requests"] == 1 else "%s requests at once" % conf["max_local_requests"])
    if off:
        line += ". %s: %s" % ("Marked, NOT stopped" if marks else "NOT checked", ", ".join(off))
    return line

DNS = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")

def host(name):
    # Имя или адрес сервера, как он стоит в адресе: адрес IPv6 — в скобках.
    try:
        ip = ipaddress.ip_address(name)
    except ValueError:
        if not DNS.match(name):
            sys.exit("--name %s: the server's DNS name or address alone, without a scheme, a port or a path, such as gate.office.example or 10.0.0.5" % name)
        return name
    return "[%s]" % name if ip.version == 6 else name

def reach(gport, names):
    # Адрес шлюза в файлах сотрудников — по первому --name (P-835). Машины
    # офиса его не найдут, если это имя самой машины (localhost, адрес
    # 127.x), имя без домена (его знают только DNS офиса или hosts каждой
    # машины) или имя, которого не знает и этот сервер: пусто — годится;
    # иначе почему и адрес для -gateway (адрес из других --name, если есть).
    first = names[0]
    def addrs(name):
        # Ждать DNS не дольше 5 с: офис без сети не должен вешать установку.
        out = []
        t = threading.Thread(target=lambda: out.extend(resolve(name)), daemon=True)
        t.start()
        t.join(5)
        return set(out)
    def resolve(name):
        try:
            return [a[4][0].split("%")[0] for a in socket.getaddrinfo(name, None)]
        except (OSError, UnicodeError):
            return []
    why = ""
    try:
        if ipaddress.ip_address(first).is_loopback:
            why = "a loopback address: each machine calls itself so"
    except ValueError:
        found = addrs(first)
        if not found:
            why = "a name this server cannot resolve: only the office's DNS can make the machines find it"
        elif all(ipaddress.ip_address(a).is_loopback for a in found):
            why = "a name of this machine alone (here it is %s): each machine calls itself so" % ", ".join(sorted(found))
        elif "." not in first:
            why = "a name without a domain: only the office's DNS or each machine's hosts file finds it"
    if not why:
        return "", ""
    ips = []
    for n in names[1:]:
        try:
            if not ipaddress.ip_address(n).is_loopback:
                ips.append(n)
        except ValueError:
            pass
    if ips:
        url = "https://%s:%s" % (host(ips[0]), gport)
        return ("the employees' files name the gateway by the first --name, %s, %s. Put --name %s first on a next run, "
                "or give each file the address: esgate users add ... -gateway %s" % (first, why, ips[0], url)), url
    url = "https://ADDRESS:%s" % gport
    return ("the employees' files name the gateway by the first --name, %s, %s. Give each file an address the machines reach: "
            "esgate users add ... -gateway %s, or put that name or address first with --name on a next run" % (first, why, url)), url

def port(conf, default):
    # Порт из listen настроек: при повторном запуске он тот, что в файле.
    try:
        return load(conf)["listen"].rsplit(":", 1)[1]
    except (OSError, ValueError, KeyError, IndexError, AttributeError):
        return default

def state(path):
    try:
        v = load(path)
    except (OSError, ValueError):
        return {}
    return v if isinstance(v, dict) else {}

def served(port):
    # Сертификат, который служба отдаёт на этой машине (PEM), без проверки.
    # Служба только что запущена: порт она открывает не сразу, а шлюз и на
    # открытом молчит, пока не прочтёт квитанции дня (P-1133).
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    start = time.monotonic()
    while True:
        try:
            with socket.create_connection(("127.0.0.1", int(port)), timeout=10) as raw:
                with ctx.wrap_socket(raw) as s:
                    return ssl.DER_cert_to_PEM_cert(s.getpeercert(binary_form=True))
        except ConnectionRefusedError:
            if time.monotonic() - start > 15:
                raise
            time.sleep(1)
        except socket.timeout:
            if time.monotonic() - start > 60:
                raise

def probe(port, tls, ca, names):
    # Сертификат шлюза глазами клиента. Имена сервера — каждое против
    # сертификата: корнем здесь он сам, так что отказ — только из-за имени или
    # срока, каким бы УЦ он ни был выпущен. Потом — кем выпущен: свой — УЦ
    # установки, иначе — корнями этой машины (не знает их — замечание: машины
    # офиса могут знать). 0 — годится, 1 — машины офиса его не примут, 2 —
    # проверить не вышло.
    try:
        leaf = served(port)
    except OSError as e:
        print("   no answer over TLS on port %s: %s" % (port, e))
        return 2
    worst = 0
    for name in names:
        ctx = ssl.create_default_context(cadata=leaf)
        ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
        try:
            with socket.create_connection(("127.0.0.1", int(port)), timeout=10) as raw:
                with ctx.wrap_socket(raw, server_hostname=name) as c:
                    print("   %s: the certificate names it and is good until %s" % (name, c.getpeercert().get("notAfter", "?")))
        except ssl.SSLCertVerificationError as e:
            if e.verify_code in (62, 63, 64):  # имя, почта или адрес не те
                print("   %s: the certificate does NOT name it: a machine that calls the server %s will refuse it" % (name, name))
                worst = max(worst, 1)
            elif e.verify_code in (9, 10):
                print("   %s: the certificate is out of its term: %s" % (name, e.verify_message))
                worst = max(worst, 1)
            else:
                print("   %s: the certificate is not checked: %s" % (name, e.verify_message))
                worst = max(worst, 2)
        except OSError as e:
            print("   %s: no answer over TLS on port %s: %s" % (name, port, e))
            worst = max(worst, 2)
    ctx = ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()
    ctx.check_hostname = False
    try:
        with socket.create_connection(("127.0.0.1", int(port)), timeout=10) as raw:
            with ctx.wrap_socket(raw) as c:
                issuer = dict(x[0] for x in c.getpeercert().get("issuer", ()))
        if not ca:
            print("   issued by %s, a CA this machine trusts" % (issuer.get("organizationName") or issuer.get("commonName") or "?"))
    except ssl.SSLCertVerificationError as e:
        if ca:
            print("   the certificate is NOT from the CA of this installation (%s): %s" % (ca, e.verify_message))
            worst = max(worst, 1)
        else:
            print("   note: this machine does not trust the CA that issued it (%s); the office's machines must, or they refuse the server" % e.verify_message)
    except OSError as e:
        print("   no answer over TLS on port %s: %s" % (port, e))
        worst = max(worst, 2)
    return worst

cmd = sys.argv[1]
if cmd == "names":
    for n in sys.argv[2:]:
        host(n)
elif cmd == "state":
    # Что записал прошлый запуск: names — по строке на имя, tls — слово.
    v = state(sys.argv[2]).get(sys.argv[3])
    for line in (v if isinstance(v, list) else [v] if isinstance(v, str) and v else []):
        print(line)
elif cmd == "server":
    path, users, gate_conf, view_conf, tls, ca, lineage = sys.argv[2:9]
    names = sys.argv[9:]
    v = {"names": names, "tls": tls, "users_file": users}
    if names:
        v["gateway"] = "https://%s:%s" % (host(names[0]), port(gate_conf, "8443"))
        v["view"] = "https://%s:%s" % (host(names[0]), port(view_conf, "8096"))
    if ca:
        v["ca"] = ca
    if lineage:
        v["letsencrypt"] = lineage
    # Чужие ключи файла (их пишет install-chat.sh) остаются.
    old = state(path)
    for k in old:
        if k not in ("names", "tls", "users_file", "gateway", "view", "ca", "letsencrypt"):
            v[k] = old[k]
    if not os.path.exists(path):
        os.close(os.open(path, os.O_WRONLY | os.O_CREAT, 0o644))
    save(path, v)
    print(v.get("gateway", ""))
    print(v.get("view", ""))
    print(port(gate_conf, "8443"))
    print(port(view_conf, "8096"))
elif cmd == "probe":
    sys.exit(probe(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5:]))
elif cmd == "check-local":
    print(local_model(sys.argv[2]))
elif cmd == "check-model":
    model_check(sys.argv[2], sys.argv[3], sys.argv[4])
elif cmd == "has-local":
    sys.exit(0 if any(r.get("private") for r in agents(state(sys.argv[2]).get("routes") or [])) else 1)
elif cmd == "has-own":
    sys.exit(0 if own_model(state(sys.argv[2]).get("routes")) else 1)
elif cmd == "private-line":
    print(private_line(sys.argv[2]))
elif cmd == "reach":
    # Строка 1 — почему адрес сотрудников не годится (пусто — годится),
    # строка 2 — адрес для -gateway.
    why, url = reach(sys.argv[2], sys.argv[3:])
    print(why)
    print(url)
elif cmd == "check-terms":
    check_terms(sys.argv[2:])
elif cmd == "adopt-terms":
    adopt_terms(sys.argv[2], sys.argv[3])
elif cmd == "gate":
    path, fresh, listen, cert, tlskey, users, receipts, key, base, key_file, model, state_path, chat_path, clear, when_down, requests = sys.argv[2:18]
    terms = sys.argv[18:]
    if fresh == "1":
        g = {"listen": listen, "tls_cert": cert, "tls_key": tlskey, "users_file": users,
             "receipts": receipts, "key": key, "metrics_listen": "127.0.0.1:9466"}
    else:
        g = load(path)
    if base:
        with_local(g, base, key_file, terms, clear == "1", model, state_path, chat_path)
    if when_down:
        with_when_down(g, when_down == "1")
    if requests:
        with_requests(g, int(requests))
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
elif cmd == "links":
    # Серверы баз, чьи агенты дают людям ссылку на страницу одобрений этой
    # машины (install-mcp.sh --approve-over) не по первому её имени: по
    # строке на имя сервера.
    decisions, first = sys.argv[2:4]
    for conf in sys.argv[4:]:
        a = state(conf).get("approvals")
        if isinstance(a, dict) and a.get("receipts") == decisions:
            h = urlsplit(a.get("url") or "").hostname
            if h and h not in (first.lower(), "127.0.0.1"):
                print(os.path.basename(os.path.dirname(conf)))
elif cmd == "listed":
    names = [u.get("name") for u in load(sys.argv[2]).get("users", [])]
    sys.exit(0 if sys.argv[3] in names else 1)
PY

# Параметры — до любой записи и до остановки служб.
if { [ -n "$tls_cert" ] && [ -z "$tls_key" ]; } || { [ -z "$tls_cert" ] && [ -n "$tls_key" ]; }; then
	die "--tls-cert and --tls-key go together"
fi
python3 -I "$py" names ${names[@]+"${names[@]}"} || exit 1
# Что о сертификате записал прошлый запуск: имена сервера и откуда сертификат.
prev_names=()
while IFS= read -r line; do prev_names+=("$line"); done < <(python3 -I "$py" state "$server" names)
prev_tls=$(python3 -I "$py" state "$server" tls)
# Откуда сертификат в этот раз: files — названные файлы, letsencrypt — от
# certbot, own — скрипт делает сам (свой УЦ), keep — остаётся установленный.
lineage=""
if [ -n "$tls_cert" ]; then
	[ -z "$letsencrypt" ] && [ "$new_cert" -eq 0 ] || die "--tls-cert and --tls-key name the certificate: they do not go with --letsencrypt or --new-cert"
	for f in "$tls_cert" "$tls_key"; do [ -f "$f" ] || die "no file $f"; done
	tls=files
elif [ -n "$letsencrypt" ]; then
	[ "$new_cert" -eq 0 ] || die "--new-cert makes a certificate here: it does not go with --letsencrypt"
	case $letsencrypt in */* | .*) die "--letsencrypt $letsencrypt: the name of the certificate as certbot keeps it, such as gate.office.example (certbot certificates lists them)" ;; esac
	lineage=/etc/letsencrypt/live/$letsencrypt
	for f in "$lineage/fullchain.pem" "$lineage/privkey.pem"; do
		[ -f "$f" ] || die "no $f: get the certificate with certbot first (certbot certonly ... -d $letsencrypt; docs/llm-gateway.md, A certificate from Let's Encrypt), then run this script again"
	done
	[ ${#names[@]} -gt 0 ] || names=("$letsencrypt")
	python3 -I "$py" names "${names[@]}" || exit 1
	tls=letsencrypt
elif [ ! -e "$etc/tls/tls.key" ] || [ "$new_cert" -eq 1 ]; then
	if [ ${#names[@]} -eq 0 ] && [ "$new_cert" -eq 1 ]; then names=(${prev_names[@]+"${prev_names[@]}"}); fi
	[ ${#names[@]} -gt 0 ] || die "a certificate for the gateway and the page is needed, one of three: --name NAME (how the office's machines call this server: the script makes the certificate itself), --letsencrypt NAME (the certificate certbot keeps), or --tls-cert FILE --tls-key FILE (from the office's own CA)"
	tls=own
else
	tls=keep
	# Свой сертификат сделан на имена прошлого запуска: новое имя он не
	# назовёт, и клиент, зовущий сервер этим именем, получит отказ.
	if [ "$prev_tls" = own ]; then
		for n in ${names[@]+"${names[@]}"}; do
			known=0
			for p in ${prev_names[@]+"${prev_names[@]}"}; do if [ "$n" = "$p" ]; then known=1; fi; done
			[ "$known" -eq 1 ] || die "--name $n: the certificate in $etc/tls was made for $(list ${prev_names[@]+"${prev_names[@]}"}), and $n is not among them. --new-cert makes a new one for the names given; it comes with a new CA, which every employee's machine has to be given again (a new employee's file)"
		done
	fi
fi
[ ${#names[@]} -gt 0 ] || names=(${prev_names[@]+"${prev_names[@]}"})
for p in "$gateway_port" "$view_port"; do
	case $p in '' | *[!0-9]*) die "a port is a number: $p" ;; esac
	[ "$p" -ge 1 ] && [ "$p" -le 65535 ] || die "a port is 1 to 65535: $p"
done
base=""
if [ -n "$local_model" ]; then
	base=$(python3 -I "$py" check-local "$local_model") || exit 1
	if [ -n "$local_key" ]; then
		[ -f "$local_key" ] || die "no file $local_key"
		# Одна строка с ключом: иное шлюз не примет, а службы к тому времени
		# уже остановлены.
		[ "$(grep -c . "$local_key")" -eq 1 ] || die "--local-model-key $local_key: one line with the local model's key is expected"
	fi
	# Имя модели — против списка локальной: имя, которого у неё нет, — отказ
	# здесь, а не ошибка в каждом личном запросе потом.
	model_note=$(python3 -I "$py" check-model "$base" "$local_key" "$private_model") || exit 1
	if [ -n "$model_note" ]; then printf '   %s\n' "$model_note"; fi
elif [ -n "$local_key" ] || [ -n "$private_model" ] || [ ${#terms[@]} -gt 0 ] || [ "$no_term" -eq 1 ]; then
	die "--local-model-key, --private-model, --term and --no-term go with --local-model, the local model's address"
fi
# Замена облаку — на маршрутах с локальной моделью: названной сейчас или
# записанной прошлым запуском (--force пишет настройки заново, без неё).
if [ "$when_down" = 1 ] && [ -z "$base" ] && { [ "$force" -eq 1 ] || ! python3 -I "$py" has-local "$gate_conf"; }; then
	die "--local-when-down goes with a local model: name it with --local-model (and --private-model)"
fi
# Предел запросов к модели офиса: и маршрутов агентов, и чата.
if [ -n "$local_requests" ]; then
	case $local_requests in
	*[!0-9]* | ??????*) die "--local-requests $local_requests: how many requests the local model answers at once, such as 1; 0 takes the limit off" ;;
	esac
	local_requests=$((10#$local_requests))
	if [ "$local_requests" -gt 0 ] && [ -z "$base" ] && { [ "$force" -eq 1 ] || ! python3 -I "$py" has-own "$gate_conf"; }; then
		die "--local-requests goes with a local model: name it with --local-model (and --private-model)"
	fi
fi
# Слова — до остановки служб: слово, которого шлюз не примет, — отказ, пока
# ничего не тронуто (P-874).
if [ "$no_term" -eq 1 ] && [ ${#terms[@]} -gt 0 ]; then
	die "--term and --no-term together: --term gives this script's words, --no-term takes them off"
fi
python3 -I "$py" check-terms ${terms[@]+"${terms[@]}"} || exit 1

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

# Свой сертификат — до остановки служб: имя, которое в сертификат не идёт,
# — отказ, пока ничего не тронуто. Ключ своего УЦ программа не сохраняет.
made=""
if [ "$tls" = own ]; then
	made=$(mktemp -d)
	trap 'rm -rf "$py" "$made" ${asked:+"$asked"}' EXIT
	name_args=()
	for n in "${names[@]}"; do name_args+=(-name "$n"); done
	"$src_esgate" cert "${name_args[@]}" -dir "$made" >/dev/null || die "the certificate for $(list "${names[@]}") is not made (the reason is above)"
fi

# Настройки, которые этот запуск пишет заново (--force), прежними не нужны.
if [ "$force" -eq 0 ]; then
	still_starts esgate esgate "$gate_conf"
	still_starts esview esview "$view_conf"
	cmp -s "$src_esgate" "$programs/esgate" || will_start esgate "$src_esgate" "$gate_conf"
	cmp -s "$src_esview" "$programs/esview" || will_start esview "$src_esview" "$view_conf"
fi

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

# Сертификат и ключ ложатся парой: сперва рядом, потом на место. Службы,
# которые работают (серверы MCP), берут новую пару сами.
cert_changed=0
put_cert() { # сертификат, ключ
	cert_changed=1
	install -o root -g evidencestore -m 0640 "$1" "$etc/tls/tls.crt.new"
	install -o root -g evidencestore -m 0640 "$2" "$etc/tls/tls.key.new"
	mv -f "$etc/tls/tls.key.new" "$etc/tls/tls.key"
	mv -f "$etc/tls/tls.crt.new" "$etc/tls/tls.crt"
}
case $tls in
files)
	put_cert "$tls_cert" "$tls_key"
	rm -f "$office_ca"
	say "the certificate in $etc/tls"
	;;
letsencrypt)
	put_cert "$lineage/fullchain.pem" "$lineage/privkey.pem"
	rm -f "$office_ca"
	say "the certificate of $lineage in $etc/tls"
	;;
own)
	put_cert "$made/gate.crt" "$made/gate.key"
	install -o root -g evidencestore -m 0644 "$made/office-ca.crt" "$office_ca"
	say "a certificate for $(list "${names[@]}") in $etc/tls, made here; its CA is $office_ca"
	;;
keep)
	# Установка до файла сервера: сертификат дали файлами.
	tls=${prev_tls:-files}
	if [ "$tls" = letsencrypt ]; then lineage=$(python3 -I "$py" state "$server" letsencrypt); fi
	;;
esac
# Крючок продления — только при сертификате от certbot: с другим он клал бы
# службам сертификат, от которого установка ушла.
if [ "$tls" = letsencrypt ] && [ -n "$lineage" ]; then
	install -d -o root -g root -m 0755 "$(dirname "$hook")"
	cat >"$hook" <<EOF
#!/bin/sh
# Written by install-server.sh of evidencestore; its next run writes it anew.
# certbot runs it after each renewal: the new certificate of this server goes
# to $etc/tls, where the gateway, the manager's page and the MCP servers read
# it within seconds, without a restart. Run by hand, it does the same with the
# certificate certbot holds now.
set -eu
lineage=$lineage
[ "\${RENEWED_LINEAGE:-\$lineage}" = "\$lineage" ] || exit 0
tls=$etc/tls
install -o root -g evidencestore -m 0640 "\$lineage/fullchain.pem" "\$tls/tls.crt.new"
install -o root -g evidencestore -m 0640 "\$lineage/privkey.pem" "\$tls/tls.key.new"
mv -f "\$tls/tls.key.new" "\$tls/tls.key"
mv -f "\$tls/tls.crt.new" "\$tls/tls.crt"
# The chat (install-chat.sh) reads the certificate at a start only.
systemctl try-restart eschat.service 2>/dev/null || true
EOF
	chmod 0755 "$hook"
	say "the renewal hook $hook: certbot hands each new certificate to the services"
elif [ -e "$hook" ]; then
	rm -f "$hook"
	say "the renewal hook $hook deleted: the certificate is not certbot's any more"
fi
ca=""
if [ "$tls" = own ] && [ -f "$office_ca" ]; then ca=$office_ca; fi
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
	# Ключ локальной модели у шлюза один: его получает каждый запрос с личным,
	# и запросы чата (install-chat.sh --local-model-key) тоже (P-865).
	if [ -f "$local_key_file" ] && ! cmp -s "$local_key" "$local_key_file"; then
		say "the local model's key $local_key_file is replaced: the gateway sends it with every private request, of the chat's routes too"
	fi
	[ "$local_key" -ef "$local_key_file" ] || install -o root -g esgate -m 0640 "$local_key" "$local_key_file"
fi

# Свои слова этот скрипт помнит в server-terms.json. Файла нет — установка
# старше него (или первая): слова, что уже стоят в настройках шлюза, теперь
# его, иначе install-chat.sh снял бы слово сервера вместе со своим (P-865).
if [ ! -e "$etc/server-terms.json" ]; then
	python3 -I "$py" adopt-terms "$gate_conf" "$etc/server-terms.json"
fi
fresh=0
if [ "$force" -eq 1 ] || [ ! -e "$gate_conf" ]; then fresh=1; fi
if [ "$fresh" -eq 1 ] || [ -n "$base" ] || [ -n "$when_down" ] || [ -n "$local_requests" ]; then
	[ -e "$gate_conf" ] || install -o root -g esgate -m 0640 /dev/null "$gate_conf"
	python3 -I "$py" gate "$gate_conf" "$fresh" "0.0.0.0:$gateway_port" "$etc/tls/tls.crt" "$etc/tls/tls.key" \
		"$users" "$receipts" "$key" "$base" "$local_key_file" "$private_model" "$etc/server-terms.json" "$etc/chat/chat.json" "$no_term" "$when_down" "$local_requests" ${terms[@]+"${terms[@]}"}
	if [ "$fresh" -eq 1 ]; then say "the gateway's settings $gate_conf"; fi
	if [ -n "$base" ]; then say "private requests go to the local model at $base${private_model:+ as $private_model} (routes and private of $gate_conf)"; fi
	case $when_down in
	1) say "while the cloud does not answer, the agents' other requests go to the local model too (when_down in $gate_conf)" ;;
	0) say "while the cloud does not answer, the agents get an error (no when_down in $gate_conf)" ;;
	esac
	case $local_requests in
	"") ;;
	0) say "the local model gets every request that comes (no max_local_requests in $gate_conf)" ;;
	*) say "the local model gets $local_requests at once, and the others wait for their turn (max_local_requests in $gate_conf)" ;;
	esac
fi

pub=$(as_user esgate "$programs/esgate" -config "$gate_conf" -pubkey | tail -n 1)

if [ "$force" -eq 1 ] || [ ! -e "$view_conf" ]; then
	[ -e "$view_conf" ] || install -o root -g esview -m 0640 /dev/null "$view_conf"
	python3 -I "$py" view "$view_conf" "0.0.0.0:$view_port" "$etc/tls/tls.crt" "$etc/tls/tls.key" \
		"$users" "$receipts*" "$pub" "$var/esview/views.jsonl"
	say "the page's settings $view_conf"
fi

# Файл сервера — после настроек: порты в его адресах — из них.
addr=$(python3 -I "$py" server "$server" "$users" "$gate_conf" "$view_conf" "$tls" "$ca" "$lineage" ${names[@]+"${names[@]}"})
chown root:root "$server"
chmod 0644 "$server"
gateway_url=$(printf '%s\n' "$addr" | sed -n 1p)
view_url=$(printf '%s\n' "$addr" | sed -n 2p)
gateway_port=$(printf '%s\n' "$addr" | sed -n 3p)
view_port=$(printf '%s\n' "$addr" | sed -n 4p)
# Адрес шлюза, который получат файлы сотрудников (первое --name), машины
# офиса могут не найти (P-835): сказать здесь и в подсказке ниже.
reach_why="" reach_url=""
if [ ${#names[@]} -gt 0 ]; then
	reach=$(python3 -I "$py" reach "$gateway_port" "${names[@]}")
	reach_why=$(printf '%s\n' "$reach" | sed -n 1p)
	reach_url=$(printf '%s\n' "$reach" | sed -n 2p)
	[ -z "$reach_why" ] || say "WARNING: $reach_why"
	stale=$(python3 -I "$py" links "$var/esapprove/receipts/decisions.jsonl" "${names[0]}" "$etc"/esmcp/*/mcp.json)
	if [ -n "$stale" ]; then
		say "WARNING: agents send people to the page of approvals by this server's earlier name. To give them the new one, run again:$(printf ' ./install-mcp.sh --name %s;' $stale | sed 's/;$//')"
	fi
fi

if [ -n "$manager" ]; then
	if python3 -I "$py" listed "$users" "$manager"; then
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
StartLimitBurst=50

[Service]
User=$1
Group=$1
ExecStart=$programs/$1 -config $3
Restart=on-failure
# За службой ждут люди и агенты: после падения она поднимается сразу (P-1049).
RestartSec=500ms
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
# Страница — так же, но шлюз её не ждёт: что не так, названо, службы идут.
say "the page's settings (esview -check)"
as_user esview "$programs/esview" -config "$view_conf" -check 2>&1 | sed 's/^/   /' ||
	say "NOTE: the manager's page will not show what it should: correct what is named above in $view_conf and restart esview. The gateway does not depend on it"

say "starting esgate, esview"
# Счётчик частых запусков systemd считает и запуски установщика: несколько
# запусков скрипта подряд иначе кончаются отказом «start-limit-hit».
systemctl reset-failed esgate esview 2>/dev/null || true
systemctl restart esgate esview || true
sleep 3
failed=""
for s in esgate esview; do
	state=$(state_of "$s")
	printf '   %-10s %s\n' "$s" "$state"
	if [ "$state" != active ]; then
		failed="$failed $s"
		journalctl -u "$s" -n 5 --no-pager 2>/dev/null | sed 's/^/     /' || true
	fi
done

# Чат (install-chat.sh) читает сертификат только при запуске.
if [ "$cert_changed" -eq 1 ] && systemctl is-active --quiet eschat 2>/dev/null; then
	say "restarting eschat: the chat reads the certificate at a start only"
	systemctl restart eschat || true
fi

# Сертификат глазами машин офиса: каждое имя сервера — против того, что шлюз
# отдаёт. Имя, которого сертификат не называет, — отказ у каждого клиента.
cert_bad=0
if [ ${#names[@]} -gt 0 ] && [ -z "$failed" ]; then
	say "the gateway's certificate, as the office's machines will see it"
	rc=0
	python3 -I "$py" probe "$gateway_port" "$tls" "$ca" "${names[@]}" || rc=$?
	if [ "$rc" -eq 1 ]; then cert_bad=1; fi
fi

case $tls in
own) cert_line="made here for $(list "${names[@]}"); its CA ($office_ca) reaches each machine inside the employee's file" ;;
letsencrypt) cert_line="certbot's, $lineage; each renewal reaches the services through $hook" ;;
*) cert_line="the files given; --tls-cert and --tls-key on a next run replace them" ;;
esac
if [ -n "$reach_why" ]; then
	employee="esgate users add -name ivanov -access llm -department Sales -setup ivanov.essetup -gateway $reach_url
                  (without -gateway the file names $gateway_url, which the machines may not find: see the WARNING above)
                  then, on their machine, next to ivanov.essetup: essetup.exe (Windows, a double click) or sudo ./essetup (Linux)"
elif [ -n "$gateway_url" ]; then
	employee="esgate users add -name ivanov -access llm -department Sales -setup ivanov.essetup
                  (the file names the gateway $gateway_url; -gateway URL names another)
                  then, on their machine, next to ivanov.essetup: essetup.exe (Windows, a double click) or sudo ./essetup (Linux)"
else
	employee="esgate users add -name ivanov -access llm -department Sales
                  (--name NAME on a next run records how the machines call this server; -setup FILE then writes the employee's file for essetup)"
fi
# Чат: стоит — его адрес; настройки шлюза писались заново (--force) — его
# маршрутов и правил в них нет, пока install-chat.sh не запущен снова.
chat_line="./install-chat.sh --admin admin@office.example --local-model http://127.0.0.1:11434   (Open WebUI for the employees, through this gateway)"
if [ -e "$etc/chat/chat.json" ]; then
	chat_line="$(python3 -I "$py" state "$server" chat)   (./install-chat.sh changes it; --remove deletes it)"
	if [ "$fresh" -eq 1 ]; then
		chat_line="the gateway's settings were written anew, without the chat's routes and rules: run ./install-chat.sh (it remembers its parameters) to put them back"
	fi
fi
# Личное в запросах агентов: по настройкам, как они записаны. Без локальной
# модели оно уходит в облако, только помеченное, — это сказано здесь (P-830).
private_line=$(python3 -I "$py" private-line "$gate_conf")
gateway_shown=$gateway_url view_shown=$view_url
if [ -z "$gateway_url" ]; then
	gateway_shown="https://<this server's name>:$gateway_port"
	view_shown="https://<this server's name>:$view_port"
fi
cat <<EOF

Gateway:          $gateway_shown   log: journalctl -u esgate
Manager's page:   $view_shown   log: journalctl -u esview
Certificate:      $cert_line
Metrics:          http://127.0.0.1:9466/metrics, http://127.0.0.1:9467/metrics
An employee:      $employee
Private data:     $private_line
The chat:         $chat_line
A database, 1C:   ./install-mcp.sh --name pg-shop --settings pg-shop.json   (agents' actions with limits and undo)
The gateway's key:  $pub
The firewall is not touched: open the ports $gateway_port and $view_port to the office's machines.
EOF
[ -z "$failed" ] || die "not running:$failed. The reason is in the journal: journalctl -u NAME"
[ "$cert_bad" -eq 0 ] || die "the services run, but the certificate does not fit what is named above: the machines will refuse the server. A certificate for these names: --new-cert with --name (made here), --letsencrypt, or --tls-cert and --tls-key"
