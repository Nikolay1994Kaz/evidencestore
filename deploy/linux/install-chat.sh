#!/usr/bin/env bash
# Чат сотрудников на офисном сервере evidencestore (Linux) за один запуск:
# Open WebUI контейнером Docker под systemd, каждый его запрос — через шлюз
# (esgate) к своей модели офиса и, для группы с пределом в сутки, к облаку.
# Скрипт делает всё, что справка описывает по шагам (docs/llm-gateway.md,
# «Open WebUI»): службу чата в списке сотрудников, маршруты /local и /cloud,
# файл правил, слова для сотрудника, настройки Open WebUI и его запуск по
# HTTPS с сертификатом сервера. Ставится после install-server.sh, на той же
# машине. Справка — install-chat.sh --help; решения — DECISIONS, п. 114.
set -euo pipefail

usage() {
	cat <<'EOF'
Installs the employees' chat on the office server of evidencestore in one run:
Open WebUI as a Docker container under systemd, with every request of it going
through the gateway (esgate) to the office's own model and, for a group with a
limit a day, to a model in the cloud.

Run it as root on the machine where install-server.sh has run (with --name or
--letsencrypt: the chat calls the gateway by the name in its certificate).
The machine needs Docker.

  ./install-chat.sh --admin admin@office.example --local-model http://127.0.0.1:11434
  ./install-chat.sh --cloud https://api.openai.com/v1 --cloud-key openai.key --cloud-model gpt-5.2 \
      --private-model qwen3:8b --cloud-group Staff --cloud-limit 50
  ./install-chat.sh --remove

  --admin EMAIL
        the chat's first administrator; needed at the first run. The script
        makes the account and prints its password once. An administrator of
        the chat can speak for any of its people: give the role only to those
        who administer the gateway.
  --local-model URL
        the office's own model, which speaks Chat Completions: its address
        without a path, such as http://127.0.0.1:11434 (Ollama) or
        http://127.0.0.1:4000 (LiteLLM). Needed at the first run. Plain HTTP
        only to a loopback address.
  --local-model-key FILE
        the file with the local model's key, one line, if it asks for one.
  --model ID
        a model of the office's own to show in the chat; give it once for
        each. Without it the chat shows every model the local model lists,
        those that cannot chat too (Ollama lists its embedding models, such
        as bge-m3 and nomic-embed-text).
  --default-model ID
        the model a new conversation starts with, one of those the chat
        shows: the first --model by default. Open WebUI keeps no choice made
        on a new conversation's page: a person keeps another model with "Set
        as default" under its name.
  --cloud URL
        a model API in the cloud that speaks Chat Completions, with its path:
        https://api.openai.com/v1 (or a proxy to it on this machine, such as
        LiteLLM: http://127.0.0.1:4000/v1). Without it the chat has the
        office's model only.
  --cloud-key FILE
        the file with the cloud API's key, one line.
  --cloud-model ID
        a model of the cloud to show in the chat; give it once for each.
        Without it the chat shows every model the API lists.
  --private-model ID
        the office's model that answers instead of the cloud: what is private
        in a question to the cloud, and the titles Open WebUI writes for the
        conversations there. Its name as the local model lists it, such as
        qwen3:8b. Needed with --cloud.
  --local-when-down
        while the cloud does not answer, that model answers the questions to
        it too, with a note under the answer. It is on from the first run with
        --cloud; a chat installed before this setting existed keeps it off
        until it is asked for. --no-local-when-down turns it off: a question
        to the cloud then gets an error until the cloud answers.
  --cloud-group NAME
        the group of Open WebUI whose people may ask the cloud ("cloud" by
        default): make a group of this name in the chat and put people in it.
  --cloud-limit N
        questions a day to the cloud for each of them (50). What is private in
        a question goes to the office's model instead and is not counted.
  --term WORD
        a word of the company that makes a question private, at least 3
        letters; give it once for each word. These words take the place of
        the ones this script was given before; the words of install-server.sh
        and words written into the gateway's settings by hand stay.
  --no-term
        takes off the words this script was given before; the words of
        install-server.sh and those written by hand stay.
  --domain DOMAIN
        the domain of the people's emails: the chat names its people to the
        gateway by email, and those of this domain need no line on the users
        file. The domain of --admin's email by default.
  --name NAME
        how the browsers call the chat, a name of the server's certificate;
        the server's first name by default.
  --port N
        the chat's HTTPS port (443).
  --language en|ru
        the language of the sentences a refused employee reads (en).
  --contact TEXT
        whom those sentences tell the employee to ask: "IT, ext. 204".
  --signup
        people register themselves and wait for an administrator's approval;
        without it an administrator makes every account. Open WebUI takes any
        email and does not check whose it is: approve only those who told you
        themselves that they registered. --no-signup undoes it.
  --builtin-tools
        Open WebUI offers the models its own tools: notes, past conversations,
        knowledge bases, the time and others. It describes them to the model
        in every question asked in a browser, about 4,000 tokens: only for
        models with a large window. Without it they are off: in the window of
        a small model (4,096 tokens in Ollama by default) they push the
        question itself out. Documents and knowledge bases reach the model
        either way: without the tools, as text in the question.
        --no-builtin-tools undoes it.
  --embeddings MODEL
        the model that reads documents and knowledge bases: an embedding model
        of Ollama, such as bge-m3, which reads Russian and Kazakh; without it,
        the small English model the image comes with. --no-embeddings undoes
        it. A change makes the knowledge bases need reindexing (in the chat,
        as its administrator: Settings, Documents).
  --embeddings-url URL
        the address of that Ollama, http://127.0.0.1:11434 by default.
  --image IMAGE
        the Open WebUI image; the version the gateway was checked against by
        default.
  --force
        a new token for the chat's service and the gateway's rules written
        anew (the rules of the MCP servers in the file stay).
  --remove
        delete the chat's service and container; its data, its settings and
        what it added to the gateway stay.

Given again, a parameter replaces what the previous run recorded; left out, it
stays. The chat's data is in /var/lib/evidencestore/chat, its settings in
/etc/evidencestore/chat: open-webui.env is written anew by each run, extra.env
is the administrator's own and is never touched. The log is in the journal
(journalctl -u eschat). The script opens no port in a firewall.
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
die() {
	printf 'install-chat.sh: %s\n' "$*" >&2
	exit 1
}

# Параметры идут в план словами «ключ=значение»; списки — «ключ+=значение».
plan_args=()
local_key="" cloud_key="" force=0 remove=0 term_given=0 no_term=0
need() { [ $# -ge 2 ] || die "$1 needs a value"; }
while [ $# -gt 0 ]; do
	case $1 in
	--admin) need "$@"; plan_args+=("admin=$2"); shift 2 ;;
	--local-model) need "$@"; plan_args+=("local_model=$2"); shift 2 ;;
	--local-model-key) need "$@"; local_key=$2; shift 2 ;;
	--model) need "$@"; plan_args+=("models+=$2"); shift 2 ;;
	--default-model) need "$@"; plan_args+=("default_model=$2"); shift 2 ;;
	--cloud) need "$@"; plan_args+=("cloud=$2"); shift 2 ;;
	--cloud-key) need "$@"; cloud_key=$2; shift 2 ;;
	--cloud-model) need "$@"; plan_args+=("cloud_models+=$2"); shift 2 ;;
	--private-model) need "$@"; plan_args+=("private_model=$2"); shift 2 ;;
	--local-when-down) plan_args+=("when_down=1"); shift ;;
	--no-local-when-down) plan_args+=("when_down=0"); shift ;;
	--cloud-group) need "$@"; plan_args+=("cloud_group=$2"); shift 2 ;;
	--cloud-limit) need "$@"; plan_args+=("cloud_limit=$2"); shift 2 ;;
	--term) need "$@"; plan_args+=("terms+=$2"); term_given=1; shift 2 ;;
	--no-term) plan_args+=("no_terms=1"); no_term=1; shift ;;
	--domain) need "$@"; plan_args+=("domain=$2"); shift 2 ;;
	--name) need "$@"; plan_args+=("name=$2"); shift 2 ;;
	--port) need "$@"; plan_args+=("port=$2"); shift 2 ;;
	--language) need "$@"; plan_args+=("language=$2"); shift 2 ;;
	--contact) need "$@"; plan_args+=("contact=$2"); shift 2 ;;
	--signup) plan_args+=("signup=1"); shift ;;
	--no-signup) plan_args+=("signup=0"); shift ;;
	--builtin-tools) plan_args+=("builtin_tools=1"); shift ;;
	--no-builtin-tools) plan_args+=("builtin_tools=0"); shift ;;
	--embeddings) need "$@"; plan_args+=("embeddings=$2"); shift 2 ;;
	--embeddings-url) need "$@"; plan_args+=("embeddings_url=$2"); shift 2 ;;
	--no-embeddings) plan_args+=("embeddings=" "embeddings_url="); shift ;;
	--image) need "$@"; plan_args+=("image=$2"); shift 2 ;;
	--force) force=1; shift ;;
	--remove) remove=1; shift ;;
	-h | --help) usage; exit 0 ;;
	*) die "unknown argument $1 (see --help)" ;;
	esac
done

if [ "$no_term" -eq 1 ] && [ "$term_given" -eq 1 ]; then
	die "--term and --no-term together: --term gives this script's words, --no-term takes them off"
fi
[ "$(id -u)" -eq 0 ] || die "run this script as root"
for tool in systemctl install python3; do
	command -v "$tool" >/dev/null || die "no $tool on this machine: the script needs systemd and python3"
done

programs=/usr/local/bin
etc=/etc/evidencestore
var=/var/lib/evidencestore
units=/etc/systemd/system
server=$etc/server.json
users=$etc/users.json
gate_conf=$etc/esgate/gate.json
rules=$etc/rules.json
chat_etc=$etc/chat
chat_json=$chat_etc/chat.json
env_file=$chat_etc/open-webui.env
extra_env=$chat_etc/extra.env
runner=$chat_etc/run.sh
data=$var/chat
unit=eschat
container=evidencestore-chat
# Имя службы чата в списке сотрудников: под ним чат входит в шлюз.
service=webui

if [ "$remove" -eq 1 ]; then
	if [ -e "$units/$unit.service" ]; then
		systemctl disable --now "$unit" >/dev/null 2>&1 || true
		rm -f "$units/$unit.service"
		systemctl daemon-reload
		say "service $unit deleted"
	fi
	if command -v docker >/dev/null; then docker rm -f "$container" >/dev/null 2>&1 || true; fi
	say "the chat's data stays in $data and its settings in $chat_etc"
	say "the gateway keeps the routes /local and /cloud, the rules ($rules) and the service $service on the users file: esgate users revoke -name $service takes its token away"
	exit 0
fi

[ -f "$server" ] && [ -f "$gate_conf" ] && [ -x "$programs/esgate" ] ||
	die "no $server, $gate_conf or $programs/esgate: run install-server.sh on this machine first. The chat sends every request through its gateway"
command -v docker >/dev/null || die "no docker on this machine: the chat is Open WebUI, which comes as a container image. Install Docker (Debian, Ubuntu: apt install docker.io) and run this script again"
docker info >/dev/null 2>&1 || die "docker does not answer (docker info): start it (systemctl start docker) and run this script again"

as_user() {
	local user=$1
	shift
	if command -v runuser >/dev/null; then
		runuser -u "$user" -- "$@"
	else
		setpriv --reuid "$user" --regid "$user" --init-groups "$@"
	fi
}

tmp=$(mktemp -d)
# Пароль первого администратора, ещё не показанный. Остановится запуск после
# того, как чат мог завести учётную запись (не дождался чата, Ctrl-C), —
# пароль на экране: иначе его не узнать никогда, следующий запуск видит базу
# чата и администратора не заводит (P-875).
password="" password_shown=0
first_admin_note() {
	if [ -n "$password" ] && [ "$password_shown" -eq 0 ] && [ -e "${data:-}/webui.db" ]; then
		printf '   the chat may have made its first administrator %s already: the password is %s (shown only now; change it after the first sign-in)\n' "${admin:-}" "$password" >&2
	fi
}
trap 'first_admin_note; rm -rf "$tmp"' EXIT
py=$tmp/helper.py
cat >"$py" <<'PY'
import hashlib, ipaddress, json, os, re, socket, ssl, sys, time
import urllib.error, urllib.request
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

# Версия Open WebUI, с которой шлюз проверен (docs/testing-log.md).
IMAGE = "ghcr.io/open-webui/open-webui:v0.14.0"
DNS = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")
EMAIL = re.compile(r"^[A-Za-z0-9._-]{1,128}@([A-Za-z0-9-]+\.)+[A-Za-z0-9-]{2,}$")
# Три обычных маршрута шлюза — те, что он обслуживает без "routes"
# (llmgate.DefaultRoutes): с маршрутами чата их приходится назвать.
DEFAULT_ROUTES = [
    {"path": "/anthropic", "api": "anthropic", "upstream": "https://api.anthropic.com"},
    {"path": "/openai", "api": "openai", "upstream": "https://api.openai.com/v1"},
    {"path": "/chatgpt", "api": "openai", "upstream": "https://chatgpt.com/backend-api/codex"},
]
OURS = ("/local", "/cloud")

def load(path):
    with open(path, encoding="utf-8-sig") as f:
        return json.load(f, object_pairs_hook=lambda pairs: unique(pairs, path))

def unique(pairs, path):
    # Повтор ключа в объекте (и другим регистром: «who» и «WHO») читатели
    # JSON берут последним, и правило стало бы шире (P-858). Такой файл шлюз
    # и серверы баз не примут — и скрипт его не переписывает молча, без
    # повтора.
    seen = {}
    for k, _ in pairs:
        f = k.upper().lower()
        if f in seen:
            sys.exit("%s: the keys %s and %s in one object are one key for the gateway and the MCP servers, which take the last: keep one of them" % (path, json.dumps(seen[f], ensure_ascii=False), json.dumps(k, ensure_ascii=False)))
        seen[f] = k
    return dict(pairs)

def save(path, value):
    # На месте: владелец и права файла остаются.
    text = json.dumps(value, ensure_ascii=False, indent=2) + "\n"
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)

def one_line(path):
    with open(path, encoding="utf-8-sig") as f:
        return f.read().strip()

def bad(text):
    sys.exit("install-chat.sh: " + text)

def host(name, what):
    try:
        ip = ipaddress.ip_address(name)
    except ValueError:
        if not DNS.match(name):
            bad("%s %s: a DNS name or an address alone, without a scheme, a port or a path, such as chat.office.example" % (what, name))
        return name
    return "[%s]" % name if ip.version == 6 else name

def local_model(url, what="--local-model"):
    u = urlsplit(url)
    if u.scheme not in ("http", "https") or not u.hostname or u.path not in ("", "/") or u.query or u.fragment or u.username:
        bad("%s %s: the local model's address without a path, such as http://127.0.0.1:11434" % (what, url))
    if u.scheme == "http" and u.hostname not in ("localhost", "::1") and not u.hostname.startswith("127."):
        bad("%s %s: plain HTTP only to a loopback address (127.0.0.1, localhost): every question goes there. A model on another machine needs https, or a tunnel to this one" % (what, url))
    return "%s://%s" % (u.scheme, u.netloc)

def model_name(m):
    # Пусто — не названо; названное — одной строкой, как его пишет API.
    return m == "" or (m.strip() == m and len(m) <= 200 and m.isprintable())

def default_model(p):
    return p.get("default_model") or (p.get("models") or [""])[0]

def number(text, what, low, high):
    if not text.isdigit() or not low <= int(text) <= high:
        bad("%s %s: a number from %d to %d" % (what, text, low, high))

def plan(old_path, new_path, server_path, pairs):
    # План установки: записанное прошлым запуском, поверх — названное сейчас.
    p = load(old_path) if os.path.exists(old_path) else {}
    had_cloud = bool(p.get("cloud"))
    lists = {}
    for pair in pairs:
        k, v = pair.split("=", 1)
        if k.endswith("+"):
            lists.setdefault(k[:-1], []).append(v)
        else:
            p[k] = v
    p.update(lists)
    if p.pop("no_terms", None):
        p["terms"] = []
    for w in p.get("terms") or []:
        if len(w.strip()) < 3:
            bad("--term %r: at least 3 letters" % w)
    srv = load(server_path)
    if not srv.get("gateway") or not srv.get("names"):
        bad("%s names no address of the gateway: run install-server.sh --name NAME (or --letsencrypt NAME) first. The chat calls the gateway by the name in its certificate" % server_path)
    if p.get("image", IMAGE) != IMAGE and not any(x.startswith("image=") for x in pairs):
        print("== NOTE: the chat stays at the image of the last run, %s; this version of the script was checked with %s. --image %s moves the chat to it" % (p["image"], IMAGE, IMAGE), file=sys.stderr)
    p.setdefault("image", IMAGE)
    p.setdefault("port", "443")
    p.setdefault("cloud_group", "cloud")
    p.setdefault("cloud_limit", "50")
    p.setdefault("language", "en")
    p.setdefault("signup", "0")
    p.setdefault("builtin_tools", "0")
    p.setdefault("name", srv["names"][0])
    host(p["name"], "--name")
    if not p.get("admin"):
        bad("--admin EMAIL: the chat's first administrator, such as admin@office.example (the script makes the account and prints its password)")
    if not EMAIL.match(p["admin"]):
        bad("--admin %s: an email such as admin@office.example" % p["admin"])
    p["admin"] = p["admin"].lower()
    p.setdefault("domain", p["admin"].split("@", 1)[1])
    if not DNS.match(p["domain"]) or "." not in p["domain"]:
        bad("--domain %s: the domain of the people's emails, such as office.example" % p["domain"])
    if not p.get("local_model"):
        bad("--local-model URL: the office's own model, such as http://127.0.0.1:11434 (Ollama)")
    if p.get("embeddings_url") and not p.get("embeddings"):
        bad("--embeddings-url goes with --embeddings MODEL")
    if p.get("embeddings"):
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,199}", p["embeddings"]):
            bad("--embeddings %s: the name of an embedding model of Ollama, such as bge-m3" % p["embeddings"])
        p["embeddings_url"] = local_model(p.get("embeddings_url") or "http://127.0.0.1:11434", "--embeddings-url")
    p["local_model"] = local_model(p["local_model"])
    if p.get("cloud"):
        u = urlsplit(p["cloud"])
        if u.scheme not in ("http", "https") or not u.hostname or u.query or u.fragment or u.username:
            bad("--cloud %s: the address of a model API with its path, such as https://api.openai.com/v1" % p["cloud"])
        if u.scheme == "http" and u.hostname not in ("localhost", "::1") and not u.hostname.startswith("127."):
            bad("--cloud %s: plain HTTP only to a loopback address (a proxy to the cloud on this machine, such as LiteLLM); a model API on the network needs https" % p["cloud"])
        p["cloud"] = p["cloud"].rstrip("/")
        if not p["cloud_group"] or "," in p["cloud_group"] or "%" in p["cloud_group"]:
            bad("--cloud-group %s: the group's name as in Open WebUI, without a comma or a %%" % p["cloud_group"])
        number(p["cloud_limit"], "--cloud-limit", 1, 1000000)
        if not model_name(p.get("private_model", "")):
            bad("--private-model %r: the model's name as the local model lists it, such as qwen3:8b" % p["private_model"])
        # Замена облаку, пока оно не отвечает (when_down; DECISIONS, п. 148):
        # у нового маршрута есть, а у того, что стоял раньше, без просьбы ничего
        # не меняется.
        p.setdefault("when_down", "0" if had_cloud else "1")
    elif "cloud_models" in lists or any(pair.split("=", 1)[0] in ("cloud_group", "cloud_limit", "private_model", "when_down") for pair in pairs):
        bad("--cloud-model, --private-model, --local-when-down, --cloud-group and --cloud-limit go with --cloud, the address of a model API")
    for what, names in (("--model", p.get("models", [])), ("--cloud-model", p.get("cloud_models", [])), ("--default-model", [p.get("default_model", "")])):
        for m in names:
            if not model_name(m):
                bad("%s %r: a model's name as its API lists it, such as qwen3:8b" % (what, m))
    if "," in p.get("default_model", ""):
        bad("--default-model %s: one model, without a comma" % p["default_model"])
    number(p["port"], "--port", 1, 65535)
    if p["language"] not in ("en", "ru"):
        bad("--language %s: en or ru" % p["language"])
    save(new_path, p)

def models_check(plan_path, key_file):
    # Имена моделей сверяются со списком своей модели: под каким именем шлюз
    # шлёт ей то, что увёл от облака (--private-model: личное, служебные
    # запросы чата; модель, которая отвечает только на свои имена, как Ollama,
    # имени модели облака не знает), какие из её моделей чат показывает
    # (--model) и с какой начинается новый разговор (--default-model).
    p = load(plan_path)
    base, cloud = p["local_model"], p.get("cloud", "")
    private, shown, default = p.get("private_model", ""), p.get("models", []), p.get("default_model", "")
    if not (cloud or shown or default):
        return
    ids, why = None, ""
    try:
        req = urllib.request.Request(base + "/v1/models")
        if key_file:
            req.add_header("Authorization", "Bearer " + one_line(key_file))
        with open_url(req, 20) as r:
            ids = [str(m.get("id", "")) for m in json.loads(r.read().decode("utf-8")).get("data", [])]
    except (OSError, ValueError, AttributeError) as e:
        why = str(e)
    lists = "" if ids is None else " The model at %s lists: %s." % (base, ", ".join(ids) or "nothing")
    if cloud and not private:
        bad("--private-model ID: the office's model that answers instead of the cloud (what is private in a question to the cloud, and the titles of the conversations there), by its name at the local model." + lists)
    named = ([private] if cloud else []) + shown
    if ids is None:
        if named or default:
            print("   the office's model at %s does not give its list (%s): the names %s are not checked" % (base, why, ", ".join(named + [default] if default else named)))
        return
    anything = any("*" in i for i in ids)
    for what, name in [("--private-model", private)] * bool(cloud) + [("--model", m) for m in shown]:
        if name not in ids and not anything:
            bad("%s %s: the office's model at %s has no model of this name.%s" % (what, name, base, lists))
    if default:
        local = shown or ids
        if default in local or (not shown and anything):
            return
        if cloud and default in p.get("cloud_models", []):
            return
        if cloud and not p.get("cloud_models") and default not in ids:
            print("   --default-model %s: not a model of the office's own; the chat shows it if the cloud lists it, which is not checked here" % default)
            return
        shows = ", ".join(local + p.get("cloud_models", [])) if cloud else ", ".join(local)
        bad("--default-model %s: not a model the chat shows; it shows %s" % (default, shows))

def get(path, key):
    v = load(path).get(key, "")
    for line in (v if isinstance(v, list) else [v] if v != "" else []):
        print(line)

def gateway_host(server_path):
    return urlsplit(load(server_path)["gateway"]).hostname

def sha(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()

def rules_of(path):
    # Файл правил, только что созданный пустым, — пустые правила.
    return {} if os.path.getsize(path) == 0 else load(path)

def mine(x):
    # Своё у этого скрипта в файле правил: правила шлюза (служба llm) и
    # группа cloud. Правила других служб (серверов баз, п. 118) и их группы
    # пишут не здесь.
    return isinstance(x, dict) and (x.get("service") == "llm" if "service" in x else x.get("name") == "cloud")

def rules_sha(path):
    # Отпечаток своего в файле: правка чужих правил его не меняет.
    v = rules_of(path)
    own = {"groups": [g for g in v.get("groups") or [] if mine(g)], "rules": [r for r in v.get("rules") or [] if mine(r)]}
    return hashlib.sha256(json.dumps(own, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()

def has_llm(path):
    return any(mine(r) for r in rules_of(path).get("rules") or [])

def write_rules(path, plan_path, gate_conf):
    # Правила: своя модель — всем, кого шлюз пускает; облако — группе чата, с
    # пределом в сутки, личное — к своей модели. Прочие маршруты шлюза (Claude
    # Code, Codex) — всем, как было без файла правил. Правила других служб и
    # их группы остаются, как были, после правил шлюза.
    p = load(plan_path)
    groups, out = [], []
    if p.get("cloud"):
        groups.append({"name": "cloud", "service_groups": [p["cloud_group"]]})
        out.append({"service": "llm", "who": "cloud", "route": "/cloud", "limit": "%s/day" % p["cloud_limit"], "private": "local"})
    out.append({"service": "llm", "who": "*", "route": "/local"})
    for r in load(gate_conf).get("routes") or DEFAULT_ROUTES:
        if r.get("path") not in OURS:
            out.append({"service": "llm", "who": "*", "route": r["path"]})
    v = rules_of(path)
    groups += [g for g in v.get("groups") or [] if not mine(g)]
    out += [r for r in v.get("rules") or [] if not mine(r)]
    save(path, {"groups": groups, "rules": out})

def term_key(w):
    # Слова сравниваются так же, как их ищет шлюз: без пробелов по краям и
    # без учёта регистра (llmgate, newScanner).
    return w.strip().lower()

def merge_terms(current, before, now, others):
    # Слова компании в настройках шлюза — одни на всех, кто их пишет: этот
    # скрипт, install-server.sh и администратор руками. Скрипт убирает только
    # свои слова прошлого запуска (before), которых нет ни среди своих теперь
    # (now), ни у другого установщика (others), и дописывает свои; записанные
    # слова другого установщика возвращаются, если их в настройках нет
    # (install-server.sh --force); остальные остаются. Прежде каждый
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
    # Свои слова установщика из его файла (chat.json, server-terms.json у
    # install-server.sh); нет файла, слов или файл не читается — никаких.
    # Слово короче трёх букв шлюз не примет: такое не берётся и в чужом
    # списке, иначе один неверный файл остановил бы шлюз.
    try:
        v = load(path)
    except (OSError, ValueError, SystemExit):
        return []
    return [w for w in (v.get("terms") or []) if isinstance(w, str) and len(w.strip()) >= 3] if isinstance(v, dict) else []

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

def gate(path, plan_path, rules_path, key_file, before_path, others_path):
    p = load(plan_path)
    g = load(path)
    base = p["local_model"]
    routes = [r for r in (g.get("routes") or [dict(r) for r in DEFAULT_ROUTES]) if r.get("path") not in OURS]
    routes.append({"path": "/local", "api": "openai", "upstream": base + "/v1", "local": True})
    if p.get("cloud"):
        routes.append({"path": "/cloud", "api": "openai", "upstream": p["cloud"], "private": base + "/v1", "private_model": p["private_model"],
                       **({"when_down": "local"} if p["when_down"] == "1" else {})})
    g["routes"] = routes
    private = dict(g.get("private") or {})
    if key_file:
        private["key"] = key_file
    current = list(private.get("terms") or [])
    before, now = terms_of(before_path), list(p.get("terms") or [])
    held = []
    if os.path.exists(others_path):
        others = terms_of(others_path)
    else:
        # install-server.sh своих слов на этой машине ещё не записал
        # (установка старше server-terms.json): любое слово проверки может
        # быть и его — прежние установщики писали список целиком, и слово
        # сервера могло быть и в списке чата. Ни одно не убирается: иначе
        # запрос с ним ушёл бы в облако (P-865).
        others = []
        mine = {term_key(w) for w in now}
        held = [w for w in current if term_key(w) not in mine]
    terms = merge_terms(current, before, now, others + held)
    if terms:
        private["terms"] = terms
    else:
        private.pop("terms", None)
    if private:
        g["private"] = private
    else:
        g.pop("private", None)
    say_terms(terms, now, others, before, "install-server.sh")
    left = [w for w in before if term_key(w) in {term_key(x) for x in held}]
    if left:
        print("== %s: taken off this script's words, but they stay in the check: install-server.sh has not recorded its own words on this machine yet, and they may be among them. Its run with --term (its list) or --no-term takes off those that are not its" % ", ".join(left), file=sys.stderr)
    g.setdefault("policy", rules_path)
    g["chat_language"] = p["language"]
    if p.get("contact"):
        g["chat_contact"] = p["contact"]
    if any(r.get("private") for r in routes):
        g["chat_note"] = True
    save(path, g)
    print(g["policy"])

def env(path, plan_path, server_path, token_file, session_file, cloud_key_file, local_key_file, bundle):
    # Пароль первого администратора — из среды, а не из аргументов: их видит
    # любой пользователь машины (ps, /proc/PID/cmdline), среду — только
    # root (P-867).
    password = os.environ.get("ES_CHAT_PASSWORD", "")
    # Настройки Open WebUI. ENABLE_PERSISTENT_CONFIG=False: подключения к
    # шлюзу (адрес, токен службы, заголовки) при каждом запуске берутся
    # отсюда, а не из базы, где их оставил прошлый запуск.
    p, srv = load(plan_path), load(server_path)
    gw = srv["gateway"]
    headers = {"x-es-token": one_line(token_file), "X-OpenWebUI-Task": "{{TASK}}",
               "X-OpenWebUI-User-Groups": "{{USER_GROUPS}}", "X-OpenWebUI-User-Group-Ids": "{{USER_GROUP_IDS}}"}
    urls, keys = [gw + "/local"], [one_line(local_key_file) if local_key_file else "none"]
    configs = {"0": {"enable": True, "headers": headers}}
    if p.get("models"):
        configs["0"]["model_ids"] = p["models"]
    if p.get("cloud"):
        urls.append(gw + "/cloud")
        keys.append(one_line(cloud_key_file))
        configs["1"] = {"enable": True, "headers": headers}
        if p.get("cloud_models"):
            configs["1"]["model_ids"] = p["cloud_models"]
    for k in keys:
        if not k or ";" in k or any(c.isspace() for c in k):
            bad("a key of a model: one line without spaces and ';' is expected")
    url = "https://" + host(p["name"], "--name") + ("" if p["port"] == "443" else ":" + p["port"])
    lines = [
        "# Written by install-chat.sh of evidencestore; its next run writes it anew.",
        "# Your own settings of Open WebUI go into extra.env next to it.",
        "HOST=0.0.0.0",
        "PORT=" + p["port"],
        "WEBUI_URL=" + url,
        "WEBUI_SECRET_KEY=" + one_line(session_file),
        "ENABLE_PERSISTENT_CONFIG=False",
        "ENABLE_SIGNUP=" + ("True" if p["signup"] == "1" else "False"),
        "DEFAULT_USER_ROLE=pending",
        "ENABLE_OLLAMA_API=False",
        "ENABLE_OPENAI_API=True",
        "OPENAI_API_BASE_URLS=" + ";".join(urls),
        "OPENAI_API_KEYS=" + ";".join(keys),
        "OPENAI_API_CONFIGS=" + json.dumps(configs, ensure_ascii=False, separators=(",", ":")),
        "ENABLE_FORWARD_USER_INFO_HEADERS=True",
        "BYPASS_MODEL_ACCESS_CONTROL=True",
        # Сотруднику — одна модель в разговоре (P-827): в режиме «Compare»
        # списка моделей щелчок добавляет модель, а не заменяет, и на вопрос
        # отвечают обе — вопрос идёт и в облако. У администратора режим
        # остаётся; группа с правом chat.multiple_models вернёт его своим.
        "USER_PERMISSIONS_CHAT_MULTIPLE_MODELS=False",
        "AIOHTTP_CLIENT_SSL_CERT_FILE=" + bundle,
        "WEBUI_ADMIN_EMAIL=" + p["admin"],
        "WEBUI_ADMIN_NAME=Administrator",
        # Наружу чат не ходит: модель чтения документов — из папки данных (её
        # туда кладёт этот скрипт из образа), без проверки новых версий и без
        # каталога расширений (P-913).
        "OFFLINE_MODE=True",
        # Вопрос с документом должен войти в окно своей модели — 4096 токенов
        # у Ollama по умолчанию, а иначе начало отрезается, и модель отвечает,
        # не видя его (P-920). Документ короче порога чат кладёт в вопрос
        # целиком (у Open WebUI порог — 50 000 знаков, около 15 000 токенов):
        # длиннее 8000 знаков — только найденные куски, и их пять, а не десять
        # (десять по 1024 знака — около 3500 токенов).
        "RAG_FULL_TEXT_THRESHOLD=8000",
        "RAG_TOP_K=5",
        # Слова для поиска — сам вопрос: без лишнего запроса к модели перед
        # каждым вопросом с документом (P-923).
        "ENABLE_RETRIEVAL_QUERY_GENERATION=False",
    ]
    # Модель векторов — у Ollama (--embeddings): встроенная модель образа
    # знает английский, а русский и казахский читает плохо.
    if p.get("embeddings"):
        lines += ["RAG_EMBEDDING_ENGINE=ollama", "RAG_EMBEDDING_MODEL=" + p["embeddings"],
                  "RAG_OLLAMA_BASE_URL=" + p["embeddings_url"]]
    # Модель нового разговора. Выбор человека на странице нового разговора
    # Open WebUI не хранит (только «Set as default» и выбор внутри
    # разговора), и без DEFAULT_MODELS после обновления страницы стоит первая
    # модель списка, какая бы ни была.
    default = default_model(p)
    if default:
        lines.append("DEFAULT_MODELS=" + default)
    # Свои инструменты (заметки, прошлые разговоры, базы знаний, время…) Open
    # WebUI 0.14 описывает модели в каждом вопросе из браузера — около 4000
    # токенов. Окно малой модели (у Ollama по умолчанию — 4096) описания
    # занимают целиком и вытесняют сам вопрос (P-907): выключены, пока о них не
    # просят. Но ими же модель читает документы, и без них одних чат молча
    # оставил бы её без приложенного файла и без знаний помощника. Поэтому
    # найденное в них он кладёт в вопрос сам: file_context — документы, legacy
    # — ещё и базы знаний помощников. file_context нужен и при legacy: для
    # модели, которой в чате поставили Native (подключения к базам). Настройки
    # самой модели главнее обеих строк.
    if p["builtin_tools"] != "1":
        lines.append('DEFAULT_MODEL_METADATA={"capabilities":{"builtin_tools":false,"file_context":true}}')
        lines.append('DEFAULT_MODEL_PARAMS={"function_calling":"legacy"}')
    if password:
        lines.append("WEBUI_ADMIN_PASSWORD=" + password)
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print(url)

def no_password(path):
    with open(path, encoding="utf-8") as f:
        lines = [line for line in f if not line.startswith("WEBUI_ADMIN_PASSWORD=")]
    with open(path, "w", encoding="utf-8") as f:
        f.writelines(lines)

def unverified():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx

def call(port, path, body=None, token=""):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request("https://127.0.0.1:%s%s" % (port, path), headers=headers,
                                 data=json.dumps(body).encode() if body is not None else None)
    with open_url(req, 60, unverified()) as r:
        return json.loads(r.read().decode("utf-8"))

def health(port, seconds):
    # Open WebUI отвечает по HTTPS: первый запуск заводит базу и идёт дольше.
    last = ""
    for _ in range(int(seconds)):
        try:
            if call(port, "/health").get("status"):
                return 0
        except (OSError, ValueError) as e:
            last = str(e)
        time.sleep(1)
    print(last)
    return 1

def names_it(port, name):
    # Сертификат, который чат отдаёт, против имени, которым его зовут
    # браузеры: корнем — он сам, так что отказ — только из-за имени или срока.
    try:
        with socket.create_connection(("127.0.0.1", int(port)), timeout=10) as raw:
            with unverified().wrap_socket(raw) as c:
                leaf = ssl.DER_cert_to_PEM_cert(c.getpeercert(binary_form=True))
        ctx = ssl.create_default_context(cadata=leaf)
        ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
        with socket.create_connection(("127.0.0.1", int(port)), timeout=10) as raw:
            with ctx.wrap_socket(raw, server_hostname=name) as c:
                print("   %s: the certificate names it and is good until %s" % (name, c.getpeercert().get("notAfter", "?")))
        return 0
    except ssl.SSLCertVerificationError as e:
        if e.verify_code in (62, 63, 64):
            print("   %s: the server's certificate does NOT name it: a browser that opens the chat as %s will warn and refuse" % (name, name))
            return 1
        print("   %s: the certificate is not checked: %s" % (name, e.verify_message))
        return 2
    except OSError as e:
        print("   %s: no answer over TLS on port %s: %s" % (name, port, e))
        return 2

def models(port, email):
    # Вход администратором и список моделей: его чат получает через шлюз —
    # токен службы, адрес, имя шлюза и сертификат проверены разом. Пароль —
    # из среды (P-867).
    password = os.environ.get("ES_CHAT_PASSWORD", "")
    try:
        token = call(port, "/api/v1/auths/signin", {"email": email, "password": password})["token"]
        ids = [m.get("id", "?") for m in call(port, "/api/models", token=token).get("data", [])]
    except (OSError, ValueError, KeyError) as e:
        print("   the chat's list of models is not read: %s" % e)
        return 2
    if not ids:
        print("   the chat got NO models through the gateway: journalctl -u esgate and journalctl -u eschat say why")
        return 1
    print("   the chat sees through the gateway: " + ", ".join(ids))
    return 0

def busy(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind(("0.0.0.0", int(port)))
    except OSError:
        return 0
    finally:
        s.close()
    return 1

def note(server_path, url):
    v = load(server_path)
    v["chat"] = url
    save(server_path, v)

def listed(users_path, name):
    return 0 if name in [u.get("name") for u in load(users_path).get("users", [])] else 1

def nets_of(items):
    # Адреса from как подсети: адрес — подсеть из него одного, IPv4 в записи
    # IPv6 — как IPv4 (так их читает шлюз, users.ParseFrom). Чего не
    # разобрать, того нет.
    out = []
    for x in items:
        try:
            n = ipaddress.ip_network(str(x).strip(), strict=False)
        except ValueError:
            continue
        if n.version == 6 and n.network_address.ipv4_mapped is not None and n.prefixlen >= 96:
            n = ipaddress.ip_network("%s/%d" % (n.network_address.ipv4_mapped, n.prefixlen - 96), strict=False)
        out.append(n)
    return out

def covers(have, want):
    # Каждый адрес want пускает список have: он в нём или в его подсети.
    nets = nets_of(have)
    return all(any(w.version == n.version and w.subnet_of(n) for n in nets) for w in nets_of(want))

def service_from(users_path, name, want):
    # Адреса службы чата в списке сотрудников (from) — те, с которых чат
    # придёт к шлюзу теперь: адрес шлюза сменился (первое --name сервера) —
    # и чат ходит к нему с другого адреса. Прежде запись службы с прежним
    # from оставалась, и шлюз отказывал чату на каждый вопрос (P-868).
    # Список, который эти адреса и так пускает (расширенный руками: подсеть,
    # адрес моста Docker), остаётся как есть; иной заменяется, и прежний
    # печатается. Токен службы не меняется; список пишется новым файлом и
    # встаёт на место переименованием (шлюз перечитывает его на ходу), а если
    # users.json — ссылка, то на место файла, на который она ведёт. exit 3 —
    # менять нечего.
    v = load(users_path)
    people = v.get("users") if isinstance(v, dict) else None
    if not isinstance(people, list):
        bad("%s: no list of users" % users_path)
    want = [w for w in want.split(",") if w]
    for u in people:
        if isinstance(u, dict) and u.get("name") == name:
            old = u.get("from") or []
            if covers(old, want):
                return 3
            u["from"] = want
            print(",".join(str(x) for x in old) or "none")
            break
    else:
        return 3
    users_path = os.path.realpath(users_path)
    st = os.stat(users_path)
    tmp = "%s.tmp-%d" % (users_path, os.getpid())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(json.dumps(v, ensure_ascii=False, indent=2) + "\n")
            f.flush()
            os.fchown(f.fileno(), st.st_uid, st.st_gid)
            os.fchmod(f.fileno(), st.st_mode & 0o777)
            os.fsync(f.fileno())
        os.replace(tmp, users_path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    return 0

a = sys.argv[2:]
cmd = sys.argv[1]
if cmd == "plan":
    plan(a[0], a[1], a[2], a[3:])
elif cmd == "get":
    get(a[0], a[1])
elif cmd == "default-model":
    print(default_model(load(a[0])))
elif cmd == "models-check":
    models_check(a[0], a[1])
elif cmd == "gateway-host":
    print(gateway_host(a[0]))
elif cmd == "is-ip":
    try:
        ipaddress.ip_address(a[0])
    except ValueError:
        sys.exit(1)
elif cmd == "sha":
    print(sha(a[0]))
elif cmd == "rules-sha":
    print(rules_sha(a[0]))
elif cmd == "has-llm":
    sys.exit(0 if has_llm(a[0]) else 1)
elif cmd == "rules":
    write_rules(*a)
elif cmd == "gate":
    gate(*a)
elif cmd == "env":
    env(*a)
elif cmd == "no-password":
    no_password(a[0])
elif cmd == "health":
    sys.exit(health(*a))
elif cmd == "names-it":
    sys.exit(names_it(*a))
elif cmd == "models":
    sys.exit(models(*a))
elif cmd == "busy":
    sys.exit(busy(a[0]))
elif cmd == "note":
    note(*a)
elif cmd == "service-from":
    sys.exit(service_from(*a))
elif cmd == "listed":
    sys.exit(listed(*a))
elif cmd == "set":
    v = load(a[0])
    v[a[1]] = a[2]
    save(a[0], v)
PY

# План — до любой записи: записанное прошлым запуском и названное сейчас.
plan=$tmp/chat.json
python3 -I "$py" plan "$chat_json" "$plan" "$server" ${plan_args[@]+"${plan_args[@]}"} || exit 1
val() { python3 -I "$py" get "$plan" "$1"; }
name=$(val name) port=$(val port) image=$(val image) domain=$(val domain) admin=$(val admin)
cloud=$(val cloud) cloud_group=$(val cloud_group) cloud_limit=$(val cloud_limit)

for f in "$local_key" "$cloud_key"; do
	if [ -n "$f" ]; then
		[ -f "$f" ] || die "no file $f"
		[ "$(grep -c . "$f")" -eq 1 ] || die "$f: one line with the key is expected"
	fi
done
if [ -n "$cloud" ] && [ -z "$cloud_key" ] && [ ! -f "$chat_etc/cloud.key" ]; then
	die "--cloud-key FILE: the file with the key of $cloud, one line"
fi
if [ -z "$cloud" ] && [ -n "$cloud_key" ]; then die "--cloud-key goes with --cloud, the address of a model API"; fi
known_key=$local_key
if [ -z "$known_key" ] && [ -f "$chat_etc/local-model.key" ]; then known_key=$chat_etc/local-model.key; fi
python3 -I "$py" models-check "$plan" "$known_key" || exit 1
if ! systemctl is-active --quiet "$unit" 2>/dev/null && python3 -I "$py" busy "$port"; then
	die "the port $port is taken on this machine: --port N names another for the chat"
fi

# Шлюз чат зовёт именем из сертификата, а соединение идёт с адреса петли:
# по нему шлюз и узнаёт службу (from). Адресов петли два: имя localhost в
# контейнере ведёт и на ::1. Имя — адрес самой машины: соединение придёт с
# него.
gateway_name=$(python3 -I "$py" gateway-host "$server")
from=127.0.0.1,::1
add_host=(--add-host "$gateway_name:127.0.0.1")
if python3 -I "$py" is-ip "$gateway_name"; then
	add_host=()
	case $gateway_name in 127.* | ::1 | '[::1]') ;; *) from="$from,$gateway_name" ;; esac
fi

if ! docker image inspect "$image" >/dev/null 2>&1; then
	say "pulling $image (Open WebUI: a download of more than a gigabyte)"
	docker pull "$image" || die "the image $image is not pulled: the machine needs a way to its registry, or load the image by hand (docker load) and run this script again"
fi

say "the chat's settings in $chat_etc, its data in $data"
install -d -o root -g root -m 0700 "$chat_etc" "$chat_etc/ca" "$data"
# Модели, которыми чат читает документы и распознаёт речь, лежат в образе, в
# /app/backend/data/cache, а папка данных встаёт на их место: с папкой без них
# чат при первом запуске качал бы модель с huggingface.co, а без интернета не
# читал бы документов вовсе (P-913). Папка данных без них получает то, что в
# образе (своё в ней не заменяется); наружу за моделью чат больше не ходит
# (OFFLINE_MODE).
if [ ! -d "$data/cache/embedding" ]; then
	seeded=$(docker run --rm --network none --entrypoint sh -v "$data:/seed" "$image" -c \
		'[ -d /app/backend/data/cache ] || exit 0; mkdir -p /seed/cache && cp -an /app/backend/data/cache/. /seed/cache/ && echo copied') ||
		die "the models the image $image keeps in /app/backend/data/cache are not copied into $data (the reason is above)"
	if [ "$seeded" = copied ]; then
		say "the chat's data folder $data gets the models the image keeps, the one that reads documents among them: the chat downloads nothing"
	fi
fi
if [ ! -e "$chat_etc/session.key" ]; then
	(umask 077 && python3 -I -c 'import secrets; print(secrets.token_urlsafe(48))' >"$chat_etc/session.key")
fi
if [ -n "$cloud_key" ]; then install -o root -g root -m 0600 "$cloud_key" "$chat_etc/cloud.key"; fi
local_key_file=""
if [ -n "$local_key" ]; then
	# Ключ локальной модели у шлюза один: его получает каждый запрос с личным,
	# и запросы агентов (install-server.sh --local-model-key) тоже (P-865).
	if [ -f "$etc/esgate/local-model.key" ] && ! cmp -s "$local_key" "$etc/esgate/local-model.key"; then
		say "the local model's key $etc/esgate/local-model.key is replaced: the gateway sends it with every private request, of the agents' routes too"
	fi
	# Файл — уже он сам: install на себя же отказывает.
	[ "$local_key" -ef "$etc/esgate/local-model.key" ] || install -o root -g esgate -m 0640 "$local_key" "$etc/esgate/local-model.key"
	[ "$local_key" -ef "$chat_etc/local-model.key" ] || install -o root -g root -m 0600 "$local_key" "$chat_etc/local-model.key"
fi
if [ -f "$chat_etc/local-model.key" ]; then local_key_file=$chat_etc/local-model.key; fi
if [ ! -e "$extra_env" ]; then
	printf '%s\n' "# Your own settings of Open WebUI, one NAME=value a line; they win over open-webui.env." \
		"# install-chat.sh never touches this file. After a change: systemctl restart $unit" >"$extra_env"
	chmod 0600 "$extra_env"
fi

# Служба чата в списке сотрудников: называет шлюзу человека по его email и
# его группы, и только с этой машины.
token_file=$chat_etc/service.token
if [ "$force" -eq 1 ] || [ ! -s "$token_file" ] || ! python3 -I "$py" listed "$users" "$service" ||
	[ "$domain" != "$(python3 -I "$py" get "$chat_json" domain 2>/dev/null || true)" ]; then
	if python3 -I "$py" listed "$users" "$service"; then
		"$programs/esgate" users revoke -file "$users" -name "$service" 2>/dev/null
	fi
	if ! (umask 077 && "$programs/esgate" users add -file "$users" -name "$service" -access llm \
		-vouches X-OpenWebUI-User-Email -from "$from" -domain "$domain" \
		-groups X-OpenWebUI-User-Groups -group-ids X-OpenWebUI-User-Group-Ids >"$token_file" 2>"$tmp/err"); then
		cat "$tmp/err" >&2
		die "the chat's service is not added to $users"
	fi
	chown root:evidencestore "$users"
	chmod 0640 "$users"
	say "the chat's service $service on the users file: it names people by an email of $domain, and only from this machine ($from)"
else
	# Адрес шлюза сменился — чат придёт к нему с другого адреса: from службы
	# — нынешний, иначе шлюз отказывал бы ей на каждый вопрос (P-868).
	rc=0
	was=$(python3 -I "$py" service-from "$users" "$service" "$from") || rc=$?
	case $rc in
	0) say "the chat's service $service on the users file comes from $from now, in place of $was: the chat reaches the gateway from these addresses (addresses added by hand are kept only while they let these in)" ;;
	3) ;;
	*) die "the addresses of the chat's service $service on $users are not updated (the reason is above)" ;;
	esac
fi

# Настройки шлюза: маршруты, правила, слова для сотрудника. Прежний файл
# остаётся рядом, и с настройками, которые шлюз не примет, возвращается.
cp -p "$gate_conf" "$tmp/gate.before"
policy=$(python3 -I "$py" gate "$gate_conf" "$plan" "$rules" "${local_key:+$etc/esgate/local-model.key}" "$chat_json" "$etc/server-terms.json")
if [ "$policy" != "$rules" ]; then
	say "the gateway's settings name a rules file of their own ($policy): it is kept. It needs a rule that lets the chat's people use /local${cloud:+ and /cloud}"
else
	# Правила шлюза, которые писал этот скрипт и никто не правил, пишутся
	# заново, а правленые руками остаются; правил шлюза в файле нет (файл
	# завёл установщик сервера базы) — дописываются. Правила других служб
	# остаются всегда. Файл читают все службы установки (группа evidencestore):
	# шлюз и серверы баз. Прежний отпечаток (rules_sha256) — всего файла.
	if [ "$force" -eq 1 ] || [ ! -e "$rules" ] || ! python3 -I "$py" has-llm "$rules" ||
		[ "$(python3 -I "$py" sha "$rules")" = "$(python3 -I "$py" get "$chat_json" rules_sha256 2>/dev/null || true)" ] ||
		[ "$(python3 -I "$py" rules-sha "$rules")" = "$(python3 -I "$py" get "$chat_json" rules_llm_sha256 2>/dev/null || true)" ]; then
		[ -e "$rules" ] || install -o root -g evidencestore -m 0640 /dev/null "$rules"
		python3 -I "$py" rules "$rules" "$plan" "$gate_conf"
		say "the rules $rules: the office's model for everyone the chat names${cloud:+, the cloud for the group \"$cloud_group\" of the chat, $cloud_limit questions a day each}"
		# Отпечаток — только своих правил, которые скрипт сейчас написал: у
		# правленых руками остаётся прежний, и они остаются и на следующих
		# запусках (P-853), а не только на первом после правки.
		python3 -I "$py" set "$plan" rules_llm_sha256 "$(python3 -I "$py" rules-sha "$rules")"
	else
		say "the gateway's rules in $rules were changed by hand and are kept (--force writes them anew). They need a rule that lets the chat's people use /local${cloud:+ and /cloud}"
	fi
	chown root:evidencestore "$rules"
	chmod 0640 "$rules"
fi
if ! cmp -s "$gate_conf" "$tmp/gate.before"; then
	say "the gateway's settings $gate_conf, checked as at a start (esgate -check)"
	if ! as_user esgate "$programs/esgate" -config "$gate_conf" -check >"$tmp/check" 2>&1; then
		sed 's/^/   /' "$tmp/check"
		cat "$tmp/gate.before" >"$gate_conf"
		die "the gateway does not start with the chat's routes (the reason is above): $gate_conf is as it was, and nothing is restarted"
	fi
	grep -E '^(route|ok)' "$tmp/check" | sed 's/^/   /' || true
	say "restarting esgate: its routes changed"
	systemctl restart esgate
	sleep 2
	[ "$(state_of esgate)" = active ] || die "esgate does not run with the new settings: journalctl -u esgate"
fi

# Первый запуск на пустых данных заводит администратора: пароль — отсюда,
# показывается один раз и в настройках не остаётся.
if [ ! -e "$data/webui.db" ]; then
	password=$(python3 -I -c 'import secrets; print(secrets.token_urlsafe(12))')
fi
bundle=/etc/evidencestore-chat-ca/bundle.crt
[ -e "$env_file" ] || install -o root -g root -m 0600 /dev/null "$env_file"
url=$(ES_CHAT_PASSWORD=$password python3 -I "$py" env "$env_file" "$plan" "$server" "$token_file" "$chat_etc/session.key" "$chat_etc/cloud.key" "$local_key_file" "$bundle")
install -o root -g root -m 0600 "$plan" "$chat_json"
if [ "$(val builtin_tools)" = 1 ]; then
	say "Open WebUI offers the models its own tools (--builtin-tools): they need models with a large window; --no-builtin-tools turns them off"
else
	say "Open WebUI's own tools (notes, past conversations, the time and others) are off: in a small model's window they push the question out. Documents and knowledge bases reach the model as text in the question. --builtin-tools offers the tools to the models"
fi

# Запрет автоперевода страницы чата (P-828): Open WebUI отдаёт её с
# lang="en", и браузер, который переводит с английского, переводит её, а
# подменённые переводчиком надписи страница больше не меняет — на кнопке одна
# модель, выбрана другая. index.html подключает /static/loader.js (в образе —
# пустая заготовка): установщик кладёт туда свой.
cat >"$chat_etc/loader.js" <<'EOF'
// Written by install-chat.sh of evidencestore; its next run writes it anew.
// Keeps the browser from translating the chat's page: a translated page stops
// showing what changes on it, such as the model chosen.
(function () {
	var d = document.documentElement;
	d.setAttribute('translate', 'no');
	d.classList.add('notranslate');
	if (!document.querySelector('meta[name="google"]')) {
		var m = document.createElement('meta');
		m.name = 'google';
		m.content = 'notranslate';
		document.head.appendChild(m);
	}
})();
EOF
chmod 0644 "$chat_etc/loader.js"

# Запуск контейнера — скриптом: перед каждым запуском он собирает корни,
# которым чат верит (корни машины и УЦ установки, если сертификат свой).
docker_bin=$(command -v docker)
{
	cat <<EOF
#!/bin/sh
# Written by install-chat.sh of evidencestore; its next run writes it anew.
# Starts Open WebUI, the employees' chat: systemctl start $unit.
set -eu
# The CAs the chat trusts when it calls the gateway: the machine's own and,
# when the server's certificate was made by install-server.sh, its CA.
: >$chat_etc/ca/bundle.crt
for f in /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt $etc/tls/office-ca.crt; do
	if [ -f "\$f" ]; then cat "\$f" >>$chat_etc/ca/bundle.crt; fi
done
# Without any, Open WebUI keeps the CAs it comes with.
[ -s $chat_etc/ca/bundle.crt ] || rm -f $chat_etc/ca/bundle.crt
$docker_bin rm -f $container >/dev/null 2>&1 || true
exec $docker_bin run --rm --name $container --network host \\
EOF
	if [ ${#add_host[@]} -gt 0 ]; then printf '\t%s %s \\\n' "${add_host[@]}"; fi
	cat <<EOF
	--env-file $env_file --env-file $extra_env \\
	-v $data:/app/backend/data \\
	-v $etc/tls:/etc/evidencestore/tls:ro \\
	-v $chat_etc/ca:/etc/evidencestore-chat-ca:ro \\
	-v $chat_etc/loader.js:/app/build/static/loader.js:ro \\
	$image bash start.sh --ssl-certfile /etc/evidencestore/tls/tls.crt --ssl-keyfile /etc/evidencestore/tls/tls.key \\
	--workers 1 --ws-per-message-deflate true
EOF
} >"$runner"
chmod 0700 "$runner"

cat >"$units/$unit.service" <<EOF
# Написано deploy/linux/install-chat.sh; при следующем запуске пишется заново.
[Unit]
Description=eschat: Open WebUI, the employees' chat of evidencestore
Documentation=https://github.com/Nikolay1994Kaz/evidencestore
After=docker.service esgate.service network-online.target
Requires=docker.service
Wants=network-online.target
StartLimitIntervalSec=300
StartLimitBurst=5

[Service]
ExecStart=$runner
ExecStop=$docker_bin stop -t 20 $container
Restart=on-failure
RestartSec=10s
TimeoutStopSec=40s

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable "$unit" >/dev/null 2>&1

say "starting $unit (Open WebUI; a first start takes a minute or two)"
systemctl reset-failed "$unit" 2>/dev/null || true
systemctl restart "$unit" || true
# Ждём ответа по HTTPS до пяти минут; служба, которая упала или запускается
# уже который раз, — отказ сразу, с её журналом.
failed=1
for _ in $(seq 100); do
	if python3 -I "$py" health "$port" 3 >"$tmp/health"; then
		failed=0
		break
	fi
	case $(systemctl is-active "$unit" 2>/dev/null || true) in failed | inactive) break ;; esac
	restarts=$(systemctl show -p NRestarts --value "$unit" 2>/dev/null || true)
	case $restarts in '' | 0 | 1) ;; *) break ;; esac
done
if [ "$failed" -eq 1 ]; then
	printf '   %s does not answer on port %s: %s\n' "$unit" "$port" "$(cat "$tmp/health")"
	journalctl -u "$unit" -n 15 --no-pager 2>/dev/null | sed 's/^/     /' || true
	# Пароль администратора в настройках не остаётся. Базы чата нет — нет и
	# учётной записи, следующий запуск заведёт её с новым паролем; есть — чат
	# мог её завести, и пароль покажет first_admin_note на выходе.
	python3 -I "$py" no-password "$env_file"
	die "$unit does not run: the reason is above and in the journal (journalctl -u $unit). The settings are written: correct what is named and run this script again"
fi
printf '   %-10s %s\n' "$unit" "$(systemctl is-active "$unit" 2>/dev/null || true)"

cert_bad=0 wired=0
say "the chat's certificate, as the browsers will see it"
rc=0
python3 -I "$py" names-it "$port" "$name" || rc=$?
if [ "$rc" -eq 1 ]; then cert_bad=1; fi
if [ -n "$password" ]; then
	say "the chat's way to the models, through the gateway"
	rc=0
	ES_CHAT_PASSWORD=$password python3 -I "$py" models "$port" "$admin" || rc=$?
	if [ "$rc" -eq 1 ]; then wired=1; fi
fi
# Пароль администратора нужен только первому запуску: в настройках, которые
# читает следующий, его нет.
python3 -I "$py" no-password "$env_file"
python3 -I "$py" note "$server" "$url"

models_line="the office's own at $(val local_model)"
shown=$(val models | paste -sd , - | sed 's/,/, /g')
[ -z "$shown" ] || models_line="$models_line (the chat shows $shown)"
# Страницы администратора в Open WebUI 0.14 — в Settings. Чья почта у того,
# кто зарегистрировался сам, чат не проверяет (P-911): об этом — строкой рядом.
people_line="Settings > Users: add the people (their emails end with @$domain)" approve_line=""
if [ "$(val signup)" = 1 ]; then
	people_line="people register themselves and wait for approval: Settings > Users, press the role of the new one (pending > user)"
	approve_line="
Before approving:  Open WebUI takes any email and does not check whose it is: approve only those who told you themselves that they registered. The gateway refuses an email that is neither of @$domain nor on the users file"
fi
if [ -n "$cloud" ]; then
	models_line="$models_line; the cloud at $cloud for the chat's group \"$cloud_group\", $cloud_limit questions a day each (what is private in a question goes to the office's $(val private_model) instead)"
	if [ "$(val when_down)" = 1 ]; then
		models_line="$models_line; while the cloud does not answer, $(val private_model) answers for it"
	else
		models_line="$models_line; while the cloud does not answer, a question to it gets an error (--local-when-down: $(val private_model) answers for it)"
	fi
	people_line="$people_line; Settings > Groups: make the group \"$cloud_group\" and put there those who may ask the cloud"
fi
default=$(python3 -I "$py" default-model "$plan")
[ -z "$default" ] || models_line="$models_line; a new conversation starts with $default"
if [ -n "$password" ]; then
	admin_line="$admin, password (shown only now; change it after the first sign-in): $password"
	password_shown=1
else
	admin_line="$admin (the account of the first run)"
fi
cat <<EOF

The chat:          $url   log: journalctl -u $unit
Its administrator: $admin_line
The models:        $models_line
In the chat:       $people_line$approve_line
The manager's page shows the chat's questions under the people's names. An administrator of the chat can speak for any of them.
The firewall is not touched: open the port $port to the office's machines.
EOF
[ "$cert_bad" -eq 0 ] || die "the chat runs, but the server's certificate does not name $name: --name names one it has, or install-server.sh --new-cert --name ... makes a certificate with this name too"
[ "$wired" -eq 0 ] || die "the chat runs, but it got no models through the gateway (see above)"
