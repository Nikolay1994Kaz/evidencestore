#!/usr/bin/env bash
# Весь офисный сервер evidencestore на Linux одной командой: спрашивает, что
# нужно офису, показывает план и запускает установщики этой же папки
# (install-server.sh, install-mcp.sh, install-chat.sh, install-store.sh,
# install-monitoring.sh) в верном порядке. Сам он ничего не ставит: что и как,
# решают они. То же без вопросов — по файлу ответов (--answers), состояние —
# --status, обновление — --update (DECISIONS, п. 143). Копию сервера и сервер из
# копии (--backup, --restore, п. 149) делает install-backup.sh. Справка —
# install.sh --help.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
command -v python3 >/dev/null || {
	echo "install.sh: no python3 on this machine (Debian, Ubuntu: apt install python3)" >&2
	exit 1
}
py=$(mktemp)
trap 'rm -f "$py"' EXIT
cat >"$py" <<'PY'
import argparse, base64, configparser, contextlib, filecmp, glob, http.client, io, json, os, re, shlex, shutil, socket, ssl, subprocess, sys, time, urllib.request
from urllib.parse import urlsplit

HELP = """Installs the office server of evidencestore on Linux: the gateway before the
model APIs, the manager's page, the servers before databases and systems, the
page of approvals, the employees' chat, the evidence store and the graphs.

  sudo ./install.sh                        asks what the office needs, shows the plan, installs
  ./install.sh --template >office.ini      an answers file with comments, to fill in
  sudo ./install.sh --answers office.ini   the same without questions
  sudo ./install.sh --status               what is installed and whether it works
  sudo ./install.sh --update               the programs of this folder in place of the installed ones
  sudo ./install.sh --remove               deletes services and programs; the data stays
  sudo ./install.sh --backup FOLDER        a copy of this server now, and one every night
  sudo ./install.sh --restore FILE         on a clean machine: the server from such a copy

  --plan     with --answers: print the commands and stop
  --yes      do not ask before starting
  --bin DIR  the folder with the programs; the folder of this script by default

Run it again to add a database, a system or the chat: what is installed stays
as it is. The questions are few on purpose. Everything else is in the
installers this script calls, each with a --help of its own: install-server.sh,
install-mcp.sh, install-chat.sh, install-store.sh, install-monitoring.sh,
install-backup.sh (--backup and --restore take its parameters too).
"""

TEMPLATE = """# The office server of evidencestore: answers for
#     sudo ./install.sh --answers office.ini
# A line that begins with '#' is off. Keys and passwords are not written here:
# name the files they are in.

[office]
# How the machines of the office call this server: a DNS name, an address, or
# several with commas. The first one goes into the employees' files.
names = gate.office.example
# own: a certificate made here, with a CA of its own.
# letsencrypt: the one certbot keeps in /etc/letsencrypt/live (certbot_name).
# files: yours (tls_cert, tls_key).
certificate = own
#certbot_name = gate.office.example
#tls_cert = /root/gate.crt
#tls_key = /root/gate.key
# The first manager: sees the requests of every department.
manager = director

# The office's own model. Requests with something private go to it instead of
# the cloud. Without the section they go to the cloud and are only marked.
#[model]
#url = http://127.0.0.1:11434
#name = qwen3:8b
#key_file = /root/litellm.key
# Words that make a request private: names of customers, of projects.
#words = Romashka LLP, project Falcon
# yes: while the cloud does not answer, this model answers the agents (Claude
# Code, Codex) and the chat. no: they get an error. Without the line the chat has
# it and the agents do not.
#when_down = yes
# How many requests it answers at once: 1 for Ollama, unless OLLAMA_NUM_PARALLEL
# raises it. The others wait for their turn, what is private first. Without the
# line it gets everything that comes.
#requests = 1

# A PostgreSQL database agents work with. The name after 'postgres' goes into
# the access of the employees. A section for each database.
#[postgres pg-shop]
#title = Warehouse
#host = 127.0.0.1
#port = 5432
#database = shop
#tables = public.customers, public.orders
# Who may change data; everybody else the server lets in only reads.
#writers = ivanov, petrova
# A change of more rows than this waits for one of the approvers. They have a page in
# the browser, and a button there stops all agents at once. Without approve_over nothing
# waits for them, and the button is there.
#approve_over = 50
#approvers = petrova
# yes: make the server's role in the database now, as the user postgres of
# this machine. no: write the SQL to a file for the database's administrator.
#prepare = yes
# yes: the store also keeps the rows before and after every change, and an
# agent's action can be undone. Needs [store] and wal_level = logical.
#keep_changes = yes

# A system with an HTTP API: amocrm, bitrix24, jira, kaspi, moysklad, ozon,
# yandex-tracker, or a path to a description of your own.
#[system jira]
#kind = jira
#url = https://example.atlassian.net
# The keys the description asks for, each in a file of its own.
#secret.login = /root/jira.login
#value.org = 12345
#writers = ivanov
#approve_over = 0
#approvers = petrova

# 1C:Enterprise (docs/1c.md).
#[1c 1c-trade]
#url = https://1c.office.example/trade/hs/es
#user = esmcp
#password_file = /root/1c.password
#writers = ivanov

# The employees' chat (Open WebUI). Needs Docker, and [model] or cloud_url below.
#[chat]
#admin = admin@office.example
#models = qwen3:8b
#language = en
# People sign in with the company's account instead of a password of the chat: google,
# microsoft or oidc (docs/chat.md). Register the chat there first; its address of return
# is https://NAME/oauth/google/callback. microsoft needs sso_tenant, the number of the
# company's directory, and oidc sso_url, the address of the company's own sign-in. no
# opens the passwords again.
#sso = google
#sso_client_id = 1234.apps.googleusercontent.com
#sso_secret_file = /root/google.secret
# Whose emails need no line in [people] to ask the models: those of the administrator's
# domain, or of this one. none: only people of the list may ask.
#domain = office.example
# Which of the servers above people may work with in the chat: an assistant in its
# list of models finds and changes records there under their names, with their rights
# (docs/chat.md). The model it works on: without the line, the one a new conversation
# starts with.
#databases = pg-shop, jira
#agent_model = qwen3:8b
# A model in the cloud, with a limit a day for each person: for a group of the chat, or,
# in an office without [model], for everybody in it. There the cloud gets labels such as
# [IIN-1] in place of what is private, and the answer comes back with the real values
# (docs/chat.md).
#cloud_url = https://api.openai.com/v1
#cloud_key_file = /root/openai.key
#cloud_models = gpt-5.2
#cloud_group = Staff
#cloud_limit = 50
# The same in tokens, all that the cloud reads and writes for a person: no limit without
# the line, 0 takes it off. The report of the month on the manager's page helps to choose.
#cloud_tokens = 300000
# Words that make a question private, where there is no [model] to name them in.
#words = Romashka LLP, project Falcon

# The evidence store on this machine: signed receipts nobody can change later
# without being noticed. A store on a machine of its own: install-store.sh --help.
[store]
# digicert, nca (Kazakhstan) or local (a trial without the internet).
time_stamps = digicert
# Folders on two other disks: a copy of the keyring, a copy of the root keys that
# open it. Both are secret.
#backup = /mnt/backup/evidence
#mirror = /mnt/mirror/evidence

# Graphs in Grafana: how many requests and changes there are, how long the models
# answer, what the rules stopped, how much disk is left. Needs Docker.
#[monitoring]
#language = en
#port = 8098
# How many days the numbers are kept.
#days = 90

# Employees from a table (CSV as Excel saves it: name, access, department,
# sees, expires, email, owner). Each gets a file for their machine.
#[people]
#csv = people.csv
#files = people

# A copy of this server every night, and one at the end of the installation:
# people, rules, keys, receipts, the chat. The folder is on another disk, or it
# is a mounted folder of another machine.
#[backup]
#folder = /mnt/backup
# How many copies stay, and when they are made.
#keep = 14
#at = 03:00
# The password that encrypts them, in the first line of this file. The server
# keeps it; write it down in another place, or no copy opens.
#password_file = /root/backup.password
"""

ETC, VAR, UNITS = "/etc/evidencestore", "/var/lib/evidencestore", "/etc/systemd/system"
B, E = ("\033[1m", "\033[0m") if sys.stdout.isatty() else ("", "")
SAVED, APPLIED = ETC + "/office.ini", ETC + "/.office.applied"
PROGRAMS = ("esgate", "esview", "esreceipt", "esmcp", "esapprove", "evidencestore", "escollect", "esverify", "esundo")
KNOWN = {
    "office": ("names", "certificate", "certbot_name", "tls_cert", "tls_key", "manager", "gateway_port", "page_port"),
    "model": ("url", "name", "key_file", "words", "when_down", "requests"),
    "postgres": ("title", "host", "port", "database", "sslmode", "sslrootcert", "tables", "writers", "approve_over", "approvers", "prepare", "keep_changes", "agents_only", "listen_port"),
    "system": ("title", "kind", "url", "writers", "approve_over", "approvers", "listen_port"),
    "1c": ("title", "url", "user", "password_file", "writers", "approve_over", "approvers", "listen_port"),
    "chat": ("admin", "models", "default_model", "language", "contact", "signup", "port", "domain", "embeddings", "cloud_url", "cloud_key_file", "cloud_models", "cloud_group", "cloud_limit", "cloud_tokens", "words", "databases", "agent_model", "agent_steps",
             "sso", "sso_client_id", "sso_secret_file", "sso_tenant", "sso_url"),
    "store": ("time_stamps", "backup", "mirror", "months"),
    "monitoring": ("language", "port", "days", "name"),
    "people": ("csv", "files"),
    "backup": ("folder", "keep", "at", "password_file"),
}
# Готовые описания систем: чего они просят (docs/http.md). Для мастера; сами
# имена сверяет install-mcp.sh по описанию.
SYSTEMS = {
    "amocrm": ("amoCRM", "https://example.amocrm.ru", [("token", True, "a long-lived token of the integration")]),
    "bitrix24": ("Bitrix24", "https://example.bitrix24.kz/rest/1/{webhook}", [("webhook", True, "the inbound webhook's secret (permission crm)")]),
    "jira": ("Jira Cloud", "https://example.atlassian.net", [("login", True, "")]),
    "kaspi": ("Kaspi Shop", "https://kaspi.kz/shop/api/v2", [("token", True, "the API token of the shop")]),
    "moysklad": ("MoySklad", "https://api.moysklad.ru/api/remap/1.2", [("token", True, "an access token")]),
    "ozon": ("Ozon Seller", "https://api-seller.ozon.ru", [("client", False, "the Client-Id"), ("key", True, "the Api-Key")]),
    "yandex-tracker": ("Yandex Tracker", "https://api.tracker.yandex.net", [("token", True, "an OAuth token"), ("org", False, "the organization's id")]),
}


def stop(text):
    sys.exit("install.sh: " + text)


def words(text):
    return [w.strip() for w in (text or "").split(",") if w.strip()]


def yes(text, default=False):
    t = (text or "").strip().lower()
    if t in ("yes", "y", "true", "1", "on"):
        return True
    if t in ("no", "n", "false", "0", "off"):
        return False
    if t == "":
        return default
    stop("%r: yes or no" % text)


# ---- что уже стоит

def installed():
    """Что на машине от этих установщиков: по файлам служб."""
    unit = lambda n: os.path.exists("%s/%s.service" % (UNITS, n))
    return {
        "server": unit("esgate"), "chat": unit("eschat"), "approvals": unit("esapprove"),
        "store": unit("esstore"), "collector": unit("escollect"), "monitoring": unit("esgrafana") or unit("esmetrics"),
        "servers": sorted(os.path.basename(u)[6:-8] for u in glob.glob(UNITS + "/esmcp-*.service")),
    }


def unit_files():
    """Файлы служб: {имя: (текст, писали ли его эти установщики)}."""
    out = {}
    for path in sorted(glob.glob(UNITS + "/*.service")):
        with contextlib.suppress(OSError), open(path, encoding="utf-8", errors="replace") as f:  # бывает и ссылка в никуда
            text = f.read()
            out[os.path.basename(path)[:-8]] = text, "deploy/linux/install-" in text
    return out


def by_hand():
    """Службы наших программ, которые завели не установщики: их они не обновят,
    а все строки состояния при этом — ok (P-1054)."""
    out = []
    for name, (text, ours) in unit_files().items():
        run = re.search(r"^ExecStart\s*=\s*[-@:+!|]*\"?([^\s\"]+)", text, re.M)
        if run and os.path.basename(run[1]) in PROGRAMS + ("eswitness",) and not ours:
            out.append(name)
    return out


def unfinished(have):
    """Настройки есть, а службы нет: установку или подъём из копии оборвали, или
    службу убрали нарочно (P-1115). [(что, чем поставить)]."""
    here = lambda *names: any(os.path.exists(ETC + "/" + n) for n in names)
    out = [("the gateway", "./install-server.sh")] if here("esgate/gate.json") and not have["server"] else []
    names = [os.path.basename(os.path.dirname(f)) for f in sorted(glob.glob(ETC + "/esmcp/*/mcp.json"))]
    out += [(n, "./install-mcp.sh --name " + n) for n in names if n not in have["servers"]]
    if here("store/evidencestore.json", "escollect/receipts.json") and not (have["store"] or have["collector"]):
        out.append(("the evidence store or its collectors", "./install-store.sh"))
    out += [("the chat", "./install-chat.sh")] if here("chat/chat.json") and not have["chat"] else []
    out += [("the graphs", "./install-monitoring.sh")] if here("monitoring/monitoring.json") and not have["monitoring"] else []
    return out + ([("the copy of every night", "./install-backup.sh")] if here("backup.json") and not copied() else [])


def off(unit):
    """Службу выключил администратор: systemctl disable --now."""
    return command("systemctl", "is-enabled", unit)[1] == "disabled" and command("systemctl", "is-active", unit)[1] in ("inactive", "failed")


def load(path):
    try:
        with open(path, encoding="utf-8-sig") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def office_model():
    """Своя модель офиса, как её знает стоящий шлюз; пусто — её нет."""
    gate = load(ETC + "/esgate/gate.json")
    for r in gate.get("routes") or []:
        if r.get("private") and r.get("api") == "anthropic":
            key = (gate.get("private") or {}).get("key")
            return {"url": r["private"], **({"name": r["private_model"]} if r.get("private_model") else {}), **({"key_file": key} if key else {})}
    return {}


def late(path):
    """Источники сборщика, которые ещё не начинали: до первого ответа хранилища он
    работает, но ничего не шлёт (P-1132)."""
    out = []
    for s in load(path).get("sources") or [load(path)]:
        d = os.path.join(os.path.dirname(path), s.get("spool_dir") or "")
        if not (load(d + "/input.json").get("started") or os.path.exists(d + "/files.json")):
            out.append(os.path.basename(d.rstrip("/")))
    return out


def port_of(path, default):
    m = re.search(r":(\d+)$", str(load(path).get("listen") or ""))
    return int(m.group(1)) if m else default


# ---- файл ответов

def parse(text, name):
    c = configparser.ConfigParser(interpolation=None, inline_comment_prefixes=None, strict=True)
    c.optionxform = str
    try:
        c.read_string(text, name)
    except configparser.Error as e:
        stop(str(e).replace("\n", " "))
    out = []
    for title in c.sections():
        kind, _, rest = title.partition(" ")
        rest = rest.strip()
        if kind not in KNOWN:
            stop("%s: [%s]: the sections are %s" % (name, title, ", ".join("[%s]" % k for k in KNOWN)))
        if (kind in ("postgres", "system", "1c")) != bool(rest):
            stop("%s: [%s]: %s" % (name, title, "name the server: [%s pg-shop]" % kind if not rest else "this section takes no name"))
        if rest and not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,25}", rest):
            stop("%s: [%s]: the server's name: lowercase letters, digits, '-' and '_', up to 26" % (name, title))
        values = {k: v.strip() for k, v in c.items(title)}
        for k in values:
            if k not in KNOWN[kind] and not (kind == "system" and re.fullmatch(r"(secret|value)\.[a-z][a-z0-9_]*", k)):
                stop("%s: [%s]: %s is not a setting of this section. It takes %s%s" % (
                    name, title, k, ", ".join(KNOWN[kind]), ", secret.NAME, value.NAME" if kind == "system" else ""))
        out.append((kind, rest, {k: v for k, v in values.items() if v != ""}))
    names = [r for k, r, _ in out if r]
    for n in names:
        if names.count(n) > 1:
            stop("%s: two sections name the server %s" % (name, n))
    return out


def dump(sections):
    b = io.StringIO()
    b.write("# The answers given to ./install.sh. Change them and run it again:\n#     sudo ./install.sh --answers %s\n# Every setting with its comment: ./install.sh --template\n" % SAVED)
    for kind, name, v in sections:
        b.write("\n[%s]\n" % (kind + (" " + name if name else "")))
        for k, x in v.items():
            b.write("%s = %s\n" % (k, x))
    return b.getvalue()


def saved():
    """Ответы прошлого мастера на этой машине."""
    if not os.path.exists(SAVED):
        return []
    with open(SAVED, encoding="utf-8") as f:
        return parse(f.read(), SAVED)


# ---- что уже сделано по этим ответам: повтор с тем же файлом не трогает того,
# что стоит (перезапуск шлюза обрывает ответы агентам)

def files_of(kind, v):
    """Файлы, которые называет раздел, и какие они сейчас: новый ключ в том же
    файле — повод поставить раздел заново. Ключи удаляют — это не повод."""
    names = {"office": ("tls_cert", "tls_key"), "model": ("key_file",), "postgres": ("sslrootcert",), "1c": ("password_file",), "chat": ("cloud_key_file", "sso_secret_file"), "people": ("csv",), "backup": ("password_file",)}
    out = [v[k] for k in names.get(kind, ()) if v.get(k)]
    if kind == "system":
        out += [x for k, x in v.items() if k.startswith("secret.")] + [v["kind"]] * (v.get("kind") not in SYSTEMS)
    stat = lambda f: [os.stat(f).st_mtime_ns, os.stat(f).st_size]
    return {os.path.abspath(f): stat(f) for f in out if os.path.exists(f)}


def as_applied(section):
    kind, name, v = section
    was = load(APPLIED).get((kind + " " + name).strip())
    return bool(was) and was["answers"] == v and all(was["files"].get(f) == st for f, st in files_of(kind, v).items())


def applied(section):
    kind, name, v = section
    was = load(APPLIED)
    was[(kind + " " + name).strip()] = {"answers": v, "files": files_of(kind, v)}
    fd = os.open(APPLIED + ".new", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(was, f, ensure_ascii=False, indent=1)
    os.replace(APPLIED + ".new", APPLIED)


def same_programs(folder):
    """Программы папки — те же, что стоят."""
    return all(not os.path.exists(folder + "/" + n) or filecmp.cmp(folder + "/" + n, f, shallow=False)
               for n, f in ((n, "/usr/local/bin/" + n) for n in PROGRAMS) if os.path.exists(f))


# ---- план: какие установщики и с чем

def need(section, name, v, *keys):
    for k in keys:
        if not v.get(k):
            stop("[%s]: %s is missing" % (section + (" " + name if name else ""), k))


def absent(path):
    return bool(path) and not os.path.isfile(path)


def key_file(section, k, v, flag, *kept):
    """Параметр с файлом ключа. Справка велит удалять такие файлы после установки: файла
    уже нет, а копия, которую установщик оставил себе, на месте — берётся она (P-1189)."""
    if not v.get(k):
        return []
    if not absent(v[k]):
        return [flag, v[k]]
    for at in kept:
        if os.path.isfile(at):
            return [flag, at]
    stop("[%s]: %s = %s: no such file" % (section, k, v[k]))


def plan(sections, have, here):
    """Команды по порядку: (что это, команда, её разделы, её службы). Проверяется
    всё, что можно проверить до первой записи: половина офиса хуже, чем отказ
    сразу."""
    of = lambda *kinds: [s for s in sections if s[0] in kinds and not s[1]]
    by = {k: v for k, n, v in sections if not n}
    steps = []
    office, model = by.get("office"), by.get("model")
    if office is None and not have["server"]:
        stop("[office] is missing: the names of this server and the first manager")
    args = []
    if office is not None:
        need("office", "", office, "names")
        how = office.get("certificate", "own")
        if how not in ("own", "letsencrypt", "files"):
            stop("[office]: certificate = own, letsencrypt or files: %s" % how)
        for n in words(office["names"]):
            args += ["--name", n]
        if how == "letsencrypt":
            args += ["--letsencrypt", office.get("certbot_name") or words(office["names"])[0]]
        elif how == "files" and not (os.path.exists(ETC + "/tls/tls.crt") and (absent(office.get("tls_cert")) or absent(office.get("tls_key")))):
            need("office", "", office, "tls_cert", "tls_key")
            for k in ("tls_cert", "tls_key"):
                if absent(office[k]):
                    stop("[office]: %s = %s: no such file" % (k, office[k]))
            args += ["--tls-cert", office["tls_cert"], "--tls-key", office["tls_key"]]
        if office.get("manager"):
            args += ["--manager", office["manager"]]
        elif not have["server"]:
            stop("[office]: manager is missing: the login of the first manager")
        for k, flag in (("gateway_port", "--gateway-port"), ("page_port", "--view-port")):
            if office.get(k):
                args += [flag, office[k]]
    if model is not None:
        need("model", "", model, "url")
        args += ["--local-model", model["url"]]
        if model.get("name"):
            args += ["--private-model", model["name"]]
        args += key_file("model", "key_file", model, "--local-model-key", ETC + "/esgate/local-model.key")
        for w in words(model.get("words")):
            args += ["--term", w]
        if model.get("when_down"):
            args.append("--local-when-down" if yes(model["when_down"]) else "--no-local-when-down")
        if model.get("requests"):
            if not re.fullmatch("[0-9]{1,5}", model["requests"]):
                stop("[model]: requests = %s: how many requests the model answers at once, such as 1; 0 takes the limit off" % model["requests"])
            args += ["--local-requests", model["requests"]]
    if office is not None or model is not None:
        steps.append(("the gateway and the manager's page", ["install-server.sh"] + args, of("office", "model"), ["esgate", "esview"]))

    taken = {port_of("%s/esmcp/%s/mcp.json" % (ETC, n), 0) for n in have["servers"]}
    taken |= {int(v["listen_port"]) for k, n, v in sections if v.get("listen_port", "").isdigit()}
    after = []
    for kind, name, v in sections:
        if kind not in ("postgres", "system", "1c"):
            continue
        # Настройки остаются и после --remove: ключей к ним заново не просим.
        there = os.path.exists("%s/esmcp/%s/mcp.json" % (ETC, name))
        a = ["install-mcp.sh", "--name", name]
        if v.get("title"):
            a += ["--title", v["title"]]
        if kind == "postgres":
            need(kind, name, v, "database", "tables")
            tables = ",".join(words(v["tables"]))
            dsn = [(k, v.get(o)) for k, o in (("host", "host"), ("port", "port"), ("dbname", "database"), ("sslmode", "sslmode"), ("sslrootcert", "sslrootcert"))]
            a += ["--database", " ".join("%s=%s" % (k, x if re.fullmatch(r"[^\s'\\]+", x) else "'%s'" % x.replace("\\", "\\\\").replace("'", "\\'")) for k, x in dsn if x), "--tables", tables]
            if yes(v.get("prepare")):
                a.append("--setup-db")
            if yes(v.get("keep_changes")):
                if "store" not in by and not have["store"]:
                    stop("[postgres %s]: keep_changes = yes needs the section [store]" % name)
                b = ["install-store.sh", "--database", name, "--tables", tables]
                if yes(v.get("prepare")):
                    b.append("--setup-db")
                if yes(v.get("agents_only")):
                    b.append("--agents-only")
                after.append(("the rows before and after each change of %s, and the undo" % name, b, [(kind, name, v)], ["escollect-db-" + name]))
        elif kind == "system":
            need(kind, name, v, "kind", "url")
            files = [x for k, x in v.items() if k.startswith("secret.")]
            # Ключи после установки удаляют, как велит установщик: настройки
            # на месте, файлов уже нет — всё остаётся прежним.
            if not (there and any(absent(f) for f in files)):
                for k, f in v.items():
                    if k.startswith("secret.") and absent(f):
                        stop("[system %s]: %s = %s: no such file" % (name, k, f))
                a += ["--system", v["kind"], "--url", v["url"]]
                for k, x in v.items():
                    if k.startswith(("secret.", "value.")):
                        a += ["--" + k.split(".")[0], "%s=%s" % (k.split(".", 1)[1], x)]
                    if k.startswith("secret."):
                        a[-1] = "%s=%s" % (k.split(".", 1)[1], os.path.abspath(x))
        else:
            need(kind, name, v, "url", "user", "password_file")
            if not (there and absent(v["password_file"])):
                if absent(v["password_file"]):
                    stop("[1c %s]: password_file = %s: no such file" % (name, v["password_file"]))
                a += ["--onec", v["url"], "--user", v["user"], "--password-file", os.path.abspath(v["password_file"])]
        # Порт пишется в настройки сервера вместе с самой системой.
        if any(f in a for f in ("--database", "--system", "--onec")):
            port = int(v["listen_port"]) if v.get("listen_port", "").isdigit() else port_of("%s/esmcp/%s/mcp.json" % (ETC, name), 0)
            if not port:
                port = next(p for p in range(8444, 8544) if p not in taken)
            taken.add(port)
            a += ["--port", str(port)]
        if v.get("writers"):
            a += ["--writers", ",".join(words(v["writers"]))]
        if v.get("approve_over") is not None:
            if not v.get("approvers") and not have["approvals"]:
                stop("[%s %s]: approve_over needs approvers: who decides about the large changes" % (kind, name))
            a += ["--approve-over", v["approve_over"]]
        if v.get("approvers"):
            a += ["--approvers", ",".join(words(v["approvers"]))]
        steps.append(("%s: agents and %s" % (name, {"postgres": "the database " + v.get("database", ""), "system": SYSTEMS.get(v.get("kind"), (v.get("kind"),))[0], "1c": "1C"}[kind]), a, [(kind, name, v)], ["esmcp-" + name]))

    chat = by.get("chat")
    if chat is not None:
        a = ["install-chat.sh"]
        model = model or office_model() or None
        if not have["chat"]:
            need("chat", "", chat, "admin")
            if model is None and not chat.get("cloud_url"):
                stop("[chat] needs a model that answers there: the section [model], the office's own, or cloud_url, one in the cloud, where labels stand for what is private")
            if not shutil.which("docker"):
                stop("[chat]: the chat runs in Docker, and there is no docker on this machine")
        if chat.get("admin"):
            a += ["--admin", chat["admin"]]
        if model is not None:
            a += ["--local-model", model["url"]] + key_file("model", "key_file", model, "--local-model-key", ETC + "/chat/local-model.key", ETC + "/esgate/local-model.key")
        for m in words(chat.get("models")):
            a += ["--model", m]
        for k, flag in (("default_model", "--default-model"), ("language", "--language"), ("contact", "--contact"), ("port", "--port"),
                        ("embeddings", "--embeddings"), ("cloud_url", "--cloud"), ("cloud_group", "--cloud-group"), ("cloud_limit", "--cloud-limit"), ("cloud_tokens", "--cloud-tokens"),
                        ("agent_model", "--agent-model"), ("agent_steps", "--agent-steps")):
            if chat.get(k):
                a += [flag, chat[k]]
        a += key_file("chat", "cloud_key_file", chat, "--cloud-key", ETC + "/chat/cloud.key")
        for m in words(chat.get("cloud_models")):
            a += ["--cloud-model", m]
        for w in words(chat.get("words")):
            a += ["--term", w]
        if chat.get("cloud_url") and model is not None:
            if not model.get("name"):
                stop("[chat]: cloud_url needs name in [model]: the office's model that answers what is private")
            a += ["--private-model", model["name"]]
            if model.get("when_down"):
                a.append("--local-when-down" if yes(model["when_down"]) else "--no-local-when-down")
        if yes(chat.get("signup")):
            a.append("--signup")
        # Чьи почты впускают без записи в списке, и вход учётной записью компании (п. 158).
        if chat.get("domain"):
            a += ["--no-domain"] if chat["domain"].strip().lower() == "none" else ["--domain", chat["domain"]]
        sso = (chat.get("sso") or "").strip().lower()
        if sso in ("no", "none", "off"):
            a.append("--no-sso")
        elif not sso and any(chat.get(k) for k in ("sso_client_id", "sso_secret_file", "sso_tenant", "sso_url")):
            stop("[chat]: sso_client_id, sso_secret_file, sso_tenant and sso_url go with sso = google, microsoft or oidc")
        elif sso:
            a += ["--sso", sso]
            a += ["--sso-client-id", chat["sso_client_id"]] if chat.get("sso_client_id") else []
            a += key_file("chat", "sso_secret_file", chat, "--sso-secret", ETC + "/chat/sso.secret")
            for k, flag in (("sso_tenant", "--sso-tenant"), ("sso_url", "--sso-url")):
                if chat.get(k):
                    a += [flag, chat[k]]
        # Базы чата — весь список: чего в нём нет, а у чата есть, снимается. Без строки
        # остаются прежние.
        names = words(chat.get("databases"))
        here_now = have["servers"] + [n for _, n, _ in sections if n]
        for n in names:
            if n not in here_now:
                stop("[chat]: databases = %s: no server of this name; there are %s" % (n, ", ".join(dict.fromkeys(here_now)) or "none"))
            a += ["--database", n]
        for n in (load(ETC + "/chat/chat.json").get("databases") or []) if names else []:
            if n not in names:
                a += ["--no-database", n]
        steps.append(("the employees' chat", a, of("chat", "model"), ["eschat"]))

    # Новый сервер — новый источник хранилища: сам он о хранилище не знает.
    store = by.get("store")
    new = [s for s in sections if s[1] and s[1] not in have["servers"]]
    if store is None and have["store"] and new:
        steps.append(("the receipts of the new servers go to the evidence store too", ["install-store.sh"], new, ["esstore"]))
    if store is not None:
        a = ["install-store.sh"]
        for k, flag in (("time_stamps", "--tsa"), ("backup", "--backup"), ("mirror", "--mirror"), ("months", "--retention-months")):
            if store.get(k):
                a += [flag, store[k]]
        steps.append(("the evidence store and what is sent to it", a, of("store") + new, ["esstore", "escollect"]))
    steps += after

    # Графики — после всех программ: их установщик включает страницы чисел у
    # тех, кто уже стоит. Стоят сами графики — новое попадает на них тем же
    # шагом, без раздела [monitoring].
    graphs = by.get("monitoring")
    if graphs is not None and not shutil.which("docker"):
        stop("[monitoring]: the graphs run in Docker, and there is no docker on this machine")
    if graphs is not None or have["monitoring"] and steps:
        a = ["install-monitoring.sh"]
        for k, flag in (("language", "--language"), ("port", "--port"), ("name", "--name"), ("days", "--retention")):
            if (graphs or {}).get(k):
                a += [flag, graphs[k]]
        steps.append(("the graphs", a, of("monitoring"), ["esgrafana", "esmetrics"], [s for s in sections if s[0] != "people"]))

    people = by.get("people")
    if people is not None:
        need("people", "", people, "csv")
        if absent(people["csv"]):
            stop("[people]: csv = %s: no such file" % people["csv"])
        steps.append(("the employees of %s" % people["csv"], ["esgate", "users", "issue", "-new", "-csv", people["csv"], "-setup-dir", people.get("files", "people")], of("people"), []))
    steps += nightly(by.get("backup"), of("backup"))
    if not steps:
        stop("the answers name nothing to install")
    # Программы и установщики — на месте?
    for _, a, *_ in steps:
        if a[0].endswith(".sh") and not os.path.exists(os.path.join(here, a[0])):
            stop("no %s in %s: unpack the whole archive of the release and run install.sh there" % (a[0], here))
    return steps


# ---- копия сервера (install-backup.sh)

def copied():
    """Ночная копия настроена."""
    return os.path.exists(UNITS + "/esbackup.timer")


def nightly(v, sections):
    """Шаг [backup] — последним: в первой копии уже всё, что поставлено до неё."""
    if v is None:
        return []
    need("backup", "", v, "folder")
    if not os.path.isdir(v["folder"]):
        stop("[backup]: folder = %s: no such folder. Connect its disk first" % v["folder"])
    # Пароль установщик хранит у себя: названный файл потом убирают.
    gone = absent(v.get("password_file"))
    if gone and not os.path.exists(ETC + "/backup.password"):
        stop("[backup]: password_file = %s: no such file" % v["password_file"])
    a = ["install-backup.sh", "--folder", v["folder"]]
    for k, flag in (("keep", "--keep"), ("at", "--at"), ("password_file", "--password-file")):
        if v.get(k) and not (gone and k == "password_file"):
            a += [flag, v[k]]
    return [("a copy of this server, now and every night", a, sections, ["esbackup"])]


def ask_copies(ask):
    ask.head("A copy of this server every night", "   People, rules, keys, receipts and the chat, in one file. When this machine dies,\n   another one becomes the server from it, and nothing changes for the employees. The\n   folder is on another disk, or it is a mounted folder of another machine.")
    at = lambda a: os.path.abspath(os.path.expanduser(a))
    folder = ask.line("The folder for the copies, or Enter for later", "", lambda a: None if not a or os.path.isdir(at(a)) else "no such folder", "/mnt/backup")
    if not folder:
        return []
    v = {"folder": at(folder)}
    print("   Whoever reads a copy has the keys of this server. A password closes it.")
    password = ask.line("A file with the password, or Enter to do without", "", lambda a: a_file(a) if a else None, "/root/backup.password")
    if password:
        v["password_file"] = at(password)
    return [("backup", "", v)]


def copies(have):
    """Строка состояния о копиях; ответ — что неладно."""
    if copied():
        rc, said = command("/usr/local/bin/esbackup", "status", timeout=1800)
        print(said)
        return ["the copies"] if rc else []
    if have["server"] or have["servers"]:
        print("copies       none: people, keys and receipts die with this machine's disk. sudo ./install.sh --backup FOLDER")
    return []


def copy_command(here, args):
    """--backup ПАПКА и --restore ФАЙЛ — целиком дело install-backup.sh."""
    for flag, its, what in (("--backup", "--folder", "FOLDER: where the copies go, a folder on another disk or on another machine"), ("--restore", "--restore", "FILE: the copy")):
        if flag in args:
            i = args.index(flag)
            if len(args) < i + 2 or args[i + 1].startswith("-"):
                stop("%s %s" % (flag, what))
            if not os.path.exists(here + "/install-backup.sh"):
                stop("no install-backup.sh in %s: unpack the whole archive of the release and run install.sh there" % here)
            os.execv(here + "/install-backup.sh", ["install-backup.sh", its, args[i + 1]] + args[:i] + args[i + 2:])


# ---- PostgreSQL этой машины

LOCAL = ("127.0.0.1", "localhost", "::1", "")


def pg(v, sql, database=None):
    """Запрос под пользователем postgres этой машины: удался ли и ответ psql.
    Пароля не спрашивает (-w): входят через сокет, как и сами установщики."""
    if not shutil.which("psql") or subprocess.run(["getent", "passwd", "postgres"], stdout=subprocess.DEVNULL).returncode != 0:
        return False, "no psql or no user postgres on this machine"
    said = ""
    for host in ([], ["-h", v.get("host") or "127.0.0.1"]):
        try:
            p = subprocess.run((["runuser", "-u", "postgres", "--"] if shutil.which("runuser") else ["setpriv", "--reuid", "postgres", "--regid", "postgres", "--init-groups"]) +
                               ["psql", "-X", "-q", "-w", "-At", "-v", "ON_ERROR_STOP=1", "-p", v.get("port") or "5432"] + host + ["-d", database or v["database"], "-c", sql],
                               cwd="/", stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=20)
        except (OSError, subprocess.TimeoutExpired) as e:
            return False, str(e)
        if p.returncode == 0:
            return True, p.stdout.strip()
        said = said or " ".join(p.stderr.split())
    return False, said


def pg_here():
    """Серверы PostgreSQL этой машины: порт и его базы, по сокетам."""
    out = {}
    for f in sorted(glob.glob("/var/run/postgresql/.s.PGSQL.*") + glob.glob("/tmp/.s.PGSQL.*")):
        port = f.rsplit(".", 1)[1]
        if port.isdigit() and port not in out:
            ok, names = pg({"port": port}, "SELECT datname FROM pg_database WHERE datallowconn AND NOT datistemplate ORDER BY 1", "postgres")
            if ok:
                out[port] = names.split("\n")
    return out


def pg_lacks(v, tables):
    """Чего не хватает, чтобы завести роль в базе самим; пусто — всё есть."""
    q = lambda x: "'%s'" % x.replace("'", "''")
    ok, said = pg(v, "SELECT string_agg(s || '.' || t, ', ') FROM (VALUES %s) x(s, t) WHERE to_regclass(quote_ident(s) || '.' || quote_ident(t)) IS NULL" % ", ".join(
        "(%s, %s)" % (q(t.partition(".")[0]), q(t.partition(".")[2])) for t in tables))
    if not ok:
        there = "; ".join("port %s: %s" % (p, ", ".join(names)) for p, names in pg_here().items())
        return "the user postgres of this machine does not get into the database %s on the port %s: %s%s" % (v["database"], v.get("port") or "5432", said, "\nOn this machine: " + there if there else "")
    return "no table %s in the database %s" % (said, v["database"]) if said else ""


LOGICAL = """its log is read with wal_level = logical only, and this PostgreSQL has %s. When the office can wait for a restart of it:
    sudo -u postgres psql -p %s -c "ALTER SYSTEM SET wal_level = logical"
    sudo systemctl restart postgresql"""


def databases(sections):
    """До первой записи: базы, где роль заведёт сам установщик, — открываются
    ли они, есть ли в них названные таблицы и читается ли журнал."""
    for kind, name, v in sections:
        if kind != "postgres" or not yes(v.get("prepare")):
            continue
        why = pg_lacks(v, words(v["tables"]))
        if why:
            stop("[postgres %s]: %s\nWith prepare = no the SQL that makes the server's role goes to a file, for the administrator of the database. Nothing is changed" % (name, why))
        level = pg(v, "SHOW wal_level")[1]
        if yes(v.get("keep_changes")) and level != "logical":
            stop("[postgres %s]: keep_changes = yes: %s\nThen run this again, or say keep_changes = no. Nothing is changed" % (name, LOGICAL % (level, v.get("port") or "5432")))


def shown(a):
    return ("./" if a[0].endswith(".sh") else "") + shlex.join(a)


# ---- запуск

def run(steps, here, bin_dir, again="run the same command again", brief=False):
    """Установщики по порядку, вывод — на экран. Что показывают один раз
    (токены, пароль администратора чата), собирается и повторяется в конце:
    в длинном выводе это теряли. brief — обновление: у офиса с десятью
    системами вывод установщиков — полтысячи строк о том, чего никто не менял.
    Показываются только предупреждения, а у шага, который не прошёл, — всё."""
    once = []
    for i, (what, a, *rest) in enumerate(steps, 1):
        if brief:
            print("%s[%d of %d]%s %s ... " % (B, i, len(steps), E, what), end="", flush=True)
        else:
            print("\n%s[%d of %d] %s%s\n    %s" % (B, i, len(steps), what, E, shown(a)), flush=True)
        held = []
        if a[0].endswith(".sh"):
            # У чата программ выпуска нет, и --bin он не знает (P-1080).
            cmd = [os.path.join(here, a[0])] + a[1:] + (["--bin", bin_dir] if bin_dir and a[0] != "install-chat.sh" else [])
        else:
            cmd = ["/usr/local/bin/" + a[0]] + a[1:]
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
        token = False
        tokens = a[0] == "esgate"
        for line in p.stdout:
            line = line.rstrip("\n")
            if tokens and not line.startswith(("name", "the employees'", "esgate")) and re.match(r"[^,;\s]+[,;]\S+", line):
                once.append("the token of " + re.split("[,;]", line)[0] + ": " + re.split("[,;]", line)[1])
                line = re.split("[,;]", line)[0] + ": the token is at the end"
            elif token and line.strip():
                once[-1] += " " + line.strip()
                token = False
            m = re.match(r"The token of (.+), shown only now:\s*$", line)
            if m:
                once.append("the token of %s:" % m[1])
                token = True
            m = re.search(r"(\S+@\S+), password \(shown only now[^)]*\): (\S+)", line)
            if m:
                once.append("the chat's administrator %s, password: %s" % (m[1], m[2]))
            m = re.match(r"Sign in as: +(\S+), password \(shown only now[^)]*\): (\S+)", line)
            if m:
                once.append("the graphs, sign in as %s, password: %s" % (m[1], m[2]))
            if brief:
                held.append("    " + line)
            else:
                print("    " + line, flush=True)
        failed = p.wait() != 0
        if brief:
            print("did not finish" if failed else "done")
            for line in held:
                if failed or re.search(r"WARNING:|NOTE:|level=(WARN|ERROR)", line):
                    print(line)
        if failed:
            if once:
                print("\nShown only once, write it down:\n  " + "\n  ".join(once))
            left = "\n".join("    " + shown(x[1]) for x in steps[i - 1:])
            stop("step %d of %d did not finish: the reason is above. What was installed before it works and stays. Correct the reason and %s, or go on by hand:\n%s" % (i, len(steps), again, left))
        # Раздел сделан, когда прошёл последний из его шагов.
        for section in rest[0] if rest else []:
            if not any(section in x[2] for x in steps[i:]):
                applied(section)
    return once


# ---- состояние

def command(*a, timeout=20):
    try:
        p = subprocess.run(a, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=timeout)
        return p.returncode, p.stdout.strip()
    except (OSError, subprocess.TimeoutExpired) as e:
        return 1, str(e)


def restarts(unit):
    """Сколько раз systemd поднимал службу сам — с её последнего запуска рукой."""
    rc, n = command("systemctl", "show", "-p", "NRestarts", "--value", unit)
    return int(n) if rc == 0 and n.isdigit() else 0


def answers(port, tls):
    """Отвечает ли служба на своём порту: любой ответ HTTP. Порт открыт, а ответа
    нет — вопрос ещё раз: шлюз после запуска читает квитанции дня (P-1133)."""
    ctx = ssl._create_unverified_context()
    for left in (3, 2, 1, 0):
        c = http.client.HTTPSConnection("127.0.0.1", port, timeout=5, context=ctx) if tls else http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            c.request("GET", "/")
            c.getresponse().read(100)
            return True
        except socket.timeout:
            if left == 0:
                return False
        except (OSError, http.client.HTTPException):
            return False
        finally:
            c.close()


def ago(path):
    """Давно ли писали в файл: самый новый из файлов маски."""
    times = [os.path.getmtime(f) for f in glob.glob(path) if os.path.getsize(f)]
    if not times:
        return "none yet"
    s = int(time.time() - max(times))
    for n, unit in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if s >= n:
            return "%d %s%s ago" % (s // n, unit, "s" if s // n > 1 else "")
    return "just now"


def versions():
    """Версии стоящих программ: {версия: [имена]}. Разные они после обновления,
    что остановилось на середине, и рядом с положенным руками (P-1054)."""
    out = {}
    for n in PROGRAMS:
        path = "/usr/local/bin/" + n
        if os.path.exists(path):
            rc, v = command(path, "-version")
            known = rc == 0 and v.startswith(n + " ")
            out.setdefault(v.splitlines()[0][len(n) + 1:] if known else "version not known", []).append(n)
    return sorted(out.items(), key=lambda x: -len(x[1]))


def told(have):
    """Кого зовут, когда действие агента ждёт человека или исход его не известен:
    имена получателей и серверы, о которых не говорят никому. О базе говорит
    сборщик её журнала, о 1С и системах с HTTP API — сам сервер."""
    to, silent = [], []
    for n in have["servers"]:
        conf = load("%s/esmcp/%s/mcp.json" % (ETC, n))
        if (conf.get("system") or "postgres") == "postgres":
            conf = load("%s/escollect/db-%s.json" % (ETC, n)).get("postgres") or {}
        names = [t.get("name") or t.get("type") for t in (conf.get("notify") or {}).get("to") or []]
        to += [x for x in names if x and x not in to]
        if not names:
            silent.append(n)
    return to, silent


def graphed(have):
    """Числа на графиках: сколько программ их дают и чьих там нет — программа не
    в списке (сервер добавлен без install.sh) или её страница не отвечает."""
    folder, conf = ETC + "/monitoring", load(ETC + "/monitoring/monitoring.json")
    want = ["esgate", "esview"] * have["server"] + ["esapprove"] * have["approvals"] + ["esmcp-" + n for n in have["servers"]] + ["esstore"] * have["store"] + ["escollect"] * have["collector"]
    want += sorted(os.path.basename(u)[:-8] for u in glob.glob(UNITS + "/escollect-db-*.service"))
    at = {}
    for n in want:
        try:
            with open("%s/programs/%s.json" % (folder, n), encoding="utf-8") as f:
                at[n] = json.load(f)[0]["targets"][0]
        except (OSError, ValueError, LookupError):
            pass
    try:
        with open(folder + "/metrics/password", encoding="utf-8") as f:
            password = f.read().strip()
        req = urllib.request.Request("http://127.0.0.1:%d/api/v1/targets?state=active" % conf.get("metrics_port", 8428),
                                     headers={"Authorization": "Basic " + base64.b64encode(("evidencestore:" + password).encode()).decode()})
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=5) as r:
            up = {t["labels"].get("instance") for t in json.loads(r.read().decode())["data"]["activeTargets"] if t["health"] == "up"}
    except (OSError, ValueError, LookupError) as e:
        return len(want), 0, ["the numbers do not come: %s" % e]
    late = [n for n in want if at.get(n) not in up]
    # О программе, которая стоит, уже сказано строкой выше.
    late = [n for n in late if command("systemctl", "is-active", n)[1] == "active"]
    return len(want), len([n for n in want if at.get(n) in up]), ["the numbers of %s do not come: run ./install-monitoring.sh" % ", ".join(late)] if late else []


def nothing(what):
    hand, left = by_hand(), unfinished(installed())
    stop(what + ("; set up by hand: %s (docs/upgrade.md, Installed by hand)" % ", ".join(hand) if hand else "") +
         ("; the settings of an earlier installation are in %s: %s" % (ETC, ", ".join("%s (%s)" % x for x in left)) if left else ""))


def behind(image, here):
    """Что сказать об образе чата: Open WebUI ниже CLOSED из install-chat.sh — с известными дырами."""
    with open(here + "/install-chat.sh", encoding="utf-8") as f:
        text = f.read()
    now, closed = re.search(r'^IMAGE = "(\S+)"', text, re.M)[1], tuple(map(int, re.search(r"^CLOSED = \((\d+), (\d+), (\d+)\)", text, re.M).groups()))
    old = re.search(r"/open-webui:v?(\d+)\.(\d+)\.(\d+)(?![\d.])", image)
    if not old or tuple(map(int, old.groups())) >= closed:
        return ""
    return "Open WebUI %s.%s.%s has known security holes: make a copy of the server, then sudo ./install-chat.sh --image %s" % (*old.groups(), now)


def stopped():
    """Кто и когда остановил агентов на странице одобрений (DECISIONS, п. 164); пусто — они работают."""
    last = {}
    try:
        with open(VAR + "/esapprove/receipts/decisions.jsonl", encoding="utf-8") as f:
            for line in f:
                if '"step":"stop"' in line or '"step":"resume"' in line:
                    last = json.loads(line)
    except (OSError, ValueError):
        pass
    if last.get("step") != "stop":
        return ""
    return "ALL AGENTS ARE STOPPED by %s since %s: the button on that page lets them go on; " % ((last.get("body") or {}).get("by"), last.get("time", "")[:16].replace("T", " ") + " UTC")


def status(have, here):
    if not any(have.values()):
        nothing("nothing of evidencestore is installed on this machine")
    server = load(ETC + "/server.json")
    host = (server.get("names") or ["127.0.0.1"])[0]
    host = "[%s]" % host if ":" in host else host
    rows, bad = [], []

    def row(what, unit, address, port, tls, note, waits=()):
        rc, state = command("systemctl", "is-active", unit)
        if off(unit):
            rows.append(("off", what, address, "turned off: systemctl enable --now " + unit))
            return
        n = restarts(unit) if state in ("active", "activating") else 0
        if n:
            # Та, что падает и тут же поднимается, мгновениями тоже active.
            time.sleep(1.5)
            if state != "active" or restarts(unit) != n:
                state = "keeps stopping"
        ok = state == "active"
        if ok and port and not answers(port, tls):
            ok, state = False, "does not answer on port %d" % port
        if ok and waits:
            ok, state = False, "runs, and nothing of %s is sent yet: the store has not answered it, or refuses it" % ", ".join(waits)
        if ok and n:
            note += ("; " if note else "") + "started again by itself %d time%s" % (n, "s" if n > 1 else "")
        rows.append(("ok " if ok else "BAD", what, address, note if ok else state + ": journalctl -u " + unit))
        if not ok:
            bad.append(unit)

    if have["server"]:
        port = port_of(ETC + "/esgate/gate.json", 8443)
        row("gateway", "esgate", "https://%s:%d" % (host, port), port, True, "last request: " + ago(VAR + "/esgate/receipts/gate.jsonl*"))
        port = port_of(ETC + "/esview/view.json", 8096)
        row("manager's page", "esview", "https://%s:%d" % (host, port), port, True, "")
    if have["approvals"]:
        port = port_of(ETC + "/esapprove/approve.json", 8097)
        row("approvals", "esapprove", "https://%s:%d" % (host, port), port, bool(load(ETC + "/esapprove/approve.json").get("tls_cert")), stopped() + "last decision: " + ago(VAR + "/esapprove/receipts/decisions.jsonl*"))
    for n in have["servers"]:
        conf = load("%s/esmcp/%s/mcp.json" % (ETC, n))
        port = port_of("%s/esmcp/%s/mcp.json" % (ETC, n), 0)
        tls = bool(conf.get("tls_cert"))
        row(n, "esmcp-" + n, "%s://%s:%d/mcp" % ("https" if tls else "http", host if tls else "127.0.0.1", port), port, tls, "last action: " + ago("%s/esmcp/%s/receipts/receipts.jsonl*" % (VAR, n)))
    if have["chat"]:
        chat = load(ETC + "/chat/chat.json")
        old = behind(chat.get("image") or "", here)
        row("chat", "eschat", server.get("chat") or chat.get("url") or "", None, True, old)
        bad += ["the chat's version"] if old else []
    if have["store"]:
        row("evidence store", "esstore", "", None, True, "")
    if have["collector"]:
        row("collector", "escollect", "", None, True, "", late(ETC + "/escollect/receipts.json"))
    for u in sorted(glob.glob(UNITS + "/escollect-db-*.service")):
        n = os.path.basename(u)[:-8]
        row("rows of " + n[13:], n, "", None, True, "", late("%s/escollect/%s.json" % (ETC, n[10:])))
    if have["monitoring"]:
        row("graphs", "esgrafana", server.get("monitoring") or "", int(load(ETC + "/monitoring/monitoring.json").get("port") or 8098), True, "")
        row("their numbers", "esmetrics", "", None, True, "")
    w1, w2 = max(len(r[1]) for r in rows), max(len(r[2]) for r in rows)
    for r in rows:
        print("%s  %-*s  %-*s  %s" % (r[0], w1, r[1], w2, r[2], r[3]))
    print()
    seen = versions()
    for i, (v, names) in enumerate(seen):
        print("%-12s %s%s" % ("" if i else "programs", v, ": " + ", ".join(names) if len(seen) > 1 else ""))
    hand = by_hand()
    if hand:
        print("by hand      %s: set up without these installers and not touched by --update (docs/upgrade.md, Installed by hand)" % ", ".join(hand))
    left = VAR + "/backup/restored.txt"  # подъём из копии: там бывает и то, что делают до установки
    for i, (what, how) in enumerate(unfinished(have)):
        print("%-12s %s: its settings are here and its service is not. %s" % (
            "" if i else "not there", what, "What to do is in " + left if os.path.exists(left) else "Cut off halfway: sudo %s. Removed on purpose: nothing to do" % how))
    if os.path.exists(ETC + "/tls/tls.crt") and shutil.which("openssl"):
        rc, v = command("openssl", "x509", "-noout", "-enddate", "-in", ETC + "/tls/tls.crt")
        if rc == 0:
            end = v.partition("=")[2]
            days = int((ssl.cert_time_to_seconds(end) - time.time()) // 86400)
            print("certificate  until %s (%d days)" % (end, days))
            if days < 14:
                bad.append("certificate")
                print("             it ends soon: ./install-server.sh --help, --letsencrypt or --new-cert")
    if have["store"]:
        rc, v = command("/usr/local/bin/evidencestore", "status", "-config", ETC + "/store/evidencestore.json")
        try:
            s = json.loads(v) if rc == 0 else None
        except ValueError:
            s = None
        if s is None:
            bad.append("the store's status")
            print("store        " + v[:300])
        else:
            # Что хранилище само считает неладным (evidencestore status).
            wrong = ["%s: %s" % (k.replace("_", " "), s[k]) for k in ("log_failure", "chain_failure", "roots_unreachable") if s.get(k)]
            wrong += [k.replace("_", " ") for k in ("keyring_backup_pending", "sign_key_backup_pending", "copy_key_backup_pending") if s.get(k)]
            wrong += ["no contact with the collector of " + x["name"] for x in s.get("sources") or [] if x.get("contact_lost") and not x.get("disabled")]
            takes = {x["name"] for x in s.get("sources") or []}
            wrong += ["the receipts of %s do not come to it: run ./install-store.sh" % n for n in have["servers"] if "esmcp-" + n not in takes]
            print("store        %d records, last time-stamp %s" % (s.get("records", 0), (s.get("last_stamp") or "none yet").replace("T", " ").replace("Z", " UTC")))
            for w in wrong:
                print("             " + w)
            bad += ["the store"] if wrong else []
    if have["monitoring"]:
        want, give, wrong = graphed(have)
        print("graphs       %d of %d programs give their numbers" % (give, want))
        for w in wrong:
            print("             " + w)
        bad += ["the graphs"] if wrong else []
    if have["servers"]:
        to, silent = told(have)
        if silent:
            print("alerts       %snobody is told of an action in %s that waits for a person: docs/monitoring.md, Tell people" % (
                "to %s; " % ", ".join(to) if to else "", ", ".join(silent)))
        else:
            print("alerts       to %s" % ", ".join(to))
    bad += copies(have)
    if bad:
        print("\nNot right: %s" % ", ".join(bad))
        sys.exit(1)


# ---- вопросы

class Ask:
    def __init__(self):
        self.n = 0

    def head(self, text, about=""):
        self.n += 1
        print("\n%s%d. %s%s" % (B, self.n, text, E))
        if about:
            print(about)

    def line(self, q, default="", check=None, example=""):
        while True:
            hint = " [%s]" % default if default else " (such as %s)" % example if example else ""
            try:
                a = input("   %s%s: " % (q, hint)).strip() or default
            except EOFError:
                stop("the questions need a terminal. Without one: ./install.sh --template >office.ini, then --answers office.ini")
            why = check(a) if check else None
            if why is None:
                return a
            print("   " + why)

    def yes(self, q, default):
        a = self.line(q + (" (Y/n)" if default else " (y/N)"), "", lambda a: None if a.lower() in ("", "y", "yes", "n", "no") else "y or n")
        return default if a == "" else a.lower().startswith("y")

    def choice(self, options, default=""):
        for k, text in options:
            print("     %s  %s" % (k, text))
        return self.line("Which one", default, lambda a: None if a in [k for k, _ in options] else "one of " + ", ".join(k for k, _ in options))


def required(a):
    return None if a else "an answer is needed"


def one_name(a):
    return None if re.fullmatch(r"[A-Za-z0-9._@-]{1,128}", a) else "Latin letters, digits and . _ @ - (the login of the person)"


def some_names(a):
    return None if all(re.fullmatch(r"[A-Za-z0-9._@-]{1,128}", n) for n in words(a)) else "logins with commas: ivanov, petrova"


def a_file(a):
    return None if os.path.isfile(os.path.expanduser(a)) else "no such file"


def my_address():
    # Каким адресом эта машина выходит в сеть офиса: пакетов это не шлёт.
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 9))
        return s.getsockname()[0]
    except OSError:
        return ""
    finally:
        s.close()


def model_list(base):
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(base + "/v1/models", timeout=5) as r:
            return [str(m.get("id")) for m in json.loads(r.read().decode()).get("data", [])]
    except (OSError, ValueError, AttributeError):
        return None


def keep_key(name, key, text):
    """Ключ, набранный в мастере, — файлом, который читает только root."""
    d = ETC + "/.install"
    os.makedirs(d, mode=0o700, exist_ok=True)
    path = "%s/%s.%s" % (d, name, key)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text + "\n")
    return path


def secret(ask, q):
    import getpass
    print("   (what you type is not shown)")
    while True:
        a = getpass.getpass("   %s: " % q).strip()
        if a:
            return a
        print("   an answer is needed")


def ask_people(ask, v, kind):
    v["writers"] = ask.line("Who may change data there? Logins with commas; everybody else only reads", "", some_names, "ivanov, petrova") or ""
    if not v["writers"]:
        del v["writers"]
        return
    if ask.yes("Should a person approve %s?" % ("large changes" if kind != "system" else "every change before it is made"), kind == "system"):
        v["approve_over"] = "0" if kind == "system" else ask.line("From how many rows", "50", lambda a: None if a.isdigit() and int(a) < 1000 else "a number below 1000")
        print("   Nobody decides about their own agent: name somebody besides the people above.")
        v["approvers"] = ask.line("Who decides", "", lambda a: required(a) or some_names(a), "director")


def questions(have, here):
    ask, out = Ask(), []
    print("The office server of evidencestore. Enter takes the answer in [brackets];\nnothing is changed before you say yes at the end.")
    if not have["server"]:
        ask.head("This server")
        name = socket.getfqdn()
        address = my_address()
        default = ", ".join(x for x in (name if "." in name and not name.startswith("localhost") else "", address) if x)
        print("   How do the machines of the office call this server? A DNS name or an address;\n   several with commas. The first one goes into the employees' files.")
        v = {"names": ask.line("Names", default, required, "gate.office.example"), "certificate": "own"}
        live = sorted(os.path.basename(os.path.dirname(f)) for f in glob.glob("/etc/letsencrypt/live/*/fullchain.pem"))
        options = [("1", "made here, with a CA of its own: it reaches the machines inside the employees' files")]
        if live:
            options.append(("2", "Let's Encrypt, kept by certbot on this machine: " + ", ".join(live)))
        options.append(("3", "files you have: a certificate and its key (PEM)"))
        print("   The certificate:")
        a = ask.choice(options, "2" if live else "1")
        if a == "2":
            v["certificate"] = "letsencrypt"
            v["certbot_name"] = live[0] if len(live) == 1 else ask.line("Which", live[0], lambda a: None if a in live else "one of " + ", ".join(live))
        elif a == "3":
            v["certificate"] = "files"
            v["tls_cert"] = os.path.abspath(ask.line("The certificate", "", a_file))
            v["tls_key"] = os.path.abspath(ask.line("Its key", "", a_file))
        v["manager"] = ask.line("The login of the first manager: sees the requests of every department", "director", one_name)
        out.append(("office", "", v))

        ask.head("The office's own model", "   Requests with something private (tax numbers, cards, phones, your words) can go to a\n   model on this machine instead of the cloud. Without one they go to the cloud and\n   are only marked on the manager's page.")
        found = [(u, m) for u, m in (("http://127.0.0.1:11434", model_list("http://127.0.0.1:11434")), ("http://127.0.0.1:4000", model_list("http://127.0.0.1:4000"))) if m]
        m = {}
        if found:
            url, models = found[0]
            chat_models = [x for x in models if not re.search(r"embed|bge|e5-", x)] or models
            print("   Found at %s: %s" % (url, ", ".join(models)))
            if ask.yes("Send private requests there?", True):
                m = {"url": url, "name": ask.line("The model that answers", chat_models[0], lambda a: None if a in models or any("*" in x for x in models) else "one of " + ", ".join(models))}
        else:
            url = ask.line("The address of your model, or Enter when there is none", "", lambda a: None if not a or urlsplit(a).scheme in ("http", "https") else "an address such as http://127.0.0.1:11434")
            if url:
                m = {"url": url.rstrip("/")}
                name = ask.line("Its name there, or Enter when it takes any", "", None, "qwen3:8b")
                if name:
                    m["name"] = name
        if m:
            w = ask.line("Words that make a request private, with commas", "", lambda a: None if all(len(x) >= 3 for x in words(a)) else "at least 3 letters each", "Romashka LLP, project Falcon")
            if w:
                m["words"] = w
            print("   When the cloud does not answer, this model can answer the agents (Claude Code,\n   Codex) for it. A conversation it has answered then stays with it to its end.")
            if ask.yes("Let it answer them then?", False):
                m["when_down"] = "yes"
            print("   Ollama answers one request at a time, unless OLLAMA_NUM_PARALLEL raises that. When\n   you name the number, the others wait for their turn, what is private first.")
            n = ask.line("How many requests it answers at once, or Enter to send it everything", "", lambda a: None if not a or re.fullmatch("[1-9][0-9]{0,4}", a) else "a number, such as 1")
            if n:
                m["requests"] = n
            out.append(("model", "", m))
    else:
        m = office_model()
        print("\nInstalled already: %s." % ", ".join(
            ["the gateway and the manager's page"] + have["servers"] + [t for k, t in (("approvals", "the page of approvals"), ("chat", "the chat"), ("store", "the evidence store"), ("monitoring", "the graphs")) if have[k]]))
        print("What you name below is added; the rest stays as it is.")

    ask.head("What agents may work with", "   Each database or system gets a server of its own, with rules, limits and receipts.")
    while True:
        print("   Add one more?" if any(n for _, n, _ in out) else "   Add one?")
        a = ask.choice([("1", "a PostgreSQL database"), ("2", "a system with an HTTP API: Jira, a CRM, a shop"), ("3", "1C:Enterprise"), ("0", "no more")], "0")
        if a == "0":
            break
        kind = {"1": "postgres", "2": "system", "3": "1c"}[a]
        used = have["servers"] + [n for _, n, _ in out if n]
        v = {}
        if kind == "system":
            names = list(SYSTEMS)
            i = ask.choice([(str(i), SYSTEMS[n][0]) for i, n in enumerate(names, 1)] + [("9", "another one: a description of your own")])
            v["kind"] = names[int(i) - 1] if i != "9" else os.path.abspath(ask.line("The file with the description (docs/http-description.md)", "", a_file))
        default = {"postgres": "pg-main", "1c": "1c-main"}.get(kind) or (v["kind"] if v["kind"] in SYSTEMS else "")
        name = ask.line("A short name for it: it goes into the access of the employees", "" if default in used else default,
                        lambda a: "taken already" if a in used else None if re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,25}", a) else "lowercase letters, digits, '-' and '_', up to 26", "pg-shop")
        title = ask.line("How the manager's page calls it", name)
        if title != name:
            v["title"] = title
        if kind == "postgres":
            found = pg_here()
            for port, names in found.items():
                print("   PostgreSQL on this machine, port %s: %s" % (port, ", ".join(names)))
            v["host"] = ask.line("The database's host", "127.0.0.1")
            here_db = v["host"] in LOCAL and bool(found)
            v["port"] = ask.line("Its port", next(iter(found)) if here_db else "5432", lambda a: None if a.isdigit() else "a number")
            here_db = here_db and v["port"] in found
            names = found[v["port"]] if here_db else []
            v["database"] = ask.line("The name of the database", "", lambda a: required(a) or (None if not here_db or a in names else "not there: " + ", ".join(names)), "shop")
            if here_db:
                there = pg(v, "SELECT schemaname || '.' || tablename FROM pg_tables WHERE schemaname NOT IN ('pg_catalog', 'information_schema') ORDER BY 1")[1].split("\n")
                print("   Its tables: " + (", ".join(there[:40]) + (" and %d more" % (len(there) - 40) if len(there) > 40 else "") if there[0] else "none yet"))

            def tables(a):
                if not words(a) or not all(re.fullmatch(r"[\w$-]+\.[\w$-]+", t) for t in words(a)):
                    return "schema.table with commas"
                return pg_lacks(v, words(a)) or None if here_db else None

            v["tables"] = ask.line("The tables agents work with, with their schema; they see no others", "", tables, "public.customers, public.orders")
            if here_db:
                v["prepare"] = "yes" if ask.yes("Make the server's role in the database now, as the user postgres of this machine?", True) else "no"
            else:
                print("   The script will write the SQL that makes the server's role to a file: the\n   database's administrator runs it.")
        elif kind == "system":
            title, example, wants = SYSTEMS.get(v["kind"], ("", "https://crm.office.example/api", []))
            v["url"] = ask.line("The address of its API", "" if "example" in example else example, lambda a: None if urlsplit(a).scheme in ("https", "http") else "an address such as " + example, example)
            if v["kind"] == "jira":
                who = ask.line("The email of the account the server works under", "", lambda a: None if "@" in a else "an email")
                v["secret.login"] = keep_key(name, "login", base64.b64encode(("%s:%s" % (who, secret(ask, "Its API token"))).encode()).decode())
            else:
                for key, hidden, what in wants:
                    if hidden:
                        v["secret." + key] = keep_key(name, key, secret(ask, what[0].upper() + what[1:]))
                    else:
                        v["value." + key] = ask.line(what[0].upper() + what[1:], "", required)
            if v["kind"] not in SYSTEMS:
                while True:
                    key = ask.line("A key the description asks for ({name} in its headers), or Enter", "")
                    if not key:
                        break
                    v["secret." + key] = keep_key(name, key, secret(ask, "The key " + key))
        else:
            v["url"] = ask.line("The address of the extension's service (docs/1c.md)", "", lambda a: None if urlsplit(a).scheme in ("https", "http") else "an address", "https://1c.office.example/trade/hs/es")
            v["user"] = ask.line("The 1C user made for this server", "esmcp", required)
            v["password_file"] = keep_key(name, "password", secret(ask, "Its password"))
        ask_people(ask, v, kind)
        out.append((kind, name, v))

    # Кнопка «Остановить агентов» — на странице одобрений, одна на все серверы (DECISIONS, п. 164).
    added = [v for kind, _, v in out if kind in ("postgres", "system", "1c")]
    if added and not have["approvals"] and not any(v.get("approvers") for v in added):
        print("\n   When something goes wrong, one button can stop every agent at all of these systems\n   at once: a page in the browser.")
        if ask.yes("Set it up?", True):
            manager = next((v["manager"] for kind, _, v in out if kind == "office"), "")
            added[0]["approvers"] = ask.line("Who may press it? Logins with commas", manager, lambda a: required(a) or some_names(a), "director")

    if not have["chat"]:
        ask.head("A chat for the employees", "   Open WebUI behind the gateway, answered by the office's own model." if m else
                 "   Open WebUI behind the gateway, answered by a model in the cloud: the office has none\n   of its own. In place of tax numbers, cards, phones, passwords and your words the cloud\n   gets labels such as [IIN-1], and the answer comes back with the real values. A name\n   goes as it is, unless it is among your words.")
        if not shutil.which("docker"):
            print("   Not now: it runs in Docker, and there is no docker on this machine.")
        elif ask.yes("Install it?", False):
            v = {"admin": ask.line("The email of its first administrator", "", lambda a: None if re.fullmatch(r"[^@\s]+@[^@\s]+", a) else "an email", "admin@office.example")}
            if m.get("name"):
                v["models"] = m["name"]
            if not m:
                v["cloud_url"] = ask.line("The address of the cloud's API (Chat Completions)", "https://api.openai.com/v1", lambda a: None if re.fullmatch(r"https://[^\s/]+/\S*|http://(127\.[\d.]+|localhost)(:\d+)?/\S*", a) else "an address with its path, such as https://api.openai.com/v1")
                v["cloud_key_file"] = keep_key("chat", "cloud", secret(ask, "Its key"))
                v["cloud_models"] = ask.line("Its models to show in the chat, with commas", "", required, "gpt-5.2")
                v["cloud_limit"] = ask.line("Questions a day for each person", "50", lambda a: None if a.isdigit() and int(a) > 0 else "a number")
                w = ask.line("Words that make a question private, with commas", "", lambda a: None if all(len(x) >= 3 for x in words(a)) else "at least 3 letters each", "Romashka LLP, project Falcon")
                if w:
                    v["words"] = w
            v["language"] = ask.line("The language of the messages to people, en or ru", "en", lambda a: None if a in ("en", "ru") else "en or ru")
            out.append(("chat", "", v))
    # Базы — и людям в чате: помощник, который ходит в них под их именами (п. 157).
    # Стоящему чату предлагаются только новые.
    new = [n for _, n, _ in out if n]
    chat = next((v for k, _, v in out if k == "chat"), None)
    names = have["servers"] + new if chat is not None else new if have["chat"] else []
    if names:
        print("\n   An assistant in the chat can work with %s: it finds and changes records under\n   the name of whoever asks, with their rights. An administrator of the chat can speak\n   for any of its people there too." % ", ".join(names))
        if ask.yes("Let the chat work with %s?" % ("them" if len(names) > 1 else "it"), False):
            if chat is None:
                chat = dict(next((v for k, _, v in saved() if k == "chat"), {}))
                names = (load(ETC + "/chat/chat.json").get("databases") or []) + names
                out.append(("chat", "", chat))
            chat["databases"] = ", ".join(dict.fromkeys(names))

    if not have["store"]:
        ask.head("The evidence store", "   Every receipt goes to a store that shows any later change of a record, with\n   time-stamps from outside. On this machine it is a start; a machine of its own is\n   better (install-store.sh --help).")
        if ask.yes("Install it here?", True):
            print("   Who time-stamps it:")
            a = ask.choice([("1", "DigiCert"), ("2", "the National Certification Authority of Kazakhstan"), ("3", "nobody outside: a trial without the internet")], "1")
            out.append(("store", "", {"time_stamps": {"1": "digicert", "2": "nca", "3": "local"}[a]}))
    if have["store"] or any(k == "store" for k, _, _ in out):
        # И базы, что уже стоят, а их журнал хранилищу ещё не отдают.
        old = [s for s in saved() if s[1] in have["servers"] and not os.path.exists("%s/escollect-db-%s.service" % (UNITS, s[1]))]
        for kind, name, v in list(out) + old:
            if kind != "postgres" or v.get("prepare") != "yes":
                continue
            ok, level = pg(v, "SHOW wal_level")
            if ok and level != "logical":
                print("   The undo of agents' changes in %s has to wait: %s\n   Then run ./install.sh once more." % (name, (LOGICAL % (level, v["port"])).replace("\n", "\n   ")))
            elif ok and ask.yes("Keep the rows before and after each change of %s, so an agent's action can be undone?" % name, True):
                v["keep_changes"] = "yes"
                if (kind, name, v) not in out:
                    out.append((kind, name, v))
    if not have["monitoring"]:
        ask.head("Graphs", "   Grafana on this server: how many requests and changes there are, how long the\n   models answer, what the rules stopped, how much disk is left. No names of people.")
        if not shutil.which("docker"):
            print("   Not now: it runs in Docker, and there is no docker on this machine.")
        elif ask.yes("Install the graphs?", False):
            said = next((v["language"] for k, _, v in out if k == "chat"), "en")
            out.append(("monitoring", "", {"language": ask.line("The language of their pages, en or ru", said, lambda a: None if a in ("en", "ru") else "en or ru")}))
    if not copied():
        out += ask_copies(ask)
    if not out:
        print("\nNothing to add. What is installed: sudo ./install.sh --status")
        sys.exit(0)
    return out


def after_words(have):
    server = load(ETC + "/server.json")
    host = (server.get("names") or ["<this server's name>"])[0]
    now = installed()
    lines = ["", B + "Done." + E + " What is installed and whether it works:  sudo ./install.sh --status", ""]
    if now["server"]:
        lines.append("The manager opens     https://%s:%d and signs in with the token above" % (host, port_of(ETC + "/esview/view.json", 8096)))
        access = ",".join(["llm"] + now["servers"])
        lines.append("Add an employee       esgate users add -name ivanov -access %s -department Sales -setup ivanov.essetup" % access)
        lines.append("Many at once          esgate users issue -csv people.csv -setup-dir people   (a table from Excel: name, access, department)")
        lines.append("On their machine      ivanov.essetup next to essetup.exe (Windows: a double click) or essetup (Linux: sudo ./essetup)")
    if now["monitoring"]:
        lines.append("The graphs            %s, sign in as admin" % server.get("monitoring", ""))
    if told(now)[1]:
        lines.append("Tell people           when an action waits for them: a Telegram chat or a webhook, named once (docs/monitoring.md, Tell people)")
    ports = [port_of(ETC + "/esgate/gate.json", 8443), port_of(ETC + "/esview/view.json", 8096)] if now["server"] else []
    if now["approvals"]:
        ports.append(port_of(ETC + "/esapprove/approve.json", 8097))
    ports += [port_of("%s/esmcp/%s/mcp.json" % (ETC, n), 0) for n in now["servers"]]
    if now["chat"]:
        ports.append(int(load(ETC + "/chat/chat.json").get("port") or 443))
    if now["monitoring"]:
        ports.append(int(load(ETC + "/monitoring/monitoring.json").get("port") or 8098))
    if now["collector"] and not now["store"] and set(now["servers"]) - set(have["servers"]):
        lines.append("The evidence store    is on another machine and does not know the new servers yet: ./install-store.sh --help, --describe")
    if ports:
        lines.append("Open in the firewall  %s, to the machines of the office only" % ", ".join(str(p) for p in ports if p))
    if not copied():
        lines.append("A copy every night    sudo ./install.sh --backup FOLDER, a folder on another disk: the server comes back from it (docs/backup.md)")
    print("\n".join(lines))


def main():
    here = sys.argv.pop(1)
    copy_command(here, sys.argv[1:])
    ap = argparse.ArgumentParser(add_help=False)
    ap.add_argument("--answers")
    ap.add_argument("--bin", dest="bin_dir", default="")
    for f in ("--template", "--status", "--update", "--remove", "--plan", "--yes", "-h", "--help"):
        ap.add_argument(f, action="store_true", dest=f.strip("-") or "h")
    a, rest = ap.parse_known_args()
    if a.h or a.help:
        print(HELP, end="")
        return
    if rest:
        stop("unknown argument %s (see --help)" % rest[0])
    if a.template:
        print(TEMPLATE, end="")
        return
    if sum(map(bool, (a.answers, a.status, a.update, a.remove))) > 1:
        stop("--answers, --status, --update and --remove: one of them")
    have = installed()
    if a.plan and a.answers:
        with open(a.answers, encoding="utf-8-sig") as f:
            for what, c, *_ in plan(parse(f.read(), a.answers), have, here):
                print("# %s\n%s" % (what, shown(c)))
        return
    if a.plan:
        stop("--plan goes with --answers FILE")
    if os.geteuid() != 0:
        stop("run it as root: sudo ./install.sh%s" % (" " + shlex.join(sys.argv[1:]) if len(sys.argv) > 1 else ""))
    if not os.path.isdir("/run/systemd/system"):
        stop("this machine does not run systemd, and the services need it. In a container: docs/install-docker.md")
    if a.status:
        status(have, here)
        return

    def sure(q):
        return a.yes or not sys.stdin.isatty() and bool(a.answers) or Ask().yes(q, True)

    if a.remove:
        steps = [("the graphs", ["install-monitoring.sh", "--remove"])] if have["monitoring"] else []
        if have["store"] or have["collector"]:
            steps.append(("the evidence store and the collectors", ["install-store.sh", "--remove"]))
        if have["chat"]:
            steps.append(("the chat", ["install-chat.sh", "--remove"]))
        steps += [(n, ["install-mcp.sh", "--name", n, "--remove"]) for n in have["servers"]]
        if have["server"]:
            steps.append(("the gateway and the manager's page", ["install-server.sh", "--remove"]))
        if copied():
            steps.insert(0, ("the copy of every night", ["install-backup.sh", "--remove"]))
        if not steps:
            stop("nothing of evidencestore is installed on this machine")
        print("This deletes the services and the programs. The data, the keys and the settings stay\nin %s and %s:\n" % (VAR, ETC))
        for _, c in steps:
            print("  " + shown(c))
        if not a.yes and not Ask().yes("\nDelete them?", False):
            stop("nothing is changed")
        run(steps, here, "")
        return
    if a.update:
        if not any(have.values()):
            nothing("nothing to update: nothing of evidencestore is installed on this machine")
        # Установщик включает всё, что ставит. Выключенное администратором остаётся
        # выключенным (P-1116): шаг, у которого выключено всё, пропускается, а у
        # остальных выключенное выключается снова.
        ours = [u for u, (_, by_us) in unit_files().items() if by_us]
        idle = [u for u in ours if off(u)]
        on = lambda *names: any(u.startswith(names) for u in ours if u not in idle)
        steps = [("the gateway and the manager's page", ["install-server.sh"])] if on("esgate", "esview") else []
        steps += [(n, ["install-mcp.sh", "--name", n]) for n in have["servers"] if "esmcp-" + n not in idle]
        if on("eschat"):
            steps.append(("the chat (its image is downloaded, which can take some minutes)", ["install-chat.sh"]))
        if on("esstore", "escollect"):
            steps.append(("the evidence store and the collectors", ["install-store.sh"]))
        if on("esgrafana", "esmetrics"):
            steps.append(("the graphs (their images are downloaded, which can take some minutes)", ["install-monitoring.sh"]))
        if copied():
            steps.append(("the copy of every night", ["install-backup.sh"]))
        try:
            once = run(steps, here, a.bin_dir, brief=True)
        finally:
            if idle:
                command("systemctl", "disable", "--now", *idle)
        if idle:
            print("\nTurned off by systemctl disable, and left so: " + ", ".join(idle))
        if once:  # пароль графиков, чью установку прервали, показывает следующий запуск
            print("\nShown only once, write it down:\n  " + "\n  ".join(once))
        print()
        status(installed(), here)
        return

    if a.answers:
        try:
            with open(a.answers, encoding="utf-8-sig") as f:
                sections = parse(f.read(), a.answers)
        except OSError as e:
            stop("%s: %s" % (a.answers, e.strerror))
    else:
        sections = questions(have, here)
    steps, there = plan(sections, have, here), []
    if same_programs(a.bin_dir or here):
        # Пятое в шаге — разделы, из-за которых он нужен снова, хотя делает их не он.
        there = [x for x in steps if all(map(as_applied, x[2] + (x[4] if len(x) > 4 else []))) and all(os.path.exists("%s/%s.service" % (UNITS, u)) for u in x[3])]
        steps = [x for x in steps if x not in there]
    if there:
        print("\nInstalled as the answers say, not touched:\n  " + "\n  ".join(x[0] for x in there))
    if not steps:
        print("\nNothing to do. What is installed and whether it works:  sudo ./install.sh --status")
        return
    databases([x for step in steps for x in step[2]])
    print("\n%sThe plan%s" % (B, E))
    for i, (what, c, *_) in enumerate(steps, 1):
        print("  %d. %s\n     %s" % (i, what, shown(c)))
    if not sure("\nStart?"):
        shutil.rmtree(ETC + "/.install", ignore_errors=True)
        if os.path.isdir(ETC) and not os.listdir(ETC):
            os.rmdir(ETC)
        stop("nothing is changed")
    # Ответы мастера — в файл до первого шага: сбой на середине не должен
    # стоить всех вопросов заново. В них нет ни ключей, ни паролей; прежние
    # разделы, о которых сейчас не спрашивали, остаются.
    if not a.answers:
        named = {(k, n) for k, n, _ in sections}
        text = dump([s for s in saved() if (s[0], s[1]) not in named] + sections)
        os.makedirs(ETC, mode=0o755, exist_ok=True)
        fd = os.open(SAVED, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        once = run(steps, here, a.bin_dir, "run sudo ./install.sh --answers %s (your answers are there)" % SAVED)
    else:
        once = run(steps, here, a.bin_dir)
    # Ключи, набранные в мастере, установщики уже положили к своим серверам.
    shutil.rmtree(ETC + "/.install", ignore_errors=True)
    if once:
        print("\n%sShown only once, write it down:%s\n  " % (B, E) + "\n  ".join(once))
    after_words(have)
    if not a.answers:
        print("Your answers           %s (no keys in it): change them and run --answers %s" % (SAVED, SAVED))


main()
PY
# -I: иначе python искал бы модули рядом с временным файлом, в общем /tmp.
python3 -I "$py" "$here" "$@"
