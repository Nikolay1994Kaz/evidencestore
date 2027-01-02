#!/usr/bin/env python3
"""Офис одной командой (deploy/linux/install.sh) — на чистой машине с systemd и
PostgreSQL, от первого вопроса мастера до удаления:

    sudo python3 scripts/office-check.py DIST [--wipe] [--graphs]

DIST — папка с программами (go build -o dist/ ./cmd/...). Машина — только
одноразовая (CI: ubuntu-24.04): скрипт ставит службы, заводит в её PostgreSQL
базу shop и меняет wal_level.

Что проверяется: мастер отвечает на вопросы в терминале так, как их задал бы
человек, и ставит шлюз, страницу, базу с одобрениями, систему с HTTP API и
хранилище; ключ, набранный в мастере, доходит до системы и нигде больше не
лежит; файл сотрудника сам называет серверы из его прав; изменение агента
ложится в базу, в квитанцию и в хранилище и откатывается; личное уходит своей
модели; --status видит остановленную службу; файл ответов добавляет новое и не
трогает работающего; вписанное в настройки рукой переживает и новые ответы, и
обновление; о действии, которое ждёт человека, приходит тревога, а получатель
назван один раз, у шлюза; неверный ответ — отказ до первой записи; --update и
--remove, и на машине одного хранилища тоже. Что умеют сами установщики —
scripts/linux-check.py.

--graphs — ещё и графики (install-monitoring.sh): настоящие Grafana и
VictoriaMetrics в Docker, числа всех программ офиса, каждый запрос каждой
готовой страницы. Образы качаются из сети."""
import base64
import filecmp
import glob
import json
import os
import pty
import re
import select
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ETC, VAR, UNITS = "/etc/evidencestore", "/var/lib/evidencestore", "/etc/systemd/system"
OURS = ("esgate", "esview", "esapprove", "esstore", "escollect", "esmcp-", "eschat", "esgrafana", "esmetrics")
PROGRAMS = ("esgate", "esview", "esreceipt", "esmcp", "esapprove", "essetup", "evidencestore", "escollect", "esverify", "esundo")


def units():
    return sorted(u[:-8] for u in os.listdir(UNITS) if u.startswith(OURS) and u.endswith(".service"))


def check(ok, what):
    if not ok:
        for u in units():
            print("==== journal of " + u)
            run("journalctl", "-u", u, "-n", "20", "--no-pager", "-o", "cat")
        sys.exit("FAILED: " + what)
    print("ok   " + what, flush=True)


def run(*args, quiet=False, stdin=None):
    """Команда с выводом на экран; код выхода и текст."""
    if not quiet:
        print("---- " + " ".join(args), flush=True)
    p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, input=stdin, stdin=subprocess.DEVNULL if stdin is None else None)
    if not quiet:
        for line in p.stdout.splitlines():
            print("     " + line)
        sys.stdout.flush()
    return p.returncode, p.stdout


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def write(path, text, mode=0o644):
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    os.chmod(path, mode)
    return path


def pids():
    return {u: run("systemctl", "show", "-p", "MainPID", "--value", u, quiet=True)[1].strip() for u in units()}


def active(*names):
    """Службы работают. Та, что падает и тут же поднимается, мгновениями тоже active: спрошены дважды, и процессы те же."""
    def look():
        now = pids()
        return [now.get(u, "0") for u in names if subprocess.run(["systemctl", "is-active", "--quiet", u]).returncode == 0]
    first = look()
    if len(first) != len(names) or "0" in first:
        return False
    time.sleep(1.5)
    return look() == first


def talk(args, replies, seconds=240):
    """Команда в терминале: на каждую строку, что ждёт ввода, — ответ по образцу
    вопроса; образцы берутся по порядку, каждый раз первый подходящий. Вопрос
    без ответа — провал: мастер спросил то, чего проверка не ждала."""
    print("---- (terminal) " + " ".join(args), flush=True)
    replies = [[re.compile(q), a] for q, a in replies]
    pid, fd = pty.fork()
    if pid == 0:
        os.execv(args[0], args)
    out, line, end = "", "", time.time() + seconds
    while time.time() < end:
        if not select.select([fd], [], [], 0.4)[0]:
            # Молчит: недописанная строка — вопрос.
            q = re.sub(r"\x1b\[[0-9;]*m", "", line).strip()
            if q.endswith(":"):
                hit = next((r for r in replies if r[0].search(q)), None)
                if hit is None:
                    os.kill(pid, signal.SIGKILL)
                    os.waitpid(pid, 0)
                    print(out)
                    sys.exit("FAILED: the installer asked what the check has no answer to: " + q)
                replies.remove(hit)
                os.write(fd, (hit[1] + "\n").encode())
                line = ""
            continue
        try:
            data = os.read(fd, 65536).decode("utf-8", "replace")
        except OSError:
            break
        out += data
        line = (line + data).replace("\r\n", "\n").rsplit("\n", 1)[-1]
    else:
        os.kill(pid, signal.SIGKILL)
    code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    out = out.replace("\r\n", "\n")
    for text in out.splitlines():
        print("     " + text)
    sys.stdout.flush()
    return code, re.sub(r"\x1b\[[0-9;]*m", "", out), [r[0].pattern for r in replies]


# Своя модель (как Ollama) и система с задачами (как Jira) — на этой машине.
SEEN, ISSUES = [], {"SUP-1": {"summary": "Printer", "priority": {"name": "Low"}, "status": {"name": "To Do"}, "updated": "2026-12-24T10:00:00.000+0500"}}


class Stub(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def answer(self, code, v):
        body = json.dumps(v).encode() if v is not None else b""
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        SEEN.append({"path": self.path, "auth": self.headers.get("Authorization", ""), "body": ""})
        m = re.match(r"/rest/api/\d/issue/([A-Z]+-\d+)(?:\?|$)", self.path)
        if self.path.endswith("/models"):
            self.answer(200, {"object": "list", "data": [{"id": "bge-m3"}, {"id": "qwen3:8b"}]})
        elif m and m[1] in ISSUES:
            self.answer(200, {"key": m[1], "fields": ISSUES[m[1]]})
        else:
            self.answer(404, {"errorMessages": ["not found"]})

    def change(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode()
        SEEN.append({"path": self.path, "auth": self.headers.get("Authorization", ""), "body": body})
        return json.loads(body or "{}")

    def do_PUT(self):
        ISSUES[self.path.rsplit("/", 1)[1]].update(self.change()["fields"])
        self.answer(204, None)

    def do_POST(self):
        self.change()
        self.answer(200, {"id": "c1", "object": "chat.completion", "created": 1, "model": "qwen3:8b",
                          "choices": [{"index": 0, "message": {"role": "assistant", "content": "answered in the office"}, "finish_reason": "stop"}],
                          "usage": {"prompt_tokens": 3, "completion_tokens": 4, "total_tokens": 7}})


def fetch(url, headers=None, body=None, tries=20, method=None):
    last = None
    for _ in range(tries):
        req = urllib.request.Request(url, data=body.encode() if body is not None else None, headers=headers or {}, method=method)
        try:
            with urllib.request.urlopen(req, context=TLS, timeout=60) as r:
                return r.status, r.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode("utf-8", "replace")
        except OSError as e:
            last = e
            time.sleep(1)
    return 0, str(last)


def call(token, port, tool, args):
    """Вызов инструмента агентом: удался ли и текст ответа."""
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": args}})
    code, text = fetch("https://localhost:%d/mcp" % port, {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
                                                          "Authorization": "Bearer " + token}, body)
    events = [line[6:] for line in text.splitlines() if line.startswith("data: ")]
    if code != 200:
        return False, "%d %s" % (code, text)
    r = json.loads(events[-1] if events else text)
    r = r.get("result") or {"isError": True, "content": [{"text": json.dumps(r)}]}
    return not r.get("isError"), " ".join(c.get("text", "") for c in r.get("content", []))


def waits(cond, seconds=40):
    for _ in range(seconds):
        if cond():
            return True
        time.sleep(1)
    return bool(cond())


def psql(sql, db="shop"):
    code, out = run("runuser", "-u", "postgres", "--", "psql", "-X", "-v", "ON_ERROR_STOP=1", "-d", db, "-Atqc", sql, quiet=True)
    if code != 0:
        sys.exit("psql: %s: %s" % (sql, out))
    return out.strip()


def restart_pg():
    run("systemctl", "restart", "postgresql", quiet=True)
    waits(lambda: subprocess.run(["runuser", "-u", "postgres", "--", "pg_isready", "-q"], cwd="/").returncode == 0)


def wipe():
    """Следы прежнего прогона: только с --wipe, на своей одноразовой машине."""
    for u in units():
        subprocess.run(["systemctl", "disable", "--now", u], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        os.remove("%s/%s.service" % (UNITS, u))
    for f in ("esbackup.timer", "esbackup.service", "es-old.service"):  # прерванный прогон оставляет и их
        if os.path.exists(UNITS + "/" + f):
            subprocess.run(["systemctl", "disable", "--now", f], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            os.remove(UNITS + "/" + f)
    for f in PROGRAMS + ("esbackup",):
        if os.path.exists("/usr/local/bin/" + f):
            os.remove("/usr/local/bin/" + f)
    subprocess.run(["systemctl", "daemon-reload"])
    if shutil.which("docker"):
        subprocess.run(["docker", "rm", "-f", "evidencestore-grafana", "evidencestore-metrics"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    shutil.rmtree(ETC, ignore_errors=True)
    shutil.rmtree(VAR, ignore_errors=True)
    if shutil.which("psql") and subprocess.run(["systemctl", "start", "postgresql"]).returncode == 0:
        for sql in ("SELECT pg_drop_replication_slot(slot_name) FROM pg_replication_slots WHERE NOT active", "DROP DATABASE IF EXISTS shop WITH (FORCE)"):
            subprocess.run(["runuser", "-u", "postgres", "--", "psql", "-Xqc", sql], stdout=subprocess.DEVNULL, cwd="/")
        for r in psql("SELECT rolname FROM pg_roles WHERE rolname ~ '^(esmcp|escollect|esundo|evidence)'", "postgres").split():
            psql('DROP ROLE "%s"' % r, "postgres")


if len(sys.argv) < 2 or os.geteuid() != 0:
    sys.exit("usage: sudo python3 scripts/office-check.py DIST [--wipe] [--graphs]")
bins = os.path.abspath(sys.argv[1])  # до chdir: sudo не передаёт PWD
os.chdir("/")
if "--wipe" in sys.argv:
    wipe()
if os.path.exists(ETC) or os.path.exists(VAR):
    sys.exit(ETC + " or " + VAR + " is here already: this check is for a disposable machine (--wipe removes them)")

work = tempfile.mkdtemp(prefix="es-office-check-")
os.chmod(work, 0o755)
dist = work + "/evidencestore-office"  # как распакованный архив выпуска
os.mkdir(dist)
for f in PROGRAMS:
    shutil.copy2(os.path.join(bins, f), dist)
for f in glob.glob(ROOT + "/deploy/linux/*.sh") + glob.glob(ROOT + "/deploy/linux/*.py"):
    shutil.copy2(f, dist)
shutil.copytree(ROOT + "/configs/systems", dist + "/systems")
shutil.copytree(ROOT + "/configs/tsa", dist + "/tsa")
shutil.copytree(ROOT + "/deploy/monitoring", dist + "/monitoring")
install = dist + "/install.sh"
for port in (11434, 19081):
    threading.Thread(target=ThreadingHTTPServer(("127.0.0.1", port), Stub).serve_forever, daemon=True).start()

# База офиса: журнал с logical, как просит откат; вход — по паролю.
check(shutil.which("psql") is not None and run("systemctl", "start", "postgresql", quiet=True)[0] == 0, "PostgreSQL is on this machine")
waits(lambda: subprocess.run(["runuser", "-u", "postgres", "--", "pg_isready", "-q"], cwd="/").returncode == 0)
PORT = psql("SHOW port", "postgres")
psql("CREATE DATABASE shop", "postgres")
psql("CREATE TABLE customers (id serial PRIMARY KEY, name text NOT NULL); CREATE TABLE orders (id serial PRIMARY KEY, customer int REFERENCES customers, status text NOT NULL);"
     "CREATE TABLE salaries (person text, amount int); INSERT INTO salaries VALUES ('director', 1);"
     "INSERT INTO customers (name) SELECT 'customer ' || i FROM generate_series(1, 20) i; INSERT INTO orders (customer, status) SELECT i, 'new' FROM generate_series(1, 20) i")

# 0. До установки: справка, образец ответов, план и отказы — без единой записи.
code, text = run(install, "--help", quiet=True)
check(code == 0 and "--answers" in text, "install.sh --help")
code, template = run(install, "--template", quiet=True)
check(code == 0 and run(install, "--answers", write(work + "/template.ini", template), "--plan", quiet=True)[0] == 0, "the template is a valid answers file as it is")
code, text = run(install, "--status")
check(code != 0 and "nothing of evidencestore is installed" in text, "--status on an empty machine says so")
OFFICE = "[office]\nnames = localhost\nmanager = director\n"
for ini, want in ((OFFICE + "portt = 1\n", "portt is not a setting"),
                  (OFFICE + "[postgres pg]\ndatabase = shop\n", "tables is missing"),
                  (OFFICE + "[system jira]\nkind = jira\nurl = http://127.0.0.1:19081\nsecret.login = %s/none\n" % work, "no such file"),
                  (OFFICE + "[postgres pg]\ndatabase = shop\ntables = public.orders\napprove_over = 5\n", "needs approvers"),
                  (OFFICE + "[postgres pg]\ndatabase = shop\ntables = public.orders\nkeep_changes = yes\n", "needs the section [store]"),
                  (OFFICE + "[postgres pg]\nport = %s\ndatabase = shop\ntables = public.orders, public.ordres\nprepare = yes\n" % PORT, "no table public.ordres in the database shop"),
                  (OFFICE + "[postgres pg]\nport = 5999\ndatabase = shop\ntables = public.orders\nprepare = yes\n", "On this machine: port %s: " % PORT),
                  (OFFICE + "[chat]\nadmin = admin@office.example\n", "[chat] needs a model that answers there: the section [model], the office's own, or cloud_url"),
                  *([(OFFICE + "[model]\nurl = http://127.0.0.1:11434\n[chat]\nadmin = admin@office.example\ndatabases = shop\n", "databases = shop: no server of this name")] if shutil.which("docker") else []),
                  ("[manager]\nname = x\n", "the sections are")):
    code, text = run(install, "--answers", write(work + "/bad.ini", ini), "--yes", quiet=True)
    check(code != 0 and want in text and not os.path.exists(ETC) and not os.path.exists(VAR), "refused before anything is written: " + want)

# Чат с базами (DECISIONS, п. 157): их называет раздел [chat], чат ставится после них.
# Ставит и поднимает такой офис scripts/backup-check.py.
if shutil.which("docker"):
    code, text = run(install, "--answers", write(work + "/chat.ini", OFFICE + "[model]\nurl = http://127.0.0.1:11434\nname = qwen3:8b\n[chat]\nadmin = admin@office.example\n"
                     "databases = pg\nagent_model = qwen3:8b\n[postgres pg]\ndatabase = shop\ntables = public.orders\n"), "--plan", quiet=True)
    check(code == 0 and "install-chat.sh --admin admin@office.example" in text and "--agent-model qwen3:8b" in text and "--database pg" in text.split("install-chat.sh")[1] and
          text.index("install-mcp.sh") < text.index("install-chat.sh"), "the chat gets the databases its section names, after they are there")
    # Вход учётной записью компании (п. 158) — ключами того же раздела. Сам вход проверяют
    # scripts/linux-check.py и chat-live.py.
    secret = write(work + "/sso.secret", "the secret of the chat\n")
    for keys, want in (("sso = microsoft\nsso_client_id = n1\nsso_tenant = office.example\nsso_secret_file = %s\n" % secret, " --sso microsoft --sso-client-id n1 --sso-secret %s --sso-tenant office.example" % secret),
                       ("domain = none\nsso = oidc\nsso_client_id = n1\nsso_secret_file = %s\nsso_url = https://login.office.example/realms/office\n" % secret,
                        " --no-domain --sso oidc --sso-client-id n1 --sso-secret %s --sso-url https://login.office.example/realms/office" % secret),
                       ("domain = other.example\nsso = no\n", " --domain other.example --no-sso"), ("sso_client_id = n1\n", "go with sso = google, microsoft or oidc")):
        code, text = run(install, "--answers", write(work + "/chat.ini", OFFICE + "[model]\nurl = http://127.0.0.1:11434\nname = qwen3:8b\n[chat]\nadmin = admin@office.example\n" + keys), "--plan", quiet=True)
        check((code == 0) == want.startswith(" ") and want in text, "the sign-in of the chat in the answers file:" + want.replace(secret, "FILE"))
    # Офис без своей модели (п. 163): чату хватает облака, и слова компании называет он же.
    code, text = run(install, "--answers", write(work + "/chat.ini", OFFICE + "[chat]\nadmin = admin@office.example\ncloud_url = https://api.openai.com/v1\ncloud_key_file = %s\n"
                     "cloud_models = gpt-5.2\ncloud_tokens = 300000\nwords = Romashka LLP, project Falcon\n" % write(work + "/cloud.key", "sk-check\n")), "--plan", quiet=True)
    check(code == 0 and "--cloud https://api.openai.com/v1" in text and "--cloud-model gpt-5.2" in text and "--cloud-tokens 300000" in text and "--term 'Romashka LLP' --term 'project Falcon'" in text and
          "--local-model" not in text and "--private-model" not in text, "an office without a model of its own: the chat asks the cloud alone, and the company's words and the limit in tokens go with it")

# Откат читает журнал базы; без wal_level = logical — отказ с командами, а не
# сбой на последнем шаге.
undone = OFFICE + "[store]\ntime_stamps = local\n[postgres pg]\nport = %s\ndatabase = shop\ntables = public.orders\nprepare = yes\nkeep_changes = yes\n" % PORT
psql("ALTER SYSTEM SET wal_level = replica", "postgres")
restart_pg()
code, text = run(install, "--answers", write(work + "/bad.ini", undone), "--yes", quiet=True)
check(code != 0 and "ALTER SYSTEM SET wal_level = logical" in text and not os.path.exists(ETC) and not os.path.exists(VAR), "refused before anything is written: the undo without wal_level = logical")
psql("ALTER SYSTEM SET wal_level = logical", "postgres")
restart_pg()

# Большие изменения человека не ждут — мастер предлагает одну кнопку «Остановить агентов»
# (п. 164), и жмёт её первый руководитель. Человек не согласился — ничего не записано.
code, text, left = talk([install], [
    (r"^Names ", "localhost"), (r"^Which one \[1\]", ""), (r"login of the first manager", ""), (r"^Send private requests there", "n"),
    (r"^Which one \[0\]", "1"), (r"^A short name", "pg"), (r"manager's page calls it", ""), (r"database's host", ""), (r"^Its port", ""), (r"name of the database", "shop"),
    (r"tables agents work with", "public.orders"), (r"Make the server's role", "n"), (r"^Who may change data", "ivanov"), (r"^Should a person approve large", "n"), (r"^Which one \[0\]", ""),
    (r"^Set it up\?", ""), (r"^Who may press it\? .*\[director\]", ""), (r"^Install it here", "n"), (r"^Install it\? ", ""), (r"^Install the graphs\? ", ""), (r"^The folder for the copies", ""), (r"^Start\?", "n")])
check(code != 0 and "nothing is changed" in text and re.search(r"install-mcp\.sh --name pg .*--approvers director", text) and "--approve-over" not in text and
      [q for q in left if q not in (r"^Install it\? ", r"^Install the graphs\? ")] == [] and not os.path.exists(ETC) and not os.path.exists(VAR),
      "the wizard offers the button that stops all agents, and writes nothing before a yes")

# 0а. Машина одного хранилища: офисный сервер — другой. Её программы обновляет та
# же команда (P-1055), программа другого выпуска видна, а служба, заведённая
# руками, названа: её не обновит никто, кроме того, кто её завёл (P-1054).
store = dist + "/install-store.sh"
sources = write(work + "/office.json", json.dumps({"sources": [{"name": "esgate", "content_type": "receipt/v2", "gateway_key": "ab" * 32, "subject_field": "action"}]}))
code, text = run(store, "--name", "127.0.0.1", "--sources", sources, "--out", work + "/office.tgz", "--tsa", "local", quiet=True)
check(code == 0 and units() == ["esstore"] and active("esstore"), "a machine of the store alone" + ("" if code == 0 else ": " + text[-600:]))
code, text = run(install, "--status")
check(code == 0 and re.search(r"^ok +evidence store", text, re.M) and re.search(r"^programs +\S+ \(.*\)$", text, re.M) and "by hand" not in text, "--status on it: the store is well, and the version of its programs")
# Новый файл, а не запись поверх: --status только что спросил у программы версию,
# а файл завершившейся программы на Go занят ещё миллисекунд пятнадцать (P-1086).
os.remove("/usr/local/bin/esverify")
write("/usr/local/bin/esverify", "#!/bin/sh\necho 'esverify v0.0.1 (of an earlier release)'\n", 0o755)
write("/usr/local/bin/esundo", "#!/bin/sh\necho 'flag provided but not defined: -version' >&2\nexit 2\n", 0o755)
write(UNITS + "/es-old.service", "[Service]\nExecStart=/usr/local/bin/escollect -config /nowhere.json\n")
code, text = run(install, "--status")
os.remove("/usr/local/bin/esundo")
check(code == 0 and re.search(r"^ +v0\.0\.1 \(of an earlier release\): esverify$", text, re.M) and re.search(r"^ +version not known: esundo$", text, re.M) and re.search(r"^by hand +es-old: ", text, re.M), "--status names a program of another release and a service set up by hand")
was = pids()["esstore"]
code, text = run(install, "--update")
check(code == 0 and "[1 of 1] the evidence store" in text and filecmp.cmp("/usr/local/bin/esverify", dist + "/esverify", shallow=False) and active("esstore") and pids()["esstore"] != was,
      "--update takes the store's machine to the programs of this folder")
check("v0.0.1" not in text and re.search(r"^by hand +es-old: ", text, re.M), "and says which service it has not touched")
code, text = run("/usr/local/bin/evidencestore", "status", "-config", ETC + "/store/evidencestore.json", quiet=True)
check(code == 0 and [x["name"] for x in json.loads(text)["sources"]] == ["esgate"], "the store has the source it had")
was = pids()["esstore"]
code, text = run(store, quiet=True)
check(code == 0 and pids()["esstore"] == was, "install-store.sh without parameters there: nothing new, nothing restarted")
code, text = run(store, "--database", "shop", "--tables", "public.orders", quiet=True)
check(code != 0 and "for the office server" in text and pids()["esstore"] == was, "a database is for the office server, not for the store's machine")
code, text = run(install, "--remove", "--yes", quiet=True)
check(code == 0 and units() == [] and os.path.exists(VAR + "/store/data"), "--remove there takes the service and the programs, the records stay")
code, text = run(install, "--update", quiet=True)
check(code != 0 and "nothing to update" in text and "es-old" in text, "--update with nothing but a service set up by hand says so")
os.remove(UNITS + "/es-old.service")
run("systemctl", "daemon-reload", quiet=True)
shutil.rmtree(ETC)
shutil.rmtree(VAR)

# 1. Мастер. Ключ Jira набирается вслепую; PostgreSQL этой машины, его порт,
# базы и таблицы мастер находит сам. Копия — в папку на том же диске: о нём
# установщик предупредит (целиком копию проверяет scripts/backup-check.py).
copies = work + "/copies"
os.mkdir(copies, 0o700)
code, text, left = talk([install], [
    (r"^The folder for the copies", copies), (r"^A file with the password", ""),
    (r"^Names ", "gate.office.example, localhost, 127.0.0.1"), (r"^Which one \[1\]", ""), (r"login of the first manager", ""),
    (r"^Send private requests there", ""), (r"^The model that answers", ""), (r"^Words that make a request private", "Romashka LLP"),
    (r"^Let it answer them then", "y"), (r"^How many requests it answers at once", "2"),
    (r"^Which one \[0\]", "1"), (r"^A short name", "pg-shop"), (r"manager's page calls it", "Warehouse"), (r"database's host", ""), (r"^Its port", ""),
    (r"name of the database", "shop"), (r"tables agents work with", "public.customers, public.orders"), (r"Make the server's role", ""),
    (r"^Who may change data", "ivanov, petrova"), (r"^Should a person approve large", "y"), (r"^From how many rows", "5"), (r"^Who decides", "sidorova"),
    (r"^Which one \[0\]", "2"), (r"^Which one:", "3"), (r"^A short name", ""), (r"manager's page calls it", ""), (r"address of its API", "http://127.0.0.1:19081"),
    (r"^The email of the account", "bot@office.example"), (r"^Its API token", "jira-token-typed"), (r"^Who may change data", "ivanov"),
    (r"^Should a person approve every", "n"), (r"^Which one \[0\]", ""),
    (r"^Install it here", ""), (r"^Which one \[1\]", "3"), (r"^Keep the rows before and after", ""), (r"^Install it\? ", ""), (r"^Install the graphs\? ", ""), (r"^Start\?", "")])
check(code == 0, "the wizard installs the office")
check("PostgreSQL on this machine, port %s: postgres, shop" % PORT in text and "Its tables: public.customers, public.orders, public.salaries" in text, "the wizard finds the PostgreSQL of this machine, its databases and tables")
check([q for q in left if q not in (r"^Install it\? ", r"^Install the graphs\? ")] == [], "the wizard asked every question the check expects: %s" % left)
check(text.index("The plan") < text.index("[1 of"), "the plan is shown before the first step")
check(len(os.listdir(copies)) == 1 and os.path.exists(UNITS + "/esbackup.timer") and "is on the server's own disk" in text, "the wizard ends with a copy of this server and sets up the one of every night")
check("the page starts with these settings" in text and "director sees every department" in text, "the page's settings are checked too, with who sees what")
once = text[text.rindex("Shown only once"):]
director, sidorova = (re.search("the token of %s for [^:]*: (estk_[A-Za-z0-9_-]{43})" % n, once) for n in ("director", "sidorova"))
check(director is not None and sidorova is not None, "the tokens of the first manager and of the approver are repeated at the end")
check(active("esgate", "esview", "esapprove", "esmcp-pg-shop", "esmcp-jira", "esstore", "escollect", "escollect-db-pg-shop"), "every service runs")
ini = read(ETC + "/office.ini")
check("[postgres pg-shop]" in ini and "[system jira]" in ini and "jira-token-typed" not in ini and os.stat(ETC + "/office.ini").st_mode & 0o777 == 0o600,
      "the answers are kept without the keys")
check("\nwhen_down = yes\n" in ini and [r.get("when_down") for r in json.loads(read(ETC + "/esgate/gate.json"))["routes"]] == ["local"] * 3,
      "the office's model answers the agents while the cloud does not: asked for in the wizard, on every route")
check("\nrequests = 2\n" in ini and json.loads(read(ETC + "/esgate/gate.json")).get("max_local_requests") == 2, "and gets two requests at once, as the wizard was told")
login = base64.b64encode(b"bot@office.example:jira-token-typed").decode()
held = [os.path.join(d, f) for d, _, files in os.walk(ETC) for f in files if login in open(os.path.join(d, f), "rb").read().decode("latin-1")]
check(held == [ETC + "/esmcp/jira/login.key"] and not os.path.exists(ETC + "/.install"), "the key typed in the wizard lies next to its server only: %s" % held)

# 2. Сотрудник: серверы из его прав — в его файле; агент работает.
TLS = ssl.create_default_context(cafile=ETC + "/tls/office-ca.crt")
tokens = {}
for name, access in (("ivanov", "llm,pg-shop,jira"), ("kuznetsov", "llm,pg-shop")):
    code, text = run("/usr/local/bin/esgate", "users", "add", "-name", name, "-access", access, "-department", "Sales", "-setup", "%s/%s.essetup" % (work, name), quiet=True)
    f = json.loads(read("%s/%s.essetup" % (work, name)))
    tokens[name] = f["token"]
    check(code == 0 and f["gateway"] == "https://gate.office.example:8443" and [s.split(":")[0] for s in f["mcp"]] == access.split(",")[1:],
          "the file of %s names the gateway and the servers of their access: %s" % (name, f["mcp"]))
ports = {s.split(":")[0]: int(s.split(":")[1]) for s in json.loads(read(work + "/ivanov.essetup"))["mcp"]}
check(waits(lambda: call(tokens["ivanov"], ports["pg-shop"], "query", {"sql": "SELECT 1"})[0]), "the server takes the new employee within seconds")
ok, text = call(tokens["ivanov"], ports["pg-shop"], "query", {"sql": "SELECT count(*) FROM orders"})
check(ok and "20" in text, "the agent reads the tables that were named: " + text[:80])
ok, text = call(tokens["ivanov"], ports["pg-shop"], "query", {"sql": "SELECT * FROM salaries"})
check(not ok and "permission denied" in text, "and no other table of the database: " + text[:120])
ok, text = call(tokens["kuznetsov"], ports["pg-shop"], "execute", {"sql": "UPDATE orders SET status = 'paid' WHERE id = 1"})
check(not ok and psql("SELECT status FROM orders WHERE id = 1") == "new", "who is not among the writers changes nothing: " + text[:120])
ok, text = call(tokens["ivanov"], ports["pg-shop"], "execute", {"sql": "UPDATE orders SET status = 'paid' WHERE id IN (1, 2)"})
check(ok and psql("SELECT count(*) FROM orders WHERE status = 'paid'") == "2", "a writer changes two rows")
ok, text = call(tokens["ivanov"], ports["pg-shop"], "execute", {"sql": "UPDATE orders SET status = 'lost'"})
check(not ok and "https://gate.office.example:8097/" in text and psql("SELECT count(*) FROM orders WHERE status = 'lost'") == "0",
      "twenty rows wait for a person, with the address of the page: " + text[:160])
ok, text = call(tokens["ivanov"], ports["jira"], "update_issue", {"key": "SUP-1", "fields": {"priority": "High"}})
check(ok and ISSUES["SUP-1"]["priority"]["name"] == "High" and all(r["auth"] == "Basic " + login for r in SEEN if r["path"].startswith("/rest/")),
      "the agent changes an issue, with the key typed in the wizard: " + text[:120])
# Кнопка «Остановить агентов» (п. 164): решает сидорова об одной базе, а стоит и Jira, где
# одобрений не просят. Пустила — работают обе.
page = {"Authorization": "Bearer " + sidorova.group(1), "Content-Type": "application/json"}
check(fetch("https://localhost:8097/api/stop", page, json.dumps({"stop": True, "comment": "wrong prices"}))[0] == 200, "sidorova stops the agents on her page")
for name, tool, args in (("pg-shop", "query", {"sql": "SELECT 1"}), ("jira", "get_issue", {"key": "SUP-1"})):
    ok, text = call(tokens["ivanov"], ports[name], tool, args)
    check(not ok and "sidorova has stopped all agents (" in text and '"wrong prices"' in text, "%s refuses, a read too: %s" % (name, text[:120]))
code, text = run(install, "--status", quiet=True)
check(code == 0 and re.search(r"^ok +approvals +.*ALL AGENTS ARE STOPPED by sidorova since 20\d\d-", text, re.M) is not None, "--status says who has stopped them")
check(fetch("https://localhost:8097/api/stop", page, json.dumps({"stop": False}))[0] == 200 and call(tokens["ivanov"], ports["jira"], "get_issue", {"key": "SUP-1"})[0] and
      call(tokens["ivanov"], ports["pg-shop"], "query", {"sql": "SELECT 1"})[0] and "STOPPED" not in run(install, "--status", quiet=True)[1], "she lets them go on, and both servers work")
code, text = fetch("https://localhost:8443/openai/chat/completions", {"Content-Type": "application/json", "Authorization": "Bearer x", "X-Es-Token": tokens["ivanov"]},
                   json.dumps({"model": "gpt-5.2", "messages": [{"role": "user", "content": "the contract of Romashka LLP"}]}))
check(code == 200 and "answered in the office" in text and json.loads(SEEN[-1]["body"])["model"] == "qwen3:8b", "a request with a word of the company is answered by the office's model")

# 3. Хранилище: действие — квитанцией и строками, откат возвращает строки.
store = ETC + "/store/evidencestore.json"


def undo(cmd, *args):
    return run("/usr/local/bin/esundo", cmd, "-config", ETC + "/esundo/pg-shop.json", *args, quiet=True)


# Откат — в два шага: check читает и пишет план, apply возвращает строки.
xid = psql("SELECT xmin FROM orders WHERE id = 1")
check(waits(lambda: undo("check", "-xid", xid, "-out", work + "/plan.json")[0] == 0), "the store holds the rows of the agent's transaction: esundo check -xid " + xid)
code, text = undo("apply", "-plan", work + "/plan.json", "-by", "director", "-reason", "a mistake")
check(code == 0 and psql("SELECT count(*) FROM orders WHERE status = 'paid'") == "0", "esundo gives the rows back: " + text.strip()[-200:].replace("\n", " "))


def records():
    code, text = run("/usr/local/bin/evidencestore", "status", "-config", store, quiet=True)
    return json.loads(text)["records"] if code == 0 else 0


check(waits(lambda: records() > 10), "the receipts of every server and the rows are in the store: %d records" % records())

# 4. --status: всё хорошо, и что не так.
code, text = run(install, "--status")
rows = [line for line in text.splitlines() if re.match(r"(ok |BAD) ", line)]
check(code == 0 and len(rows) == 8 and all(r.startswith("ok ") for r in rows) and "certificate  until" in text and re.search(r"^store        \d+ records, last time-stamp 20\d\d-", text, re.M) is not None, "--status: eight services are well")
check(len(re.findall(r"(?m)^programs +", text)) == 1 and re.search(r"^programs +[^:]+\)$", text, re.M) and "by hand" not in text, "every program is of one release, and no service is set up by hand")
run("systemctl", "stop", "esmcp-jira", quiet=True)
code, text = run(install, "--status", quiet=True)
check(code == 1 and re.search(r"^BAD +jira .*journalctl -u esmcp-jira", text, re.M) is not None and "Not right: esmcp-jira" in text, "--status names the server that is stopped")
run("systemctl", "start", "esmcp-jira", quiet=True)
# Убитая служба поднимается сама, и это видно; та, что падает на каждом
# запуске, — не «работает», хотя мгновениями она active (P-1049).
was = pids()["esmcp-jira"]
run("systemctl", "kill", "-s", "KILL", "esmcp-jira", quiet=True)
check(waits(lambda: active("esmcp-jira") and pids()["esmcp-jira"] not in ("0", was)), "a server that was killed runs again by itself")
code, text = run(install, "--status", quiet=True)
check(code == 0 and re.search(r"^ok +jira .*; started again by itself 1 time$", text, re.M) is not None, "--status says so")
conf = ETC + "/esmcp/jira/mcp.json"
right = read(conf)
with open(conf, "w", encoding="utf-8") as f:  # права и владелец — прежние
    f.write(right.replace("{", '{"no_such_setting": 1,', 1))
run("systemctl", "kill", "-s", "KILL", "esmcp-jira", quiet=True)
time.sleep(3)
seen = [run(install, "--status", quiet=True) for _ in range(4)]
check(all(code == 1 and re.search(r"^BAD +jira .*keeps stopping: journalctl -u esmcp-jira$", text, re.M) for code, text in seen), "a server that stops at every start is not shown as running")
with open(conf, "w", encoding="utf-8") as f:
    f.write(right)
run("systemctl", "reset-failed", "esmcp-jira", quiet=True)
run("systemctl", "restart", "esmcp-jira", quiet=True)
check(waits(lambda: run(install, "--status", quiet=True)[0] == 0), "with its settings corrected, everything is well again")

# 4а. Кого звать, названо один раз, у шлюза: серверы и сборщик базы берут это
# оттуда (P-1051). Что вписано в настройки рукой, переживает изменённые ответы
# (P-1052) — и обновление, ниже.
check(re.search(r"^alerts +nobody is told of an action in jira, pg-shop that waits", text, re.M) is not None, "--status says that nobody is told of an action that waits")


def by_hand(name, change):
    with open(ETC + "/" + name, "r+", encoding="utf-8") as f:  # права и владелец — прежние
        v = json.load(f)
        change(v)
        f.seek(0)
        f.truncate()
        json.dump(v, f, indent=2)


def hand_made(name):
    return json.loads(read(ETC + "/" + name))


def stays():
    return (hand_made("esmcp/pg-shop/mcp.json").get("statement_timeout"), hand_made("esmcp/jira/mcp.json")["http"].get("action_timeout"),
            hand_made("escollect/receipts.json").get("metrics_listen"), hand_made("escollect/db-pg-shop.json").get("metrics_listen"))


def six():
    """Есть ли у машины своя петля IPv6."""
    with socket.socket(socket.AF_INET6 if socket.has_ipv6 else socket.AF_INET, socket.SOCK_STREAM) as s6:
        try:
            s6.bind(("::1", 0))
        except (OSError, TypeError):
            return False
    return True


# Адреса страниц чисел, какими их пишут руками: на всех адресах и на петле IPv6.
HAND, HOOK = ("31s", "19s", "[::]:19465", "[::1]:19467" if six() else "127.0.0.1:19467"), [{"type": "json", "url": "http://127.0.0.1:19081/hook"}]
by_hand("esgate/gate.json", lambda v: v.update(notify={"to": HOOK, "language": "ru"}))
by_hand("esmcp/pg-shop/mcp.json", lambda v: v.update(statement_timeout=HAND[0]))
by_hand("esmcp/jira/mcp.json", lambda v: v["http"].update(action_timeout=HAND[1]))
by_hand("escollect/receipts.json", lambda v: v.update(metrics_listen=HAND[2]))
by_hand("escollect/db-pg-shop.json", lambda v: v.update(metrics_listen=HAND[3]))
key = write(work + "/jira.login", login + "\n", 0o600)
ini = ini.replace("title = Warehouse", "title = Stock").replace("secret.login = %s/.install/jira.login" % ETC, "title = Tasks\nsecret.login = " + key)
code, text = run(install, "--answers", write(work + "/office.ini", ini), "--yes")
os.remove(key)
check(code == 0 and "title = Tasks" in ini and stays() == HAND, "other titles in the answers, and what was written into the settings by hand stays: %s" % (stays(),))
check(hand_made("esmcp/jira/mcp.json").get("notify") == {"to": HOOK} and hand_made("escollect/db-pg-shop.json")["postgres"].get("notify", {}).get("to") == HOOK,
      "the server of a system and the collector of a database tell those whom the gateway tells")
code, text = run(install, "--status")
check(code == 0 and re.search(r"^alerts +to json$", text, re.M) is not None, "--status says who is told")


def told(kind):
    return [r for r in SEEN if r["path"] == "/hook" and '"%s"' % kind in r["body"]]


# Другое изменение, чем выше: о том же самом второй раз не зовут.
ok, text = call(tokens["ivanov"], ports["pg-shop"], "execute", {"sql": "UPDATE orders SET status = 'returned'"})
check(not ok and waits(lambda: told("needs-approval")), "a request for approval in the database reaches people")
for i in range(12):
    ok, text = call(tokens["ivanov"], ports["jira"], "update_issue", {"key": "SUP-1", "fields": {"priority": ("High", "Low")[i % 2]}})
check(not ok and waits(lambda: told("refused")), "an agent stopped at a limit in Jira: the server itself tells: " + text[:120])

# 5. Файл ответов: новое добавляется, работающее не трогается. Ключ прежней
# системы уже удалён — её настройки остаются.
before = pids()
people = write(work + "/people.csv", "name,access,department\na.kim,\"llm,pg-shop\",Sales\nb.lee,llm,Law\n")
own = work + "/own.json"
description = {"name": "desk", "tools": {"get_issue": {
    "kind": "read", "about": "An issue.", "args": {"key": {"type": "string", "pattern": "[A-Z]+-[0-9]+"}},
    "request": {"method": "GET", "path": "rest/api/2/issue/{key}"}, "show": {"key": "/key", "summary": "/fields/summary"}}}}
# Описание с опечаткой видит только сам установщик сервера: шаг встаёт, а всё,
# что стояло, работает; исправили — тот же запуск доделывает остальное.
write(own, json.dumps(description).replace('"kind"', '"kynd"'))
more = write(work + "/office.ini", ini + "\n[system desk]\nkind = %s\nurl = http://127.0.0.1:19081\n\n[people]\ncsv = %s\nfiles = %s/people\n" % (own, people, work))
code, text = run(install, "--answers", more, "--yes")
check(code != 0 and "kynd" in text and re.search(r"step 1 of \d did not finish", text) is not None and not active("esmcp-desk") and pids() == before, "a step that stops names its reason; what was installed is not touched")
write(own, json.dumps(description))
code, text = run(install, "--answers", more, "--yes")
check(code == 0 and active("esmcp-desk"), "the same answers and one more system: only it is new")
after = pids()
# Страница руководителя и хранилище о новом сервере узнают, остальные и не заметили. Страница
# одобрений — тоже: её кнопка останавливает и его (п. 164).
moved = sorted(u for u in before if after[u] != before[u])
check(set(moved) <= {"esview", "escollect", "esstore", "esapprove"} and "Installed as the answers say, not touched:" in text, "the gateway and the servers that were there work on, not restarted; restarted: " + ", ".join(moved))
check(len(set(re.findall(r"the token of (a\.kim|b\.lee): estk_", text[text.rindex("Shown only once"):]))) == 2, "the tokens of the employees are at the end")
f = json.loads(read(work + "/people/a.kim.essetup"))
check([s.split(":")[0] for s in f["mcp"]] == ["pg-shop"], "an employee of the table has the server of their access in the file")
code, text = run("/usr/local/bin/esgate", "users", "access", "-name", "ivanov", "-access", "llm,pg-shop,jira,desk", quiet=True)
check(code == 0 and "does not know desk" in text, "a new server for somebody on the list: the command says the machine needs a new file")
check(waits(lambda: call(tokens["ivanov"], json.loads(read(ETC + "/server.json"))["servers"]["desk"], "get_issue", {"key": "SUP-1"})[0]), "the server with a description of the office's own answers")
code, text = run("/usr/local/bin/evidencestore", "status", "-config", store, quiet=True)
check("esmcp-desk" in [x["name"] for x in json.loads(text)["sources"]], "the store takes the receipts of the new server")
before = pids()
code, text = run(install, "--answers", more, "--yes", quiet=True)
check(code == 0 and "Nothing to do" in text and pids() == before, "the same answers once more: nothing is done, nothing is restarted")
write(people, read(people) + "c.park,llm,Law\n")
code, text = run(install, "--answers", more, "--yes", quiet=True)
check(code == 0 and pids() == before and re.findall(r"the token of (\S+): estk_", text) == ["c.park"] and "2 people of" in text, "a table that has grown: only the new employee gets a token")

# Ключи чата и модели после установки удаляют, как велит справка: файла нет, а копия
# установщика на месте — берётся она (P-1189). Нет и её — отказ до первого шага.
if shutil.which("docker"):
    gone, kept = [work + "/gone.%d" % i for i in range(3)], [ETC + "/esgate/local-model.key", ETC + "/chat/cloud.key", ETC + "/chat/sso.secret"]
    keys = write(work + "/keys.ini", OFFICE + "[model]\nurl = http://127.0.0.1:11434\nname = qwen3:8b\nkey_file = %s\n[chat]\nadmin = admin@office.example\ncloud_url = https://api.openai.com/v1\n"
                 "cloud_key_file = %s\nsso = google\nsso_client_id = n1\nsso_secret_file = %s\n" % tuple(gone))
    here = [os.path.exists(f) for f in kept]
    code, text = run(install, "--answers", keys, "--plan", quiet=True)
    check(any(here) or code != 0 and "[model]: key_file = %s: no such file" % gone[0] in text, "a file with a key that is nowhere: refused before the first step")
    os.makedirs(ETC + "/chat", exist_ok=True)
    for f in kept:
        os.path.exists(f) or write(f, "kept\n")
    code, text = run(install, "--answers", keys, "--plan", quiet=True)
    check(code == 0 and "gone." not in text and text.count(" --local-model-key " + kept[0]) == 2 and " --cloud-key " + kept[1] in text and " --sso-client-id n1 --sso-secret " + kept[2] in text,
          "the files with keys are deleted after the installation, as the guide says: the copies that the installers keep serve in their place")
    for f, was in zip(kept, here):
        was or os.remove(f)
    os.rmdir(ETC + "/chat")

# 5а. Графики (п. 150): числа каждой программы офиса — в Grafana, на готовых
# страницах; ставит их та же команда, и новое попадает на них само.
GRAPHS = "--graphs" in sys.argv
MON = ETC + "/monitoring"


def grafana(path, password="", body=None, user="admin", method=None):
    head = {"Content-Type": "application/json"}
    if password:
        head["Authorization"] = "Basic " + base64.b64encode(("%s:%s" % (user, password)).encode()).decode()
    return fetch("https://localhost:8098" + path, head, body if body is None or isinstance(body, str) else json.dumps(body), tries=5, method=method)


def number(q):
    """Одно число из VictoriaMetrics, с её паролем; None — такого нет. Отказ на сам запрос — не «нет числа»."""
    code, text = fetch("http://127.0.0.1:8428/api/v1/query?" + urllib.parse.urlencode({"query": q, "nocache": "1", "latency_offset": "1ms"}),
                       {"Authorization": "Basic " + base64.b64encode(("evidencestore:" + read(MON + "/metrics/password").strip()).encode()).decode()}, tries=3)
    if code != 200:
        check(False, "VictoriaMetrics answers the query %s: %s %s" % (q, code, text[:200]))
    r = json.loads(text)["data"]["result"]
    return float(r[0]["value"][1]) if r else None


def asked(expr, page):
    """Запрос страницы, какой его шлёт браузер: переменные и срок — на месте."""
    for v in page.get("templating", {}).get("list", []):
        expr = expr.replace("$" + v["name"], ".*")
    return expr.replace("$__rate_interval", "1m").replace("$__interval", "1m").replace("$__range", "15m")


if GRAPHS:
    check(shutil.which("docker") is not None, "Docker is on this machine")
    before = pids()
    more = write(work + "/office.ini", read(more) + "\n[monitoring]\nlanguage = ru\ndays = 30\n")
    code, text = run(install, "--answers", more, "--yes")
    check(code == 0 and active("esgrafana", "esmetrics"), "one more section in the answers brings the graphs")
    after = pids()
    moved = sorted(u for u in before if after[u] != before[u])
    # У шлюза и страницы руководителя страница чисел была, у сборщиков её вписали рукой.
    check(moved == ["esapprove", "esmcp-desk", "esmcp-jira", "esmcp-pg-shop", "esstore"] and stays() == HAND,
          "only the programs that had no page of numbers are restarted, and the addresses written by hand stay: " + ", ".join(moved))
    password = re.search(r"the graphs, sign in as admin, password: (\S+)", text[text.rindex("Shown only once"):])
    check(password is not None and all(password[1] not in open(os.path.join(d, f), "rb").read().decode("latin-1") for d, _, files in os.walk(MON) for f in files), "the password of Grafana is at the end, and in no file")
    password = password[1]
    check([grafana("/api/search")[0], grafana("/api/search", "admin")[0], fetch("http://127.0.0.1:8428/api/v1/query?query=up")[0],
           fetch("http://127.0.0.1:8428/api/v1/import/prometheus", body="esgate_up 0\n")[0]] == [401] * 4 and "grafana_build_info" not in grafana("/metrics")[1],
          "without its password nobody reads the pages, reads the numbers or writes them")
    # Зритель меняет запрос у себя на экране, а числа — ни записать, ни стереть:
    # прямой путь к VictoriaMetrics мимо страниц закрыт (P-1082).
    grafana("/api/admin/users", password, {"name": "Viewer", "login": "viewer", "password": "only-looks"})
    look = {"queries": [{"refId": "A", "datasource": {"uid": "evidencestore", "type": "prometheus"}, "expr": "count(up)", "instant": True}], "from": "now-5m", "to": "now"}
    ways = [("GET", "import/prometheus", "forged 1\n"), ("POST", "import/prometheus", "forged 1\n"), ("PATCH", "import/prometheus", "forged 1\n"), ("GET", "admin/tsdb/delete_series?match[]=up", None),
            ("PATCH", "admin/tsdb/delete_series?match[]=up", None), ("GET", "query?query=up", None)]
    # Через «resources» Grafana пропускает только чтение, поэтому «query» — лишь напрямую.
    sides = {"proxy": "/api/datasources/proxy/uid/evidencestore/api/v1/", "resources": "/api/datasources/uid/evidencestore/resources/api/v1/"}
    got = [(who, side, how, where, grafana(sides[side] + where, word, body, who, how)[0]) for how, where, body in ways
           for who, word in (("viewer", "only-looks"), ("admin", password)) for side in sides if side == "proxy" or not where.startswith("query")]
    open_ways = [g for g in got if g[-1] not in (400, 403, 404, 405)]
    check(len(got) == 22 and not open_ways and not waits(lambda: number("forged") is not None, 3), "whoever looks at the pages can neither add a number nor delete one: %s" % (open_ways or sorted({g[-1] for g in got})))
    # Первые числа программ приходят вразброс, в течение 15 секунд.
    check(grafana("/api/ds/query", "only-looks", look, "viewer")[0] == 200 and waits(lambda: number("count(up)") == 9), "a viewer asks a question of their own, and the numbers of all programs are there")
    code, text = grafana("/api/search?type=dash-db", password)
    pages = {d["uid"]: d["title"] for d in json.loads(text)} if code == 200 else {}
    kept = "".join(read(p) for p in glob.glob(MON + "/grafana/pages/*.json"))
    check("DS_EVIDENCESTORE" not in kept and "__inputs" not in kept and '"uid": "evidencestore"' in kept, "the pages name the source of the numbers themselves")
    check(pages.get("es-office") == "Офис: обзор" and len(pages) == 4 and json.loads(grafana("/api/dashboards/home", password)[1]).get("redirectUri") == "/d/es-office", "four pages in the language of the answers, the office's first: %s" % pages)
    code, text = run(install, "--status")
    check(code == 0 and re.search(r"^graphs +9 of 9 programs give their numbers$", text, re.M) and re.search(r"^ok +graphs +https://gate\.office\.example:8098", text, re.M), "--status: every program gives its numbers")

    # Числа — те самые: действия агента, их видно в течение полуминуты. А до
    # первого — нули: иначе первое после перезапуска потерялось бы (P-1081).
    zeros = ['esmcp_actions_total{system="%s", outcome="unknown", cause="unknown"}' % n for n in ("jira", "pg-shop")]
    zeros += ['esmcp_actions_total{system="desk", tool="get_issue", outcome="refused"}',  # desk только читает
              'esmcp_actions_total{system="pg-shop", tool="execute", outcome="escaped"}', 'esmcp_calls_total{system="desk", tool="get_issue", result="failed"}', 'esgate_upstream_failures_total{route="/openai"}',
              'esgate_private_to_cloud_total{kind="iin"}', "esgate_private_to_cloud_requests_total", 'esapprove_decisions_total{decision="denied"}', 'esview_refused_total{why="view_log"}', 'esview_action_receipts_not_intact{server=~".+"}']
    # Шлюз при установке графиков не перезапускался, и у него что-то уже могло быть.
    was = {q: number("max(%s)" % q) for q in zeros}
    odd = {q: v for q, v in was.items() if v is None or v != 0 and not q.startswith("esgate_")}
    check(not odd, "what has not happened yet is shown as zero: %s" % odd)
    done = 'sum(esmcp_calls_total{system="desk", tool="get_issue", result="ok"})'
    check(number(done) == 0, "nobody has worked with the desk since its start")
    for _ in range(3):
        call(tokens["ivanov"], json.loads(read(ETC + "/server.json"))["servers"]["desk"], "get_issue", {"key": "SUP-1"})
    check(waits(lambda: number(done) == 3), "three calls of the agent are three on the graph: %s" % number(done))
    fetch("https://localhost:8443/openai/chat/completions", {"Content-Type": "application/json", "Authorization": "Bearer x", "X-Es-Token": tokens["ivanov"]},
          json.dumps({"model": "gpt-5.2", "messages": [{"role": "user", "content": "the contract of Romashka LLP"}]}))
    check(waits(lambda: (number('sum(esgate_tokens_total{to="local", kind="in"})') or 0) > 0), "the tokens of the office's model too")
    broken = []
    for uid in pages:
        page = json.loads(grafana("/api/dashboards/uid/" + uid, password)[1])["dashboard"]
        queries = [(p.get("title", ""), t["expr"]) for p in page["panels"] for t in p.get("targets", [])]
        queries += [(a["name"], a.get("expr") or a.get("target", {}).get("expr")) for a in page["annotations"]["list"] if a.get("expr") or a.get("target", {}).get("expr")]
        for title, expr in queries:
            q = {"queries": [{"refId": "A", "datasource": {"uid": "evidencestore", "type": "prometheus"}, "expr": asked(expr, page), "range": True, "intervalMs": 15000, "maxDataPoints": 60}], "from": "now-15m", "to": "now"}
            code, text = grafana("/api/ds/query", password, q)
            if code != 200 or json.loads(text)["results"]["A"].get("error"):
                broken.append("%s: %s: %s" % (uid, title, text[:200]))
        check(len(queries) > 5, "%s asks %d queries" % (uid, len(queries)))
    check(not broken, "Grafana gets an answer to every query of every page: %s" % broken[:3])
    pages_of = [json.loads(read(f))[0]["targets"][0] for f in sorted(glob.glob(MON + "/programs/*.json"))]
    text = "".join(fetch("http://%s/metrics" % a)[1] for a in pages_of)
    check(len(pages_of) == 9 and all(n in text for n in ("esgate_up 1", "evidencestore_up 1", "esapprove_up 1", 'esmcp_up{system="jira"} 1')) and
          not re.search(r"\b(ivanov|petrova|sidorova|kuznetsov|a\.kim|b\.lee|director|Romashka)\b", text), "the numbers of nine programs, and not a name of a person in them")
    # Остановленная программа — на графике, а не пропала с него.
    run("systemctl", "stop", "esmcp-desk", quiet=True)
    check(waits(lambda: number('up{job="esmcp", system="desk"}') == 0), "a server that is stopped is shown as stopped")
    code, text = run(install, "--status", quiet=True)
    check(code == 1 and "8 of 9 programs give their numbers" in text and "do not come" not in text, "--status counts it, and names it once")
    run("systemctl", "start", "esmcp-desk", quiet=True)
    # Своё — и страница, и цели — обновление не трогает; повтор ничего не перезапускает.
    write(MON + "/extra.env", read(MON + "/extra.env") + "GF_USERS_LOGIN_HINT=IT, ext. 204\n", 0o600)
    write(MON + "/metrics/own.yml", "- job_name: mine\n  static_configs:\n    - targets: [\"127.0.0.1:9466\"]\n")
    check(waits(lambda: number('up{job="mine"}') == 1), "a target of the administrator's own is read without a restart")
    before = pids()
    code, text = run(install, "--answers", more, "--yes", quiet=True)
    check(code == 0 and "Nothing to do" in text and pids() == before, "the same answers once more: nothing is done, nothing is restarted")
    code, text = run(dist + "/install-monitoring.sh", quiet=True)
    check(code == 0 and pids() == before and "9 of 9 programs" in text and "shown only now" not in text, "install-monitoring.sh once more: nothing is restarted, no new password")
    # Grafana однажды упала и поднялась сама: это не «всё ещё падает» и порт её же.
    run("systemctl", "kill", "-s", "KILL", "esgrafana", quiet=True)
    check(waits(lambda: run("systemctl", "show", "-p", "NRestarts", "--value", "esgrafana", quiet=True)[1].strip() == "1" and grafana("/api/health")[0] == 200, 60), "Grafana that was killed starts again by itself")
    before = pids()
    code, text = run(dist + "/install-monitoring.sh", quiet=True)
    check(code == 0 and pids() == before, "and the script leaves it alone: " + text[-200:])

# 6. Обновление теми же программами и удаление: данные остаются.
# Опечатка, оставленная руками, работающей службе не мешает: обновление узнаёт
# о ней до остановки, и работает всё, как работало (P-1053).
gate, conf = ETC + "/esgate/gate.json", ETC + "/esmcp/jira/mcp.json"
kept, before = read(gate), pids()
write(gate, kept.replace("{", '{\n  "no_such_setting": 1,', 1), 0o640)
code, text = run(install, "--update", quiet=True)
check(code != 0 and "no_such_setting" in text and "would not start again" in text and pids() == before, "a slip in the gateway's settings: --update says so before it stops anything")
write(gate, kept, 0o640)
kept = read(conf)
write(conf, kept.replace('"system"', '"no_such_setting": 1,\n  "system"', 1), 0o640)
code, text = run(install, "--update", quiet=True)
check(code != 0 and re.search(r"jira \.\.\. did not finish\n    ", text) and "no_such_setting" in text and "--name jira" in text, "--update shows the whole of a step that did not finish, and the reason")
check(pids()["esmcp-jira"] == before["esmcp-jira"] and active("esgate", "esmcp-pg-shop", "esmcp-jira") and
      call(tokens["ivanov"], ports["jira"], "get_issue", {"key": "SUP-1"})[0] and call(tokens["ivanov"], ports["pg-shop"], "actions", {})[0],
      "and every service still works: the server with the slip was not stopped")
write(conf, kept, 0o640)
code, text = run(install, "--update")
steps = re.findall(r"(?m)^\[(\d+) of (\d+)\] .* \.\.\. (.*)$", text)
check(code == 0 and "BAD" not in text, "--update ends with a good status")
check(stays() == HAND, "what was written into the settings by hand stays after an update too: %s" % (stays(),))
if GRAPHS:
    check("graphs" in text and "9 of 9 programs give their numbers" in text and "IT, ext. 204" in read(MON + "/extra.env") and waits(lambda: number('up{job="mine"}') == 1) and grafana("/api/search", password)[0] == 200,
          "after the update the graphs are there, with the administrator's own settings and password")
    code, text = run(dist + "/install-mcp.sh", "--name", "desk", "--remove", quiet=True)
    check(code == 0 and waits(lambda: number('up{system="desk"}') is None) and "8 of 8 programs" in run(install, "--status", quiet=True)[1], "a server that is removed leaves the graphs by itself")
check(steps and len(steps) == int(steps[0][1]) and all(s[2] == "done" for s in steps) and len(text.splitlines()) < 40, "it prints one line for a step: %d lines in all" % len(text.splitlines()))
ok, text = call(tokens["ivanov"], ports["pg-shop"], "actions", {})
check(ok, "the agent goes on after the update")
code, text = run(install, "--remove", "--yes")
check(code == 0 and units() == [] and not os.path.exists("/usr/local/bin/esgate") and not os.path.exists("/usr/local/bin/evidencestore"), "--remove deletes the services and the programs")
check("pg_drop_replication_slot" in text, "--remove says how to drop the slot of the database")
if GRAPHS:
    code, text = run("docker", "ps", "-a", "--format", "{{.Names}}", quiet=True)
    check("evidencestore-" not in text and "monitoring" not in json.loads(read(ETC + "/server.json")) and glob.glob(MON + "/programs/*.json") == [], "--remove takes the graphs with their containers")
check(json.loads(read(ETC + "/server.json"))["servers"] == {}, "the files of new employees name no server that is gone")
check(all(os.path.exists(p) for p in (ETC + "/users.json", ETC + "/office.ini", VAR + "/esgate/keys/gate.key", VAR + "/store", VAR + "/esmcp/pg-shop/receipts/receipts.jsonl")), "the data and the settings stay")
code, text = run(install, "--answers", ETC + "/office.ini", "--yes", quiet=True)
check(code == 0 and active("esgate", "esmcp-pg-shop", "esmcp-jira", "esstore"), "the kept answers bring the office back, with its keys and data" + ("" if code == 0 else ": " + text[-1500:]))
ok, text = call(tokens["ivanov"], ports["pg-shop"], "query", {"sql": "SELECT count(*) FROM orders"})
check(ok, "and the tokens of the employees work: " + text[:80])
if GRAPHS:
    code, text = run(dist + "/install-monitoring.sh", quiet=True)
    check(code == 0 and "shown only now" not in text and "8 of 8 programs" in text and grafana("/api/search", password)[0] == 200 and (number('max_over_time(esmcp_up{system="desk"}[1h])') or 0) == 1,
          "the graphs brought back: the password of Grafana and the earlier numbers are there")
    # База Grafana пропала: администратор заведён заново, и не с паролем admin.
    run("systemctl", "stop", "esgrafana", quiet=True)
    for f in glob.glob(VAR + "/monitoring/grafana/grafana.db*"):
        os.remove(f)
    run("systemctl", "start", "esgrafana", quiet=True)
    check(waits(lambda: grafana("/api/health")[0] == 200, 60) and grafana("/api/search", "admin")[0] == 401 and grafana("/api/search", password)[0] == 401, "Grafana without its database lets nobody in, admin/admin included")
    code, text = run(dist + "/install-monitoring.sh", "--new-password", quiet=True)
    password = re.search(r"shown only now[^)]*\): (\S+)", text)
    check(code == 0 and password is not None and grafana("/api/search", password[1])[0] == 200, "--new-password lets the administrator in again")
    before = pids()
    code, text = run(dist + "/install-monitoring.sh", "--port", "8443", quiet=True)
    check(code != 0 and "8443 is taken" in text and pids() == before and grafana("/api/health")[0] == 200, "the port of another program: refused, and the graphs work on")
    code, text = run(dist + "/install-monitoring.sh", "--port", "443", quiet=True)
    check(code != 0 and "from 1024" in text and pids() == before, "a port that only root may open: refused as well")
    # Программа, которая страницы чисел не знает (прежний выпуск): всё, как было.
    run(dist + "/install-monitoring.sh", "--remove", quiet=True)
    conf = ETC + "/esmcp/jira/mcp.json"
    v = json.loads(read(conf))
    del v["metrics_listen"]
    with open(conf, "w", encoding="utf-8") as f:
        json.dump(v, f, indent=2)
    run("systemctl", "restart", "esmcp-jira", quiet=True)
    old = write(work + "/esmcp-of-an-earlier-release", "#!/bin/sh\ngrep -q metrics_listen \"$2\" && { echo 'json: unknown field \"metrics_listen\"' >&2; exit 1; }\nexec /usr/local/bin/esmcp.real \"$@\"\n", 0o755)
    os.rename("/usr/local/bin/esmcp", "/usr/local/bin/esmcp.real")
    shutil.copy2(old, "/usr/local/bin/esmcp")
    kept, before = read(conf), pids()
    code, text = run(dist + "/install-monitoring.sh", quiet=True)
    os.replace("/usr/local/bin/esmcp.real", "/usr/local/bin/esmcp")
    check(code != 0 and "older than this script" in text and "--update" in text and read(conf) == kept and pids() == before, "a program of an earlier release: the script says to update, and nothing is changed: " + text[-300:])
    # Опечатка в настройках, с которыми программа ещё работает: её не трогают.
    write(conf, kept.replace('"system"', '"no_such_setting": 1,\n  "system"', 1), 0o640)
    slip = read(conf)
    code, text = run(dist + "/install-monitoring.sh", quiet=True)
    check(code != 0 and "no_such_setting" in text and "would not start again" in text and pids() == before and read(conf) == slip, "a slip in the settings of a running server: nothing is stopped, and the script names it")
    # Сервер остановили нарочно: скрипт его не запускает. С опечаткой — обходится
    # без него, без неё — дописывает адрес, и числа пойдут, когда его запустят.
    run("systemctl", "stop", "esmcp-jira", quiet=True)
    off = lambda: subprocess.run(["systemctl", "is-active", "--quiet", "esmcp-jira"]).returncode != 0
    code, text = run(dist + "/install-monitoring.sh", quiet=True)
    check(code == 0 and "do not suit it" in text and "no_such_setting" in text and "7 of 7 programs" in text and read(conf) == slip and off(), "a stopped server with a slip: the graphs come without it, and it stays as it is: " + text[-300:])
    write(conf, kept, 0o640)
    code, text = run(dist + "/install-monitoring.sh", quiet=True)
    full = read(conf)
    check(code == 0 and "esmcp-jira is stopped, and stays so" in text and "7 of 8 programs" in text and json.loads(full)["metrics_listen"] and off(), "a stopped server is not started, only its settings are ready: " + text[-300:])
    # Прежний запуск прервали между записью и перезапуском: программа работает без
    # страницы, которую её настройки уже называют.
    write(conf, kept, 0o640)
    run("systemctl", "start", "esmcp-jira", quiet=True)
    check(active("esmcp-jira"), "the server runs on its settings without a page of numbers")
    write(conf, full, 0o640)
    before = pids()
    code, text = run(dist + "/install-monitoring.sh", quiet=True)
    after = pids()
    check(code == 0 and "8 of 8 programs" in text and [u for u in before if before[u] != after[u]] == ["esmcp-jira"], "a run that was cut off in the middle is finished by the next: " + text[-300:])
    # Первая установка сорвалась на запуске Grafana: пароль показывает следующая, и
    # обновление его не теряет.
    run(dist + "/install-monitoring.sh", "--remove", quiet=True)
    for d in (MON, VAR + "/monitoring"):
        shutil.rmtree(d)
    os.makedirs(MON)
    write(MON + "/extra.env", "GF_DATABASE_TYPE=no-such\n", 0o600)
    code, text = run(dist + "/install-monitoring.sh", quiet=True)
    check(code != 0 and "esgrafana does not run" in text and "shown only now" not in text, "Grafana does not start with a wrong setting of the administrator: the script says so, and shows no password")
    write(MON + "/extra.env", "", 0o600)
    code, text = run(install, "--update", quiet=True)
    password = re.search(r"Shown only once, write it down:\n  the graphs, sign in as admin, password: (\S+)", text)
    check(code == 0 and password is not None and grafana("/api/search", password[1])[0] == 200 and password[1] not in read(MON + "/grafana/admin.password"), "the update after it brings the graphs and shows the password at its end: " + text[-300:])
    check("shown only now" not in run(dist + "/install-monitoring.sh", quiet=True)[1], "and only once")
print("all of it is well")
