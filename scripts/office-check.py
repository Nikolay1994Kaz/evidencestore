#!/usr/bin/env python3
"""Офис одной командой (deploy/linux/install.sh) — на чистой машине с systemd и
PostgreSQL, от первого вопроса мастера до удаления:

    sudo python3 scripts/office-check.py DIST [--wipe]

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
scripts/linux-check.py."""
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
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ETC, VAR, UNITS = "/etc/evidencestore", "/var/lib/evidencestore", "/etc/systemd/system"
OURS = ("esgate", "esview", "esapprove", "esstore", "escollect", "esmcp-", "eschat")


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


def fetch(url, headers=None, body=None, tries=20):
    last = None
    for _ in range(tries):
        req = urllib.request.Request(url, data=body.encode() if body is not None else None, headers=headers or {})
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
    subprocess.run(["systemctl", "daemon-reload"])
    shutil.rmtree(ETC, ignore_errors=True)
    shutil.rmtree(VAR, ignore_errors=True)
    if shutil.which("psql") and subprocess.run(["systemctl", "start", "postgresql"]).returncode == 0:
        for sql in ("SELECT pg_drop_replication_slot(slot_name) FROM pg_replication_slots WHERE NOT active", "DROP DATABASE IF EXISTS shop WITH (FORCE)"):
            subprocess.run(["runuser", "-u", "postgres", "--", "psql", "-Xqc", sql], stdout=subprocess.DEVNULL, cwd="/")
        for r in psql("SELECT rolname FROM pg_roles WHERE rolname ~ '^(esmcp|escollect|esundo|evidence)'", "postgres").split():
            psql('DROP ROLE "%s"' % r, "postgres")


if len(sys.argv) < 2 or os.geteuid() != 0:
    sys.exit("usage: sudo python3 scripts/office-check.py DIST [--wipe]")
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
for f in ("esgate", "esview", "esreceipt", "esmcp", "esapprove", "essetup", "evidencestore", "escollect", "esverify", "esundo"):
    shutil.copy2(os.path.join(bins, f), dist)
for f in glob.glob(ROOT + "/deploy/linux/*.sh"):
    shutil.copy2(f, dist)
shutil.copytree(ROOT + "/configs/systems", dist + "/systems")
shutil.copytree(ROOT + "/configs/tsa", dist + "/tsa")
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
                  ("[manager]\nname = x\n", "the sections are")):
    code, text = run(install, "--answers", write(work + "/bad.ini", ini), "--yes", quiet=True)
    check(code != 0 and want in text and not os.path.exists(ETC) and not os.path.exists(VAR), "refused before anything is written: " + want)

# Откат читает журнал базы; без wal_level = logical — отказ с командами, а не
# сбой на последнем шаге.
undone = OFFICE + "[store]\ntime_stamps = local\n[postgres pg]\nport = %s\ndatabase = shop\ntables = public.orders\nprepare = yes\nkeep_changes = yes\n" % PORT
psql("ALTER SYSTEM SET wal_level = replica", "postgres")
restart_pg()
code, text = run(install, "--answers", write(work + "/bad.ini", undone), "--yes", quiet=True)
check(code != 0 and "ALTER SYSTEM SET wal_level = logical" in text and not os.path.exists(ETC) and not os.path.exists(VAR), "refused before anything is written: the undo without wal_level = logical")
psql("ALTER SYSTEM SET wal_level = logical", "postgres")
restart_pg()

# 0а. Машина одного хранилища: офисный сервер — другой. Её программы обновляет та
# же команда (P-1055), программа другого выпуска видна, а служба, заведённая
# руками, названа: её не обновит никто, кроме того, кто её завёл (P-1054).
store = dist + "/install-store.sh"
sources = write(work + "/office.json", json.dumps({"sources": [{"name": "esgate", "content_type": "receipt/v2", "gateway_key": "ab" * 32, "subject_field": "action"}]}))
code, text = run(store, "--name", "127.0.0.1", "--sources", sources, "--out", work + "/office.tgz", "--tsa", "local", quiet=True)
check(code == 0 and units() == ["esstore"] and active("esstore"), "a machine of the store alone" + ("" if code == 0 else ": " + text[-600:]))
code, text = run(install, "--status")
check(code == 0 and re.search(r"^ok +evidence store", text, re.M) and re.search(r"^programs +\S+ \(.*\)$", text, re.M) and "by hand" not in text, "--status on it: the store is well, and the version of its programs")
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
# базы и таблицы мастер находит сам.
code, text, left = talk([install], [
    (r"^Names ", "gate.office.example, localhost, 127.0.0.1"), (r"^Which one \[1\]", ""), (r"login of the first manager", ""),
    (r"^Send private requests there", ""), (r"^The model that answers", ""), (r"^Words that make a request private", "Romashka LLP"),
    (r"^Which one \[0\]", "1"), (r"^A short name", "pg-shop"), (r"manager's page calls it", "Warehouse"), (r"database's host", ""), (r"^Its port", ""),
    (r"name of the database", "shop"), (r"tables agents work with", "public.customers, public.orders"), (r"Make the server's role", ""),
    (r"^Who may change data", "ivanov, petrova"), (r"^Should a person approve large", "y"), (r"^From how many rows", "5"), (r"^Who decides", "sidorova"),
    (r"^Which one \[0\]", "2"), (r"^Which one:", "3"), (r"^A short name", ""), (r"manager's page calls it", ""), (r"address of its API", "http://127.0.0.1:19081"),
    (r"^The email of the account", "bot@office.example"), (r"^Its API token", "jira-token-typed"), (r"^Who may change data", "ivanov"),
    (r"^Should a person approve every", "n"), (r"^Which one \[0\]", ""),
    (r"^Install it here", ""), (r"^Which one \[1\]", "3"), (r"^Keep the rows before and after", ""), (r"^Install it\? ", ""), (r"^Start\?", "")])
check(code == 0, "the wizard installs the office")
check("PostgreSQL on this machine, port %s: postgres, shop" % PORT in text and "Its tables: public.customers, public.orders, public.salaries" in text, "the wizard finds the PostgreSQL of this machine, its databases and tables")
check([q for q in left if q != r"^Install it\? "] == [], "the wizard asked every question the check expects: %s" % left)
check(text.index("The plan") < text.index("[1 of"), "the plan is shown before the first step")
check("the page starts with these settings" in text and "director sees every department" in text, "the page's settings are checked too, with who sees what")
once = text[text.rindex("Shown only once"):]
director, sidorova = (re.search("the token of %s for [^:]*: (estk_[A-Za-z0-9_-]{43})" % n, once) for n in ("director", "sidorova"))
check(director is not None and sidorova is not None, "the tokens of the first manager and of the approver are repeated at the end")
check(active("esgate", "esview", "esapprove", "esmcp-pg-shop", "esmcp-jira", "esstore", "escollect", "escollect-db-pg-shop"), "every service runs")
ini = read(ETC + "/office.ini")
check("[postgres pg-shop]" in ini and "[system jira]" in ini and "jira-token-typed" not in ini and os.stat(ETC + "/office.ini").st_mode & 0o777 == 0o600,
      "the answers are kept without the keys")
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


HAND, HOOK = ("31s", "19s", "127.0.0.1:19465", "127.0.0.1:19467"), [{"type": "json", "url": "http://127.0.0.1:19081/hook"}]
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
# Страница руководителя и хранилище о новом сервере узнают, остальные и не заметили.
moved = sorted(u for u in before if after[u] != before[u])
check(set(moved) <= {"esview", "escollect", "esstore"} and "Installed as the answers say, not touched:" in text, "the gateway and the servers that were there work on, not restarted; restarted: " + ", ".join(moved))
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
check(steps and len(steps) == int(steps[0][1]) and all(s[2] == "done" for s in steps) and len(text.splitlines()) < 40, "it prints one line for a step: %d lines in all" % len(text.splitlines()))
ok, text = call(tokens["ivanov"], ports["pg-shop"], "actions", {})
check(ok, "the agent goes on after the update")
code, text = run(install, "--remove", "--yes")
check(code == 0 and units() == [] and not os.path.exists("/usr/local/bin/esgate") and not os.path.exists("/usr/local/bin/evidencestore"), "--remove deletes the services and the programs")
check("pg_drop_replication_slot" in text, "--remove says how to drop the slot of the database")
check(json.loads(read(ETC + "/server.json"))["servers"] == {}, "the files of new employees name no server that is gone")
check(all(os.path.exists(p) for p in (ETC + "/users.json", ETC + "/office.ini", VAR + "/esgate/keys/gate.key", VAR + "/store", VAR + "/esmcp/pg-shop/receipts/receipts.jsonl")), "the data and the settings stay")
code, text = run(install, "--answers", ETC + "/office.ini", "--yes", quiet=True)
check(code == 0 and active("esgate", "esmcp-pg-shop", "esmcp-jira", "esstore"), "the kept answers bring the office back, with its keys and data" + ("" if code == 0 else ": " + text[-1500:]))
ok, text = call(tokens["ivanov"], ports["pg-shop"], "query", {"sql": "SELECT count(*) FROM orders"})
check(ok, "and the tokens of the employees work: " + text[:80])
print("all of it is well")
