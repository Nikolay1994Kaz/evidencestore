#!/usr/bin/env python3
"""Копия офисного сервера и сервер из копии (install.sh --backup и --restore,
DECISIONS, п. 149) — на чистой машине с systemd, PostgreSQL и Docker:

    sudo python3 scripts/backup-check.py DIST [--wipe]

DIST — папка с программами (go build -o dist/ ./cmd/...). Машина — только
одноразовая (CI: ubuntu-24.04, задание linux-backup).

Дважды: офис работает, с него на ходу снимают копию, он работает дальше, а
потом от него не остаётся ничего — ни служб, ни программ, ни папок, ни учётных
записей, — и на «новой» машине его поднимают из копии, которая от него отстала.

  1. Всё на одной машине: шлюз, страница, база PostgreSQL с одобрениями и
     откатом, система с HTTP API, чат, хранилище улик. Рядом — то, что в копию не
     ложится: свой журнал вне папок сервера, служба, поставленная руками, — и
     выключенный сервер.
  2. Хранилище — на другой машине (здесь — контейнер с systemd) и поломку
     пережило: у него лежат записи новее копии. Одну систему до копии убрали, на
     новой машине папка сервера — точка монтирования, а терминал пропадает
     посреди подъёма.

Что проверяется: пока копия снимается, ни один запрос людей не сорван; порча,
чужой пароль, нехватка места и пропавший диск замечены, а прежняя копия цела;
об убитой на середине копии знают люди, и никто не остался стоять; из порченой
копии не ставится ничего; чего в копии нет, то названо, и подъёму оно не мешает;
после подъёма прежние токены, сертификат, вход в чат учётной записью компании
(п. 158; подставной) и переписка чата, история на странице; пределы помнят потраченное до копии, а разрешение, данное до неё, второй
раз не срабатывает; журнал сам говорит, что сервер поднят из копии, хранилище
принимает новое, а проверяющий отличает это от подделки.

Две настоящие машины: --first ПАПКА на одной, --second ПАПКА на другой; в папке —
то, что с собой уносят: копия и токены людей. ES_PG="host=… user=postgres" —
база не на этой машине. Образ чата — заглушка (scripts/chat-stub), а с
ES_CHAT=real — настоящий, он уже должен быть в Docker."""
import contextlib
import glob
import grp
import json
import os
import pty
import pwd
import re
import shutil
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
ETC, VAR, UNITS, BIN = "/etc/evidencestore", "/var/lib/evidencestore", "/etc/systemd/system", "/usr/local/bin"
PROGRAMS = ("esgate", "esview", "esreceipt", "esmcp", "esapprove", "essetup", "evidencestore", "escollect", "esverify", "esundo")
OURS = ("esgate", "esview", "esapprove", "esstore", "escollect", "esmcp-", "eschat", "esgrafana", "esmetrics", "esbackup")
CHAT = 8447  # на машинах GitHub порт 443 занят, и чат на нём не встал бы
COPIES = "/mnt/es-copies"
sys.path.insert(0, ROOT + "/scripts/chat-stub")
sys.dont_write_bytecode = True
import signin as company  # подставной вход и браузер человека
WORD = "correct horse battery staple"  # пароль копий, каким он записан на бумаге
PG = os.environ.get("ES_PG", "")
MARK = "Romashka LLP"  # слово, с которым вопрос идёт своей модели, а не в облако


def units():
    return sorted(u for u in os.listdir(UNITS) if u.startswith(OURS) and u.endswith((".service", ".timer")))


def check(ok, what):
    if not ok:
        for u in units():
            print("==== journal of " + u)
            run("journalctl", "-u", u, "-n", "20", "--no-pager", "-o", "cat")
        sys.exit("FAILED: " + what)
    print("ok   " + what, flush=True)


def run(*args, quiet=False):
    """Команда с выводом на экран; код выхода и текст."""
    if not quiet:
        print("---- " + " ".join(args), flush=True)
    p = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
    if not quiet:
        for line in p.stdout.splitlines():
            print("     " + line)
        sys.stdout.flush()
    return p.returncode, p.stdout


def typing(word, *args):
    """Команда за терминалом: на вопрос о пароле человек набирает word."""
    pid, fd = pty.fork()
    if pid == 0:
        os.execv(args[0], args)
    said, asked = b"", False
    with contextlib.suppress(OSError):  # EIO: команда вышла
        while got := os.read(fd, 4096):
            said += got
            if not asked and b"password of this copy: " in said:
                asked = True
                os.write(fd, word.encode() + b"\n")
    code, text = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), said.decode("utf-8", "replace").replace("\r", "")
    print("---- %s, at a terminal\n%s" % (" ".join(args), "".join("     %s\n" % line for line in text.splitlines())), end="", flush=True)
    return code, text


def lost_screen(*args):
    """Команда за терминалом, который пропадает на втором шаге: связь оборвалась.
    Список для человека она всё равно допишет: он и есть ответ."""
    pid, fd = pty.fork()
    if pid == 0:
        os.execv(args[0], args)
    said = b""
    with contextlib.suppress(OSError):
        while b"\n[2 of " not in said:
            said += os.read(fd, 4096)
    os.close(fd)
    os.waitpid(pid, 0)
    print("---- %s, and the terminal is gone\n%s" % (" ".join(args), "".join("     %s\n" % line for line in said.decode("utf-8", "replace").splitlines())), end="", flush=True)
    left = VAR + "/backup/restored.txt"
    return read(left) if waits(lambda: os.path.exists(left) and "still at work" not in read(left), 600) else ""


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def write(path, text, mode=0o644):
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    os.chmod(path, mode)
    return path


def active(*names):
    """Службы работают. Та, что падает и тут же поднимается, мгновениями тоже active: спрошены дважды, и процессы те же."""
    def look():
        return [run("systemctl", "show", "-p", "MainPID", "--value", u, quiet=True)[1].strip() for u in names
                if subprocess.run(["systemctl", "is-active", "--quiet", u]).returncode == 0]
    first = look()
    if len(first) != len(names) or "0" in first:
        return False
    time.sleep(1.5)
    return look() == first


def waits(cond, seconds=60):
    for _ in range(seconds):
        if cond():
            return True
        time.sleep(1)
    return bool(cond())


def psql(sql, db="shop"):
    code, out = run(*(["psql", PG + " dbname=" + db] if PG else ["runuser", "-u", "postgres", "--", "psql", "-d", db]), "-X", "-v", "ON_ERROR_STOP=1", "-Atqc", sql, quiet=True)
    if code != 0:
        sys.exit("psql: %s: %s" % (sql, out))
    return out.strip()


# Своя модель (как Ollama), система с задачами (как Jira) и получатель тревог.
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
        m = re.match(r"/rest/api/\d/issue/([A-Z]+-\d+)(?:\?|$)", self.path)
        if self.path.endswith("/models"):
            self.answer(200, {"object": "list", "data": [{"id": "qwen3:8b"}]})
        elif m and m[1] in ISSUES:
            self.answer(200, {"key": m[1], "fields": ISSUES[m[1]]})
        else:
            self.answer(404, {"errorMessages": ["not found"]})

    def body(self):
        text = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode()
        SEEN.append((self.path, text))
        return json.loads(text or "{}")

    def do_PUT(self):
        ISSUES[self.path.rsplit("/", 1)[1]].update(self.body()["fields"])
        self.answer(204, None)

    def do_POST(self):
        last = (self.body().get("messages") or [{}])[-1]
        said = {"role": "assistant", "content": "answered in the office"}
        # Вопрос помощнику с базами: модель просит инструмент, потом пересказывает ответ.
        if "[agent]" in str(last.get("content")):
            said = {"role": "assistant", "content": None, "tool_calls": [{"id": "call_1", "type": "function", "function": {
                "name": "pg-shop_query", "arguments": json.dumps({"sql": "SELECT count(*) FROM orders"})}}]}
        elif last.get("role") == "tool":
            said["content"] = "the database said: " + last["content"]
        self.answer(200, {"id": "c1", "object": "chat.completion", "created": 1, "model": "qwen3:8b",
                          "choices": [{"index": 0, "message": said, "finish_reason": "stop"}],
                          "usage": {"prompt_tokens": 3, "completion_tokens": 4, "total_tokens": 7}})


# ---- люди и агенты: всё, что они знают о сервере, — в файле, который им дали

class Person:
    def __init__(self, name, token, ca, ports):
        self.name, self.token, self.ports = name, token, ports
        self.tls = ssl.create_default_context(cadata=ca)

    def fetch(self, port, path, body=None, headers=None, tries=20):
        last = None
        for _ in range(tries):
            req = urllib.request.Request("https://localhost:%d%s" % (port, path), data=json.dumps(body).encode() if isinstance(body, dict) else body,
                                         headers={"Content-Type": "application/json", "Authorization": "Bearer " + self.token, **(headers or {})})
            try:
                with urllib.request.urlopen(req, context=self.tls, timeout=60) as r:
                    return r.status, r.read().decode("utf-8", "replace")
            except urllib.error.HTTPError as e:
                return e.code, e.read().decode("utf-8", "replace")
            except OSError as e:
                last = e
                if tries > 1:
                    time.sleep(1)
        return 0, str(last)

    def ask(self, text, tries=20):
        """Вопрос модели через шлюз."""
        return self.fetch(8443, "/openai/chat/completions", {"model": "gpt-5.2", "messages": [{"role": "user", "content": MARK + ": " + text}]},
                          {"Authorization": "Bearer x", "X-Es-Token": self.token}, tries)

    def do(self, server, tool, args, tries=20):
        """Инструмент сервера, как его зовёт агент: удалось ли и текст ответа."""
        code, text = self.fetch(self.ports[server], "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": args}},
                                {"Accept": "application/json, text/event-stream"}, tries)
        events = [line[6:] for line in text.splitlines() if line.startswith("data: ")]
        if code != 200:
            return False, "%d %s" % (code, text)
        r = json.loads(events[-1] if events else text)
        r = r.get("result") or {"isError": True, "content": [{"text": json.dumps(r)}]}
        return not r.get("isError"), " ".join(c.get("text", "") for c in r.get("content", []))

    def page(self, path, port=8096):
        code, text = self.fetch(port, path)
        return json.loads(text) if code == 200 else {}

    def allow(self, number):
        """Одобрить запрос агента на странице одобрений."""
        ref = next(r["ref"] for r in self.page("/api/requests", 8097)["requests"] if r["id"] == number)
        asked = self.page("/api/requests/" + ref, 8097)
        return self.fetch(8097, "/api/requests/" + ref, {"allow": True, "sum": asked["sum"], "comment": "ok"})[0] == 200


class Chat:
    """Человек в чате (Open WebUI)."""

    def __init__(self, who, email, password):
        self.who, self.head = who, {}
        code, text = who.fetch(CHAT, "/api/v1/auths/signin", {"email": email, "password": password}, {"Authorization": ""}, 60)
        self.head = {"Authorization": "Bearer " + json.loads(text)["token"]} if code == 200 else {}

    def call(self, path, body=None, **headers):
        code, text = self.who.fetch(CHAT, path, body, {**self.head, **headers})
        return json.loads(text) if code == 200 and text.startswith(("{", "[")) else text if code == 200 else {}


# Вход учётной записью компании (п. 158): подставной, на этой же машине; УЦ у него свой, и
# верит ему машина, а не копия сервера.
SIGNIN, TRUST = "https://localhost:9447", "/usr/local/share/ca-certificates/es-check-signin.crt"


def trust(ca):
    """УЦ входа — в хранилище машины; ca пуст — из него."""
    if ca:
        shutil.copyfile(ca, TRUST)
    else:
        with contextlib.suppress(FileNotFoundError):
            os.remove(TRUST)
    run("update-ca-certificates", "--fresh", quiet=True)


def sign_in_of(work):
    """Подставной вход: папка — рядом с программами, прежний сервер его с собой не уносит."""
    home = work + "/signin"
    run(BIN + "/esgate", "cert", "-name", "localhost", "-dir", home + "/tls", quiet=True)
    company.setup(home, home + "/tls/gate.crt", home + "/tls/gate.key", ["https://localhost:%d/oauth/oidc/callback" % CHAT], {"admin": "admin@office.example", "ivanov": "ivanov@office.example"})
    company.start(home)
    trust(home + "/tls/office-ca.crt")
    return home


def comes(who, name, home):
    """Человек вошёл в чат учётной записью компании."""
    me = Chat.__new__(Chat)
    with open(home + "/browser.crt", "w", encoding="utf-8") as f:
        f.write(read(ETC + "/tls/office-ca.crt") + read(home + "/tls/office-ca.crt"))
    token, how = company.browse("https://localhost:%d" % CHAT, "oidc", name, home + "/browser.crt")
    me.who, me.head, me.how = who, {"Authorization": "Bearer " + token} if token else {}, how
    return me


class Work:
    """Люди работают, пока снимается копия: дело за делом, и каждое должно удаться."""

    def __init__(self, jobs):
        self.on, self.seen, self.threads = True, {n: [] for n in jobs}, []
        for name, job in jobs.items():
            self.threads.append(threading.Thread(target=self.loop, args=(name, job)))
            self.threads[-1].start()

    def loop(self, name, job):
        while self.on:
            began = time.time()
            ok = job()
            self.seen[name].append((ok, time.time() - began))
            time.sleep(0.05)

    def stop(self):
        self.on = False
        for t in self.threads:
            t.join()
        return "; ".join("%s: %d, the longest %.1f s" % (n, len(s), max(x[1] for x in s)) for n, s in self.seen.items())

    def failed(self):
        return [n for n, s in self.seen.items() for ok, _ in s if not ok]


# ---- офис

def machine():
    """Папка выпуска, своя модель, Jira и диск для копий."""
    dist = tempfile.mkdtemp(prefix="es-backup-check-") + "/evidencestore-office"
    os.chmod(os.path.dirname(dist), 0o755)
    os.mkdir(dist)
    for f in PROGRAMS:
        shutil.copy2(os.path.join(BINS, f), dist)
    for f in glob.glob(ROOT + "/deploy/linux/*.sh") + glob.glob(ROOT + "/deploy/linux/*.py"):
        shutil.copy2(f, dist)
    shutil.copytree(ROOT + "/configs/systems", dist + "/systems")
    shutil.copytree(ROOT + "/configs/tsa", dist + "/tsa")
    for port in (11434, 19081):
        threading.Thread(target=ThreadingHTTPServer(("127.0.0.1", port), Stub).serve_forever, daemon=True).start()
    return dist


def database():
    if not PG:
        check(run("systemctl", "start", "postgresql", quiet=True)[0] == 0, "PostgreSQL is on this machine")
        waits(lambda: subprocess.run(["runuser", "-u", "postgres", "--", "pg_isready", "-q"], cwd="/").returncode == 0)
        if psql("SHOW wal_level", "postgres") != "logical":
            psql("ALTER SYSTEM SET wal_level = logical", "postgres")
            run("systemctl", "restart", "postgresql", quiet=True)
            waits(lambda: subprocess.run(["runuser", "-u", "postgres", "--", "pg_isready", "-q"], cwd="/").returncode == 0)
    psql("CREATE DATABASE shop", "postgres")
    psql("CREATE TABLE customers (id int PRIMARY KEY, visits int NOT NULL); CREATE TABLE orders (id int PRIMARY KEY, status text NOT NULL);"
         "INSERT INTO customers SELECT i, 0 FROM generate_series(1, 20) i; INSERT INTO orders SELECT i, 'new' FROM generate_series(1, 20) i")


ANSWERS = """[office]
names = gate.office.example, localhost, 127.0.0.1
manager = director

[model]
url = http://127.0.0.1:11434
name = qwen3:8b
words = %(mark)s

[postgres pg-shop]
%(pg)s
database = shop
tables = public.customers, public.orders
writers = ivanov
approve_over = 2
approvers = sidorova
prepare = %(prepare)s
keep_changes = %(undo)s

[system jira]
kind = jira
url = http://127.0.0.1:19081
secret.login = %(work)s/jira.login
writers = ivanov

[system idle]
kind = jira
url = http://127.0.0.1:19081
secret.login = %(work)s/jira.login

[people]
csv = %(work)s/people.csv
files = %(work)s/people
%(more)s
[backup]
folder = %(copies)s
keep = 2
password_file = %(work)s/backup.password
"""


def by_hand(name, change):
    with open(ETC + "/" + name, "r+", encoding="utf-8") as f:  # права и владелец — прежние
        v = json.load(f)
        change(v)
        f.seek(0)
        f.truncate()
        json.dump(v, f, ensure_ascii=False, indent=2)


def last_copy():
    return json.loads(read(VAR + "/backup/last.json"))


def beside():
    """Чего копия не берёт: журнал, который офис шлёт в хранилище сам, служба,
    поставленная руками, и сервер, который администратор выключил."""
    os.makedirs("/var/log/es-app")
    write("/var/log/es-app/app.log", "one\ntwo\n")
    new, pki = tempfile.mkdtemp(prefix="es-app-"), ETC + "/escollect/pki/app"
    shutil.chown(new, "esstore")
    ok = there(False, "runuser", "-u", "esstore", "--", "evidencestore", "host", "add-source", "-config", ETC + "/store/evidencestore.json", "-name", "app", "-content-type", "text/plain", "-retention-months", "1", "-out", new)[0] == 0
    for kind in (".crt", ".key"):
        shutil.copyfile(new + "/app" + kind, pki + kind)
        shutil.chown(pki + kind, "root", "escollect")
        os.chmod(pki + kind, 0o640)
    by_hand("escollect/receipts.json", lambda v: v["sources"].append({"cert": pki + ".crt", "key": pki + ".key", "spool_dir": VAR + "/escollect/app", "file": "/var/log/es-app/app.log", "from_start": True}))
    run("systemctl", "restart", "esstore", quiet=True)
    waits(lambda: store_status(False)["sources"])
    run("systemctl", "restart", "escollect", quiet=True)
    check(ok and waits(lambda: highest(False, "app") == 2), "a log of the office's own goes to the store too")
    write(UNITS + "/esmcp.service", read(ROOT + "/configs/systemd/esmcp.service"))
    os.makedirs("/etc/esmcp")
    os.makedirs("/var/lib/esmcp")
    write("/etc/esmcp/esmcp.json", '{"key": "esmcp.key", "dsn": "host=db sslrootcert=/var/log/es-app/ca.crt"}')
    write("/var/log/es-app/ca.crt", "a certificate\n")
    run("systemctl", "daemon-reload", quiet=True)
    run("systemctl", "disable", "--now", "esmcp-idle", quiet=True)


BESIDE = ("/etc/esmcp", "/var/lib/esmcp", "/var/log/es-app/app.log", "/var/log/es-app/ca.crt")  # и служба руками, и её строка к базе


def everybody(carry, tokens):
    """Люди с тем, что у них на руках: файл сотрудника, токен, корень сертификата."""
    f = json.loads(read(carry + "/people/ivanov.essetup"))
    ports = {s.split(":")[0]: int(s.split(":")[1]) for s in f["mcp"]}
    return {n: Person(n, t, f["ca"], ports) for n, t in tokens.items()}


def agent_reads(admin, me):
    """Помощник чата с базами (DECISIONS, п. 157) сходил в базу под именем человека."""
    if '"office-agent"' not in json.dumps(admin.call("/api/models")):
        return False
    said = me.call("/api/chat/completions", {"model": "office-agent", "messages": [{"role": "user", "content": "[agent] how many orders are there?"}], "stream": False})
    last = [json.loads(line)["body"] for line in read(VAR + "/esmcp/pg-shop/receipts/receipts.jsonl").splitlines()][-1]
    return "the database said" in json.dumps(said) and (last["agent"], last.get("via"), last["outcome"]) == ("ivanov", "webui", "read")


def first(dist, carry, far):
    """Офис, его копия и то, что было после неё. Ответ — что помнят люди."""
    install, work = dist + "/install.sh", os.path.dirname(dist)
    write(carry + "/jira.login", "Ym90OnRva2Vu\n", 0o600)
    write(carry + "/people.csv", "name,access,department,email\nivanov,\"llm,pg-shop,jira,idle\",Sales,ivanov@office.example\npetrova,llm,Law,petrova@office.example\n")
    write(carry + "/backup.password", "\ufeff" + WORD + "\r\n", 0o600)  # как её сохранил Блокнот Windows
    chat = not far
    if chat and os.environ.get("ES_CHAT") != "real":
        image = re.search(r'^IMAGE = "(\S+)"', read(ROOT + "/deploy/linux/install-chat.sh"), re.M)[1]
        check(run("docker", "build", "-q", "-t", image, ROOT + "/scripts/chat-stub")[0] == 0, "the stub of the chat is built")
    more = "" if far else "\n[chat]\nadmin = admin@office.example\nmodels = qwen3:8b\nport = %d\ndatabases = pg-shop, jira\n\n[store]\ntime_stamps = local\n" % CHAT
    ini = write(work + "/office.ini", ANSWERS % {
        "mark": MARK, "pg": "\n".join(x.replace("=", " = ") for x in PG.split() if not x.startswith("user=")) or "port = " + psql("SHOW port", "postgres"),
        "prepare": "no" if PG else "yes", "undo": "no" if far or PG else "yes", "work": carry, "more": more, "copies": COPIES})
    code, text = run(install, "--answers", ini, "--yes")
    if PG:
        for f in re.findall(r"-f (\S+\.sql)", text):
            check(run("psql", PG + " dbname=shop", "-Xqf", f, quiet=True)[0] == 0, "the database's administrator runs " + f)
    check(code == 0 and "read back and whole" in text, "one file of answers installs the office, and its first copy is made")
    if PG:
        run(install, "--update")
    if far:
        address = far_machine(dist, carry)
        code, about = run(dist + "/install-store.sh", "--describe", quiet=True)
        write(carry + "/office.json", about)
        check(code == 0 and there(True, "/release/install-store.sh", "--name", address, "--sources", "/carry/office.json", "--out", "/carry/office.tgz", "--tsa", "local")[0] == 0 and
              run(dist + "/install-store.sh", "--bundle", carry + "/office.tgz")[0] == 0, "the store on another machine takes the receipts of this office")
    once = text[text.rindex("Shown only once"):]
    tokens = {n: re.search(r"the token of %s(?: for [^:]*)?: (estk_[A-Za-z0-9_-]{43})" % n, once)[1] for n in ("director", "sidorova", "ivanov", "petrova")}
    chat_password = (re.search(r"admin@office\.example, password: (\S+)", once) or ["", ""])[1]
    p = everybody(carry, tokens)
    state = {"tokens": tokens, "chat_password": chat_password, "far": far}

    # Предел у Jira — пять изменений в час: счёт должен пережить подъём.
    by_hand("rules.json", lambda v: [r.update(window_rows=5, window="1h") for r in v["rules"] if r.get("service") == "jira" and r.get("access") == "write"])
    by_hand("esgate/gate.json", lambda v: v.update(notify={"to": [{"type": "json", "url": "http://127.0.0.1:19081/hook"}]}))
    run("systemctl", "restart", "esgate", quiet=True)

    # Жизнь до копии.
    check(p["ivanov"].ask("a question before the copy")[0] == 200 and p["petrova"].ask("another one before the copy")[0] == 200, "people ask, the office's model answers")
    check(waits(lambda: p["ivanov"].do("pg-shop", "query", {"sql": "SELECT 1"})[0]), "an agent reads the database")
    ok, text = p["ivanov"].do("pg-shop", "execute", {"sql": "UPDATE orders SET status = 'paid' WHERE id = 1"})
    check(ok, "an agent changes one row: " + text[:80])
    state["xid"] = psql("SELECT xmin FROM orders WHERE id = 1")
    state["asked"] = {}
    for name in ("done", "allowed", "waiting"):
        change = {"sql": "UPDATE customers SET visits = visits + 1 WHERE id <= %d" % {"done": 5, "allowed": 6, "waiting": 7}[name], "reason": name}
        ok, text = p["ivanov"].do("pg-shop", "execute", change)
        number = re.search(r":8097/#(\S+)", text)
        check(not ok and number is not None, "a change of many rows waits for a person")
        state["asked"][name] = dict(change, approval=number[1])
    check(waits(lambda: len(p["sidorova"].page("/api/requests", 8097).get("requests") or []) == 3), "the three of them are on the page of approvals")
    check(p["sidorova"].allow(state["asked"]["done"]["approval"]) and p["ivanov"].do("pg-shop", "execute", state["asked"]["done"])[0] and
          p["sidorova"].allow(state["asked"]["allowed"]["approval"]) and psql("SELECT sum(visits) FROM customers") == "5",
          "one is allowed and made, one is allowed and not made yet, one waits")
    check(all(p["ivanov"].do("jira", "update_issue", {"key": "SUP-1", "fields": {"priority": x}})[0] for x in ("High", "Low", "High")), "three changes of the five an hour in Jira")
    check(p["ivanov"].do("idle", "get_issue", {"key": "SUP-1"})[0], "and a look into another system")
    if far:
        lines = lambda n: sum(1 for f in glob.glob(VAR + n + "*") for _ in open(f, "rb"))
        check(waits(lambda: highest(True, "esmcp-idle") >= lines("/esmcp/idle/receipts/receipts.jsonl") > 0), "its receipts are in the store")
        run(dist + "/install-mcp.sh", "--name", "idle", "--remove", quiet=True)
        for d in (ETC, VAR):
            shutil.rmtree(d + "/esmcp/idle")
    else:
        beside()
    if chat:
        admin = Chat(p["ivanov"], "admin@office.example", chat_password)
        admin.call("/api/v1/auths/add", {"name": "ivanov", "email": "ivanov@office.example", "password": "Check-ivanov-1", "role": "user"})
        me = Chat(p["ivanov"], "ivanov@office.example", "Check-ivanov-1")
        said = me.call("/api/chat/completions", {"model": "qwen3:8b", "messages": [{"role": "user", "content": "a question in the chat"}], "stream": False})
        talk = me.call("/api/v1/chats/new", {"chat": {"title": "Before the copy", "models": ["qwen3:8b"], "messages": [{"role": "user", "content": "a question in the chat"}]}})
        form = "--es\r\nContent-Disposition: form-data; name=\"file\"; filename=\"plan.txt\"\r\nContent-Type: text/plain\r\n\r\nThe code word is POLARNIK.\r\n--es--\r\n"
        paper = me.call("/api/v1/files/", form.encode(), **{"Content-Type": "multipart/form-data; boundary=es"})
        check("answered in the office" in json.dumps(said) and talk.get("id") and paper.get("id"), "a person talks in the chat, keeps the conversation and a document")
        check(agent_reads(admin, me), "and the chat's assistant reads the database for them")
        home = sign_in_of(os.path.dirname(dist))
        # Имя чата — то, которым машина зовёт сама себя: имени офиса здесь нет в DNS.
        code, text = run(dist + "/install-chat.sh", "--name", "localhost", "--sso", "oidc", "--sso-url", SIGNIN, "--sso-client-id", "chat", "--sso-secret", home + "/client.secret")
        me = comes(p["ivanov"], "ivanov", home)
        check(code == 0 and me.how == "in" and me.call("/api/v1/chats/" + talk["id"]).get("id") == talk["id"], "people go over to the company's account, and find their conversations: " + me.how)
        state.update(talk=talk["id"], paper=paper["id"], signin=home)
        with open(VAR + "/chat/uploads/big.bin", "wb") as f:  # чтобы копия шла не мгновение
            for _ in range(int(os.environ.get("ES_BIG", "300"))):
                f.write(os.urandom(1 << 20))
    code, text = run(install, "--status")
    check(code == 0 and re.search(r"^copies +the last one of 20\S+ \S+ UTC, \S+ \SB, whole: " + COPIES, text, re.M), "--status: when the last copy was made, and that it is whole")

    # Копия — под работой.
    time.sleep(1.1)
    jobs = {"questions": lambda: p["petrova"].ask("while the copy is made", 1)[0] == 200, "the database": lambda: p["ivanov"].do("pg-shop", "query", {"sql": "SELECT count(*) FROM orders"}, 1)[0],
            "the page": lambda: p["director"].fetch(8096, "/api/status", tries=1)[0] == 200, "approvals": lambda: p["sidorova"].fetch(8097, "/api/requests", tries=1)[0] == 200}
    if chat:
        jobs["the chat"] = lambda: "qwen3:8b" in json.dumps(me.call("/api/models"))
    people = Work(jobs)
    code, text = run(BIN + "/esbackup", "now")
    seen, copy = people.stop(), last_copy()["last"]
    check(code == 0 and not people.failed(), "a copy while people work, and not one request fails (%s)" % seen)
    if not far:
        check(all(x in text for x in BESIDE), "what is not in it is named: " + ", ".join(copy["outside"]))
    print("     the copy: %s" % json.dumps({k: copy[k] for k in ("size", "files", "seconds", "stood")}))
    check(os.stat(copy["file"]).st_mode & 0o777 == 0o600 and os.stat(copy["file"]).st_uid == 0 and copy["encrypted"], "the copy is root's alone, and encrypted")
    check(run(BIN + "/esbackup", "check", copy["file"])[0] == 0, "esbackup check reads it through")
    state.update(copy=copy["file"], taken=copy["taken"], ended=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), owners={f: (pwd.getpwuid(os.stat(f).st_uid)[0], os.stat(f).st_uid) for f in (
        VAR + "/esgate/keys/gate.key", VAR + "/esgate/receipts/gate.jsonl", VAR + "/esmcp/pg-shop/receipts/receipts.jsonl", VAR + "/escollect")})
    # И после неё: разрешённое сделано, предел истрачен, всё это уже в хранилище.
    check(p["ivanov"].ask("a question after the copy")[0] == 200 and p["ivanov"].do("pg-shop", "execute", state["asked"]["allowed"])[0] and psql("SELECT sum(visits) FROM customers") == "11",
          "the server works on: a question, and the change that was allowed before the copy")
    check(p["ivanov"].do("jira", "update_issue", {"key": "SUP-1", "fields": {"priority": "Low"}})[0], "one more change in Jira")
    if far:
        state["sent"] = lines("/esgate/receipts/gate.jsonl")
        check(waits(lambda: highest(True, "esgate") >= state["sent"]), "and all of it is in the store before the server dies")
    return state


def troubles(dist, carry, state):
    """Копия, которой не вышло: причина названа, прежняя цела, никто не стоит."""
    install, conf, good = dist + "/install.sh", ETC + "/backup.json", state["copy"]
    settings = read(conf)

    def refused(why, what):
        code, text = run(BIN + "/esbackup", "now", quiet=True)
        status = run(install, "--status", quiet=True)
        check(code != 0 and why in text and status[0] != 0 and why in status[1] and os.path.exists(good), "%s: said by the command and by --status, and the last copy is there: %s" % (what, text.strip()[-160:]))

    # Диск копий отвалился, а сервер тем временем обновили.
    aside = tempfile.mkdtemp(prefix="es-aside-")
    run("mount", "--bind", COPIES, aside, quiet=True)
    run("umount", COPIES, quiet=True)
    code, text = run(install, "--update", quiet=True)
    check("off  idle" in text and "WARNING: no copy can be made now" in text and not active("esmcp-idle"), "an update leaves the server that was turned off as it is, and says that the disk of the copies is away")
    code, text = run(BIN + "/esbackup", "now", quiet=True)
    check(code != 0 and "is its disk connected?" in text and os.listdir(COPIES) == [] and run(install, "--status", quiet=True)[0] != 0, "without that disk no copy is made: " + text.strip()[-200:])
    run("mount", "--bind", aside, COPIES, quiet=True)
    run("umount", aside, quiet=True)

    small = tempfile.mkdtemp(prefix="es-small-")
    run("mount", "-t", "tmpfs", "-o", "size=256k", "tmpfs", small, quiet=True)
    SEEN.clear()
    write(conf, json.dumps(dict(json.loads(settings), folder=small, mount=small)), 0o600)
    refused("no space left for the copy", "a full disk")
    check(os.listdir(small) == [], "half a copy is not left there")
    check(waits(lambda: any(path == "/hook" and "was not made" in body for path, body in SEEN), 10), "and those the gateway tells are told")
    run("umount", small, quiet=True)
    write(conf, settings, 0o600)
    typo = write(ETC + "/typo.json", "{", 0o600)
    refused("typo.json is not valid JSON", "a file of settings with a slip")
    os.remove(typo)
    # Остановлена или убита на середине: кого она остановила, работают снова, а люди о
    # ней знают — и слышат один раз.
    def halfway():
        SEEN.clear()
        stop = subprocess.Popen([BIN + "/esbackup", "now"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        while not os.path.exists("/run/esbackup.held") and stop.poll() is None:
            time.sleep(0.01)
        return stop

    stop = halfway()
    run("systemctl", "stop", "esbackup.service", quiet=True)
    code = stop.wait()
    told = [body for path, body in SEEN if path == "/hook"]
    check(code != 0 and waits(lambda: active("escollect"), 20) and len(told) == 1 and "it was stopped before it was done" in told[0], "a copy stopped halfway: people are told once")
    stop = halfway()
    run("systemctl", "kill", "-s", "KILL", "esbackup.service", quiet=True)
    check(stop.wait() != 0 and waits(lambda: active("escollect"), 20) and not os.path.exists("/run/esbackup.held") and "true" not in run("docker", "inspect", "-f", "{{.State.Paused}}", "evidencestore-chat", quiet=True)[1],
          "a copy killed halfway leaves nobody standing")
    code, text = run(BIN + "/esbackup", "status", quiet=True)
    check(code != 0 and "it was killed before it was done" in text and waits(lambda: any(path == "/hook" and "it was killed" in body for path, body in SEEN), 10), "status says so at once, and people are told")

    # Пароль: файл из PowerShell не берётся, а снятый — не остаётся на машине.
    backup = dist + "/install-backup.sh"
    wide = os.path.dirname(dist) + "/wide.password"
    with open(wide, "wb") as f:
        f.write(("\ufeff" + WORD + "\r\n").encode("utf-16-le"))
    os.chmod(wide, 0o600)
    code, text = run(backup, "--password-file", wide, quiet=True)
    check(code != 0 and "is not plain text" in text and read(conf) == settings, "a password file in UTF-16 is refused: " + text.strip()[-160:])
    check(run(backup, "--no-password", quiet=True)[0] == 0 and not os.path.exists(ETC + "/backup.password") and
          run(backup, "--password-file", carry + "/backup.password", quiet=True)[0] == 0 and read(ETC + "/backup.password") == WORD + "\n", "without encryption the password does not stay here, and with it the machine keeps it as it is on paper")

    # Часы когда-то спешили, а в той же папке — копии соседней машины.
    ours = os.path.basename(good).split("-20")[0]
    for name in (ours + "-20990101-030000Z.tar.gz.gpg", ours + "-20990102-030000Z.tar.gz.gpg", "." + ours + "-2-20261227-030000Z.tar.gz.gpg.part", "." + ours + "-20261227-030000Z.tar.gz.gpg.part"):
        write(COPIES + "/" + name, "x")
    code, _ = run(BIN + "/esbackup", "now", quiet=True)
    copies, new = sorted(os.listdir(COPIES)), last_copy()["last"]["file"]
    check(code == 0 and os.path.exists(new) and len(copies) == 3 and copies[0] == "." + ours + "-2-20261227-030000Z.tar.gz.gpg.part" and os.path.exists(good),
          "the next one is made and stays, two in all, no halves, and the neighbour's is not touched: %s" % copies)
    os.remove(COPIES + "/" + copies[0])
    check(run(install, "--status", quiet=True)[0] == 0, "and --status is well again")


def paper(dist):
    """Пароль, набранный с бумаги."""
    return write(os.path.dirname(dist) + "/paper.password", WORD, 0o600)


def damaged(dist, carry, state):
    """Из порченой копии не ставится ничего."""
    copy, bad = state["copy"], os.path.dirname(dist) + "/bad.gpg"
    good, wrong = paper(dist), write(os.path.dirname(dist) + "/wrong.password", "not that password at all\n", 0o600)
    size = os.path.getsize(copy)

    def refused(what, why, password=good, path=bad, inside=()):
        code, text = run(*inside, dist + "/install.sh", "--restore", path, "--password-file", password, "--yes", quiet=True)
        left = [d for d in (ETC, VAR) if os.path.exists(d)] + units() + glob.glob("/etc/.evidencestore*") + glob.glob("/var/lib/.evidencestore*") + [n for n in PROGRAMS if os.path.exists(BIN + "/" + n)]
        check(code != 0 and why in text and left == [] and not [u for u in pwd.getpwall() if u[0].startswith("es")], "%s is noticed before anything is placed: %s" % (what, text.strip().splitlines()[-1][-120:]))

    def spoil(at, cut):
        shutil.copyfile(copy, bad)
        with open(bad, "r+b") as f:
            if cut:
                f.truncate(at)
            else:
                f.seek(at)
                b = f.read(1)
                f.seek(at)
                f.write(bytes([b[0] ^ 1]))

    refused("another password", "the password does not open", wrong, copy)
    refused("a disk with no room for it", "not enough room in /var/lib", path=copy, inside=("unshare", "-m", "sh", "-c", 'mount -t tmpfs -o size=64m tmpfs /var/lib && exec "$@"', "sh"))
    spoil(size * 2 // 3, True)
    refused("a copy cut short", "is damaged")
    spoil(size - 1, True)
    refused("a copy without its last byte", "is damaged")
    spoil(size // 2, False)
    refused("one bit changed in the middle", "is damaged")
    os.remove(bad)


def gone(keep=""):
    """От сервера не остаётся ничего, кроме того, что унесли с собой. Номера
    учётных записей на новой машине будут другие. keep — куда отложить его папки:
    old_server включит его ещё раз."""
    for u in units():
        subprocess.run(["systemctl", "disable", "--now", u], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        os.remove(UNITS + "/" + u)
    subprocess.run(["systemctl", "daemon-reload"])
    if shutil.which("docker"):
        subprocess.run(["docker", "rm", "-f", "evidencestore-chat", "evidencestore-grafana", "evidencestore-metrics"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for n in PROGRAMS + ("esbackup",):
        if os.path.exists(BIN + "/" + n):
            os.remove(BIN + "/" + n)
    subprocess.run(["umount", VAR], stderr=subprocess.DEVNULL)
    for d in (ETC, VAR):
        if keep:
            os.makedirs(os.path.dirname(keep + d))
            shutil.move(d, keep + d)
        shutil.rmtree(d, ignore_errors=True)
    for d in ("/etc/esmcp", "/var/lib/esmcp", "/var/log/es-app", "/srv/es-disk"):
        shutil.rmtree(d, ignore_errors=True)
    with contextlib.suppress(FileNotFoundError):
        os.remove(UNITS + "/esmcp.service")
    ours = re.compile(r"(es[a-z]+(-[a-z0-9_-]+)?|evidencestore)$")
    for tool, names in (("userdel", [u[0] for u in pwd.getpwall()]), ("groupdel", [g[0] for g in grp.getgrall()])):
        for n in filter(ours.match, names):
            run(tool, n, quiet=True)
    for i in range(3):
        run("useradd", "--system", "other%d%d" % (os.getpid(), i), quiet=True)


def wipe():
    """Следы прежнего прогона и прежнего офиса: и база, и машина хранилища."""
    gone()
    if os.path.exists(TRUST):
        trust("")
    if shutil.which("docker"):
        subprocess.run(["docker", "rm", "-fv", FAR], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if PG or subprocess.run(["systemctl", "start", "postgresql"]).returncode == 0:
        psql("SELECT pg_drop_replication_slot(slot_name) FROM pg_replication_slots WHERE database = 'shop' AND NOT active", "postgres")
        psql("DROP DATABASE IF EXISTS shop WITH (FORCE)", "postgres")
        for r in psql("SELECT rolname FROM pg_roles WHERE rolname ~ '^(esmcp|escollect|esundo|evidence)'", "postgres").split():
            psql('DROP ROLE "%s"' % r, "postgres")


def second(dist, carry, state):
    """Новая машина и копия."""
    install, copy, far = dist + "/install.sh", state["copy"], state["far"]
    damaged(dist, carry, state)
    code, text = typing(WORD, install, "--restore", copy, "--plan")
    check(code == 0 and "its services: " in text and WORD not in text and not os.path.exists(ETC), "--plan asks for the password, says what is in the copy and places nothing")
    check(far or all("not in it: " + x in text for x in BESIDE), "and what is not in it")
    if not far:
        trust("")  # на новой машине УЦ компании ещё не поставили
    began, restore = time.time(), [install, "--restore", copy, "--password-file", paper(dist), "--yes"]
    if far:
        # Данные сервера — на диске, который уже подключён; связь рвётся посреди подъёма.
        os.makedirs("/srv/es-disk")
        os.makedirs(VAR)
        run("mount", "--bind", "/srv/es-disk", VAR)
        text = lost_screen(*[shutil.which("sudo")] * bool(shutil.which("sudo")), *restore)
    else:
        code, text = run(*restore)
        check(code == 0 and text.endswith(read(VAR + "/backup/restored.txt").split("\n", 2)[2]), "the list of what is left is in a file too")
    print("     the server is back in %.0f s" % (time.time() - began))
    check("This machine is the server" in text, "one command makes this machine the server" + (", although its terminal is gone" if far else ""))
    left = text[text.index("What is left for you"):]
    wanted = ["esgate", "esview", "esapprove", "esmcp-pg-shop", "esmcp-jira", "escollect"] + ([] if state["far"] else ["esstore", "eschat"])
    check(active(*wanted), "every service of the old server runs")
    check(("esmcp-idle: collector: " in left) if far else all(x in left for x in BESIDE[:2] + BESIDE[3:] + ("app: collector: " + BESIDE[2], "idle was turned off on that server")) and not os.path.exists(UNITS + "/esmcp-idle.service"),
          "a system that was removed does not hold it, and is named" if far else "what was beside the copy does not hold it, and is named; what was turned off is off")
    if not far:
        check("WARNING: the company's sign-in did not pass the check: " in text and "its certificate is not trusted here" in text and "People sign in to the chat with the company's account, at " + SIGNIN in left,
              "this machine does not trust the company's sign-in yet: the chat comes back all the same, and the list says what to do")
    owners = {f: (pwd.getpwuid(os.stat(f).st_uid)[0], os.stat(f).st_uid) for f in state["owners"]}
    check(all(owners[f][0] == state["owners"][f][0] for f in owners), "the files belong to the same accounts: %s" % sorted({"%s %d -> %d" % (u, state["owners"][f][1], n) for f, (u, n) in owners.items()}))
    return left


def old_server(keep):
    """Прежний сервер включили, когда хранилище уже приняло новый."""
    run("systemctl", "stop", "escollect")  # на одной машине они спорили бы за порт
    code, text = run("unshare", "-m", "sh", "-c", "mount --bind %s %s && mount --bind %s %s && exec timeout 10 %s/escollect -config %s/escollect/receipts.json" % (
        keep + ETC, ETC, keep + VAR, VAR, BIN, ETC))
    refused = set(re.findall(r'"source stopped; [^"]*" source=(\S+) err="[^"]*binds the source to another collector installation', text))
    check(code != 0 and refused == {"esgate", "esapprove", "esmcp-pg-shop", "esmcp-jira"}, "the old server is switched on again: the store refuses its collector")
    run("systemctl", "start", "escollect")


def after(dist, carry, state, left):
    """Сервер из копии — для людей тот же, а журнал говорит, что он из копии."""
    install, work = dist + "/install.sh", os.path.dirname(dist)
    p = everybody(carry, state["tokens"])  # токены, адрес и корень сертификата — прежние
    check(p["ivanov"].ask("a question to the restored server")[0] == 200 and p["petrova"].ask("and one more")[0] == 200, "the employees' files work as they are: the same address, certificate and tokens")

    def questions():
        return json.dumps(p["director"].page("/api/requests"))

    check(waits(lambda: "a question to the restored server" in questions()) and "a question before the copy" in questions() and "a question after the copy" not in questions(),
          "the manager's page has what was before the copy and what is now, and not what was between")
    restored = p["director"].page("/api/status").get("restored") or {}
    check(restored.get("copied") == state["taken"], "and says that the server is back from the copy of " + state["taken"])

    # Разрешения и пределы.
    said = {n: p["ivanov"].do("pg-shop", "execute", c) for n, c in state["asked"].items()}
    check(not any(ok for ok, _ in said.values()) and psql("SELECT sum(visits) FROM customers") == "11", "no approval given before works again: " + said["allowed"][1][:200].replace("\n", " "))
    waiting = p["sidorova"].page("/api/requests", 8097)
    check(not [r for r in waiting.get("requests") or [] if r["id"] in [c["approval"] for c in state["asked"].values()] and r["status"] == "waiting"], "the requests of the old server wait for nobody")
    change = {k: v for k, v in state["asked"]["allowed"].items() if k != "approval"}
    ok, text = p["ivanov"].do("pg-shop", "execute", change)
    number = re.search(r":8097/#(\S+)", text)
    check(not ok and number is not None and waits(lambda: p["sidorova"].allow(number[1]) if any(r["id"] == number[1] for r in p["sidorova"].page("/api/requests", 8097).get("requests") or []) else False) and
          p["ivanov"].do("pg-shop", "execute", dict(change, approval=number[1]))[0] and psql("SELECT sum(visits) FROM customers") == "17", "asked anew and allowed anew, it is made")
    made = [p["ivanov"].do("jira", "update_issue", {"key": "SUP-1", "fields": {"priority": x}})[0] for x in ("High", "Low", "High", "Low")]
    check(made == [True, True, False, False], "the limit an hour remembers what was spent before the copy: three of five")

    if not state["far"]:
        trust(state["signin"] + "/tls/office-ca.crt")
        run("systemctl", "restart", "eschat")
        waits(lambda: p["ivanov"].fetch(CHAT, "/health", tries=1)[0] == 200, 120)
        admin, me = comes(p["ivanov"], "admin", state["signin"]), comes(p["ivanov"], "ivanov", state["signin"])
        check(admin.how == me.how == "in" and not Chat(p["ivanov"], "admin@office.example", state["chat_password"]).head,
              "with the company's authority in the store of this machine, people sign in as before, and the passwords are still closed: %s, %s" % (admin.how, me.how))
        talk, paper = me.call("/api/v1/chats/" + state["talk"]), me.call("/api/v1/files/" + state["paper"] + "/content")
        said = me.call("/api/chat/completions", {"model": "qwen3:8b", "messages": [{"role": "user", "content": "a question in the restored chat"}], "stream": False})
        check(admin.head and "Before the copy" in json.dumps(talk) and "POLARNIK" in paper and "answered in the office" in json.dumps(said), "the chat: the accounts, the conversation, the document, and a new answer")
        check(agent_reads(admin, me), "its assistant is there, with the databases it had, and reads for the person who asks")

    # Квитанции: цепочка цела, а место, где кончилась копия, названо.
    key = run(BIN + "/esreceipt", "pubkey", "-key", VAR + "/esgate/keys/gate.key", quiet=True)[1].strip()
    code, text = run(BIN + "/esreceipt", "verify", "-gateway-key", key, "-file", VAR + "/esgate/receipts/gate.jsonl")
    said = "the server of this gateway was restored from a copy of " + state["taken"]
    check(code == 0 and said in text and " 0 not intact" in text, "esreceipt verify: every receipt is whole, and the server is restored from the copy")

    # Хранилище улик: на другой машине ждёт слова её оператора.
    far = state["far"]
    if far:
        before = highest(True, "esgate")
        accept = re.findall(r"(?m)^ *sudo -u esstore (evidencestore sources bind .*)$", left)
        time.sleep(5)
        check(len(accept) == 4 and before >= state["sent"] and highest(True, "esgate") == before and active("escollect"), "the store on the other machine takes nothing from the restored server before its operator says so, and the collector waits")
        for c in accept:
            code, text = there(True, "runuser", "-u", "esstore", "--", *c.split())
            check(code == 0, "on that machine: " + c)
        old_server(state["old"])
    else:
        check("sources bind" not in left, "the store came back from the same copy, and nobody has to do anything about it")
    check(waits(lambda: highest(far, "esgate") >= 2 and seen_by_store(far, work, key, "a question to the restored server")), "the store takes the receipts of the restored server")
    text = seen_by_store(far, work, key, said)
    check("VERIFIED" in text and "NOT VERIFIED" not in text and "is the word of the gateway" in text, "esverify accepts the record that names the copy, and says whose word it is")
    text = seen_by_store(far, work, key, "a question after the copy")
    check(bool(text) == far and (not far or "VERIFIED" in text), "what was between the copy and the failure %s" % ("is in the store, and esverify accepts it" if far else "is gone with that machine, and nobody says otherwise"))
    code, text = there(far, "journalctl", "-u", "esstore", "--since", BEGAN, "--no-pager", "-o", "cat")
    # Между запуском и первой меткой времени хранилище записей не берёт: сборщик пришлёт
    # снова. А другой машине новую установку сборщиков должен принять её оператор.
    known = re.compile("was restored from a copy|sequence gap|waiting for a fresh TSA time-stamp" + ("|bound to another collector installation|collector epoch rebound by operator" if far else ""))
    odd = [x for x in text.splitlines() if re.search("level=(WARN|ERROR)", x) and not known.search(x)]
    check(said in text and not odd, "the store calls it a restored server, and raises no other alarm: %s" % odd[:3])
    if os.path.exists(UNITS + "/escollect-db-pg-shop.service"):
        undo = lambda xid: run(BIN + "/esundo", "check", "-config", ETC + "/esundo/pg-shop.json", "-xid", xid, "-out", work + "/undo.json", quiet=True)[0] == 0
        now = psql("SELECT xmin FROM customers WHERE id = 1")
        check(undo(state["xid"]) and waits(lambda: undo(now)), "an action from before the copy can still be undone, and one that was made here too")
        text = run("journalctl", "-u", "escollect-db-pg-shop", "--since", BEGAN, "--no-pager", "-o", "cat", quiet=True)[1]
        named = re.findall(r"this collector was restored from a copy of (\S+), and", text)[-1:]  # когда копия дочитала журналы
        check([1 for x in named if state["taken"] <= x <= state["ended"]] and "REPLICATION advanced" not in text, "the collector of the database says which changes are missing here, and why")

    if not far:
        # Журнала, что лежал вне копии, больше нет: источник идёт дальше по командам списка.
        again = re.findall(r"(?m)^ *sudo (.*escollect.*)$", left)
        check(len(again) == 3 and all(run(*(c + " -logs-lost" * ("-restored" in c)).replace("-u escollect", "runuser -u escollect --").split())[0] == 0 for c in again), "the commands of the list bring the office's own log back to work")
        os.makedirs("/var/log/es-app", exist_ok=True)
        write("/var/log/es-app/app.log", "three\n")
        check(waits(lambda: highest(False, "app") == 4), "and its new line is in the store, after a gap for what was lost")

    # И этот сервер — с копиями.
    code, text = run(BIN + "/esbackup", "now")
    check(code == 0 and run(install, "--status")[0] == 0, "the next copy is made here, and --status is well")


# ---- хранилище

FAR = "es-far"  # машина хранилища во втором случае: контейнер


def there(far, *cmd):
    """Команда на машине хранилища: на этой же или на «другой»."""
    return run(*(["docker", "exec", FAR] if far else []), *cmd, quiet=True)


def store_status(far):
    code, text = there(far, "evidencestore", "status", "-config", ETC + "/store/evidencestore.json")
    return json.loads(text) if code == 0 else {"records": 0, "sources": []}


def far_machine(dist, carry):
    """Машина одного хранилища: ставят его так же, как у заказчика."""
    write(carry + "/Dockerfile", "FROM ubuntu:24.04\nRUN apt-get update -qq && apt-get install -y -qq --no-install-recommends systemd-sysv python3 openssl >/dev/null\nCMD [\"/sbin/init\"]\n")
    check(run("docker", "build", "-q", "-t", "es-check-far", carry)[0] == 0 and
          run("docker", "run", "-d", "--name", FAR, "--privileged", "--cgroupns", "private", "--tmpfs", "/run", "--tmpfs", "/run/lock", "-v", dist + ":/release:ro", "-v", carry + ":/carry", "es-check-far")[0] == 0,
          "one more machine, for the store alone")
    waits(lambda: there(True, "systemctl", "is-system-running")[1].strip() in ("running", "degraded"))
    return run("docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", FAR, quiet=True)[1].strip()


def highest(far, source):
    """Последний номер источника в хранилище."""
    return next((x.get("max_seq", 0) for x in store_status(far).get("sources") or [] if x["name"] == source), 0)


def seen_by_store(far, work, key, words):
    """Запись шлюза, в которой есть эти слова, — пакетом из хранилища, и что о ней
    говорит проверяющий; пусто — такой записи нет."""
    d, conf = "/var/tmp/es-proof", ETC + "/store/evidencestore.json"
    ours = lambda *c: there(far, "runuser", "-u", "esstore", "--", "evidencestore", c[0], "-config", conf, *c[1:])
    there(far, "rm", "-rf", d)
    there(far, "install", "-d", "-o", "esstore", "-g", "esstore", d)
    ours("stamp")
    ours("tsa-root", "-out", d + "/tsa.crt")
    trust = there(far, "cat", ETC + "/store/store.pub")[1].strip()
    for seq in range(highest(far, "esgate"), 0, -1):
        if ours("proof", "-source", "esgate", "-seq", str(seq), "-dek", "-out", d + "/proof.json")[0] == 0:
            code, text = there(far, "esverify", "-proof", d + "/proof.json", "-store-key", trust, "-tsa-trust", d + "/tsa.crt", "-gateway-key", key)
            if words in text:
                return text if code == 0 else "NOT VERIFIED: " + text
    return ""

if len(sys.argv) < 2 or os.geteuid() != 0:
    sys.exit("usage: sudo python3 scripts/backup-check.py DIST [--wipe] [--first DIR | --second DIR]")
BINS = os.path.abspath(sys.argv[1])  # до chdir: sudo не передаёт PWD
BEGAN = "@%d" % time.time()  # в журнале системы лежит и сказанное прежним прогоном
os.chdir("/")


def named(option):
    return os.path.abspath(sys.argv[sys.argv.index(option) + 1]) if option in sys.argv else ""


if "--wipe" in sys.argv:
    wipe()
    subprocess.run(["umount", COPIES], stderr=subprocess.DEVNULL)
if os.path.exists(ETC) or os.path.exists(VAR):
    sys.exit(ETC + " or " + VAR + " is here already: this check is for a disposable machine (--wipe removes them)")
carry = named("--first") or named("--second")
DIST = machine()
if carry:
    COPIES = carry + "/copies"
    os.makedirs(COPIES, exist_ok=True)
else:
    carry = tempfile.mkdtemp(prefix="es-carry-")
    os.makedirs(COPIES, exist_ok=True)
    run("mount", "-t", "tmpfs", "-o", "size=3g", "tmpfs", COPIES, quiet=True)
if "--second" in sys.argv:
    state = json.loads(read(carry + "/state.json"))
    after(DIST, carry, state, second(DIST, carry, state))
elif "--first" in sys.argv:
    database()
    write(carry + "/state.json", json.dumps(first(DIST, carry, False)), 0o600)
    print("the first machine is done: switch it off")
else:
    for far in [x == "far" for x in (os.environ.get("ES_CASES") or "near far").split()]:
        print("\n==== the store on %s machine" % ("another" if far else "the same"), flush=True)
        database()
        state = first(DIST, carry, far)
        if not far:
            troubles(DIST, carry, state)
        state["old"] = tempfile.mkdtemp(prefix="es-old-") if far else ""
        gone(state["old"])
        after(DIST, carry, state, second(DIST, carry, state))
        wipe()
        for f in glob.glob(COPIES + "/*"):
            os.remove(f)
print("all of it is well")
