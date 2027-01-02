#!/usr/bin/env python3
"""Установщик офисного сервера на Linux (deploy/linux/) — на настоящей машине
с systemd, от начала до конца. Только на одноразовой машине (CI: ubuntu): скрипт
заводит пользователей и службы и пишет в /etc и /var/lib.

    sudo python3 scripts/linux-check.py dist [--pg] [--chat] [--wipe]

dist — папка с esgate, esview, esreceipt, esmcp, esapprove, essetup,
evidencestore, escollect, esverify и esundo. То же, что
scripts/windows-check.ps1 проверяет на Windows: службы под своими
пользователями стартуют на правах, которые дал установщик; запрос сотрудника
через шлюз доходит до модели без его токена и виден руководителю с ответом;
параметры локальной модели пишут маршруты и раздел private, и запрос со словом
компании идёт к локальной модели с её ключом, а с --private-model — под её
именем; без локальной модели установщик в конце говорит, что запросы агентов
на личное не проверяются (P-830); облако не отвечает — локальная модель
отвечает вместо него, если это велено (п. 148); настройки, с которыми шлюз не
запустится, — отказ до запуска служб; install-mcp.sh ставит сервер esmcp
службой и вписывает его на вкладку действий страницы, а системе с HTTP API
(п. 130) кладёт рядом описание и ключ; удаление.

Одобрение человеком (п. 127–129): с --approve-over тот же install-mcp.sh ставит
страницу одобрений службой под своим пользователем и даёт названным людям
право решать. С PostgreSQL этой машины — и вживую: агент просит изменить
больше строк, чем ему можно, ждёт, человек разрешает на странице, и строки
меняются. PostgreSQL нет — живая часть пропускается, а с --pg это отказ.

Сертификат (DECISIONS, п. 113): по имени сервера (--name) установщик делает
его сам и записывает о себе файл сервера, из которого esgate users берёт
список, адрес шлюза и сертификат УЦ; имя, которого сертификат не называет, —
отказ; сертификат от certbot (--letsencrypt) берётся из его папки, а
продлённый доходит до служб крючком, без перезапуска. Настоящего certbot и
Let's Encrypt здесь нет: его папку проверка складывает сама.

Хранилище улик (п. 140): install-store.sh ставит его и сборщиков — и на две
машины (--describe, --sources, --bundle; здесь обе — эта), и на одну; с
PostgreSQL — и изменения базы: действие агента лежит в хранилище целиком и
возвращается esundo, а правка мимо сервера замечена.

Машина сотрудника (п. 115): essetup, запущенный обычным пользователем рядом
с файлом сотрудника, через sudo кладёт корень УЦ в хранилище системы и пишет
настройки Claude Code и Codex; -remove убирает их.

Чат (п. 114): install-chat.sh ставит Open WebUI контейнером — здесь его
заглушку (scripts/chat-stub: те же переменные, запуск и адреса API) или образ
из ES_CHAT_IMAGE, чтобы пройти то же с настоящим Open WebUI. Вопрос человека
из чата доходит до своей модели и до облака под его именем; группа, предел в
сутки и личное — как пишет установщик; своих инструментов чат модели не
описывает, пока их не попросят, но приложенный документ и база знаний
помощника до неё доходят; кто зарегистрировался сам, ждёт одобрения. С --database
(п. 157) в чате есть помощник, который сам ходит в базу под именем человека; ответ,
данный заново, второй раз её не меняет. Задания целиком, на настоящем Open WebUI, —
scripts/chat-live.py. Нужен Docker: без него шаг пропускается, а с --chat это отказ.
"""
import atexit
import base64
import glob
import grp
import hashlib
import ipaddress
import json
import os
import pwd
import re
import shutil
import socket
import sqlite3
import ssl
import stat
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
USERS = ETC + "/users.json"
GATE, VIEW = ETC + "/esgate/gate.json", ETC + "/esview/view.json"
RULES = ETC + "/rules.json"
SERVER, CA = ETC + "/server.json", ETC + "/tls/office-ca.crt"
LE = "/etc/letsencrypt"
HOOK = LE + "/renewal-hooks/deploy/evidencestore"
# Сотрудник проверки (essetup): обычный пользователь этой машины; куда
# essetup кладёт корень УЦ (Debian, Ubuntu) и настройки Claude Code.
DEV = "es-check-dev"
ROOTS = "/usr/local/share/ca-certificates"
CLAUDE = "/etc/claude-code/managed-settings.d/evidencestore.json"


def check(ok, what):
    if not ok:
        dump()
        sys.exit("FAILED: " + what)
    print("ok   " + what, flush=True)


def run(*args, quiet=False):
    """Команда с выводом на экран; код выхода и текст."""
    if not quiet:
        print("---- " + " ".join(args), flush=True)
    p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if not quiet:
        for line in p.stdout.splitlines():
            print("     " + line)
        sys.stdout.flush()
    return p.returncode, p.stdout


def active(name):
    return subprocess.run(["systemctl", "is-active", "--quiet", name]).returncode == 0


def dump():
    for u in sorted(os.listdir(UNITS)) if os.path.isdir(UNITS) else []:
        if u.startswith(("esgate", "esview", "esmcp-", "esapprove", "eschat", "esstore", "escollect")) and u.endswith(".service"):
            print("==== journal of " + u)
            run("journalctl", "-u", u[:-8], "-n", "30", "--no-pager")
    print("==== the model saw")
    for r in SEEN[-6:]:
        print("  ", r)


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def write(path, text):
    # На месте: владелец и права файла остаются.
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


def mode(path):
    st = os.stat(path)
    return "%s:%s %04o" % (pwd.getpwuid(st.st_uid).pw_name, grp.getgrgid(st.st_gid).gr_name, stat.S_IMODE(st.st_mode))


# Модель — на 127.0.0.1:18080: отвечает как Chat Completions и помнит, что к
# ней пришло. Вторая, на 18081, — облако чата: свой список моделей и ответ.
SEEN = []
# Сколько вопросов «не спеша» у модели сейчас и сколько их было разом (п. 171).
SLOW = {"now": 0, "most": 0, "lock": threading.Lock()}
MODELS = {18080: (["gpt-check", "office-model"], "hello from the check"), 18081: (["cloud-check"], "hello from the cloud")}


class Model(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        answer = b""
        if self.path.endswith("/models"):
            answer = json.dumps({"object": "list", "data": [{"id": m, "object": "model"} for m in MODELS[self.server.server_port][0]]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(answer)))
        self.end_headers()
        self.wfile.write(answer)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode("utf-8")
        SEEN.append({"path": self.path, "auth": self.headers.get("Authorization", ""), "headers": str(self.headers), "body": body,
                     "port": self.server.server_port})
        message = {"role": "assistant", "content": MODELS[self.server.server_port][1]}
        if "не спеша" in body:
            with SLOW["lock"]:
                SLOW["now"] += 1
                SLOW["most"] = max(SLOW["most"], SLOW["now"])
            time.sleep(0.5)
            with SLOW["lock"]:
                SLOW["now"] -= 1
        # Пересказать вопрос: что облако прочло, то и вернулось (п. 163).
        last = (json.loads(body).get("messages") or [{}])[-1].get("content") if body.startswith("{") else ""
        if isinstance(last, str) and last.startswith("повтори"):
            message["content"] = last
        # Вопрос помощнику с базой (п. 157): модель просит изменение, а потом
        # пересказывает, что ответил инструмент.
        if "[pg]" in body:
            last = json.loads(body)["messages"][-1]
            if last["role"] == "tool":
                message["content"] = "the tool said: " + last["content"]
            else:
                message = {"role": "assistant", "content": None, "tool_calls": [{"id": "call_1", "type": "function", "function": {
                    "name": "pg-shop_execute", "arguments": json.dumps({"sql": "UPDATE prices SET price = price + 1 WHERE id = 150", "reason": "asked in the chat"})}}]}
        answer = json.dumps({"id": "chatcmpl-check", "object": "chat.completion", "created": 1, "model": "gpt-check",
                             "choices": [{"index": 0, "message": message, "finish_reason": "stop"}],
                             "usage": {"prompt_tokens": 3, "completion_tokens": 4, "total_tokens": 7}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(answer)))
        self.end_headers()
        self.wfile.write(answer)


def served(port=8443):
    """Сертификат, который служба отдаёт на этой машине (PEM), без проверки."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=10) as raw:
            with ctx.wrap_socket(raw) as s:
                return ssl.DER_cert_to_PEM_cert(s.getpeercert(binary_form=True))
    except OSError as e:
        return str(e)


def pem(path):
    """Сертификат из файла в том же виде, что у served."""
    return ssl.DER_cert_to_PEM_cert(ssl.PEM_cert_to_DER_cert(read(path).strip()))


def serves(path, port=8443):
    """Отдаёт ли служба сертификат из файла; ждёт, пока она его перечитает."""
    for _ in range(40):
        if served(port) == pem(path):
            return True
        time.sleep(1)
    return False


def pid(unit):
    return run("systemctl", "show", "-p", "MainPID", "--value", unit, quiet=True)[1].strip()


def pids():
    """Процессы всех служб установки: те же числа — никто не останавливался."""
    return {u: pid(u[:-8]) for u in os.listdir(UNITS) if u.startswith(("esgate", "esview", "esmcp-", "esapprove")) and u.endswith(".service")}


def certbot(n, src):
    """Сертификат le.example, как его хранит certbot: версия n в archive, ссылки на неё в live."""
    arch, live = LE + "/archive/le.example", LE + "/live/le.example"
    os.makedirs(arch, exist_ok=True)
    os.makedirs(live, exist_ok=True)
    for name, file in (("fullchain", "gate.crt"), ("privkey", "gate.key")):
        shutil.copy(src + "/" + file, "%s/%s%d.pem" % (arch, name, n))
        link = "%s/%s.pem" % (live, name)
        if os.path.lexists(link):
            os.remove(link)
        os.symlink("../../archive/le.example/%s%d.pem" % (name, n), link)


def fetch(url, headers=None, body=None, tries=1, ctx=None):
    """Ответ по HTTP(S): код и текст. Корень — УЦ установки (TLS) или ctx."""
    last = None
    for _ in range(tries):
        req = urllib.request.Request(url, data=body.encode("utf-8") if body is not None else None, headers=headers or {})
        try:
            with urllib.request.urlopen(req, context=(ctx or TLS) if url.startswith("https") else None, timeout=60) as r:
                return r.status, r.read().decode("utf-8")
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode("utf-8", "replace")
        except OSError as e:
            last = e
            time.sleep(1)
    return 0, str(last)


def wipe():
    """Следы прежнего прогона: только с --wipe, на своей одноразовой машине."""
    for f in sorted(os.listdir(UNITS), reverse=True) if os.path.isdir(UNITS) else []:  # таймер — раньше его службы
        u, kind = os.path.splitext(f)
        # Графики и копию ставят другие проверки: Grafana держит порт, на который здесь переносят страницу одобрений.
        if kind in (".service", ".timer") and (u in ("esgate", "esview", "esapprove", "eschat", "esstore", "esgrafana", "esmetrics", "esbackup") or u.startswith(("esmcp-", "escollect"))):
            subprocess.run(["systemctl", "disable", "--now", f], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            os.remove(UNITS + "/" + f)
    subprocess.run(["systemctl", "daemon-reload"])
    shutil.rmtree(ETC, ignore_errors=True)
    shutil.rmtree(VAR, ignore_errors=True)
    for d in (LE + "/live/le.example", LE + "/archive/le.example"):
        shutil.rmtree(d, ignore_errors=True)
    if os.path.exists(HOOK):
        os.remove(HOOK)
    for p in pwd.getpwall():
        if p.pw_name in ("esgate", "esview", "esapprove", "esstore", "escollect", "esmonitor") or p.pw_name.startswith("esmcp-"):
            subprocess.run(["userdel", p.pw_name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for g in ("esgate", "esview", "evidencestore"):
        subprocess.run(["groupdel", g], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for f in ("esgate", "esview", "esreceipt", "esmcp", "esapprove", "evidencestore", "escollect", "esverify", "esundo", "esbackup"):
        try:
            os.remove("/usr/local/bin/" + f)
        except FileNotFoundError:
            pass
    if shutil.which("docker"):
        subprocess.run(["docker", "rm", "-f", "evidencestore-chat", "evidencestore-grafana", "evidencestore-metrics"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    no_dev()


def waits(cond, seconds=20):
    # Файлы правил и сотрудников служба сверяет раз в 10 секунд.
    for _ in range(seconds):
        if cond():
            return True
        time.sleep(1)
    return cond()


def no_dev():
    """Убрать сотрудника проверки и то, что essetup положил на машину."""
    subprocess.run(["userdel", "-r", DEV], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for f in ["/etc/sudoers.d/" + DEV, CLAUDE] + [ROOTS + "/" + f for f in roots()]:
        if os.path.exists(f):
            os.remove(f)
    if shutil.which("update-ca-certificates"):
        subprocess.run(["update-ca-certificates", "--fresh"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def roots():
    """Корни, которые essetup положил в хранилище системы."""
    return sorted(f for f in os.listdir(ROOTS) if f.startswith("evidencestore-gateway-ca-")) if os.path.isdir(ROOTS) else []


if len(sys.argv) < 2 or os.geteuid() != 0:
    sys.exit("usage: sudo python3 scripts/linux-check.py DIST [--pg] [--chat] [--wipe]")
if "--wipe" in sys.argv:
    wipe()
if os.path.exists(ETC) or os.path.exists(VAR):
    sys.exit(ETC + " or " + VAR + " is here already: this check is for a disposable machine (--wipe removes them)")

work = tempfile.mkdtemp(prefix="es-linux-check-")
os.chmod(work, 0o755)
dist = os.path.join(work, "dist")
os.mkdir(dist)
for f in ("esgate", "esview", "esreceipt", "esmcp", "esapprove", "essetup", "evidencestore", "escollect", "esverify", "esundo"):
    shutil.copy2(os.path.join(sys.argv[1], f), dist)
shutil.copytree(os.path.join(ROOT, "configs/tsa"), dist + "/tsa")
for f in ("install-server.sh", "install-mcp.sh", "install-chat.sh", "install-store.sh"):
    shutil.copy2(os.path.join(ROOT, "deploy/linux", f), dist)
install, mcp, chat = dist + "/install-server.sh", dist + "/install-mcp.sh", dist + "/install-chat.sh"
store = dist + "/install-store.sh"

MODEL_SERVERS = {}


def model(port, on):
    """Подставная модель слушает свой порт, или (on=False) порт закрыт: до неё не дойти."""
    if on:
        MODEL_SERVERS[port] = ThreadingHTTPServer(("127.0.0.1", port), Model)
        threading.Thread(target=MODEL_SERVERS[port].serve_forever, daemon=True).start()
    else:
        s = MODEL_SERVERS.pop(port)
        s.shutdown()
        s.server_close()


for port in MODELS:
    model(port, True)

# 0. Без имени сервера и без сертификата ставить нечего: отказ до любой записи.
for args, want, what in (
        ([], "a certificate for the gateway and the page is needed", "a first run without a name and without a certificate is refused"),
        (["--name", "https://gate.office.example:8443"], "DNS name or address alone", "a name with a scheme and a port is refused"),
        (["--letsencrypt", "gate.office.example"], "no /etc/letsencrypt/live/gate.office.example/fullchain.pem", "--letsencrypt without certbot's certificate is refused"),
        (["--name", "localhost", "--tls-cert", work + "/none.crt", "--tls-key", work + "/none.key"], "no file", "certificate files that are not there are refused")):
    code, text = run(install, *args)
    check(code != 0 and want in text and not os.path.exists(ETC) and not os.path.exists(VAR), what + ", nothing written")

# 1. Первая установка: сертификат на имена сервера делает сам установщик.
code, text = run(install, "--name", "localhost", "--name", "127.0.0.1", "--manager", "director")
check(code == 0, "install-server.sh exits with 0")
check("localhost: the certificate names it and is good until" in text and "127.0.0.1: the certificate names it" in text,
      "the installer checks the gateway's certificate against each name of the server")
# Первое имя — адрес шлюза в файлах сотрудников; localhost машины офиса не
# найдут: предупреждение и -gateway в подсказке (P-835).
check("WARNING: the employees' files name the gateway by the first --name, localhost, a name of this machine alone" in text and
      "-setup ivanov.essetup -gateway https://ADDRESS:8443" in text,
      "the installer warns that localhost, the first name, is no address for the employees' machines")
check(sorted(os.listdir(ETC + "/tls")) == ["office-ca.crt", "tls.crt", "tls.key"] and mode(CA) == "root:evidencestore 0644",
      "the certificate is made by the installer; its CA's certificate is kept, the CA's key is not")
check(json.loads(read(SERVER)) == {"names": ["localhost", "127.0.0.1"], "tls": "own", "users_file": USERS,
                                   "gateway": "https://localhost:8443", "view": "https://localhost:8096", "ca": CA} and
      mode(SERVER) == "root:root 0644", "the server file names the users file, the gateway's address and the CA")
TLS = ssl.create_default_context(cafile=CA)
director = (re.search(r"estk_[A-Za-z0-9_-]{43}", text) or [""])[0]
check(director != "", "the manager's token is printed")
check("ok: the gateway starts with these settings" in text, "the installer checks the gateway's settings before the services start")
check("Private data:     marked, NOT stopped: what an agent (Claude Code, Codex) sends on /anthropic, /openai, /chatgpt goes to the cloud as it is" in text and
      "--local-model URL --private-model ID" in text, "without a local model the installer says at its end that what is private in the agents' requests is marked and goes to the cloud")
check(active("esgate") and active("esview"), "esgate and esview run")
check(mode(USERS) == "root:evidencestore 0640" and mode(GATE) == "root:esgate 0640" and mode(VIEW) == "root:esview 0640",
      "the users file and the settings are root's, readable by the services' groups only")
check(mode(VAR + "/esgate/keys/gate.key").startswith("esgate:esgate 06") and mode(VAR + "/esgate/keys") == "esgate:esgate 0700",
      "the gateway's key is the gateway's user's alone")
check(mode(ETC + "/tls/tls.key") == "root:evidencestore 0640", "the TLS key is readable by the services' group only")
_, out = run("runuser", "-u", "esgate", "--", "/usr/local/bin/esgate", "-config", GATE, "-check", quiet=True)
# Без слов о том, что личное на маршруте помечается: у маршрута с локальной
# моделью (ниже) на их месте — её адрес.
defaults = [line.split(", private data is marked")[0] for line in out.splitlines() if line.startswith("route ")]
check(len(defaults) == 3, "esgate -check names the three routes of a gateway without routes")

# 2. Сотрудник: ни списка, ни адреса шлюза, ни сертификата УЦ команде не
# называют — они в файле сервера. Маршрут /openai — к модели проверки.
setup_file = work + "/ivanov.essetup"
code, out = run("/usr/local/bin/esgate", "users", "add", "-name", "ivanov", "-access", "llm", "-department", "Sales", "-setup", setup_file, quiet=True)
ivanov = (re.search(r"^estk_[A-Za-z0-9_-]{43}$", out, re.M) or [""])[0]
check(code == 0 and ivanov != "", "esgate users add prints the employee's token; the users file is the server file's")
check(json.loads(read(setup_file)) == {"gateway": "https://localhost:8443", "name": "ivanov", "token": ivanov, "ca": read(CA)} and
      mode(setup_file) == "root:root 0600", "the employee's file has the gateway's address and the CA of the server file, and the token")
check(mode(USERS) == "root:evidencestore 0640", "the users file keeps its owner and mode after a command")
g = json.loads(read(GATE))
g["routes"] = [{"path": "/openai", "api": "openai", "upstream": "http://127.0.0.1:18080/v1"}]
write(GATE, json.dumps(g, ensure_ascii=False, indent=2) + "\n")
run("systemctl", "restart", "esgate")
check(fetch("https://localhost:8443/healthz", tries=30)[0] == 200, "the gateway answers over TLS with the certificate it was given")


def ask(content, token=ivanov, extra=None):
    headers = {"Content-Type": "application/json", "Authorization": "Bearer sk-check"}
    if token:
        headers["x-es-token"] = token
    headers.update(extra or {})
    body = json.dumps({"model": "gpt-check", "messages": [{"role": "user", "content": content}]}, ensure_ascii=False)
    return fetch("https://localhost:8443/openai/chat/completions", headers, body)


# 3. Запрос сотрудника.
code, text = ask("привет from ivanov")
check(code == 200 and "hello from the check" in text, "the employee's request goes through the gateway")
check(SEEN[-1]["path"] == "/v1/chat/completions" and SEEN[-1]["auth"] == "Bearer sk-check" and "estk_" not in SEEN[-1]["headers"],
      "the model gets the request and the client's key, not the personal token")
check(ask("hello", token="")[0] == 403, "a request without a token is refused")

# 4. Руководитель видит запрос и ответ; ivanov страницу не открывает.
auth = {"Authorization": "Bearer " + director}
text = ""
for _ in range(30):
    code, text = fetch("https://localhost:8096/api/requests", auth)
    if code == 200 and "ivanov" in text:
        break
    time.sleep(1)
check(code == 200 and '"user":"ivanov"' in text, "the manager sees the employee's request")
check("привет from ivanov" in text and "hello from the check" in text and '"intact":true' in text,
      "with the question, the answer, and the receipts' signatures checked")
check(fetch("https://localhost:8096/api/requests", {"Authorization": "Bearer " + ivanov})[0] == 401, "the employee's token does not open the page")
check(mode(VAR + "/esgate/receipts/gate.jsonl") == "esgate:esview 0640" and mode(VAR + "/esgate/receipts") == "esgate:esview 2750",
      "the receipts are the gateway's, readable by the page's group only")
views = VAR + "/esview/views.jsonl"
check(os.path.exists(views) and '"viewer":"director"' in read(views), "the view log names the manager")

# 4b. Кто и что поменял в списке людей (п. 165): шлюз пишет это в свою цепочку сам, за
# секунды и без запросов; директор, который видит всех, читает то же на своей странице.
admin_name = next((n for n in (os.environ.get("SUDO_USER"),) if n and n != "root"), "root")


def changes(what="people"):
    code, text = fetch("https://localhost:8096/api/settings", auth)
    return [c for c in json.loads(text) if c["what"] == what] if code == 200 else []


def latest(what="people"):
    return (changes(what) or [{}])[0]


def by(c):
    return [(b["name"], b["with"]) for b in c.get("by", [])], c.get("hand", False)


def after(p):
    """Чем стал человек в записи об изменении списка; снятый с него — ничем."""
    return p.get("now") or {}


def recorded(path, what="rules"):
    """Последняя запись шлюза — о файле, каким он лежит."""
    with open(path, "rb") as f:
        return latest(what).get("now") == hashlib.sha256(f.read()).hexdigest()


check(waits(lambda: any(p.get("person") == "ivanov" and after(p).get("department") == "Sales" and by(c) == ([(admin_name, "esgate users add")], False) and c["intact"]
                        for c in changes() for p in c["changes"])), "the gateway has recorded who put ivanov on the list, and with which command")
listed = json.loads(read(USERS))
next(u for u in listed["users"] if u["name"] == "ivanov")["department"] = "Склад"
write(USERS, json.dumps(listed, ensure_ascii=False, indent=2) + "\n")
check(waits(lambda: by(latest()) == ([], True)) and [(p["person"], p["was"]["department"], p["now"]["department"]) for p in latest()["changes"]] == [("ivanov", "Sales", "Склад")],
      "a change by hand is recorded too, as one by hand")
run("/usr/local/bin/esgate", "users", "set", "-name", "ivanov", "-department", "Sales", quiet=True)
check(waits(lambda: by(latest()) == ([(admin_name, "esgate users set")], False)) and mode(USERS + ".by") == "root:evidencestore 0640" and
      "estk_" not in read(USERS + ".by") and "token_sha256" not in json.dumps(changes()), "and the next command is named again; no token is in the records or in the notes")

# 4a. Машина сотрудника на Linux (DECISIONS, п. 115): здесь она та же, что
# сервер. Сотрудник — обычный пользователь; программу рядом с файлом
# сотрудника запускает он, права root она берёт сама, через sudo (нет sudo на
# машине — её запускает root, как это сделал бы sudo).
no_dev()
home = "/home/" + DEV
check(run("useradd", "-m", "-s", "/bin/bash", DEV, quiet=True)[0] == 0, "an ordinary user for the employee's machine")
for src, name in ((dist + "/essetup", "essetup"), (setup_file, "ivanov.essetup")):
    shutil.copy2(src, home + "/" + name)
    shutil.chown(home + "/" + name, DEV, DEV)
with_sudo = shutil.which("sudo") is not None and os.path.isdir("/etc/sudoers.d")
if with_sudo:
    write("/etc/sudoers.d/" + DEV, DEV + " ALL=(ALL) NOPASSWD:ALL\n")
    os.chmod("/etc/sudoers.d/" + DEV, 0o440)


def essetup(*args):
    line = "cd %s && ./essetup %s </dev/null" % (home, " ".join(args))
    if with_sudo:
        return run("runuser", "-u", DEV, "--", "sh", "-c", line)
    return run("env", "SUDO_USER=" + DEV, "sh", "-c", line)


code, text = essetup()
check(code == 0 and "send their requests through the gateway as ivanov" in text and "the gateway answers: ok" in text,
      "essetup next to the employee's file sets the machine up" + (", started by an ordinary user through sudo" if with_sudo else ""))
check(len(roots()) == 1 and pem(ROOTS + "/" + roots()[0]) == pem(CA), "the CA of the employee's file is in the system's store")
check(fetch("https://localhost:8443/healthz", ctx=ssl.create_default_context())[0] == 200, "a program that trusts the system's store trusts the gateway now")
c = json.loads(read(CLAUDE))
check(mode(CLAUDE) == "root:%s 0640" % DEV and c["env"]["ANTHROPIC_BASE_URL"] == "https://localhost:8443/anthropic" and
      c["env"]["ANTHROPIC_CUSTOM_HEADERS"] == "x-es-token: " + ivanov, "Claude Code's managed settings: the gateway's address and the token, readable by root and the employee only")
toml = read(home + "/.codex/config.toml")
check(mode(home + "/.codex/config.toml") == "%s:%s 0600" % (DEV, DEV) and mode(home + "/.codex") == "%s:%s 0700" % (DEV, DEV) and
      'base_url = "https://localhost:8443/chatgpt"' in toml and 'http_headers = { "x-es-token" = "%s" }' % ivanov in toml,
      "Codex's config.toml: the gateway's address and the token, the employee's alone")
code, text = fetch("https://localhost:8443/openai/chat/completions",
                   {"Content-Type": "application/json", "Authorization": "Bearer sk-check", "x-es-token": re.search(r"estk_[A-Za-z0-9_-]{43}", toml)[0]},
                   json.dumps({"model": "gpt-check", "messages": [{"role": "user", "content": "from the employee's machine"}]}), ctx=ssl.create_default_context())
check(code == 200 and "hello from the check" in text, "with the system's store and the token of config.toml a request goes through the gateway")
code, text = essetup()
check(code == 0 and len(roots()) == 1 and read(home + "/.codex/config.toml") == toml and json.loads(read(CLAUDE)) == c,
      "run again, essetup leaves one CA and the same settings")
code, text = essetup("-remove")
check(code == 0 and not os.path.exists(CLAUDE) and roots() == [] and "estk_" not in read(home + "/.codex/config.toml") and
      "esgate" not in read(home + "/.codex/config.toml"), "essetup -remove takes the settings and the CA off the machine")
check(fetch("https://localhost:8443/healthz", ctx=ssl.create_default_context())[0] == 0, "and the system's store does not trust the gateway any more")
no_dev()

# 5. Ещё раз, без параметров: настройки, сертификат и файл сервера те же.
before = read(GATE)
server_text, crt = read(SERVER), read(ETC + "/tls/tls.crt")
code, text = run(install)
check(code == 0 and read(GATE) == before and active("esgate") and active("esview"), "a second run keeps the settings, and the services run")
check(read(SERVER) == server_text and read(ETC + "/tls/tls.crt") == crt and "localhost: the certificate names it" in text,
      "it keeps the certificate and the server file, and checks the certificate again")

# 5a. Настройки, с которыми шлюз не запустится (список сотрудников — не JSON):
# работающий не остановлен (P-1053), а остановленный не запускается; причина —
# на экране.
users_text, running = read(USERS), pids()
write(USERS, "{")
code, text = run(install)
check(code != 0 and "users.json" in text and "nothing is stopped" in text and pids() == running,
      "files the gateway would not start with again: the script says so, and the gateway works on")
run("systemctl", "stop", "esgate", "esview", quiet=True)
code, text = run(install)
check(code != 0 and "the gateway does not start with" in text and "users.json" in text and not active("esgate"),
      "settings the gateway would not start with are refused before the services start")
write(USERS, users_text)
bad = work + "/bad.key"
write(bad, "one\ntwo\n")
for args, want, what in (
        (["--local-model", "http://127.0.0.1:18080", "--local-model-key", bad], "one line with the local model", "a local model's key of two lines is refused, the settings untouched"),
        (["--local-model", "http://10.0.0.7:4000"], "plain HTTP only to a loopback address", "a local model over plain HTTP on another machine is refused"),
        (["--local-model", "http://127.0.0.1:4000/v1"], "without a path", "a local model's address with a path is refused"),
        (["--term", "Romashka"], "go with --local-model", "--term without --local-model is refused"),
        (["--local-model", "http://127.0.0.1:18080", "--term", " ab "], "at least 3 letters",
         "a word of two letters is refused before anything is touched, as the gateway would refuse it (P-874)"),
        (["--local-model", "http://127.0.0.1:18080", "--term", "Romashka", "--no-term"], "--term and --no-term together", "--term with --no-term is refused"),
        (["--private-model", "office-model"], "go with --local-model", "--private-model without --local-model is refused"),
        (["--local-when-down"], "goes with a local model", "--local-when-down without a local model is refused"),
        (["--local-requests", "1"], "goes with a local model", "--local-requests without a local model is refused"),
        (["--local-model", "http://127.0.0.1:18080", "--local-requests", "two"], "--local-requests two: how many requests", "--local-requests that is no number is refused"),
        (["--local-model", "http://127.0.0.1:18080", "--private-model", "nope"], "has no model of this name. It lists: gpt-check, office-model.",
         "a private model the local model does not list is refused, with its list, the settings untouched"),
        (["--local-model", "http://127.0.0.1:18080", "--private-model", " office-model"], "the model's name as the local model lists it",
         "a private model's name with a space at its end is refused")):
    code, text = run(install, *args)
    check(code != 0 and want in text and read(GATE) == before, what)

# 5b. Локальная модель — к прежним настройкам: маршрут остаётся, у него
# появляется адрес локальной модели; ключ и слово компании (кириллицей) — в
# разделе private. Модель проверки — та же, что облачная: локальную выдаёт её
# ключ в запросе.
local_key = work + "/litellm.key"
write(local_key, "sk-local-check\n")
term = "Ромашка Лтд"
code, text = run(install, "--local-model", "http://127.0.0.1:18080", "--local-model-key", local_key, "--term", term)
text0 = text
check(code == 0 and "private requests go to the local model at http://127.0.0.1:18080" in text and
      "route /openai -> http://127.0.0.1:18080/v1, private requests -> http://127.0.0.1:18080/v1" in text,
      "--local-model on an installed server: the check names the route and its local model")
check(active("esgate") and active("esview"), "esgate and esview run with the local model in the settings")
g = json.loads(read(GATE))
check(g["routes"] == [{"path": "/openai", "api": "openai", "upstream": "http://127.0.0.1:18080/v1", "private": "http://127.0.0.1:18080/v1"}],
      "the route keeps its upstream and gets the local model's address")
check(g["private"] == {"key": ETC + "/esgate/local-model.key", "terms": [term]} and g["listen"] == "0.0.0.0:8443" and
      mode(ETC + "/esgate/local-model.key") == "root:esgate 0640", "private names the key file and the company's word; the rest of gate.json is kept")
check(fetch("https://localhost:8443/healthz", tries=30)[0] == 200, "the gateway answers")
code, _ = ask("договор с Ромашка Лтд, проверь")
check(code == 200 and SEEN[-1]["auth"] == "Bearer sk-local-check" and "Ромашка Лтд" in SEEN[-1]["body"],
      "a request with the company's word went to the local model, with the local model's key and not the client's")
code, _ = ask("what is a mutex", extra={"x-claude-code-session-id": "another-session"})
check(code == 200 and SEEN[-1]["auth"] == "Bearer sk-check" and "what is a mutex" in SEEN[-1]["body"],
      "an ordinary request goes to the model API with the client's key")
check("note: the local model at http://127.0.0.1:18080 lists gpt-check, office-model." in text0 and "--private-model ID sends such a request under the name given" in text0,
      "a local model that lists its own names only, given without --private-model: the installer says what a private request will meet there")

# 5b1. Имя модели (--private-model, P-830): личное уходит к локальной модели
# под её именем, а не под именем модели облака, которое назвал агент; ключ и
# слово компании из прежнего запуска остаются. Без имени в следующем запуске
# оно с маршрута снимается.
code, text = run(install, "--local-model", "http://127.0.0.1:18080", "--private-model", "office-model")
check(code == 0 and "private requests go to the local model at http://127.0.0.1:18080 as office-model" in text and
      "route /openai -> http://127.0.0.1:18080/v1, private requests -> http://127.0.0.1:18080/v1 as office-model" in text,
      "--private-model: the check names the route, its local model and the model's name there")
check("Private data:     the agents' requests are checked; what is private goes to the local model at http://127.0.0.1:18080 as office-model instead of the cloud" in text,
      "and the installer's last lines say where what is private goes")
g = json.loads(read(GATE))
check(g["routes"] == [{"path": "/openai", "api": "openai", "upstream": "http://127.0.0.1:18080/v1", "private": "http://127.0.0.1:18080/v1", "private_model": "office-model"}] and
      g["private"] == {"key": ETC + "/esgate/local-model.key", "terms": [term]}, "the route gets the model's name; the key and the company's word of the run before stay")
check(fetch("https://localhost:8443/healthz", tries=30)[0] == 200, "the gateway answers with the model's name on the route")
code, _ = ask("договор с Ромашка Лтд, ещё раз", extra={"x-claude-code-session-id": "a-private-session"})
check(code == 200 and SEEN[-1]["auth"] == "Bearer sk-local-check" and json.loads(SEEN[-1]["body"])["model"] == "office-model" and "Ромашка Лтд" in SEEN[-1]["body"],
      "a request with the company's word reaches the local model under the local model's name, not the one the client asked for")
code, _ = ask("what is a semaphore", extra={"x-claude-code-session-id": "one-more-session"})
check(code == 200 and SEEN[-1]["auth"] == "Bearer sk-check" and json.loads(SEEN[-1]["body"])["model"] == "gpt-check",
      "an ordinary request goes to the model API under the name the client asked for")
code, text = run(install, "--local-model", "http://127.0.0.1:18080")
check(code == 0 and json.loads(read(GATE))["routes"] == [{"path": "/openai", "api": "openai", "upstream": "http://127.0.0.1:18080/v1", "private": "http://127.0.0.1:18080/v1"}],
      "a run with --local-model and without --private-model takes the model's name off the route")

# 5b2. Облако не отвечает (--local-when-down, п. 148): облаком маршрута назван
# порт, который никто не слушает. Без параметра агент получает отказ, с ним —
# ответ локальной модели, с её ключом; следующий запуск параметр помнит.
def upstream(address):
    g = json.loads(read(GATE))
    g["routes"][0]["upstream"] = address
    write(GATE, json.dumps(g, ensure_ascii=False, indent=2) + "\n")


def when_down():
    return [r.get("when_down", "") for r in json.loads(read(GATE))["routes"]]


upstream("http://127.0.0.1:9/v1")
code, text = run(install)
check(code == 0 and when_down() == [""] and "While the cloud does not answer, the rest gets an error (--local-when-down sends it there too)" in text,
      "the installer's last lines say what an agent gets while the cloud does not answer: an error, unless it is asked for more")
check(fetch("https://localhost:8443/healthz", tries=30)[0] == 200, "the gateway answers")
code, text = ask("what is a monitor")
check(code == 502 and "could not reach the model API" in text and "what is a monitor" not in SEEN[-1]["body"], "a model API that does not answer: the agent gets the error, and the local model gets nothing")
code, text = run(install, "--local-when-down")
check(code == 0 and when_down() == ["local"] and "and every request while 127.0.0.1:9 does not answer" in text and "While the cloud does not answer, the rest goes there too" in text,
      "--local-when-down on an installed server: the check names it on the route, and the last lines say it")
check(fetch("https://localhost:8443/healthz", tries=30)[0] == 200, "the gateway answers")
code, _ = ask("what is a barrier")
check(code == 200 and SEEN[-1]["auth"] == "Bearer sk-local-check" and "what is a barrier" in SEEN[-1]["body"], "now the local model answers, with its own key and not the client's")
code, text = fetch("https://localhost:8096/api/requests", auth, tries=30)
for _ in range(20):
    if '"local":"down"' in text:
        break
    time.sleep(1)
    code, text = fetch("https://localhost:8096/api/requests", auth, tries=30)
check(code == 200 and '"local":"down"' in text, "the manager's page says why the local model answered it")
code, text = run(install, "--local-model", "http://127.0.0.1:18080")
check(code == 0 and when_down() == ["local"], "the next run keeps it")
code, text = run(install, "--no-local-when-down")
check(code == 0 and when_down() == [""], "--no-local-when-down turns it off")
upstream("http://127.0.0.1:18080/v1")
run("systemctl", "restart", "esgate")
check(fetch("https://localhost:8443/healthz", tries=30)[0] == 200, "the gateway answers")

# 5b3. Разговор, который вела модель офиса, остаётся у неё и после перезапуска шлюза (п.
# 170): в следующем его вопросе слова компании уже нет. А с --local-requests модель
# получает не больше стольких запросов разом, остальные ждут в шлюзе (п. 171).
talk = {"x-claude-code-session-id": "kept-over-a-restart"}
code, _ = ask("договор с Ромашка Лтд, коротко", extra=talk)
talks = glob.glob(VAR + "/esgate/keys/*.talks")
check(code == 200 and SEEN[-1]["auth"] == "Bearer sk-local-check" and len(talks) == 1 and mode(talks[0]) == "esgate:esgate 0600" and "kept-over" not in read(talks[0]),
      "a conversation with the company's word is with the local model, and the gateway has written that down without its name")
code, text = run(install, "--local-requests", "1")
check(code == 0 and json.loads(read(GATE))["max_local_requests"] == 1 and "the office's own model gets 1 request at once; those who get a turn within 60 seconds wait for it: private ones first" in text and
      "It gets one request at a time, and the others wait for their turn, what is private first" in text, "--local-requests on an installed server: the check of the settings names the queue, and the last lines say it")
check(fetch("https://localhost:8443/healthz", tries=30)[0] == 200, "the gateway answers")
code, _ = ask("а когда он кончается", extra=talk)
check(code == 200 and SEEN[-1]["auth"] == "Bearer sk-local-check" and "а когда он кончается" in SEEN[-1]["body"],
      "the gateway was started anew, and the next question of that conversation goes to the local model as before")
codes = []
crowd = [threading.Thread(target=lambda n=n: codes.append(ask("не спеша, Ромашка Лтд, %d" % n)[0])) for n in range(4)]
for x in crowd:
    x.start()
for x in crowd:
    x.join()
check(codes == [200] * 4 and SLOW["most"] == 1, "four private requests at once: the local model gets them one after another, and all are answered")
code, text = run(install, "--local-model", "http://127.0.0.1:18080")
check(code == 0 and json.loads(read(GATE)).get("max_local_requests") == 1, "the next run keeps the limit")
code, text = run(install, "--local-requests", "0")
check(code == 0 and "max_local_requests" not in json.loads(read(GATE)) and "own model gets" not in text, "--local-requests 0 takes it off")
check(fetch("https://localhost:8443/healthz", tries=30)[0] == 200, "the gateway answers")

# 5c. install-mcp.sh: сервер esmcp службой, одной командой. Базы нет (порт 9):
# сервер слушает и без неё. Сотрудник с именем сервера в access входит своим
# токеном шлюза.
code, out = run("/usr/local/bin/esgate", "users", "add", "-file", USERS, "-name", "petrov", "-access", "llm,pg-shop", "-department", "Sales", quiet=True)
petrov = out.strip().splitlines()[-1] if out.strip() else ""
check(code == 0 and petrov.startswith("estk_"), "an employee with the server in their access")
pg = work + "/pg-shop.json"
write(pg, '{"dsn": "host=127.0.0.1 port=9 user=esmcp_bot dbname=shop sslmode=disable", "action_row_limit": 500, "listen": "127.0.0.1:1"}')
title = "Склад (PostgreSQL)"
code, text = run(mcp, "--name", "pg-shop", "--settings", pg, "--title", title, "--writers", "petrov")
check(code == 0, "install-mcp.sh exits with 0")
check("the script sets itself: listen" in text and "database is unreachable" in text,
      "it says what it set itself, and shows that the server did not reach the database")
# Правила (п. 118): файла не было — он заведён, его читают все службы
# установки; петров меняет, остальные читают; прежний предел из настроек — в
# правиле тех, кто меняет.
r = json.loads(read(RULES))
check(mode(RULES) == "root:evidencestore 0640" and r.get("groups") == [{"name": "pg-shop-writers", "people": ["petrov"]}] and
      r["rules"] == [{"service": "pg-shop", "who": "pg-shop-writers", "access": "write", "row_limit": 500, "window_rows": 1000, "window": "1h", "actions_per_minute": 10, "log_reads": True},
                     {"service": "pg-shop", "who": "*", "access": "read", "log_reads": True}] and "(action_row_limit 500) go to the rules of pg-shop" in text and
      "rule 1: group pg-shop-writers -> write: 500 rows an action, 1000 rows in 1h, 10 actions a minute" in text,
      "the rules file gets the server's rules, readable by the services: petrov changes, everyone reads, the limit of the settings in the rule")
mconf = ETC + "/esmcp/pg-shop/mcp.json"
mdata = VAR + "/esmcp/pg-shop"


def noted(path, n=1):
    """Последние n записок о том, кто поменял файл; самая последняя — о файле, каким он лежит."""
    notes = [json.loads(line) for line in read(path + ".by").splitlines()][-n:]
    with open(path, "rb") as f:
        return [(x["name"], x["with"]) for x in notes] if notes and notes[-1]["now"] == hashlib.sha256(f.read()).hexdigest() else []


check(noted(RULES) == [(admin_name, "install-mcp.sh --name pg-shop")] and mode(RULES + ".by") == "root:evidencestore 0640",
      "the installer leaves the gateway a note of who wrote the rules")
check(active("esmcp-pg-shop") and mode(mconf) == "root:esmcp-pg-shop 0640" and mode(mdata + "/receipts") == "esmcp-pg-shop:esview 2750",
      "esmcp-pg-shop runs as its own user; its settings are closed, its receipts readable by the page's group")
m = json.loads(read(mconf))
check(m["listen"] == "0.0.0.0:8444" and m["service"] == "pg-shop" and m["users_file"] == USERS and m["tls_key"] == ETC + "/tls/tls.key" and
      m["policy"] == RULES and "action_row_limit" not in m and m["dsn"].startswith("host=127.0.0.1 port=9 "),
      "its settings: the office's part as given, the rest from the script, the limit gone to the rules")
check(fetch("https://localhost:8444/healthz", tries=10) == (200, "ok\n") or fetch("https://localhost:8444/healthz")[1].strip() == "ok",
      "the server answers over TLS with the server's certificate")
init = '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}'


def session(token):
    return fetch("https://localhost:8444/mcp", {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
                                                "Authorization": "Bearer " + token}, init)


code, text = session(petrov)
check(code == 200 and '"serverInfo"' in text, "the employee's personal token opens an MCP session")


def rpc(token, method, params=None, port=8444, more=None):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}})
    code, text = fetch("https://localhost:%d/mcp" % port, dict({"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
                                                                "Authorization": "Bearer " + token}, **(more or {})), body)
    # Ждущий вызов отвечает потоком: сам ответ — в последнем событии.
    events = [line[6:] for line in text.splitlines() if line.startswith("data: ")]
    text = events[-1] if events else text
    try:
        return code, json.loads(text)
    except ValueError:
        return code, {}


def tools(token):
    code, v = rpc(token, "tools/list")
    return sorted(t["name"] for t in v["result"]["tools"]) if code == 200 and "result" in v else None


check(tools(petrov) == ["actions", "execute", "query"], "petrov, who changes by the rules, sees the tool that changes")
check(session(ivanov)[0] == 401, "an employee without the server in their access gets 401")
_, out = run("runuser", "-u", "esmcp-pg-shop", "--", "/usr/local/bin/esmcp", "-config", mconf, "-pubkey", quiet=True)
view_text = read(VIEW)
v = json.loads(view_text)
check(v.get("actions") == [{"name": title, "receipts": [mdata + "/receipts/receipts.jsonl*"], "gateway_key": out.strip().splitlines()[-1]}],
      "the page's settings name the server, its receipts and its key")
code, text = fetch("https://localhost:8096/api/me", auth, tries=30)
check(active("esview") and code == 200 and re.search(r'"actions":\s*true', text) is not None, "the page runs and has the tab of actions")
# Падение: служба, за которой ждут люди и агенты, поднимается сама почти сразу
# (P-1049). За прежние пять секунд клиент агента успевал счесть сервер
# отключённым, и агент бросал работу.
for unit, port in (("esgate", 8443), ("esmcp-pg-shop", 8444), ("esview", 8096)):
    was, killed = pid(unit), time.time()
    run("systemctl", "kill", "-s", "KILL", unit, quiet=True)
    while time.time() - killed < 15 and (pid(unit) in ("0", was) or "BEGIN CERTIFICATE" not in served(port)):
        time.sleep(0.05)
    took = time.time() - killed
    check(took < 3, "%s is killed and answers again after %.1f s" % (unit, took))
code, text = run(mcp, "--name", "pg-shop")
check(code == 0 and read(VIEW) == view_text and json.loads(read(mconf))["listen"] == "0.0.0.0:8444" and active("esmcp-pg-shop"),
      "run again without --settings, it keeps the settings and the page")
code, text = run(mcp, "--name", "pg-shop", "--port", "8450")
check(code != 0 and "together with the system" in text, "--port without the system is refused")
# Второй сервер — 1С, на адресе петли: первый при этом работает.
onec = work + "/1c-trade.json"
write(onec, '{"system": "1c", "1c": {"url": "http://127.0.0.1:9/trade/hs/es", "user": "esmcp", "password": "x"}}')
code, text = run(mcp, "--name", "1c-trade", "--settings", onec, "--port", "8445", "--loopback")
check(code == 0 and active("esmcp-1c-trade") and active("esmcp-pg-shop"), "a second server, for 1C, is installed next to the first")
check(fetch("http://127.0.0.1:8445/healthz", tries=10)[1].strip() == "ok", "--loopback: it listens on 127.0.0.1 without TLS")
v = json.loads(read(VIEW))
check([a["name"] for a in v["actions"]] == [title, "1c-trade"] and active("esview"), "the page has both servers")
r = json.loads(read(RULES))
check([x["service"] for x in r["rules"]] == ["pg-shop", "pg-shop", "1c-trade"] and r["rules"][2] == {"service": "1c-trade", "who": "*", "access": "read", "log_reads": True},
      "the second server's rules go after those of the first: everyone reads")
rules_text = read(RULES)
code, text = run(mcp, "--name", "pg-copy", "--settings", pg, "--port", "8446", "--title", "1c-trade")
check(code != 0 and "already has a server called" in text and not os.path.exists(ETC + "/esmcp/pg-copy") and read(RULES) == rules_text and
      "esmcp-pg-copy" not in [p.pw_name for p in pwd.getpwall()], "a name the page already has is refused before anything is written")

# 5c1. Правила вживую (п. 118). Сидоров читает: инструмента, который меняет,
# у него нет, а вызов его — отказ по правилу с квитанцией, до базы. Правка
# файла действует без перезапуска; версия с ошибкой в работу не идёт.
code, out = run("/usr/local/bin/esgate", "users", "add", "-file", USERS, "-name", "sidorov", "-access", "pg-shop", quiet=True)
sidorov = out.strip().splitlines()[-1] if out.strip() else ""
check(code == 0 and waits(lambda: tools(sidorov) == ["actions", "query"]), "sidorov, who reads by the rules, sees no tool that changes")
code, v = rpc(sidorov, "tools/call", {"name": "execute", "arguments": {"sql": "delete from orders", "reason": "check"}})
said = (v.get("result", {}).get("content") or [{}])[0].get("text", "")
check(code == 200 and v.get("result", {}).get("isError") and "refused: rule 2 lets sidorov only read here" in said,
      "his call that changes is refused by rule 2, and nothing runs")
esmcp_pid = pid("esmcp-pg-shop")
r = json.loads(rules_text)
r["groups"][0]["people"].append("sidorov")
write(RULES, json.dumps(r, ensure_ascii=False, indent=2) + "\n")
check(waits(lambda: tools(sidorov) == ["actions", "execute", "query"]) and pid("esmcp-pg-shop") == esmcp_pid,
      "a change of the rules file: sidorov may change too, without a restart of the server")
good = read(RULES)
broken = json.loads(good)
del broken["rules"][0]["row_limit"]
write(RULES, json.dumps(broken, ensure_ascii=False, indent=2) + "\n")
log = lambda: subprocess.run(["journalctl", "-u", "esmcp-pg-shop", "--no-pager", "-o", "cat"], capture_output=True, text=True).stdout
# Файл служба перечитывает при вызове (не чаще раза в 10 с): ждать — вызывая.
check(waits(lambda: tools(sidorov) == ["actions", "execute", "query"] and
            "rules not reloaded: the previous version stays in use" in log() and "needs row_limit" in log()),
      "a version with an error stays out of use, and the log says why")
code, text = run("runuser", "-u", "esmcp-pg-shop", "--", "/usr/local/bin/esmcp", "-config", mconf, "-check", quiet=True)
check(code == 1 and "needs row_limit" in text, "esmcp -check says what is wrong in a version")
write(RULES, good)
# Шлюз правил ещё не читает (их ему даст установщик чата): в файле правил
# шлюза нет, а esgate policy показывает правила баз и что шлюз с таким файлом
# не запустится; код 0 — файл не его (P-841).
code, text = run("/usr/local/bin/esgate", "policy", "show", "-config", GATE, "-file", RULES, quiet=True)
check(code == 0 and "no rule is for llm: the gateway does not start with this file as its rules (policy)" in text and
      "rules of pg-shop (an MCP server, esmcp):" in text and "rule 2: everyone the server lets in -> read: reads of up to 200 rows" in text and
      "rules of 1c-trade (an MCP server, esmcp):" in text and "rule 3: everyone the server lets in -> read" in text,
      "esgate policy show prints the rules of the MCP servers of a file without the gateway's")
code, text = run("/usr/local/bin/esgate", "policy", "can", "-config", GATE, "-file", RULES, "-name", "sidorov", quiet=True)
check(code == 0 and "pg-shop: rule 1, write: 500 rows an action" in text and "1c-trade: refused before the rules" in text,
      "esgate policy can says what sidorov may do in each database")


def refusal():
    code, text = fetch("https://localhost:8096/api/actions?user=sidorov", auth)
    if code != 200:
        return None
    return next((a for a in json.loads(text).get("actions") or [] if a.get("cause") == "read-only"), None)


check(waits(lambda: refusal() is not None) and refusal()["policy"]["rule"] == 2 and len(refusal()["policy"]["version"]) == 64 and
      refusal()["outcome"] == "refused", "the manager's page shows the refusal with the rule and the version of the rules")

# Убрать все правила базы — закрыть её (P-852): версия без них действует со
# следующего прочтения, а не остаётся прежняя с правом записи; повторный
# запуск установщика их не возвращает. Потом — как было.
closed = json.loads(good)
closed["rules"] = [x for x in closed["rules"] if x["service"] != "pg-shop"]
write(RULES, json.dumps(closed, ensure_ascii=False, indent=2) + "\n")
check(waits(lambda: tools(sidorov) == []), "a version without rules of pg-shop closes it: sidorov, who changed, sees no tools")
code, text = run(mcp, "--name", "pg-shop")
check(code == 0 and "no rules of pg-shop in " + RULES in text and not [x for x in json.loads(read(RULES))["rules"] if x["service"] == "pg-shop"] and
      waits(lambda: tools(sidorov) == []), "install-mcp.sh run again does not put back the rules taken out")
write(RULES, good)
check(waits(lambda: tools(sidorov) == ["actions", "execute", "query"]), "the rules back, sidorov changes again")

# Шаг правил не прошёл (ключ дважды, P-858) — настройки сервера как были, с
# прежним пределом, а не без него (P-857). Файл исправлен — предел уходит в
# правила.
# Прежний вид настроек нынешняя программа не берёт, а поставлена она: службу
# останавливает проверка (P-1053).
run("systemctl", "stop", "esmcp-pg-shop", quiet=True)
pg_text = read(mconf)
old_style = {k: x for k, x in json.loads(pg_text).items() if k not in ("policy", "service")}
old_style["action_row_limit"] = 700
write(mconf, json.dumps(old_style, ensure_ascii=False, indent=2) + "\n")
r = json.loads(good)
r["rules"] = [x for x in r["rules"] if x["service"] != "pg-shop"]
twice = json.dumps(r, ensure_ascii=False, indent=2).replace('"access": "read"', '"access": "read", "ACCESS": "write"', 1) + "\n"
write(RULES, twice)
code, text = run(mcp, "--name", "pg-shop")
m = json.loads(read(mconf))
check(code != 0 and 'the keys "access" and "ACCESS" in one object are one key' in text and read(RULES) == twice and
      m.get("action_row_limit") == 700 and "policy" not in m, "a rules file with a key twice is refused, and the server's settings stay as they were, with their limit")
write(RULES, json.dumps(r, ensure_ascii=False, indent=2) + "\n")
code, text = run(mcp, "--name", "pg-shop", "--writers", "sidorov")
w = [x for x in json.loads(read(RULES))["rules"] if x["service"] == "pg-shop"]
check(code == 0 and w[0]["row_limit"] == 700 and w[0]["window_rows"] == 1000 and "action_row_limit" not in json.loads(read(mconf)) and
      active("esmcp-pg-shop"), "with the file fixed, a run again puts the limit in the rule of those who change")
write(RULES, good)
write(mconf, pg_text)

# Программа сменилась, а у другого сервера настройки прежнего вида, без
# файла правил (P-856): установщик одного сервера переводит в правила и их,
# и тот запускается с новой программой, а не падает. Файл правил при этом —
# группы esgate, как его оставлял install-chat.sh до общих правил: читать его
# службам баз даётся до проверки другого сервера, а не после (P-906).
onec_conf = ETC + "/esmcp/1c-trade/mcp.json"
onec_text = read(onec_conf)
old_style = {k: x for k, x in json.loads(onec_text).items() if k not in ("policy", "service")}
old_style["action_row_limit"] = 50
r = json.loads(good)
r["rules"] = [x for x in r["rules"] if x["service"] != "1c-trade"]
without_1c = json.dumps(r, ensure_ascii=False, indent=2) + "\n"


def other_program(text=""):
    """На месте esmcp — другая программа: установщик поставит свою и перезапустит все серверы. Без текста — та же, но другого выпуска."""
    other = work + "/esmcp-other"
    if text:
        write(other, text)
    else:
        shutil.copy(dist + "/esmcp", other)
        with open(other, "ab") as f:
            f.write(b"\0")
    os.chmod(other, 0o755)
    os.replace(other, "/usr/local/bin/esmcp")


def earlier_install(settings):
    """Прежняя установка: другая программа (установщик поставит свою), настройки 1c-trade без файла правил, правила — без её правил и с группой esgate."""
    write(onec_conf, settings)
    write(RULES, without_1c)
    shutil.chown(RULES, "root", "esgate")
    # Программа до общих правил: проверять настройки (-check) она не умеет.
    other_program('#!/bin/sh\necho "flag provided but not defined: -check" >&2\nexit 2\n')


earlier_install(json.dumps(old_style, ensure_ascii=False, indent=2) + "\n")
code, text = run(mcp, "--name", "pg-shop")
m = json.loads(read(onec_conf))
check(code == 0 and "the program to /usr/local/bin" in text and "esmcp-1c-trade: its settings name the rules file " + RULES in text and
      m.get("policy") == RULES and m.get("service") == "1c-trade" and "action_row_limit" not in m and
      {"service": "1c-trade", "who": "*", "access": "read", "log_reads": True} in json.loads(read(RULES))["rules"] and
      mode(RULES) == "root:evidencestore 0640" and waits(lambda: active("esmcp-1c-trade") and active("esmcp-pg-shop")),
      "a new program: the other server's earlier settings move to the rules, which it may read now, and both servers run")
# Настройки другого сервера, которых новая программа не берёт: пока он работает, о них
# сказано до первой остановки (P-1182), а у остановленного причина — на экране, файлы — как
# были, и названный сервер работает.
broken = json.dumps(dict(old_style, no_such_setting=1), ensure_ascii=False, indent=2) + "\n"
earlier_install(broken)
running = pids()
code, text = run(mcp, "--name", "pg-shop")
check(code != 0 and 'unknown field "no_such_setting"' in text and "nothing is stopped or changed" in text and pids() == running and read(onec_conf) == broken and read(RULES) == without_1c,
      "a setting the new program does not know, at another server that works: nothing is stopped")
run("systemctl", "stop", "esmcp-1c-trade", quiet=True)
code, text = run(mcp, "--name", "pg-shop")
check(code == 0 and 'unknown field "no_such_setting"' in text and "could not move to the rules file (the reason is above)" in text and
      not active("esmcp-1c-trade") and read(onec_conf) == broken and read(RULES) == without_1c and active("esmcp-pg-shop"),
      "earlier settings the new program does not take, at a server that is stopped: the reason is on the screen, the files are as they were, and the server named runs")
write(RULES, good)
write(onec_conf, onec_text)
run("systemctl", "reset-failed", "esmcp-1c-trade", quiet=True)
run("systemctl", "restart", "esmcp-1c-trade", quiet=True)
check(waits(lambda: active("esmcp-1c-trade") and active("esmcp-pg-shop")), "with its settings corrected, the other server runs again")

# 5c2. Одобрение человеком (п. 129): install-mcp.sh --approve-over ставит
# страницу одобрений. Отказы — до любой записи.
APPROVE, UNIT = ETC + "/esapprove/approve.json", UNITS + "/esapprove.service"
adata = VAR + "/esapprove"
code, _ = run("/usr/local/bin/esgate", "users", "add", "-file", USERS, "-name", "nightly", "-access", "pg-shop", "-owner", "petrov", quiet=True)
check(code == 0, "an agent of petrov is on the users file")
bare = work + "/bare"
os.mkdir(bare)
shutil.copy2(dist + "/esmcp", bare)
as_was = [read(f) for f in (USERS, RULES, mconf)]
for args, want, what in (
        (["--name", "pg-shop", "--approve-port", "8098"], "--approve-port goes with --approvers", "a port for a page that is not there"),
        (["--name", "pg-shop", "--approve-over", "500"], "allows up to 500 rows an action (row_limit)", "a number that is not less than the rule's row_limit"),
        (["--name", "pg-shop", "--approve-over", "fifty"], "a number of rows", "a number that is not one"),
        (["--name", "1c-trade", "--approve-over", "10", "--writers", "petrov"], "add a rule to write to " + RULES, "approvals where nobody changes data"),
        (["--name", "pg-shop", "--approve-over", "50", "--approvers", "nightly"], "nightly on the users file is an agent, not a person", "an agent that decides"),
        (["--name", "pg-shop", "--approve-over", "50", "--bin", bare], "no esapprove", "a folder without the program of the page")):
    code, text = run(mcp, *args)
    check(code != 0 and want in text and [read(f) for f in (USERS, RULES, mconf)] == as_was and not os.path.exists(APPROVE) and not os.path.exists(UNIT) and
          "esapprove" not in [p.pw_name for p in pwd.getpwall()] and active("esmcp-pg-shop"), what + " is refused, nothing written")

# Служба esapprove, поставленная руками, — не этого скрипта.
write(UNIT, "[Service]\nExecStart=/bin/true\n")
code, text = run(mcp, "--name", "pg-shop", "--approve-over", "50")
check(code != 0 and "a service esapprove that this script did not set up" in text and read(UNIT) == "[Service]\nExecStart=/bin/true\n" and read(mconf) == as_was[2],
      "a service esapprove set up by hand is left alone")
os.remove(UNIT)

code, text = run(mcp, "--name", "pg-shop", "--approve-over", "50", "--approvers", "petrova,ivanov")
found = re.search(r"The token of petrova for the page of approvals, shown only now:\s+(estk_\S+)", text)
check(code == 0 and found is not None, "install-mcp.sh --approve-over sets up the page of approvals and prints the token of a new person")
petrova = found.group(1)
people = {u["name"]: u for u in json.loads(read(USERS))["users"]}
check(people["petrova"]["access"] == ["approve"] and people["petrova"]["sees"] == ["*"] and people["ivanov"]["access"] == ["llm", "approve"] and
      people["ivanov"]["sees"] == ["*"] and mode(USERS) == "root:evidencestore 0640" and
      "petrova decides about all agents" in text and "ivanov decides about all agents" in text and "nobody can decide" not in text,
      "both may decide, on every agent there is; ivanov keeps his access and his token")
warned = [line for line in text.splitlines() if "the token of ivanov is also for llm" in line]
check(len(warned) == 1 and "WARNING:" in warned[0] and "esgate users add -name ivanov-agent -access llm -owner ivanov -setup ivanov.essetup" in warned[0] and
      "esgate users renew -name ivanov" in warned[0] and "the token of petrova is also for" not in text,
      "the script warns, in one line, that the token on ivanov's machine decides now, and names both commands")
w = [x for x in json.loads(read(RULES))["rules"] if x["service"] == "pg-shop"]
check(w[0] == {"service": "pg-shop", "who": "pg-shop-writers", "access": "write", "row_limit": 500, "approve_over": 50, "window_rows": 1000, "window": "1h", "actions_per_minute": 10, "log_reads": True} and
      "approve_over" not in w[1], "the rule of those who change has approve_over, its own limits stay")
m, a = json.loads(read(mconf)), json.loads(read(APPROVE))
_, akey = run("/usr/local/bin/esreceipt", "pubkey", "-key", adata + "/keys/esapprove.key", quiet=True)
_, mkey = run("/usr/local/bin/esreceipt", "pubkey", "-key", mdata + "/keys/esmcp.key", quiet=True)
_, ckey = run("/usr/local/bin/esreceipt", "pubkey", "-key", VAR + "/esmcp/1c-trade/keys/esmcp.key", quiet=True)
check(m["approvals"] == {"receipts": adata + "/receipts/decisions.jsonl", "gateway_key": akey.strip(), "url": "https://localhost:8097/"} and
      a["listen"] == "0.0.0.0:8097" and a["servers"][0] == {"name": title, "receipts": [mdata + "/receipts/receipts.jsonl*"], "gateway_key": mkey.strip()},
      "the server and the page know each other's receipts and key")
# Кнопка «Остановить агентов» (п. 164) — одна на всю машину: к странице пришёл и
# сервер 1С, которого сейчас не называли. Остальное в нём — как было.
other = json.loads(read(onec_conf))
check(other.pop("approvals") == m["approvals"] and other == json.loads(onec_text) and mode(onec_conf) == "root:esmcp-1c-trade 0640" and
      a["servers"][1:] == [{"name": "1c-trade", "receipts": [VAR + "/esmcp/1c-trade/receipts/receipts.jsonl*"], "gateway_key": ckey.strip()}] and active("esmcp-1c-trade") and
      "esmcp-1c-trade follows the page of approvals too" in text and "one button there stops all agents of: %s, 1c-trade" % title in text,
      "the other server of this machine follows the page too, with its own rules as they were")
check(active("esapprove") and active("esmcp-pg-shop") and mode(APPROVE) == "root:esapprove 0640" and mode(adata) == "esapprove:esapprove 0751" and
      mode(adata + "/keys") == "esapprove:esapprove 0700" and mode(adata + "/receipts") == "esapprove:evidencestore 2750",
      "esapprove runs as its own user: its key is closed, its decisions are readable by the servers")
inside = "/proc/%s/root" % pid("esapprove")
check(os.listdir(inside + VAR + "/esgate") == [] and os.listdir(inside + ETC + "/esgate") == [] and "receipts" in os.listdir(inside + mdata),
      "the page sees the servers' receipts, and not the employees' requests to the models")
check('x-es-wait" = "600" }, tool_timeout_sec = 900' in text and "open the ports 8444 and 8097 to" in text, "the script says how long Codex must wait and which ports to open")


def asks(who, port=8097):
    return fetch("https://localhost:%d/api/requests" % port, {"Authorization": "Bearer " + who}, tries=10)


check(asks(petrova)[0] == 200 and asks(petrov)[0] in (401, 403), "the page lets in a person who decides, and not petrov, who does not")

# Свой ключ у агента (п. 146): в файле для машины того, кто решает, — токен его
# агента. Сервер базы с ним пускает, страницы для людей — нет; файл с токеном
# самого человека команда не пишет.
as_was, kfile = read(USERS), work + "/kim.essetup"
code, text = run("/usr/local/bin/esgate", "users", "add", "-name", "kim", "-access", "approve,view,pg-shop", "-sees", "*", "-setup", kfile, quiet=True)
check(code != 0 and "kim may use approve and view, pages for people" in text and read(USERS) == as_was and not os.path.exists(kfile),
      "a token that opens the pages for people does not go into the file for a machine")
code, text = run("/usr/local/bin/esgate", "users", "add", "-name", "kim", "-access", "approve,view", "-sees", "*", "-agent-access", "pg-shop", "-setup", kfile, quiet=True)
kim, f = re.findall(r"^estk_[A-Za-z0-9_-]{43}$", text, re.M), json.loads(read(kfile))
people = {u["name"]: u for u in json.loads(read(USERS))["users"]}
check(code == 0 and len(kim) == 1 and f["name"] == "kim-agent" and f["token"] != kim[0] and f["mcp"] == ["pg-shop:8444"] and
      people["kim-agent"]["owner"] == "kim" and people["kim-agent"]["access"] == ["pg-shop"] and mode(USERS) == "root:evidencestore 0640",
      "one command puts a person and their agent on the list, and the file holds the agent's token")
check(waits(lambda: asks(kim[0])[0] == 200 and tools(f["token"]) is not None) and tools(kim[0]) is None and asks(f["token"])[0] == 401 and
      fetch("https://localhost:8096/api/me", {"Authorization": "Bearer " + f["token"]})[0] == 401 and
      fetch("https://localhost:8096/api/me", {"Authorization": "Bearer " + kim[0]})[0] == 200,
      "the token of the file opens the server of the database and no page for people; kim's own is the other way round")
for n in ("kim-agent", "kim"):
    run("/usr/local/bin/esgate", "users", "revoke", "-name", n, quiet=True)
check(read(USERS) == as_was, "kim is off the list again")
page_pid = pid("esapprove")
code, text = run(mcp, "--name", "pg-shop")
check(code == 0 and json.loads(read(mconf)) == m and json.loads(read(APPROVE)) == a and pid("esapprove") == page_pid and active("esmcp-pg-shop"),
      "run again without parameters, it keeps the approvals and does not restart the page")

# Решать некому (п. 147): решает одна петрова, а агент — её. Скрипт говорит это
# в конце, одной строкой на причину и один раз; сервер работает.
as_was = [read(f) for f in (USERS, RULES)]
run("/usr/local/bin/esgate", "users", "add", "-name", "petrova-agent", "-access", "pg-shop", "-owner", "petrova", quiet=True)
run("/usr/local/bin/esgate", "users", "access", "-name", "ivanov", "-access", "llm", quiet=True)
r = json.loads(as_was[1])
[g for g in r["groups"] if g["name"] == "pg-shop-writers"][0]["people"].append("petrova-agent")
write(RULES, json.dumps(r, indent=2) + "\n")
code, text = run(mcp, "--name", "pg-shop")
said = [line for line in text.splitlines() if "nobody can decide on" in line]
check(code == 0 and active("esmcp-pg-shop") and len(said) == 2 and
      said[0] == "== WARNING: nobody can decide on changes of more than 50 rows by petrova-agent: petrova has approve, but it is their own agent" and
      said[1].startswith("== WARNING: a change that nobody can decide on waits 24 hours and is closed."),
      "at the end the script names the agent on whose changes nobody can decide, and why; the server runs")
for f, before in zip((USERS, RULES), as_was):
    write(f, before)
# Запуск, который не дошёл до конца: правила — как были, и записки говорят об обоих шагах —
# шлюз мог успеть записать новые. Предела для одобрения в правиле перед ним нет: прежний
# скрипт оставил бы как есть, и правила не менялись бы вовсе.
settings_now, r = read(mconf), json.loads(as_was[1])
[x for x in r["rules"] if x.get("who") == "pg-shop-writers"][0].pop("approve_over")
without = json.dumps(r, indent=2) + "\n"
write(RULES, without)
code, text = run(mcp, "--name", "pg-shop", "--approve-over", "20", "--approvers", "petrova", "--tables", "public.prices", "--setup-db")
check(code != 0 and [read(f) for f in (USERS, RULES)] == [as_was[0], without] and read(mconf) == settings_now and active("esmcp-pg-shop") and
      noted(RULES, 2) == [(admin_name, "install-mcp.sh --name pg-shop"), (admin_name, "install-mcp.sh --name pg-shop, which did not finish and put the rules back")],
      "a run that fails at the database puts the rules back, and the notes name both steps")
write(RULES, as_was[1])


def stop_postgres():
    """Останавливает базу проверки — и после отказа: оставшись, она держала бы порт следующей проверки."""
    here = sorted(glob.glob("/usr/lib/postgresql/*/bin/pg_ctl"))
    if os.path.exists(work + "/pg/data"):
        subprocess.run(["runuser", "-u", "postgres", "--", here[-1], "-D", work + "/pg/data", "-m", "immediate", "stop"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd="/")


def postgres():
    """PostgreSQL этой машины в папке проверки: команда psql; None — его нет."""
    here = sorted(glob.glob("/usr/lib/postgresql/*/bin/initdb"))
    if not here:
        return None
    b, d = os.path.dirname(here[-1]), work + "/pg"
    atexit.register(stop_postgres)
    os.mkdir(d, 0o700)
    shutil.chown(d, "postgres", "postgres")
    for c in ([b + "/initdb", "-D", d + "/data", "-A", "trust", "-E", "UTF8", "--locale=C"],
              [b + "/pg_ctl", "-D", d + "/data", "-l", d + "/log", "-w", "-o", "-p 55455 -c listen_addresses=127.0.0.1 -c unix_socket_directories=" + d, "start"]):
        # Вывод — не в трубу: сервер остаётся работать и держал бы её открытой.
        r = subprocess.run(["runuser", "-u", "postgres", "--"] + c, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd="/")
        check(r.returncode == 0, "PostgreSQL for the check: " + os.path.basename(c[0]))
    return lambda sql: run(b + "/psql", "-h", "127.0.0.1", "-p", "55455", "-U", "postgres", "-v", "ON_ERROR_STOP=1", "-Atqc", sql, quiet=True)[1].strip()


# Вживую: настоящая база, вызов агента ждёт, петрова разрешает на странице.
psql = postgres()
check(psql is not None or "--pg" not in sys.argv, "PostgreSQL is on this machine")
if psql is None:
    print("skip the approval of a live change: no PostgreSQL on this machine", flush=True)
else:
    psql("CREATE ROLE esmcp_bot LOGIN")
    psql("CREATE TABLE prices (id int PRIMARY KEY, price int NOT NULL)")
    psql("INSERT INTO prices SELECT i, 100 FROM generate_series(1, 200) i")
    psql("GRANT SELECT, INSERT, UPDATE, DELETE ON prices TO esmcp_bot")
    # Чужую роль сервер не берёт: PUBLIC может обрывать чужие запросы, и это
    # отнимает escollect -setup-sql; здесь — руками.
    psql("REVOKE EXECUTE ON FUNCTION pg_cancel_backend(integer), pg_terminate_backend(integer, bigint) FROM PUBLIC")
    live = work + "/pg-live.json"
    write(live, '{"dsn": "host=127.0.0.1 port=55455 user=esmcp_bot dbname=postgres sslmode=disable"}')
    code, text = run(mcp, "--name", "pg-shop", "--settings", live)
    check(code == 0 and json.loads(read(mconf))["approvals"] == m["approvals"] and json.loads(read(mconf))["listen"] == "0.0.0.0:8444",
          "settings written anew from the office's file keep the approvals")
    change = {"sql": "UPDATE prices SET price = 110 WHERE id <= 120", "reason": "new prices of the supplier"}

    def execute(args, more=None):
        code, v = rpc(petrov, "tools/call", {"name": "execute", "arguments": args}, more=more)
        r = v.get("result") or {}
        return (r.get("content") or [{}])[0].get("text", str(v)), r.get("isError", False)

    said, bad = execute(change)
    found = re.search(r"https://localhost:8097/#(\S+)", said)
    check(bad and "would change 120 rows" in said and found is not None and psql("SELECT count(*) FROM prices WHERE price = 110") == "0",
          "a change of 120 rows is rolled back, and the agent is given the page of the request")
    number, got = found.group(1), []
    call = threading.Thread(target=lambda: got.append(execute(dict(change, approval=number), {"X-ES-Wait": "120"})))
    call.start()

    def request():
        code, text = asks(petrova)
        return next((r for r in json.loads(text)["requests"] if r["id"] == number), None) if code == 200 else None

    check(waits(lambda: request() is not None) and request()["status"] == "waiting" and request()["rows"] == 120 and request()["agent"] == "petrov" and not got,
          "petrova sees the request, and the agent's call waits")
    ref, head = request()["ref"], {"Authorization": "Bearer " + petrova, "Content-Type": "application/json"}
    code, text = fetch("https://localhost:8097/api/requests/" + ref, head)
    code, text = fetch("https://localhost:8097/api/requests/" + ref, head, json.dumps({"allow": True, "sum": json.loads(text)["sum"], "comment": "ok"}))
    call.join(60)
    check(code == 200 and got and not got[0][1] and psql("SELECT count(*) FROM prices WHERE price = 110") == "120",
          "she allows it, and the call that waited makes the change and gives the agent its result: " + (got[0][0][:80].replace("\n", " ") if got else "nothing"))
    check(mode(adata + "/receipts/decisions.jsonl") == "esapprove:evidencestore 0640", "the decision is written by the page, and only read by the servers")
    said, bad = execute(dict(change, approval=number))
    check(bad and "is spent" in said, "the approval is good for one run")

    def allowed():
        code, text = fetch("https://localhost:8096/api/actions?user=petrov", auth)
        return [x["approved"]["by"] for x in json.loads(text)["actions"] if (x.get("approved") or {}).get("id") == number] if code == 200 else []

    check(waits(lambda: allowed() == ["petrova"]), "the manager's page shows who allowed the action")

    # Кнопка «Остановить агентов» (п. 164): петрова жмёт её на странице, и оба
    # сервера машины сразу отказывают, чтению тоже; пустила — работают.
    def button(stop, comment=""):
        return fetch("https://localhost:8097/api/stop", head, json.dumps({"stop": stop, "comment": comment}))

    def reads():
        code, v = rpc(petrov, "tools/call", {"name": "query", "arguments": {"sql": "SELECT count(*) FROM prices"}})
        r = v.get("result") or {}
        return (r.get("content") or [{}])[0].get("text", str(v)), r.get("isError", False)

    check(not reads()[1] and button(True, "цены уехали")[0] == 200, "petrova stops the agents with one button")
    said, bad = reads()
    check(bad and "petrova has stopped all agents (" in said and "цены уехали" in said and "Do not retry" in said, "the agent reads nothing and is told who stopped it and why: " + said[:120])
    said, bad = execute(dict(change, sql="UPDATE prices SET price = 1 WHERE id = 1"))
    check(bad and "petrova has stopped all agents (" in said and psql("SELECT count(*) FROM prices WHERE price = 1") == "0", "nor does it change anything")
    code, said = run("runuser", "-u", "esmcp-1c-trade", "--", "/usr/local/bin/esmcp", "-config", onec_conf, "-check", quiet=True)
    check(code == 0 and "the agents are stopped: petrova has stopped them on the page of approvals at " in said, "the other server reads the same: " + (re.findall("the agents are stopped.*", said) or [said[-200:]])[0][:120])
    check(button(True)[0] == 409 and button(False)[0] == 200 and not reads()[1], "she lets them go on, and the agent reads again")
    last = [json.loads(line) for line in read(adata + "/receipts/decisions.jsonl").splitlines()][-2:]
    check([(x["step"], x["body"]["by"], x["body"].get("comment")) for x in last] == [("stop", "petrova", "цены уехали"), ("resume", "petrova", None)], "both are signed receipts of the page")

# Сервер, у которого в настройках агенты без хозяина, с одобрениями не
# запустился бы: к странице он не приходит, и об этом сказано.
joined = read(onec_conf)
v = json.loads(joined)
del v["approvals"]
v["agents"] = [{"name": "robot", "token_sha256": "ab" * 32}]
write(onec_conf, json.dumps(v, ensure_ascii=False, indent=2) + "\n")
lonely = read(onec_conf)
code, text = run(mcp, "--name", "pg-shop")
check(code == 0 and "WARNING: esmcp-1c-trade does not follow the page of approvals" in text and "(robot)" in text and read(onec_conf) == lonely,
      "a server whose agents have no owner is named, and its settings stay as they were")
write(onec_conf, joined)

# Второй сервер — на той же странице, а он на петле: страница остаётся в сети,
# первый сервер не тронут. Потом другой порт страницы: ссылку в нём дают оба.
r = json.loads(read(RULES))
r["rules"].insert(2, {"service": "1c-trade", "who": "pg-shop-writers", "access": "write", "row_limit": 40, "window_rows": 100, "window": "1h", "actions_per_minute": 5})
write(RULES, json.dumps(r, ensure_ascii=False, indent=2) + "\n")
esmcp_pid = pid("esmcp-pg-shop")
code, text = run(mcp, "--name", "1c-trade", "--approve-over", "10")
a = json.loads(read(APPROVE))
check(code == 0 and [x["name"] for x in a["servers"]] == [title, "1c-trade"] and a["listen"] == "0.0.0.0:8097" and pid("esmcp-pg-shop") == esmcp_pid and
      [x.get("approve_over") for x in json.loads(read(RULES))["rules"] if x["service"] == "1c-trade"] == [10, None], "a second server joins the same page")
code, text = run(mcp, "--name", "pg-shop", "--approve-port", "8098")
urls = [json.loads(read(ETC + "/esmcp/%s/mcp.json" % n))["approvals"]["url"] for n in ("pg-shop", "1c-trade")]
check(code == 0 and urls == ["https://localhost:8098/"] * 2 and "esmcp-1c-trade: the page of approvals is at https://localhost:8098/ now" in text and
      asks(petrova, 8098)[0] == 200 and active("esmcp-1c-trade") and active("esmcp-pg-shop"), "--approve-port moves the page, and both servers name its new address")
# Настройки страницы, с которыми она не встанет: пока страница работает, об
# этом сказано до первой остановки (P-1053), а остановленной причина — на
# экране, всё — как было, и серверы работают.
good_page = read(APPROVE)
bad_page = json.dumps(dict(json.loads(good_page), no_such_setting=1), ensure_ascii=False, indent=2) + "\n"
write(APPROVE, bad_page)
as_was, running = [read(f) for f in (RULES, mconf)], pids()
code, text = run(mcp, "--name", "pg-shop")
check(code != 0 and 'unknown field "no_such_setting"' in text and "esapprove works on what it read earlier" in text and pids() == running and
      [read(f) for f in (RULES, mconf)] == as_was, "settings the page would not start with again: the script says so and stops nothing")
run("systemctl", "stop", "esapprove", quiet=True)
code, text = run(mcp, "--name", "pg-shop")
check(code != 0 and 'unknown field "no_such_setting"' in text and read(APPROVE) == bad_page and [read(f) for f in (RULES, mconf)] == as_was and
      "started again: esmcp-pg-shop" in text and waits(lambda: active("esmcp-1c-trade") and active("esmcp-pg-shop")),
      "the same with the page stopped: the reason is on the screen, the files are as they were, and the server runs with them")
write(APPROVE, good_page)
code, text = run(mcp, "--name", "pg-shop")
check(code == 0 and active("esapprove") and active("esmcp-pg-shop"), "with the page's settings corrected, everything runs")

# Опечатка в файле, который службы ещё не прочли заново: работать она не
# мешает, а остановленная служба уже не поднялась бы. Установщики узнают о ней
# до первой остановки (P-1053): процессы — те же, и агент работает.
running, good_files = pids(), {f: read(f) for f in (GATE, VIEW, RULES, mconf, onec_conf)}


def typo(path, text):
    """Файл с опечаткой: сценарий останавливается с причиной, службы — те же процессы."""
    write(path, text)
    code, out = run(*(install,) if path in (GATE, VIEW) else (mcp, "--name", "pg-shop"))
    write(path, good_files[path])
    return code != 0 and "would not start again" in out and "nothing is stopped" in out and pids() == running, out


for f, name in (GATE, "esgate"), (VIEW, "esview"), (mconf, "esmcp-pg-shop"):
    ok, text = typo(f, json.dumps(dict(json.loads(good_files[f]), no_such_setting=1), ensure_ascii=False, indent=2) + "\n")
    check(ok and 'unknown field "no_such_setting"' in text and name + " works on what it read earlier" in text, "a slip in the settings of %s is found before anything is stopped" % name)
r = json.loads(good_files[RULES])
r["rules"][0]["no_such_limit"] = 1
ok, text = typo(RULES, json.dumps(r, ensure_ascii=False, indent=2) + "\n")
check(ok and "no_such_limit" in text and tools(petrov) == ["actions", "execute", "query"], "a slip in the rules: the same, and the agents work on")
# Новая программа перезапускает все серверы: спрошен каждый, не один названный.
other_program()
ok, text = typo(onec_conf, json.dumps(dict(json.loads(good_files[onec_conf]), no_such_setting=1), ensure_ascii=False, indent=2) + "\n")
check(ok and "esmcp-1c-trade works on what it read earlier" in text, "a new program, and a slip in the settings of another server: nothing is stopped either")
code, text = run(mcp, "--name", "pg-shop")
check(code == 0 and waits(lambda: active("esmcp-1c-trade") and active("esmcp-pg-shop")), "with the files corrected, the new program is in place and both servers run")
# Возврат на прежний выпуск: его программа не знает настройки, которую записал новый
# (P-1182). Здесь за неё — программа, которая так и отвечает.
older = work + "/older"
shutil.copytree(dist, older)
running, was = pids(), {f: open("/usr/local/bin/" + f, "rb").read() for f in ("esgate", "esview", "esmcp")}
for script, name, unit, args in ("install-server.sh", "esgate", "esgate", ()), ("install-server.sh", "esview", "esview", ()), ("install-mcp.sh", "esmcp", "esmcp-1c-trade", ("--name", "pg-shop")):
    write(older + "/" + name, "#!/bin/sh\necho 'error: a file: json: unknown field \"chat_agents\"' >&2\nexit 1\n")
    code, text = run(older + "/" + script, *args)
    check(code != 0 and 'unknown field "chat_agents"' in text and unit + " works, and the program this script brings would not start with its settings" in text and '"Going back"' in text and pids() == running and
          all(open("/usr/local/bin/" + f, "rb").read() == b for f, b in was.items()) and not [f for f in os.listdir("/usr/local/bin") if f.startswith(".")],
          "an %s that does not know a setting of the installed one: nothing is stopped or replaced" % name)
    shutil.copy2(dist + "/" + name, older)
shutil.rmtree(older)

# 5d. --force с локальной моделью: настройки заново, три обычных маршрута с
# адресом локальной модели; серверы действий на странице остаются.
code, text = run(install, "--force", "--local-model", "http://localhost:18080/")
routes = [line.strip() for line in text.splitlines() if line.strip().startswith("route ")]
want = [d + ", private requests -> http://localhost:18080" + ("" if d.startswith("route /anthropic ") else "/v1") for d in defaults]
check(code == 0 and routes == want, "--local-model on new settings: the three routes of the gateway, each with the local model")
check(json.loads(read(GATE)).get("private") == {"terms": [term]},
      "--force keeps the words this script was given (server-terms.json); without --local-model-key there is no key")
code, text = run(install, "--local-model", "http://localhost:18080/", "--private-model", "office-model")
routes = [line.strip() for line in text.splitlines() if line.strip().startswith("route ")]
check(code == 0 and routes == [w + " as office-model" for w in want] and
      [r.get("private_model") for r in json.loads(read(GATE))["routes"]] == ["office-model"] * 3,
      "--private-model on the three routes of the gateway: each sends what is private under the local model's name")
v = json.loads(read(VIEW))
check([a["name"] for a in v["actions"]] == [title, "1c-trade"] and active("esgate") and active("esview"),
      "--force keeps the servers of install-mcp.sh on the page")

# 5g. Чат (DECISIONS, п. 114): install-chat.sh ставит Open WebUI контейнером
# за шлюзом. Образ — заглушка (scripts/chat-stub) или названный в
# ES_CHAT_IMAGE настоящий. Своя модель чата — модель проверки (18080), облако —
# вторая (18081).
CHAT = "https://localhost:8447"
if shutil.which("docker") is None or subprocess.run(["docker", "info"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode != 0:
    check("--chat" not in sys.argv, "docker is on this machine: the chat's installer needs it")
    print("skip the chat's installer: no docker on this machine", flush=True)
else:
    image = os.environ.get("ES_CHAT_IMAGE", "")
    if image == "":
        image = "es-check-chat:1"
        check(run("docker", "build", "-q", "-t", image, ROOT + "/scripts/chat-stub")[0] == 0, "the stub of Open WebUI is built")
    first = ["--local-model", "http://127.0.0.1:18080", "--image", image, "--port", "8447", "--language", "ru", "--contact", "ИТ, вн. 204"]
    gate_text = read(GATE)
    good = read(RULES)  # правила до чата: с одобрениями (5c2)
    code, text = run(chat, *first)
    check(code != 0 and "--admin EMAIL" in text and not os.path.exists(ETC + "/chat") and read(GATE) == gate_text,
          "the chat's installer without the first administrator is refused, nothing written")
    code, text = run(chat, "--admin", "admin@office.example", *first)
    password = (re.search(r"change it after the first sign-in\): (\S+)", text) or ["", ""])[1]
    check(code == 0 and password != "", "install-chat.sh exits with 0 and prints the administrator's password")
    listed = (re.search(r"the chat sees through the gateway: (.+)", text) or ["", ""])[1]
    check(sorted(listed.split(", ")) == ["gpt-check", "office-model"] and "localhost: the certificate names it" in text,
          "it checks that the chat serves the server's certificate and sees the office's models through the gateway")
    check(active("eschat") and active("esgate") and json.loads(read(SERVER))["chat"] == CHAT, "eschat and esgate run; the server file names the chat")
    env_text = read(ETC + "/chat/open-webui.env")
    check("WEBUI_ADMIN_PASSWORD" not in env_text and password not in env_text and mode(ETC + "/chat/open-webui.env") == "root:root 0600" and
          mode(ETC + "/chat") == "root:root 0700", "the password does not stay in the chat's settings, and they are root's alone")
    # Страница грузит всё только со своего сервера и выполняет только свои скрипты (P-1178).
    with urllib.request.urlopen(CHAT + "/", context=TLS, timeout=60) as r:
        policy, page = {d.split()[0]: d.split()[1:] for d in (r.headers["Content-Security-Policy"] or "").split(";") if d.strip()}, r.read().decode()
    own = ["'sha256-%s'" % base64.b64encode(hashlib.sha256(s.encode()).digest()).decode() for s in re.findall(r"<script(?![^>]*\ssrc=)[^>]*>(.*?)</script>", page, re.S)]
    check(own and policy.get("default-src") == ["'self'", "data:", "blob:"] and set(own) < set(policy["script-src"]) and "'unsafe-inline'" not in policy["script-src"] and
          len(policy["script-src"]) == 2 + len(own) + 2 and policy["connect-src"] == ["'self'", "data:", "blob:", "wss://localhost:8447"] and policy["form-action"] == policy["base-uri"] == ["'self'"] and
          policy["object-src"] == ["'none'"] and "WARNING" not in text,
          "the chat's page loads from its own server alone and runs its own %d scripts alone, and those of the frame that runs Python" % len(own))
    # Чужой странице чат за вошедшего не отвечает, даже странице другой службы этой машины (P-1197).
    names = re.findall(r"(DNS|IP Address):([^,\s]+)", run("openssl", "x509", "-noout", "-ext", "subjectAltName", "-in", ETC + "/tls/tls.crt", quiet=True)[1])
    names = {"https://%s:8447" % ("[%s]" % ipaddress.ip_address(n) if ":" in n else n.lower()) for _, n in names}
    answers = (re.search(r"^CORS_ALLOW_ORIGIN=(.+)$", env_text, re.M) or ["", ""])[1].split(";")
    check(names and answers[0] == CHAT and set(answers) == names and len(answers) == len(names) and "\nENABLE_ARTIFACTS=False\nENABLE_TETHER=False\n" in env_text,
          "the chat answers to its own page alone, by each of the %d names of the certificate; it keeps no pages that a model writes, and nobody adds a model of their own" % len(names))
    kept = [f for f in glob.glob(VAR + "/chat/cache/embedding/**", recursive=True) if os.path.isfile(f)]  # у настоящей — веса, у заглушки — слово
    check("\nOFFLINE_MODE=True\n" in env_text and "\nRAG_FULL_TEXT_THRESHOLD=8000\nRAG_TOP_K=5\nENABLE_RETRIEVAL_QUERY_GENERATION=False\nDATABASE_SQLITE_PRAGMA_BUSY_TIMEOUT=60000\n" in env_text and "RAG_EMBEDDING_ENGINE" not in env_text and
          ([read(f).strip() for f in kept] == ["stub"] if image == "es-check-chat:1" else any(os.path.getsize(f) > 10 << 20 for f in kept)),
          "the chat goes nowhere for its models: the image's model that reads documents is in its data folder (P-913); a question with a document fits a small window (P-920) and costs one request (P-923); people who come at once wait for the chat's database, and are not refused (P-1208)")
    g = json.loads(read(GATE))
    check(g["routes"][:-1] == json.loads(gate_text)["routes"] and g["routes"][-1] == {"path": "/local", "api": "openai", "upstream": "http://127.0.0.1:18080/v1", "local": True} and
          g["policy"] == RULES and g["chat_language"] == "ru" and g["chat_contact"] == "ИТ, вн. 204" and mode(GATE) == "root:esgate 0640",
          "the gateway keeps its routes and gets /local, the rules file and the chat's words")
    service = [u for u in json.loads(read(USERS))["users"] if u["name"] == "webui"]
    check(len(service) == 1 and service[0]["vouches"] == "X-OpenWebUI-User-Email" and service[0]["from"] == ["127.0.0.1", "::1"] and
          service[0]["domain"] == "office.example" and mode(USERS) == "root:evidencestore 0640",
          "the chat's service is on the users file: it names people of its domain, from this machine only")
    r = json.loads(read(RULES))
    check(r["rules"][0] == {"service": "llm", "who": "*", "route": "/local"} and mode(RULES) == "root:evidencestore 0640" and
          [x for x in r["rules"] if x["service"] != "llm"] == json.loads(good)["rules"] and active("esmcp-pg-shop"),
          "the rules let everyone the gateway lets in use the office's model; those of the MCP servers stay")
    check(waits(lambda: latest("rules").get("first")) and latest("rules")["count"] == len(r["rules"]) and
          any(p.get("person") == "webui" and (admin_name, "esgate users add") in by(c)[0] for c in changes() for p in c["changes"]),
          "the gateway has recorded the rules it was given, and the chat's service on the list of people")

    def chat_call(path, token="", body=None):
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = "Bearer " + token
        return fetch(CHAT + path, headers, json.dumps(body, ensure_ascii=False) if body is not None else None, tries=30)

    def signin(email, secret):
        code, text = chat_call("/api/v1/auths/signin", body={"email": email, "password": secret})
        return json.loads(text).get("token", "") if code == 200 else ""

    def person(admin, name, role, domain="office.example"):
        chat_call("/api/v1/auths/add", admin, {"name": name, "email": "%s@%s" % (name, domain), "password": "Check-%s-1" % name, "role": role})
        return signin("%s@%s" % (name, domain), "Check-%s-1" % name)

    def chat_ask(token, model, content, **more):
        return chat_call("/api/chat/completions", token, {"model": model, "messages": [{"role": "user", "content": content}], "stream": False, **more})

    def browser_tools(token, model, content, **more):
        """Вопрос, как из браузера (с session_id): сколько инструментов чат описал модели; None — вопрос до неё не дошёл."""
        code, _ = chat_ask(token, model, content, session_id="es-check", **more)
        return len(json.loads(SEEN[-1]["body"]).get("tools") or []) if code == 200 and content in SEEN[-1]["body"] else None

    def document(token, name, words):
        """Документ в чате: загружен и обработан (настоящий чат разбирает его не сразу)."""
        form = "--es-check\r\nContent-Disposition: form-data; name=\"file\"; filename=\"%s.txt\"\r\nContent-Type: text/plain\r\n\r\n%s\n\r\n--es-check--\r\n" % (name, words)
        auth = {"Authorization": "Bearer " + token}
        code, text = fetch(CHAT + "/api/v1/files/", dict(auth, **{"Content-Type": "multipart/form-data; boundary=es-check"}), form, tries=30)
        f = json.loads(text)["id"] if code == 200 else ""
        ready = f != "" and waits(lambda: (json.loads(fetch(CHAT + "/api/v1/files/" + f, auth)[1]).get("data") or {}).get("status") == "completed", 60)
        return {"type": "file", "id": f, "name": name + ".txt", "url": f} if ready else {}

    def signup(name, domain="office.example"):
        code, text = chat_call("/api/v1/auths/signup", body={"name": name, "email": "%s@%s" % (name, domain), "password": "Check-%s-1" % name})
        return code, json.loads(text) if code == 200 else {}

    admin = signin("admin@office.example", password)
    check(admin != "", "the administrator signs in with the password the installer printed")
    sidorova, waiting, stranger = person(admin, "sidorova", "user"), person(admin, "waiting", "pending"), person(admin, "stranger", "user", "other.example")
    code, text = chat_ask(sidorova, "gpt-check", "привет из чата")
    check(code == 200 and "hello from the check" in text and SEEN[-1]["port"] == 18080 and "привет из чата" in SEEN[-1]["body"],
          "an employee's question in the chat is answered by the office's model")
    check("estk_" not in SEEN[-1]["headers"] and "openwebui" not in SEEN[-1]["headers"].lower() and "sidorova" not in SEEN[-1]["headers"],
          "the model gets neither the chat's token nor the person's email")
    check(browser_tools(sidorova, "gpt-check", "вопрос из браузера") == 0,
          "a question asked in a browser reaches the model without the descriptions of the chat's own tools (P-907)")
    paper = document(sidorova, "pereezd", "Переезд склада. Кодовое слово: ПОЛЯРНИК.")
    check(browser_tools(sidorova, "gpt-check", "какое кодовое слово у переезда?", files=[paper]) == 0 and "ПОЛЯРНИК" in SEEN[-1]["body"],
          "a document attached to a question reaches the model as text in it, without those tools")
    check(chat_ask(waiting, "gpt-check", "вопрос до одобрения")[0] in (401, 403), "an account that waits for approval asks nothing")
    code, text = chat_ask(stranger, "gpt-check", "вопрос чужого домена")
    check(code == 403 and "ИТ, вн. 204" in text and "вопрос чужого домена" not in SEEN[-1]["body"],
          "a person of another domain is refused by the gateway, in the chat's language and with the contact")
    text = ""
    for _ in range(30):
        code, text = fetch("https://localhost:8096/api/requests", auth)
        if code == 200 and "привет из чата" in text:
            break
        time.sleep(1)
    check('"user":"sidorova"' in text and '"via":"webui"' in text and "привет из чата" in text,
          "the manager's page shows the chat's question under the person's name")

    # Облако: группе чата, с пределом в сутки; личное — своей модели, под её
    # именем (п. 116).
    cloud_key = work + "/cloud.key"
    write(cloud_key, "sk-cloud-check\n")
    cloud = ["--cloud", "http://127.0.0.1:18081/v1", "--cloud-key", cloud_key, "--cloud-model", "cloud-check", "--cloud-group", "Сотрудники", "--cloud-limit", "2"]
    gate_text = read(GATE)
    code, text = run(chat, *cloud)
    check(code != 0 and "--private-model ID" in text and "lists: gpt-check, office-model" in text and read(GATE) == gate_text,
          "the cloud without the office's model that answers what is private is refused, with the local model's list")
    code, text = run(chat, *cloud, "--private-model", "nope")
    check(code != 0 and "has no model of this name" in text and read(GATE) == gate_text, "a name the local model does not list is refused")
    code, text = run(chat, *cloud, "--private-model", "office-model")
    cloud_text = text
    check(code == 0 and "route /cloud -> http://127.0.0.1:18081/v1, private requests -> http://127.0.0.1:18080/v1 as office-model" in text and
          "shown only now" not in text, "the cloud is added by a second run; the administrator's password is not made again")
    r = json.loads(read(RULES))
    # Группа cloud — впереди, группы серверов баз (п. 118) остаются за ней.
    check(r["groups"] == [{"name": "cloud", "service_groups": ["Сотрудники"]}] + json.loads(good)["groups"] and
          r["rules"][0] == {"service": "llm", "who": "cloud", "route": "/cloud", "limit": "2/day", "private": "local"} and
          [x for x in r["rules"] if x["service"] != "llm"] == json.loads(good)["rules"],
          "the rules: the cloud for the chat's group, with the limit, what is private to the office's model; those of the MCP servers stay")
    admin = signin("admin@office.example", password)
    check(admin != "", "the chat's data stays: the administrator signs in as before")
    code, text = chat_call("/api/models", admin)
    check(code == 200 and sorted(m["id"] for m in json.loads(text)["data"]) == ["cloud-check", "gpt-check", "office-model"],
          "the chat lists the office's models and the cloud's one")
    code, text = chat_call("/api/v1/groups/create", admin, {"name": "Сотрудники", "description": "check"})
    group = json.loads(text)["id"]
    people = json.loads(chat_call("/api/v1/users/all", admin)[1])
    people = people["users"] if isinstance(people, dict) else people
    chat_call("/api/v1/groups/id/%s/users/add" % group, admin, {"user_ids": [u["id"] for u in people if u["email"] == "sidorova@office.example"]})
    sidorova, kozlov = signin("sidorova@office.example", "Check-sidorova-1"), person(admin, "kozlov", "user")
    code, text = chat_ask(sidorova, "cloud-check", "вопрос в облако")
    check(code == 200 and "hello from the cloud" in text and SEEN[-1]["port"] == 18081 and SEEN[-1]["auth"] == "Bearer sk-cloud-check",
          "a person of the chat's group asks the cloud, with the cloud's key")
    code, text = chat_ask(kozlov, "cloud-check", "вопрос не из группы")
    check(code == 403 and "ИТ, вн. 204" in text and "вопрос не из группы" not in SEEN[-1]["body"], "a person outside the group is refused")
    check(chat_ask(kozlov, "gpt-check", "вопрос своей модели")[0] == 200 and SEEN[-1]["port"] == 18080, "and still asks the office's model")
    code, text = chat_ask(sidorova, "cloud-check", "позвони по номеру +7 701 123 45 67")
    check(code == 200 and SEEN[-1]["port"] == 18080 and json.loads(SEEN[-1]["body"])["model"] == "office-model" and SEEN[-1]["auth"] == "",
          "what is private in a question to the cloud goes to the office's model, under its name and without the cloud's key")
    paper = document(sidorova, "klient", "Карточка клиента: Иванов, телефон +7 701 123 45 67.")
    check(browser_tools(sidorova, "cloud-check", "напиши этому клиенту письмо", files=[paper]) == 0 and "+7 701 123 45 67" in SEEN[-1]["body"] and SEEN[-1]["port"] == 18080,
          "what is private in a document attached to a question to the cloud goes to the office's model too")
    check(chat_ask(sidorova, "cloud-check", "второй вопрос в облако")[0] == 200 and SEEN[-1]["port"] == 18081, "what is private is not counted: the second question reaches the cloud")
    code, text = chat_ask(sidorova, "cloud-check", "третий вопрос в облако")
    check(code == 403 and "третий вопрос" not in SEEN[-1]["body"], "a question over the day's limit is refused")

    # Облако не отвечает (п. 148): у нового /cloud замена есть сразу. На вопрос к
    # нему отвечает своя модель, с пометкой и не в счёт предела; кому облако не
    # положено, тому и теперь отказ. Вернулось — отвечает снова оно.
    def cloud_when_down():
        return next(r.get("when_down", "") for r in json.loads(read(GATE))["routes"] if r["path"] == "/cloud")

    check(cloud_when_down() == "local" and "while the cloud does not answer, office-model answers for it" in cloud_text, "the chat's cloud is added with the office's model in its place while it does not answer")
    model(18081, False)
    code, text = chat_call("/api/models", admin)
    check(code == 200 and "cloud-check" in [m["id"] for m in json.loads(text)["data"]], "the cloud does not answer: the chat still lists its model, so people can choose it")
    # Предел у sidorova исчерпан, и пока шлюз об обрыве не знает, ей отвечает
    # предел. Узнаёт он из чужого запроса: сам чат облако о списке не спрашивает,
    # если модели названы (--cloud-model).
    code, _ = fetch("https://localhost:8443/cloud/models", {})
    check(code == 502, "somebody without a list of their own gets an error, and the gateway knows now that the cloud is gone")
    code, text = chat_ask(sidorova, "cloud-check", "вопрос, пока облака нет")
    check(code == 200 and "Ответила наша модель: облако сейчас не отвечает" in text and SEEN[-1]["port"] == 18080 and json.loads(SEEN[-1]["body"])["model"] == "office-model" and SEEN[-1]["auth"] == "",
          "the cloud does not answer: the office's model does, with a note, without the cloud's key, whatever is left of the day's limit")
    code, text = chat_ask(kozlov, "cloud-check", "вопрос не из группы, пока облака нет")
    check(code == 403 and "вопрос не из группы, пока облака нет" not in SEEN[-1]["body"], "a person outside the group is refused then too")
    model(18081, True)
    check(waits(lambda: chat_ask(sidorova, "cloud-check", "облако вернулось")[0] == 403), "the cloud answers again: the questions go to it, and the day's limit stands as it was")

    # Офис без своей модели (п. 163): облако одно и открыто всем, вместо личного оно
    # получает метки, а человек — настоящие значения. Чего меткой не закрыть, не уходит.
    was = [read(f) for f in (GATE, RULES)]
    code, text = run(chat, "--no-local-model", "--no-cloud-group", "--cloud-limit", "5", "--cloud-pictures", "--model", "gpt-check")
    check(code != 0 and "go with --local-model" in text and [read(f) for f in (GATE, RULES)] == was, "a model of the office's own, where there is none, is refused")
    code, text = run(chat, "--no-local-model", "--no-cloud-group", "--cloud-limit", "5")
    check(code == 0 and "route /cloud -> http://127.0.0.1:18081/v1, labels in place of private data; a request with what no label can stand for is refused: no local model" in text and
          "the cloud at http://127.0.0.1:18081/v1 for everybody the gateway lets in from the chat, 5 questions a day each" in text and "Labels such as [ИИН-1] stand there" in text and
          "the office's own at" not in text and "a new conversation starts with cloud-check" in text, "the chat goes on with the cloud alone")
    r = json.loads(read(RULES))
    check(r["rules"][0] == {"service": "llm", "who": "*", "route": "/cloud", "limit": "5/day", "private": "labels"} and not any(x.get("route") == "/local" or x.get("name") == "cloud" for x in r["rules"] + r["groups"]) and
          [x for x in r["rules"] if x["service"] != "llm"] == json.loads(good)["rules"], "the rules: the cloud for everybody, with the limit, labels for what is private; those of the MCP servers stay")
    admin, sidorova, kozlov = signin("admin@office.example", password), signin("sidorova@office.example", "Check-sidorova-1"), signin("kozlov@office.example", "Check-kozlov-1")
    code, text = chat_call("/api/models", admin)
    check(code == 200 and [m["id"] for m in json.loads(text)["data"]] == ["cloud-check"], "the chat lists the models of the cloud alone")
    private = "повтори: ИИН 900101300017, телефон +7 701 123 45 67"
    code, text = chat_ask(kozlov, "cloud-check", private)
    sent = SEEN[-1]
    words = [m["content"] for m in json.loads(sent["body"])["messages"]]
    check(code == 200 and private in text and "Личное (ИИН, номер телефона) в облако не ушло" in text, "the person reads the real values in the answer, and that the cloud has not seen them")
    check(sent["port"] == 18081 and words[-1] == "повтори: ИИН [ИИН-1], телефон [ТЕЛЕФОН-1]" and "заменены метками" in words[0] and "900101300017" not in sent["body"] and sent["auth"] == "Bearer sk-cloud-check",
          "the cloud gets labels in their place, and a line that says what they are")
    paper = document(sidorova, "anketa", "Анкета: Иванов, ИИН 900101300017.")
    browser_tools(sidorova, "cloud-check", "напиши ответ по анкете", files=[paper])
    sent = json.dumps(json.loads(SEEN[-1]["body"]), ensure_ascii=False)
    check("напиши ответ по анкете" in sent and "ИИН [ИИН-1]" in sent and "900101300017" not in sent, "what is private in a document attached to a question is a label there too")
    n = len(SEEN)
    code, text = chat_ask(kozlov, "cloud-check", "КОНФИДЕНЦИАЛЬНО. Перескажи договор")
    check(code == 403 and "не уходит в облако (гриф)" in text and "ИТ, вн. 204" in text and len(SEEN) == n, "a confidentiality mark: the question goes nowhere, and the person reads why")
    picture = [{"type": "text", "text": "что на снимке?"}, {"type": "image_url", "image_url": {"url": "data:image/png;base64,iVBORw0KGgoAAAANSUhEUg=="}}]
    code, text = chat_ask(kozlov, "cloud-check", picture)
    check(code == 403 and "(картинка, звук или файл)" in text and len(SEEN) == n, "nor does a picture: the gateway does not see what is on it")
    code, text = run(chat, "--cloud-pictures", quiet=True)
    check(code == 0 and "and pictures (" not in text and waits(lambda: chat_ask(signin("kozlov@office.example", "Check-kozlov-1"), "cloud-check", picture)[0] == 200), "--cloud-pictures lets pictures go")
    code, text = fetch("https://localhost:8096/api/requests?route=labelled", auth)
    check(code == 200 and "[ИИН-1]" in text and '"labelled":"iin,phone"' in text and "900101300017" not in text and "900101300017" not in read(VAR + "/esgate/receipts/gate.jsonl"),
          "the manager's page and the receipts have the labels, and no value")
    own = ["--local-model", "http://127.0.0.1:18080", "--private-model", "office-model", "--cloud-group", "Сотрудники", "--cloud-limit", "2"]
    code, text = run(chat, "--no-cloud-pictures", *own)
    check(code != 0 and "where the office has a model of its own, pictures go to the cloud as they are" in text, "--no-cloud-pictures next to an own model is refused: it would promise what does not happen")
    code, text = run(chat, *own)
    check(code == 0 and [read(f) for f in (GATE, RULES)] == was, "the office has a model of its own again: the gateway's settings and its rules are as they were")
    sidorova, kozlov = signin("sidorova@office.example", "Check-sidorova-1"), signin("kozlov@office.example", "Check-kozlov-1")

    # Правила шлюза, правленые руками, остаются и на втором повторном
    # запуске (P-853): отпечаток своих правил скрипт пишет, только когда
    # пишет их сам. Потом — как было, и правила снова его.
    own_rules = read(RULES)
    r = json.loads(own_rules)
    r["rules"][0]["limit"] = "1/day"
    write(RULES, json.dumps(r, ensure_ascii=False, indent=2) + "\n")
    for n in (1, 2):
        code, text = run(chat)
        check(code == 0 and "changed by hand and are kept" in text and json.loads(read(RULES))["rules"][0]["limit"] == "1/day",
              "a hand edit of the gateway's rules stays after run %d of the chat's installer" % n)
    check(waits(lambda: by(latest("rules")) == ([], True)) and [(p["rule"], p["now"]["limit"]) for p in latest("rules")["changes"]] == [(1, "1/day")],
          "the gateway has recorded it, as a change by hand")
    check("for those whom your own rules in %s let ask it" % RULES in text and "questions a day each" not in text, "and the last lines do not promise what the rules do not say")
    OFFICE_FILES = (GATE, RULES, USERS, ETC + "/chat/chat.json", ETC + "/chat/open-webui.env", ETC + "/chat/service.token")
    now = lambda: [read(f) for f in OFFICE_FILES]
    before, gate_pid = now(), pid("esgate")
    code, text = run(chat, "--cloud-group", "Дирекция", "--cloud-limit", "7")
    check(code != 0 and "--cloud-group and --cloud-limit would change nothing" in text and "add --force" in text and now() == before,
          "another group for the cloud, where the rules are changed by hand: refused, nothing written, and the ways out are named (P-1179)")
    write(RULES, own_rules)

    # Шлюз с новым не пошёл бы — на месте не меняется ничего (P-1179): ни правила, ни
    # список, ни токен службы, который держит работающий чат. Прежде менялись, и шлюз не
    # поднимался после первой же перезагрузки.
    before, sidorova = now(), signin("sidorova@office.example", "Check-sidorova-1")
    code, text = run(chat, "--contact", "x" * 201, "--domain", "branch.example", "--cloud-limit", "7")
    leftovers = [f for d in (ETC, ETC + "/esgate") for f in os.listdir(d) if f.startswith((".gate.", ".rules.", ".key."))]
    check(code != 0 and "chat_contact: longer than 200 characters" in text and "Nothing is changed, and nothing is restarted" in text and now() == before and leftovers == [] and
          pid("esgate") == gate_pid and chat_ask(sidorova, "gpt-check", "вопрос после отказа установщика")[0] == 200,
          "settings the gateway would not start with: the rules, the list and the token stay as they were, and the chat works on")

    # Проверку настройки прошли, а шлюз с ними всё равно не пошёл: прежнее возвращается, и
    # чат, который держит прежний токен, спрашивает дальше.
    drop = UNITS + "/esgate.service.d"
    os.makedirs(drop)
    write(drop + "/es-check.conf", "[Service]\nExecStartPre=/bin/false\n")
    run("systemctl", "daemon-reload", quiet=True)
    code, text = run(chat, "--force", "--contact", "ИТ, вн. 205", "--cloud-limit", "9")
    shutil.rmtree(drop)
    run("systemctl", "daemon-reload", quiet=True)
    run("systemctl", "reset-failed", "esgate", quiet=True)
    run("systemctl", "start", "esgate", quiet=True)
    check(code != 0 and "esgate does not run with the new settings" in text and now() == before and [mode(f) for f in OFFICE_FILES[:3]] == ["root:esgate 0640"] + ["root:evidencestore 0640"] * 2 and
          waits(lambda: active("esgate") and chat_ask(sidorova, "gpt-check", "вопрос после неудачного перезапуска")[0] == 200),
          "the gateway passes the check and does not start all the same: its settings, the rules, the list and the token are put back")

    # Список держит другая команда, и запуск останавливается, когда настройки шлюза уже на
    # месте: они возвращаются, а шлюз, который с ними не пошёл, работает без перерыва.
    busy = subprocess.Popen([sys.executable, "-c", "import fcntl, sys, time; f = open(sys.argv[1], 'a'); fcntl.flock(f, fcntl.LOCK_EX); print(flush=True); time.sleep(90)", USERS + ".lock"], stdout=subprocess.PIPE)
    busy.stdout.readline()
    gate_pid = pid("esgate")
    code, text = run(chat, "--domain", "branch.example", "--contact", "ИТ, вн. 205")
    busy.kill()
    busy.wait()
    check(code != 0 and "another command has been changing" in text and now() == before and pid("esgate") == gate_pid, "a run that stops halfway puts everything back, and the gateway works on without a restart")

    # Запуск, который убили, едва он записал правила: следующий меняет их дальше, а не
    # считает правлеными руками.
    def killed(ready, *args):
        """Установщик чата, убитый, как только ready() ответит «да»."""
        print("---- " + " ".join((chat,) + args) + "   (killed)", flush=True)
        p = subprocess.Popen([chat, *args], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        while not ready():
            if p.poll() is not None:
                return False
            time.sleep(0.002)
        os.killpg(p.pid, 9)
        p.wait()
        return True

    was = read(RULES)
    check(killed(lambda: read(RULES) != was, "--cloud-limit", "3") and json.loads(read(RULES))["rules"][0]["limit"] == "3/day", "a run is killed right after it has written the rules")
    # Дождаться, пока шлюз увидит и этот файл: вернись прежний раньше, записывать было бы нечего.
    check(waits(lambda: recorded(RULES), 30), "the gateway records what the killed run has left")
    code, text = run(chat, "--cloud-limit", "2")
    check(code == 0 and "changed by hand" not in text and read(RULES) == was and "2 questions a day each" in text, "the next run writes the rules on")
    check(noted(RULES) == [(admin_name, "install-chat.sh")] and waits(lambda: (admin_name, "install-chat.sh") in by(latest("rules"))[0] and recorded(RULES)),
          "and the gateway's record names it")
    was, gate_pid = read(GATE), pid("esgate")
    check(killed(lambda: read(GATE) != was, "--contact", "ИТ, вн. 206") and os.path.exists(ETC + "/chat/esgate.restart"), "a run is killed between the gateway's new settings and its restart with them")
    code, text = run(chat, "--contact", "ИТ, вн. 206")
    check(code == 0 and "restarting esgate" in text and pid("esgate") != gate_pid and "ИТ, вн. 206" in read(GATE) and not os.path.exists(ETC + "/chat/esgate.restart"), "the next run restarts the gateway, though it finds the settings already new")
    run(chat, "--contact", "ИТ, вн. 204", quiet=True)

    # Домен меняется с прежним токеном службы: чат ходит с ним до самого своего перезапуска.
    def service_now():
        return next(u for u in json.loads(read(USERS))["users"] if u["name"] == "webui")

    token_sum = service_now()["token_sha256"]
    code, text = run(chat, "--domain", "branch.example")
    check(code == 0 and service_now()["domain"] == "branch.example" and service_now()["token_sha256"] == token_sum and "names people by an email of branch.example now" in text,
          "--domain changes the domain of the chat's service and keeps its token")
    check(waits(lambda: any(p.get("person") == "webui" and after(p).get("domain") == "branch.example" and by(c) == ([(admin_name, "install-chat.sh")], False) for c in changes() for p in c["changes"])),
          "the gateway's record names who changed the list")
    code, text = run(chat, "--domain", "office.example")
    check(code == 0 and service_now()["domain"] == "office.example" and service_now()["token_sha256"] == token_sum, "and back")
    code, text = run(chat, "--admin", "second@office.example")
    check(code == 0 and "Its administrator: admin@office.example" in text and "WARNING: --admin second@office.example is no administrator of the chat" in text,
          "--admin names the first administrator alone: for another one the last lines say who the administrators are")
    run(chat, "--admin", "admin@office.example", quiet=True)

    # Чат с облаком, поставленный до этой настройки (when_down в его плане
    # нет): повторный запуск её не включает и говорит, как включить.
    c = json.loads(read(ETC + "/chat/chat.json"))
    del c["when_down"]
    write(ETC + "/chat/chat.json", json.dumps(c, ensure_ascii=False, indent=2) + "\n")
    code, text = run(chat)
    check(code == 0 and cloud_when_down() == "" and "a question to it gets an error (--local-when-down: office-model answers for it)" in text,
          "a chat installed before this setting existed keeps it off, and the last lines name the parameter")
    code, text = run(chat, "--local-when-down")
    check(code == 0 and cloud_when_down() == "local", "--local-when-down turns it on")
    # Там же — предел токенов облака в правиле (п. 173).
    tokens = lambda: json.loads(read(RULES))["rules"][0].get("tokens", "")
    code, text = run(chat, "--local-requests", "2", "--cloud-tokens", "300000")
    check(code == 0 and json.loads(read(GATE)).get("max_local_requests") == 2 and "which gets 2 requests at once, and the others wait for their turn" in text,
          "--local-requests of the chat's installer: the gateway has the limit, and the last lines say it")
    check(tokens() == "300000/day" and "questions and 300000 tokens a day each" in text, "--cloud-tokens: the rule of the cloud has a limit in tokens beside the questions, and the last lines say it")
    code, text = run(chat)
    check(code == 0 and json.loads(read(GATE)).get("max_local_requests") == 2 and tokens() == "300000/day", "the next run of it keeps both limits")
    code, text = run(chat, "--local-requests", "0", "--cloud-tokens", "0")
    check(code == 0 and "max_local_requests" not in json.loads(read(GATE)) and "which gets" not in text and tokens() == "", "0 takes them off here too")

    # Какие модели своей чат показывает и с какой начинается новый разговор
    # (P-825, P-826): без --model — весь список своей модели, служебные тоже.
    env_text = read(ETC + "/chat/open-webui.env")
    check("DEFAULT_MODELS" not in env_text, "without --model the chat's settings name no default model")
    loader = read(ETC + "/chat/loader.js")
    check("setAttribute('translate', 'no')" in loader and "notranslate" in loader and mode(ETC + "/chat/loader.js") == "root:root 0644" and
          "-v /etc/evidencestore/chat/loader.js:/app/build/static/loader.js:ro" in read(ETC + "/chat/run.sh"),
          "the chat's page is kept from the browser's translation: loader.js in place of Open WebUI's empty one (P-828)")
    if image != "es-check-chat:1":
        code, text = fetch(CHAT + "/static/loader.js", tries=30)
        check(code == 200 and "notranslate" in text, "and the chat serves it")
    check("\nUSER_PERMISSIONS_CHAT_MULTIPLE_MODELS=False\n" in env_text,
          "an employee asks one model at a time: no Compare in the chat's list of models (P-827)")
    chat_text = read(ETC + "/chat/chat.json")
    code, text = run(chat, "--model", "nope")
    check(code != 0 and "--model nope: the office's model at http://127.0.0.1:18080 has no model of this name" in text and
          "lists: gpt-check, office-model" in text and read(ETC + "/chat/chat.json") == chat_text,
          "a model to show that the local model does not list is refused, with its list, nothing written")
    code, text = run(chat, "--model", "office-model", "--default-model", "gpt-check")
    check(code != 0 and "--default-model gpt-check: not a model the chat shows; it shows office-model, cloud-check" in text and
          read(ETC + "/chat/chat.json") == chat_text, "a default model the chat does not show is refused")
    code, text = run(chat, "--default-model", "a,b")
    check(code != 0 and "one model, without a comma" in text, "a default model with a comma is refused")
    code, text = run(chat, "--model", "office-model")
    env_text = read(ETC + "/chat/open-webui.env")
    configs = json.loads((re.search(r"^OPENAI_API_CONFIGS=(.*)$", env_text, re.M) or ["", "{}"])[1])
    check(code == 0 and configs.get("0", {}).get("model_ids") == ["office-model"] and configs.get("1", {}).get("model_ids") == ["cloud-check"] and
          "\nDEFAULT_MODELS=office-model\n" in env_text and "(the chat shows office-model)" in text and
          "a new conversation starts with office-model" in text, "--model narrows the office's models, and the first is the default of a new conversation")
    admin = signin("admin@office.example", password)
    code, text = chat_call("/api/models", admin)
    check(code == 200 and sorted(m["id"] for m in json.loads(text)["data"]) == ["cloud-check", "office-model"],
          "the chat lists the office's model named and the cloud's one, not the rest of the local list")
    code, text = run(chat, "--default-model", "cloud-check")
    env_text = read(ETC + "/chat/open-webui.env")
    check(code == 0 and "\nDEFAULT_MODELS=cloud-check\n" in env_text and '"model_ids":["office-model"]' in env_text,
          "--default-model may name the cloud's model; the models to show stay as the previous run named them")

    # Модель векторов у Ollama (--embeddings): по-русски встроенная читает
    # плохо. Адрес по HTTP — только петля; --no-embeddings возвращает
    # встроенную.
    code, text = run(chat, "--embeddings", "bge-m3", "--embeddings-url", "http://10.0.0.5:11434")
    check(code != 0 and "plain HTTP only to a loopback address" in text and "RAG_EMBEDDING_ENGINE" not in read(ETC + "/chat/open-webui.env"),
          "--embeddings-url over plain HTTP to another machine is refused")
    code, text = run(chat, "--embeddings", "bge-m3")
    env_text = read(ETC + "/chat/open-webui.env")
    check(code == 0 and "\nRAG_EMBEDDING_ENGINE=ollama\nRAG_EMBEDDING_MODEL=bge-m3\nRAG_OLLAMA_BASE_URL=http://127.0.0.1:11434\n" in env_text,
          "--embeddings names an embedding model of Ollama for documents, at Ollama of this machine by default")
    code, text = run(chat, "--no-embeddings")
    check(code == 0 and "RAG_EMBEDDING" not in read(ETC + "/chat/open-webui.env"), "--no-embeddings returns the image's own model")

    # Инструменты самого чата (P-907) и регистрация — по просьбе. Почту того,
    # кто зарегистрировался, чат не проверяет, и чужого домена тоже: итог
    # говорит, кого одобрять (P-911).
    code, text = run(chat, "--builtin-tools", "--signup")
    env_text = read(ETC + "/chat/open-webui.env")
    admin, sidorova = signin("admin@office.example", password), signin("sidorova@office.example", "Check-sidorova-1")
    check(code == 0 and '\nDEFAULT_MODEL_METADATA={"capabilities":{"usage":true}}\n' in env_text and "Open WebUI offers the models its own tools" in text and
          (browser_tools(sidorova, "office-model", "вопрос из браузера с инструментами") or 0) > 0, "--builtin-tools: the chat describes its own tools to the model")
    check("\nENABLE_SIGNUP=True\n" in env_text and "approve only those who told you themselves that they registered" in text and
          "neither of @office.example nor on the users file" in text and "Settings > Users, press the role of the new one" in text,
          "--signup: the last lines say where to approve people, and whom")
    code, new = signup("novikova")
    _, alien = signup("visitor", "mail.example")
    check(code == 200 and new.get("role") == "pending" and alien.get("role") == "pending" and
          chat_ask(new["token"], "office-model", "вопрос до одобрения")[0] in (401, 403) and "вопрос до одобрения" not in SEEN[-1]["body"],
          "people who register themselves wait for approval, whatever their email, and ask nothing until then")
    chat_call("/api/v1/users/%s/update" % new["id"], admin, {"role": "user", "name": "novikova", "email": "novikova@office.example", "profile_image_url": "/user.png"})
    novikova = signin("novikova@office.example", "Check-novikova-1")
    check(chat_ask(novikova, "office-model", "вопрос после одобрения")[0] == 200 and "вопрос после одобрения" in SEEN[-1]["body"],
          "approved, a person who registered themselves asks the office's model")

    # Ещё раз без параметров: шлюз не трогается, чат перезапускается.
    gate_pid, gate_text, rules_text, users_text = pid("esgate"), read(GATE), read(RULES), read(USERS)
    code, text = run(chat)
    check(code == 0 and pid("esgate") == gate_pid and read(GATE) == gate_text and read(RULES) == rules_text and read(USERS) == users_text and
          "shown only now" not in text and active("eschat"), "a run without parameters keeps the gateway's settings, the rules and the service's token; the gateway is not restarted")
    check(read(ETC + "/chat/open-webui.env") == env_text, "and the chat's settings, with the registration and the tools as the previous run named them")
    code, text = run(chat, "--no-builtin-tools", "--no-signup")
    env_text = read(ETC + "/chat/open-webui.env")
    sidorova = signin("sidorova@office.example", "Check-sidorova-1")
    check(code == 0 and "\nENABLE_SIGNUP=False\n" in env_text and
          browser_tools(sidorova, "office-model", "снова без инструментов") == 0 and signup("latecomer")[0] == 403 and
          "Settings > Users: add the people" in text and "Before approving" not in text,
          "--no-builtin-tools and --no-signup: neither the tools nor the registration")
    # Помощник с базой знаний: без инструментов модель получает найденное в
    # базе текстом вопроса. Помощник с Native (так подключают базы данных) —
    # тоже без них, и документ при нём. Возможности помощника — как их
    # сохраняет редактор чата: его умолчания, поверх — умолчания установки.
    admin = signin("admin@office.example", password)
    everyone = [{"principal_type": "user", "principal_id": "*", "permission": "read"}]
    base = json.loads(chat_call("/api/v1/knowledge/create", admin, {"name": "Склад", "description": "check", "access_grants": everyone})[1])["id"]
    chat_call("/api/v1/knowledge/%s/file/add" % base, admin, {"file_id": document(admin, "sklad", "Правила склада. Дежурный по складу: СЕВЕРОВ.")["id"]})

    defaults = json.loads((re.search(r"^DEFAULT_MODEL_METADATA=(.*)$", env_text, re.M) or ["", "{}"])[1])

    def assistant(name, params, knowledge):
        meta = {"capabilities": dict({"file_upload": True, "builtin_tools": True}, **defaults.get("capabilities", {})), "knowledge": knowledge}
        chat_call("/api/v1/models/create", admin, {"id": name, "base_model_id": "office-model", "name": name, "meta": meta, "params": params, "access_grants": everyone, "is_active": True})
        chat_call("/api/models", admin)

    assistant("sklad", {}, [{"type": "collection", "id": base, "name": "Склад"}])
    check(browser_tools(sidorova, "sklad", "кто дежурный по складу?") == 0 and "СЕВЕРОВ" in SEEN[-1]["body"],
          "an assistant with a knowledge base gets what is found there as text in the question")
    assistant("bazy", {"function_calling": "native"}, [])
    paper = document(sidorova, "pereezd", "Переезд склада. Кодовое слово: ПОЛЯРНИК.")
    check(browser_tools(sidorova, "bazy", "какое кодовое слово у переезда?", files=[paper]) == 0 and "ПОЛЯРНИК" in SEEN[-1]["body"],
          "an assistant set to Native, as for a database, gets the document too, and no tools of the chat's own")
    # Чат работает агентом (п. 157): база подключается одной командой, и в списке
    # моделей появляется помощник, который ходит в неё под именем человека.
    before = [read(f) for f in (GATE, USERS, ETC + "/chat/chat.json", ETC + "/chat/open-webui.env")]
    code, text = run(chat, "--database", "nope")
    check(code != 0 and "no MCP server of this name runs on this machine (there are" in text and "pg-shop" in text and
          [read(f) for f in (GATE, USERS, ETC + "/chat/chat.json", ETC + "/chat/open-webui.env")] == before, "a database that is not on this machine is refused, with those that are, nothing written")
    code, text = run(chat, "--no-database", "pg-shop")
    check(code != 0 and "it has none" in text and [read(f) for f in (GATE, USERS, ETC + "/chat/chat.json", ETC + "/chat/open-webui.env")] == before, "so is one to take off that the chat does not have")
    code, text = run("/usr/local/bin/esgate", "users", "set", "-name", "petrov", "-email", "petrov@office.example")
    check(code == 0 and "petrov has email petrov@office.example (it was none) now; the token is the same" in text and mode(USERS) == "root:evidencestore 0640" and tools(petrov) is not None,
          "esgate users set gives an employee on the list the email the chat names them by; their token works on")
    code, text = run(chat, "--database", "pg-shop", "--agent-model", "office-model")
    env_text, g = read(ETC + "/chat/open-webui.env"), json.loads(read(GATE))
    webui = [u for u in json.loads(read(USERS))["users"] if u["name"] == "webui"][0]
    check(code == 0 and "pg-shop: the server answers and knows the chat (https://localhost:8444/mcp)" in text and '"Помощник с базами" (office-agent): office-model with pg-shop' in text and
          "petrov (pg-shop)" in text and "estk_" not in text, "--database pg-shop: the chat reaches the server, the assistant is made, and the last lines say who may use it")
    check("the model office-model does not call tools: it answered by itself, without a tool" in text and "WARNING: the model office-model does not call tools" in text,
          "its model gets training tasks through the gateway; this one cannot work with tools, which is a warning")
    check(webui["access"] == ["llm", "pg-shop"] and g["chat_agents"] == [{"model": "office-agent", "servers": ["pg-shop"]}] and g["chat_steps"] == 30 and
          "\nCHAT_RESPONSE_MAX_TOOL_CALL_ITERATIONS=30\n" in env_text and '"access_grants":[{"principal_type":"user"' in env_text and mode(USERS) == "root:evidencestore 0640",
          "the chat's service may use the server; the gateway knows the assistant and its steps; the connection is there for everybody")
    admin = signin("admin@office.example", password)
    petrov_in_chat, sidorova = person(admin, "petrov", "user"), signin("sidorova@office.example", "Check-sidorova-1")
    check("Помощник с базами" in chat_call("/api/models", petrov_in_chat)[1], "an employee sees the assistant in the list of models")

    def agent_ask(token, content, chat_id="c1", answer="a1", after=""):
        code, text = chat_ask(token, "office-agent", content, chat_id=chat_id, id=answer, parent_id=after)
        return code, json.loads(text) if code == 200 else text

    code, v = agent_ask(petrov_in_chat, "[pg] подними цену 150 на один")
    n = [json.loads(line) for line in read(VAR + "/esmcp/pg-shop/receipts/receipts.jsonl").splitlines()][-1]["body"]
    check(code == 200 and len(v["tool_results"]) == 1 and (n["agent"], n["via"], n["session"], n["outcome"], n["rows"]) == ("petrov", "webui", "c1", "committed", 1),
          "asked in plain words, the assistant changes the database under the person's name: " + str(v)[:300])
    if psql is not None:
        check(psql("SELECT price FROM prices WHERE id = 150") == "101", "and the change is in the database")
    code, v = agent_ask(petrov_in_chat, "[pg] подними цену 150 на один", answer="a2")
    check(code == 200 and "again" in v["tool_results"][0] and (psql is None or psql("SELECT price FROM prices WHERE id = 150") == "101"),
          "the same question answered again, as «Try again» does, does not change it once more: " + str(v)[:300])
    code, v = agent_ask(petrov_in_chat, "[pg] и ещё на один", answer="a3", after="a2")
    check(code == 200 and (psql is None or psql("SELECT price FROM prices WHERE id = 150") == "102"), "the next question does: " + str(v)[:300])
    seen = len(SEEN)
    code, v = agent_ask(sidorova, "[pg] подними цену 150 на один", chat_id="c2")
    check(code == 403 and "вам не открыт" in v and "ИТ, вн. 204" in v and len(SEEN) == seen, "a person without the database: the model is not asked, and the words say whom to ask: " + str(v)[:300])
    gate_pid, before = pid("esgate"), [read(f) for f in (GATE, USERS, ETC + "/chat/open-webui.env")]
    code, text = run(chat)
    check(code == 0 and pid("esgate") == gate_pid and [read(f) for f in (GATE, USERS, ETC + "/chat/open-webui.env")] == before and "office-model with pg-shop, as before" in text and
          "work with tools?" not in text and "WARNING: the model office-model does not call tools" in text, "a run without parameters keeps it all: the model is not checked again, and the warning stays")
    # Сервер базы и чат ставят разные установщики: о переезде сервера чат сам не узнает.
    code, text = run(mcp, "--name", "pg-shop")
    check(code == 0 and "The chat:         its assistant works with this server too" in text, "install-mcp.sh says that the chat has this server")
    same = ["--name", "pg-shop", "--settings", pg if psql is None else live]
    code, text = run(mcp, *same, "--port", "8451")
    moved = code == 0 and "WARNING: the chat calls this server at its former address: run ./install-chat.sh again" in text
    code, text = run(chat)
    check(moved and code == 0 and "pg-shop: the server answers and knows the chat (https://localhost:8451/mcp)" in text,
          "a server that moved to another port: install-mcp.sh says that the chat calls the former one, and a run of install-chat.sh brings the new one")
    run(mcp, *same, "--port", "8444", quiet=True)
    write(ETC + "/chat/extra.env", read(ETC + "/chat/extra.env") + "TOOL_SERVER_CONNECTIONS=[]\n")
    code, text = run(chat)
    check(code == 0 and "WARNING: /etc/evidencestore/chat/extra.env has TOOL_SERVER_CONNECTIONS, and it wins" in text, "connections written by hand in extra.env win, and the last lines say so")
    write(ETC + "/chat/extra.env", read(ETC + "/chat/extra.env").replace("TOOL_SERVER_CONNECTIONS=[]\n", ""))
    before = [read(f) for f in (GATE, USERS, ETC + "/chat/chat.json", ETC + "/chat/open-webui.env")]
    code, text = run(chat, "--check-agent", "office-model")
    check(code == 4 and "the model office-model does not call tools" in text and [read(f) for f in (GATE, USERS, ETC + "/chat/chat.json", ETC + "/chat/open-webui.env")] == before,
          "--check-agent asks a model and changes nothing")
    code, text = run(chat, "--no-database", "pg-shop")
    webui, g = [u for u in json.loads(read(USERS))["users"] if u["name"] == "webui"][0], json.loads(read(GATE))
    check(code == 0 and "has no server left and is switched off" in text and webui["access"] == ["llm"] and "chat_agents" not in g and "chat_steps" not in g and
          "TOOL_SERVER_CONNECTIONS" not in read(ETC + "/chat/open-webui.env"), "--no-database takes it all off")
    admin = signin("admin@office.example", password)
    check("office-agent" not in chat_call("/api/models", admin)[1], "and the assistant is gone from the list")
    run("systemctl", "stop", "esmcp-pg-shop", quiet=True)
    code, text = run(chat, "--database", "pg-shop")
    check(code != 0 and "pg-shop: NO answer from https://localhost:8444/mcp" in text and "does not reach pg-shop" in text and active("eschat"),
          "a server that does not answer: the chat runs, and the installer ends with an error that names it")
    run("systemctl", "start", "esmcp-pg-shop", quiet=True)
    code, text = run(chat, "--no-database", "pg-shop")
    run("/usr/local/bin/esgate", "users", "set", "-name", "petrov", "-email", "", quiet=True)
    check(code == 0 and waits(lambda: tools(petrov) is not None), "the server is back, and the chat is without it again")
    # Вход учётной записью компании (п. 158). Вход — подставной (chat-stub/signin.py), с
    # сертификатом своего УЦ, как у сервера внутри офиса. Пароли закрываются, только когда
    # он чату отвечает.
    sys.path.insert(0, ROOT + "/scripts/chat-stub")
    sys.dont_write_bytecode = True
    import signin as company
    idp, login = work + "/signin", "https://localhost:9447"
    run("/usr/local/bin/esgate", "cert", "-name", "localhost", "-dir", idp + "/tls", quiet=True)
    back = CHAT + "/oauth/oidc/callback"
    company.setup(idp, idp + "/tls/gate.crt", idp + "/tls/gate.key", ["https://chat.elsewhere.example/oauth/oidc/callback"],
                  {"admin": "admin@office.example", "sidorova": "Sidorova@office.example", "aliyev": "aliyev@office.example", "guest": "guest@elsewhere.example", "novikova": "novikova@office.example"})
    provider = company.start(idp)
    CHAT_FILES = (GATE, USERS, ETC + "/chat/chat.json", ETC + "/chat/open-webui.env")
    bundle = work + "/browser.crt"
    write(bundle, pem(CA) + pem(idp + "/tls/office-ca.crt"))

    def comes(who, way="oidc"):
        return company.browse(CHAT, way, who, bundle)

    before = [read(f) for f in CHAT_FILES]
    same = lambda: [read(f) for f in CHAT_FILES] == before and not os.path.exists(ETC + "/chat/sso.secret")
    sso = ["--sso", "oidc", "--sso-url", login, "--sso-client-id", "chat", "--sso-secret", idp + "/client.secret"]
    code, text = run(chat, "--domain", "gmail.com")
    check(code != 0 and "a public mail service: anybody can open a mailbox there" in text and same(), "a public mail service is no domain of the company (P-1164)")
    code, text = run(chat, "--sso", "oidc", "--sso-url", login)
    check(code != 0 and "needs --sso-client-id and --sso-secret" in text and back in text and same(), "the company's sign-in without the chat's number there is refused, with the address of return to register")
    code, text = run(chat, "--sso", "microsoft", "--sso-client-id", "chat", "--sso-secret", idp + "/client.secret", "--sso-tenant", "common")
    check(code != 0 and "a sign-in shared by all companies" in text and same(), "a sign-in that lets in accounts of any company is refused")
    code, text = run(chat, "--signup", *sso)
    check(code != 0 and "--sso and --signup together" in text and same(), "so are --sso and --signup together")
    code, text = run(chat, *sso)
    check(code != 0 and "its certificate is not trusted here" in text and "update-ca-certificates" in text and same(), "a sign-in whose certificate the machine does not trust is refused, with what to do")
    write("/usr/local/share/ca-certificates/es-check-signin.crt", pem(idp + "/tls/office-ca.crt"))
    run("update-ca-certificates", quiet=True)
    code, text = run(chat, *sso)
    check(code != 0 and "does not take the chat's address of return (400). Register it there, exactly so: " + back in text and same(), "an address of return the sign-in does not know: refused, with the address")
    v = json.loads(read(idp + "/signin.json"))
    v["clients"]["chat"]["redirects"].append(back)
    company.write(idp, dict(v, plain="login.office.example"))
    code, text = run(chat, *sso)
    check(code != 0 and "names addresses without TLS (authorization_endpoint http://login.office.example/stub/authorize" in text and "KC_HOSTNAME" in text and same(),
          "a sign-in whose own addresses are without TLS is refused before the secret goes there (P-1185)")
    company.write(idp, v)
    write(idp + "/wrong.secret", "another secret\n")
    code, text = run(chat, *sso[:-1], idp + "/wrong.secret")
    check(code != 0 and "does not take the chat with this --sso-client-id and --sso-secret: invalid_client" in text and same() and signin("admin@office.example", password) != "",
          "a wrong secret: refused, and the passwords stay open")
    # Скрипт до входа доходит, а сам чат — нет: здесь — строкой в extra.env, в офисе — прокси
    # или имя, которых контейнер не знает.
    was_extra = read(ETC + "/chat/extra.env")
    write(ETC + "/chat/extra.env", was_extra + "OPENID_PROVIDER_URL=https://localhost:9/.well-known/openid-configuration\n")
    code, text = run(chat, *sso)
    check(code != 0 and "the chat does not reach the company's sign-in, so its passwords are open again: its button for the company's account answers 500" in text and
          signin("admin@office.example", password) != "" and "sso" not in json.loads(read(ETC + "/chat/chat.json")) and "OAUTH" not in read(ETC + "/chat/open-webui.env"),
          "the script reaches the sign-in and the chat itself does not: the passwords open again, and the reason is named")
    write(ETC + "/chat/extra.env", was_extra)
    was = {u["email"]: u["id"] for u in json.loads(chat_call("/api/v1/users/all", signin("admin@office.example", password))[1])["users"] if u["role"] != "pending"}
    code, text = run(chat, *sso)
    env_text, gate_pid = read(ETC + "/chat/open-webui.env"), pid("esgate")
    check(code == 0 and "it answers, it knows the chat and its secret, and takes the address of return " + back in text and "its button for the company's account leads to localhost" in text and "The chat's passwords are closed; --no-sso opens them again" in text and
          "the sign-ins opened before are ended, %d in all" % len(was) in text and "NOW: sign in as an administrator" in text and "the secret of the chat" not in text,
          "--sso turns the company's sign-in on: it is tried first, the address of return is printed, the sign-ins opened by password are ended")
    check("the accounts that waited for approval are deleted, 2 in all (waiting@office.example, visitor@mail.example)" in text,
          "accounts that waited for approval are deleted: nobody had checked whose email they named (P-1183)")
    check(mode(ETC + "/chat/sso.secret") == "root:root 0600" and mode(ETC + "/chat/open-webui.env") == "root:root 0600" and "\nOAUTH_ALLOWED_DOMAINS=office.example\n" in env_text and
          "\nENABLE_PASSWORD_AUTH=False\n" in env_text and "\nDEFAULT_USER_ROLE=user\n" in env_text and "\nJWT_EXPIRES_IN=24h\n" in env_text, "the secret is root's alone; the chat's settings close the passwords and let in the company's domain")
    code, text = chat_call("/api/v1/auths/signin", body={"email": "admin@office.example", "password": password})
    check(code == 403, "nobody signs in by password any more, not even past the page")

    def me(token):
        code, text = chat_call("/api/v1/auths/", token)
        return json.loads(text) if code == 200 else {}

    (a, how_a), (b, how_b), (c, how_c), (d, how_d), (_, how_n) = comes("admin"), comes("sidorova"), comes("aliyev"), comes("guest"), comes("novikova")
    check(how_a == "in" and me(a) == dict(me(a), role="admin", id=was["admin@office.example"]), "the administrator comes in with the company's account, as the administrator: " + how_a)
    check(how_b == "in" and me(b).get("id") == was["sidorova@office.example"], "an account made by password earlier opens to its person: " + how_b)
    check(how_c == "in" and me(c).get("role") == "user", "a new person of the company's domain comes in at once: " + how_c)
    check(d == "" and how_d.startswith("error: "), "a person of another domain does not: " + how_d)
    code, text = chat_ask(c, "office-model", "вопрос после входа компании")
    check(code == 200 and "вопрос после входа компании" in SEEN[-1]["body"], "and asks the office's model: the gateway knows them by the domain")
    before = [read(f) for f in CHAT_FILES]
    v2 = json.loads(read(ETC + "/chat/chat.json"))
    ended = v2.pop("sso_ended", "")
    write(ETC + "/chat/chat.json", json.dumps(v2, ensure_ascii=False, indent=2) + "\n")
    code, text = run(chat)
    check(ended == "1" and code == 0 and "the sign-ins opened before are ended, " in text and "NOW: sign in as an administrator" in text and comes("aliyev")[1] == "in",
          "a first run that broke off before it had ended the old sign-ins: the next one ends them")
    # Опечатка на повторном запуске закрыла бы чат всем: прежний вход остаётся (P-1181).
    stays = [read(f) for f in CHAT_FILES]
    for wrong, why in (["--sso-client-id", "chta"], "invalid_client"), (["--sso-url", login + "/nowhere"], "does not describe a sign-in"), (["--domain", "ofice.example"], "no administrator of the chat has an email of ofice.example"):
        code, text = run(chat, "--sso", "oidc", *wrong)
        check(code != 0 and why in text and "nothing is changed, so people sign in as before" in text and [read(f) for f in CHAT_FILES] == stays and comes("aliyev")[1] == "in",
              "a slip in %s of the company's sign-in: refused, and people sign in as before (P-1181)" % wrong[0])
    code, text = run(chat)
    check(code == 0 and [read(f) for f in CHAT_FILES] == before and pid("esgate") == gate_pid and "the sign-ins opened before are ended" not in text and "NOW: sign in" not in text and
          comes("aliyev")[1] == "in", "a run without parameters keeps the sign-in, its number and its secret")
    write(ETC + "/chat/extra.env", read(ETC + "/chat/extra.env") + "ENABLE_PASSWORD_AUTH=True\n")
    provider.terminate()
    provider.wait()
    code, text = run(chat)
    check(code == 0 and "WARNING: the company's sign-in did not pass the check" in text and "does not answer as a sign-in" in text and active("eschat"), "the sign-in is away for a while: a later run says so and goes on")
    code, text = run(chat, "--sso", "oidc", "--sso-client-id", "chat", "--sso-url", login, "--sso-secret", idp + "/client.secret")
    check(code == 0 and "WARNING: the company's sign-in did not pass the check" in text and active("eschat"), "so does a run that names the same sign-in again, as install.sh does")
    check("WARNING: /etc/evidencestore/chat/extra.env has ENABLE_PASSWORD_AUTH, and it wins over what this script set" in text, "passwords opened by hand in extra.env win, and the last lines say so")
    write(ETC + "/chat/extra.env", read(ETC + "/chat/extra.env").replace("ENABLE_PASSWORD_AUTH=True\n", ""))
    code, text = run(chat, "--no-sso")
    check(code == 0 and "by password again, those people had before" in text and signin("admin@office.example", password) != "" and comes("aliyev")[1].startswith("404") and
          "OAUTH" not in read(ETC + "/chat/open-webui.env"), "--no-sso opens the passwords again, also while the sign-in is away, and closes the company's")
    # Пока люди заводили записи сами, чужую почту мог назвать кто угодно, а запись потом
    # открылась бы и настоящему человеку, и ему (P-1183).
    check(how_n == "in" and signin("novikova@office.example", "Check-novikova-1") == "" and "so the old passwords of these accounts open nothing: " in text and "novikova@office.example" in text.split("open nothing: ")[-1].splitlines()[0],
          "an account a person had registered and then came to by the company's sign-in: the password it was registered with opens it no more")
    check(signin("kozlov@office.example", "Check-kozlov-1") != "", "who never came by the company's sign-in signs in with their password again")
    provider = company.start(idp)

    # Новый пароль даёт администратор, и вход, который не заработал, его уже не отнимает. А
    # запуск, оборванный до того, как прежние забыты, доделывает следующий.
    def anew(email, new):
        a = signin("admin@office.example", password)
        number = next(u["id"] for u in json.loads(chat_call("/api/v1/users/all", a)[1])["users"] if u["email"] == email)
        return chat_call("/api/v1/users/%s/update" % number, a, {"password": new})[0] == 200 and signin(email, new) != ""

    write(ETC + "/chat/extra.env", was_extra + "OPENID_PROVIDER_URL=https://localhost:9/.well-known/openid-configuration\n")
    given = anew("novikova@office.example", "Check-novikova-2")
    code, text = run(chat, *sso)
    check(given and code != 0 and "so its passwords are open again" in text and signin("novikova@office.example", "Check-novikova-2") != "", "the company's sign-in is tried again and does not work: nobody loses the password an administrator has given them")
    write(ETC + "/chat/extra.env", was_extra)
    done = json.loads(read(ETC + "/chat/chat.json"))
    write(ETC + "/chat/chat.json", json.dumps(dict(done, forget="1"), ensure_ascii=False, indent=2) + "\n")
    code, text = run(chat)
    check(done["forget"] == "0" and code == 0 and "novikova@office.example" in text.split("open nothing: ")[-1].splitlines()[0] and signin("novikova@office.example", "Check-novikova-2") == "" and json.loads(read(ETC + "/chat/chat.json"))["forget"] == "0",
          "a run that broke off before it had taken the old passwords away: the next one does it, and says whose")

    # Публичная почта, которую прежний выпуск записал доменом компании: чат с ней работает
    # дальше, а завести службу заново с ней нельзя — и тогда служба остаётся на месте.
    was_users, was_chat = read(USERS), read(ETC + "/chat/chat.json")
    for path, text in ((USERS, was_users), (ETC + "/chat/chat.json", was_chat)):
        write(path, re.sub(r'("domain": ?)"office\.example"', r'\1"gmail.com"', text))
    old_list = read(USERS)
    code, text = run(chat)
    check(old_list != was_users and code == 0 and "WARNING: the chat's people come by the domain gmail.com, a public mail service" in text and read(USERS) == old_list,
          "a public domain that an earlier release wrote down: the chat works on, with a warning")
    code, text = run(chat, "--force")
    check(code != 0 and "gmail.com is a public mail service: it is no longer taken for the company's domain" in text and read(USERS) == old_list and active("eschat") and active("esgate"),
          "--force would have to write it anew: it stops before it takes the chat's service off the list")
    write(USERS, was_users)
    write(ETC + "/chat/chat.json", was_chat)

    # Личные почты: домена у людей нет, шлюз пускает только тех, кто в списке, а в чате
    # каждый ждёт администратора.
    v["people"]["akhmetov"] = {"sub": "id-of-akhmetov", "email": "akhmetov@gmail.com", "name": "Akhmetov"}
    company.write(idp, v)
    code, text = run(chat, "--sso", "oidc", "--no-domain")
    webui = [u for u in json.loads(read(USERS))["users"] if u["name"] == "webui"][0]
    boss = [u for u in json.loads(read(USERS))["users"] if u.get("email") == "admin@office.example"]
    check(code == 0 and "domain" not in webui and "OAUTH_ALLOWED_DOMAINS" not in read(ETC + "/chat/open-webui.env") and "\nDEFAULT_USER_ROLE=pending\n" in read(ETC + "/chat/open-webui.env"),
          "--sso again without its number, and --no-domain: the service names only people on the users file, and a new account waits")
    check(len(boss) == 1 and boss[0]["name"] == "admin" and boss[0]["access"] == ["llm"] and "is on the users file as admin" in text and "estk_" not in text and mode(USERS) == "root:evidencestore 0640",
          "the chat's administrator is put on the users file, for the gateway lets in nobody else")
    a, (e, how_e) = comes("admin")[0], comes("akhmetov")
    check(how_e == "in" and me(e).get("role") == "pending" and chat_ask(e, "office-model", "вопрос до одобрения")[0] in (401, 403), "a person with a mailbox of their own waits for approval: " + how_e)
    chat_call("/api/v1/users/%s/update" % me(e)["id"], a, {"role": "user", "name": "Akhmetov", "email": "akhmetov@gmail.com", "profile_image_url": "/user.png"})

    def refused():  # список людей шлюз перечитывает раз в 10 секунд, до них служба называет людей по прежней записи
        code, text = chat_ask(e, "office-model", "вопрос без записи в списке")
        return code == 403 and "ИТ, вн. 204" in text

    check(waits(refused), "approved in the chat, and not on the users file: the gateway refuses, in the chat's language")
    seen = len(SEEN)
    check(refused() and len(SEEN) == seen, "and the model does not see the question")
    code, _ = run("/usr/local/bin/esgate", "users", "add", "-name", "akhmetov", "-email", "akhmetov@gmail.com", "-access", "llm", quiet=True)
    check(code == 0 and waits(lambda: chat_ask(e, "office-model", "вопрос после записи")[0] == 200), "on the list, they ask")
    code, text = run("/usr/local/bin/esgate", "users", "revoke", "-name", "akhmetov")
    check(code == 0 and "note:" not in text and waits(lambda: chat_ask(e, "office-model", "вопрос уволенного")[0] == 403), "off the list, they do not: without a domain the list alone decides")

    code, text = run(chat, "--no-sso", "--domain", "office.example")
    webui = [u for u in json.loads(read(USERS))["users"] if u["name"] == "webui"][0]
    check(code == 0 and webui["domain"] == "office.example" and signin("admin@office.example", password) != "", "and all of it goes back: the domain and the passwords")
    code, text = run("/usr/local/bin/esgate", "users", "revoke", "-name", "admin")
    check(code == 0 and "note: webui names people by any email of office.example, on the list or not" in text and "the role pending" in text,
          "a person of the domain taken off the list still reaches the models through the chat, and the command says so (P-1165)")
    provider.terminate()
    provider.wait()
    os.unlink("/usr/local/share/ca-certificates/es-check-signin.crt")
    run("update-ca-certificates", "--fresh", quiet=True)

    # Чат, который остался на Open WebUI с известными дырами (P-1198): это говорят и его
    # установщик, и --status. Образ — тот же, под именем старого.
    office, holes, old = os.path.join(ROOT, "deploy/linux/install.sh"), "known security holes", "es-check/open-webui:v0.14.0"
    now = re.search(r'(?m)^IMAGE = "(\S+)"', read(chat))[1]
    run("docker", "tag", image, old, quiet=True)
    named, later = run(chat, "--image", old), run(chat)
    check(named[0] == later[0] == 0 and holes not in named[1] and "NOTE: the chat stays at the image of the last run, %s;" % old in later[1] and
          "has known security holes: move it. --image %s moves the chat to it" % now in later[1], "a chat on a version of Open WebUI with known security holes: a later run says so, and how to move it")
    code, text = run(office, "--status", quiet=True)
    check(code != 0 and re.search(r"(?m)^ok +chat .*Open WebUI 0\.14\.0 has known security holes: .*--image %s$" % re.escape(now), text) and "the chat's version" in text.splitlines()[-1], "and so does --status")
    code, text = run(chat, "--image", image)
    check(code == 0 and holes not in text + run(office, "--status", quiet=True)[1], "on another image nobody says it")

    # Локальная модель установщиком сервера — после чата: маршруты чата
    # остаются, как их записал его установщик.
    code, text = run(install, "--local-model", "http://localhost:18080/", "--private-model", "gpt-check")
    by_path = {r["path"]: r for r in json.loads(read(GATE))["routes"]}
    check(code == 0 and by_path["/local"] == {"path": "/local", "api": "openai", "upstream": "http://127.0.0.1:18080/v1", "local": True} and
          by_path["/cloud"]["private"] == "http://127.0.0.1:18080/v1" and by_path["/cloud"]["private_model"] == "office-model" and active("esgate"),
          "install-server.sh --local-model leaves the chat's routes as the chat's installer wrote them")
    check([by_path[p].get("private_model") for p in ("/anthropic", "/openai", "/chatgpt")] == ["gpt-check"] * 3 and
          by_path["/chatgpt"]["private"] == "http://localhost:18080/v1",
          "and names its own model on the agents' routes, whatever the chat's routes name")
    check("The chat:         " + CHAT in text, "and its last lines name the chat's address")

    # Слова компании — общие для обоих установщиков (P-865): ни один не
    # стирает слов другого, убираются только свои прежние; запрос агента со
    # словом сервера после установщика чата идёт к локальной модели.
    def terms():
        return json.loads(read(GATE)).get("private", {}).get("terms")

    code, text = run(chat, "--term", "Проект Север")
    check(code == 0 and terms() == [term, "Проект Север"] and
          "the private check looks for the words %s, Проект Север (this script's: Проект Север; install-server.sh's: %s)" % (term, term) in text,
          "the chat's word is added to the server's, not put in its place, and the line says whose each word is")
    # Маршруты агентов после --force (5d) — облака настоящие и отсюда
    # недоступны: ответ 200 только от локальной модели (18080), под её именем.
    code, _ = ask("договор с " + term + " после чата", extra={"x-claude-code-session-id": "words-session"})
    check(code == 200 and SEEN[-1]["port"] == 18080 and json.loads(SEEN[-1]["body"])["model"] == "gpt-check" and term in SEEN[-1]["body"],
          "an agent's request with the server's word still goes to the local model")
    code, text = run(install, "--local-model", "http://localhost:18080/", "--private-model", "gpt-check", "--term", "Romashka LLP")
    check(code == 0 and terms() == ["Проект Север", "Romashka LLP"] and mode(ETC + "/server-terms.json") == "root:root 0600",
          "the server's new word takes the place of its own old one, the chat's word stays; the server's words are root's alone")
    code, text = run(chat)
    check(code == 0 and terms() == ["Проект Север", "Romashka LLP"], "a run of the chat's installer without words keeps the server's")
    code, text = run(install, "--local-model", "http://localhost:18080/", "--private-model", "gpt-check", "--no-term")
    check(code == 0 and terms() == ["Проект Север"] and json.loads(read(ETC + "/server-terms.json")) == {"terms": []},
          "install-server.sh --no-term takes off its own words, the chat's stay")

    # Установка прежними скриптами: server-terms.json не было, а слово сервера
    # есть и в списке чата. Чат его не снимает и говорит почему; первый запуск
    # сервера берёт слова проверки себе, --term даёт его список.
    os.remove(ETC + "/server-terms.json")
    g = json.loads(read(GATE))
    g["private"]["terms"] = ["Проект Север", "Romashka LLP"]
    write(GATE, json.dumps(g, ensure_ascii=False, indent=2) + "\n")
    c = json.loads(read(ETC + "/chat/chat.json"))
    c["terms"] = ["Проект Север", "Romashka LLP"]
    write(ETC + "/chat/chat.json", json.dumps(c, ensure_ascii=False, indent=2) + "\n")
    code, text = run(chat, "--term", "Проект Север")
    check(code == 0 and terms() == ["Проект Север", "Romashka LLP"] and "install-server.sh has not recorded its own words on this machine yet" in text,
          "an installation older than server-terms.json: the chat takes off no word that may be the server's, and says so")
    code, text = run(install, "--local-model", "http://localhost:18080/", "--private-model", "gpt-check")
    check(code == 0 and json.loads(read(ETC + "/server-terms.json")) == {"terms": ["Проект Север", "Romashka LLP"]} and
          mode(ETC + "/server-terms.json") == "root:root 0600" and "are kept as this script's words" in text,
          "the server's next run keeps the words of the check as its own, and says so")
    code, text = run(install, "--local-model", "http://localhost:18080/", "--private-model", "gpt-check", "--term", "Romashka LLP")
    check(code == 0 and terms() == ["Проект Север", "Romashka LLP"] and json.loads(read(ETC + "/server-terms.json")) == {"terms": ["Romashka LLP"]},
          "its run with --term gives its list, and the chat's word stays")

    # Адреса службы чата — те, с которых чат приходит к шлюзу (P-868): запись
    # с прежними (адрес шлюза сменился) повторный запуск исправляет, токен
    # службы тот же, и чат снова ходит через шлюз.
    u = json.loads(read(USERS))
    svc = next(x for x in u["users"] if x["name"] == "webui")
    token_sum = svc["token_sha256"]
    svc["from"] = ["10.9.9.9"]
    write(USERS, json.dumps(u, ensure_ascii=False, indent=2) + "\n")
    code, text = run(chat)
    svc = next(x for x in json.loads(read(USERS))["users"] if x["name"] == "webui")
    check(code == 0 and svc["from"] == ["127.0.0.1", "::1"] and svc["token_sha256"] == token_sum and mode(USERS) == "root:evidencestore 0640" and
          "comes from 127.0.0.1,::1 now, in place of 10.9.9.9" in text, "a run again puts the chat's service back to the addresses it comes from, with its token")
    # Список, расширенный руками и пускающий адреса чата, остаётся.
    u = json.loads(read(USERS))
    next(x for x in u["users"] if x["name"] == "webui")["from"] = ["127.0.0.0/8", "::1", "10.0.0.5"]
    write(USERS, json.dumps(u, ensure_ascii=False, indent=2) + "\n")
    code, text = run(chat)
    svc = next(x for x in json.loads(read(USERS))["users"] if x["name"] == "webui")
    check(code == 0 and svc["from"] == ["127.0.0.0/8", "::1", "10.0.0.5"] and "comes from" not in text,
          "addresses added by hand that let the chat in stay")
    # Ключ своей модели шлюз читает только при запуске: с новым его перезапускают (P-1193).
    write(work + "/new.key", "sk-new-check\n")
    gate_pid = pid("esgate")
    code, text = run(chat, "--local-model-key", work + "/new.key")
    asked, _ = ask("Проект Север, новый ключ", extra={"x-claude-code-session-id": "key-session"})
    check(code == 0 and "sk-new-check" not in text and pid("esgate") != gate_pid and asked == 200 and SEEN[-1]["port"] == 18080 and SEEN[-1]["auth"] == "Bearer sk-new-check", "a new key of the local model reaches the gateway at once")
    gate_pid = pid("esgate")
    code, text = run(chat, "--local-model-key", work + "/new.key")
    check(code == 0 and pid("esgate") == gate_pid, "the same key once more restarts nothing")

    # Прокси в окружении (P-876): помощники установщиков идут к адресам этой
    # машины мимо него — прокси на неработающем порту им не мешает, и ключ
    # локальной модели ему не уходит.
    proxies = ["env", "-u", "no_proxy", "-u", "NO_PROXY", "http_proxy=http://127.0.0.1:9", "https_proxy=http://127.0.0.1:9",
               "HTTP_PROXY=http://127.0.0.1:9", "HTTPS_PROXY=http://127.0.0.1:9"]
    code, text = run(*proxies, install, "--local-model", "http://localhost:18080/", "--private-model", "gpt-check")
    check(code == 0 and "does not give its list" not in text,
          "install-server.sh reaches the local model on this machine past a proxy of the environment")
    code, text = run(*proxies, chat)
    check(code == 0 and "does not answer on port" not in text, "install-chat.sh reaches the chat on this machine past a proxy of the environment")
    admin = signin("admin@office.example", password)
    check(chat_ask(admin, "office-model", "вопрос после смены адреса")[0] == 200, "and the chat asks through the gateway again")

    # Политика страницы — в extra.env, если администратор решил иначе; пустая её снимает.
    own_extra = read(ETC + "/chat/extra.env")
    write(ETC + "/chat/extra.env", own_extra + "CONTENT_SECURITY_POLICY=\n")
    code, text = run(chat)
    with urllib.request.urlopen(CHAT + "/", context=TLS, timeout=60) as r:
        policy = r.headers["Content-Security-Policy"]
    check(code == 0 and policy is None and "WARNING: /etc/evidencestore/chat/extra.env has CONTENT_SECURITY_POLICY, and it wins" in text, "an empty CONTENT_SECURITY_POLICY in extra.env turns the page's policy off, and the last lines say what that opens")
    write(ETC + "/chat/extra.env", own_extra)

    # Docker остановили и запустили, как его обновляет пакет: чат встаёт вслед за ним (P-1190).
    run("systemctl", "stop", "docker.socket", "docker", quiet=True)
    down = not active("eschat")
    run("systemctl", "start", "docker", quiet=True)
    check(down and waits(lambda: active("eschat"), 60) and waits(lambda: chat_call("/health")[0] == 200, 60), "Docker is stopped and started: the chat comes back with it")

    # Первый запуск, который сорвался (P-1176, P-1180): в чате ещё никого. Без имени первого
    # администратора им стал бы первый, кто откроет страницу, поэтому такой чат не
    # запускается, а с именем — запускается и без установщика.
    FIRST = ETC + "/chat/first-admin.env"

    def nobody():
        run("systemctl", "stop", "eschat", quiet=True)
        for f in glob.glob(VAR + "/chat/webui.db*") + [FIRST]:
            os.path.exists(f) and os.remove(f)
        run("systemctl", "reset-failed", "eschat", quiet=True)

    def in_base():
        c = sqlite3.connect("file:%s/chat/webui.db?mode=ro" % VAR, uri=True)
        try:
            return [tuple(r) for r in c.execute("SELECT email, role FROM user")]
        except sqlite3.Error:
            return []
        finally:
            c.close()

    def anybody():
        return os.path.exists(VAR + "/chat/webui.db") and in_base() != []

    alone = [("admin@office.example", "admin")]
    check(mode(FIRST) == "root:root 0600" and password in read(FIRST) and "# shown" in read(FIRST), "until it is changed, the first administrator's password is kept for root alone")
    nobody()
    run("systemctl", "start", "eschat", quiet=True)
    check(waits(lambda: run("systemctl", "is-failed", "eschat", quiet=True)[0] == 0) and "nobody has an account in the chat" in run("journalctl", "-u", "eschat", "-n", "20", "--no-pager", "-o", "cat", quiet=True)[1] and
          fetch(CHAT + "/health")[0] == 0, "a chat with nobody in it and no name of its first administrator does not start: the first to open the page would become one")
    if image == "es-check-chat:1":
        write(ETC + "/chat/extra.env", own_extra + "STUB_DIES=1\n")
        code, text = run(chat)
        said = re.search(r"the first administrator of the chat is (\S+) with the password (\S+) \(change it after the first sign-in\)", text)
        check(code != 0 and "eschat does not run" in text and said is not None and in_base() == [] and "WEBUI_ADMIN" not in read(ETC + "/chat/open-webui.env"),
              "the chat falls at its first start, with its database made and nobody in it: the script says so, and names the password")
        write(ETC + "/chat/extra.env", own_extra)
        run("systemctl", "reset-failed", "eschat", quiet=True)
        run("systemctl", "start", "eschat", quiet=True)
        check(waits(lambda: chat_call("/health")[0] == 200, 60) and signup("visitor")[0] == 403 and in_base() == alone and signin(said[1], said[2]) != "",
              "started again, by itself, it has the administrator it was given, and whoever comes first does not become one")
        code, text = run(chat)
        check(code == 0 and "password (shown only now; change it after the first sign-in): " + said[2] in text, "the next run shows the password once more: the last one broke off")
    # Заведя первого администратора, Open WebUI закрывает регистрацию до следующего запуска.
    nobody()
    code, text = run(chat, "--signup")
    code2, new = signup("earlybird")
    check(code == 0 and code2 == 200 and new.get("role") == "pending", "--signup at a first run: people can register at once, and not only after the next restart")
    run(chat, "--no-signup", quiet=True)
    nobody()
    check(killed(anybody) and in_base() == alone, "a first run is killed as soon as the chat has its administrator, before the password is shown")
    code, text = run(chat)
    password = (re.search(r"change it after the first sign-in\): (\S+)", text) or ["", ""])[1]
    check(code == 0 and password != "" and signin("admin@office.example", password) != "", "the next run shows the password, and it opens the account")
    code, text = run(chat)
    check(code == 0 and "shown only now" not in text and password not in text and "The password of admin@office.example is the one the first run made" in text, "the run after that does not show it, and says where it is and that it is still the first one")
    admin = signin("admin@office.example", password)
    me_now = json.loads(chat_call("/api/v1/auths/", admin)[1])["id"]
    chat_call("/api/v1/users/%s/update" % me_now, admin, {"password": "Check-changed-1"})
    code, text = run(chat)
    check(code == 0 and not os.path.exists(FIRST) and signin("admin@office.example", "Check-changed-1") != "" and "first run made" not in text, "once it is changed, nothing keeps it")
    code, text = run(chat, "--remove")
    _, names = run("docker", "ps", "-a", "--format", "{{.Names}}", quiet=True)
    check(code == 0 and not active("eschat") and not os.path.exists(UNITS + "/eschat.service") and "evidencestore-chat" not in names and
          os.path.exists(VAR + "/chat/webui.db") and os.path.exists(ETC + "/chat/chat.json"), "install-chat.sh --remove deletes the service and the container; the data and the settings stay")
    if image == "es-check-chat:1":
        run("docker", "rmi", image, quiet=True)

# 5h. Система с HTTP API (DECISIONS, п. 130): тот же install-mcp.sh. Описание —
# готовое, из configs/systems; система — подставная amoCRM на 18082. Описание и
# ключ установщик кладёт рядом с настройками сервера, на их правах; предел по
# умолчанию — запись за действие и 50 в час.
LEAD = {"id": 410, "name": "Окна", "price": 1000, "status_id": 142001, "pipeline_id": 7, "responsible_user_id": 1}
CRM_KEYS = []


class CRM(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def answer(self, code, v):
        CRM_KEYS.append(self.headers.get("Authorization"))
        body = json.dumps(v).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.answer(*((200, LEAD) if self.path == "/api/v4/leads/410" else (404, {"title": "Not Found"})))

    def do_PATCH(self):
        LEAD.update(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
        self.answer(200, {"id": 410})


threading.Thread(target=ThreadingHTTPServer(("127.0.0.1", 18082), CRM).serve_forever, daemon=True).start()
crm, crm_etc = work + "/crm", ETC + "/esmcp/crm"
os.makedirs(crm + "/from")
shutil.copy(ROOT + "/configs/systems/amocrm.json", crm + "/from")
write(crm + "/from/token.txt", "first-key-of-the-check\n")
write(crm + "/mcp.json", json.dumps({"system": "http", "http": {"description": "from/amocrm.json", "base_url": "http://127.0.0.1:18082", "secrets": {"token": "from/token.txt"}}}))
code, out = run("/usr/local/bin/esgate", "users", "add", "-file", USERS, "-name", "kim", "-access", "crm", "-department", "Sales", quiet=True)
kim = out.strip().splitlines()[-1] if out.strip() else ""
code, text = run(mcp, "--name", "crm", "--settings", crm + "/mcp.json", "--port", "8448", "--loopback", "--title", "amoCRM", "--writers", "kim")
h = json.loads(read(crm_etc + "/mcp.json"))["http"] if code == 0 else {}
check(code == 0 and active("esmcp-crm") and h.get("description") == "system.json" and h.get("secrets") == {"token": "token.key"} and
      all(mode(crm_etc + "/" + f) == "root:esmcp-crm 0640" for f in ("mcp.json", "system.json", "token.key")) and
      read(crm_etc + "/system.json") == read(ROOT + "/configs/systems/amocrm.json") and "first-key" not in text,
      "a server for a system with an HTTP API: its description and key lie next to its settings, closed like them, and the key is not printed")
w = [x for x in json.loads(read(RULES))["rules"] if x["service"] == "crm"]
check(w == [{"service": "crm", "who": "crm-writers", "access": "write", "row_limit": 1, "window_rows": 50, "window": "1h", "actions_per_minute": 10, "log_reads": True},
            {"service": "crm", "who": "*", "access": "read", "log_reads": True}], "its rules: one record an action, 50 an hour")
check(code == 0 and json.loads(read(crm_etc + "/mcp.json")).get("approvals") == json.loads(read(mconf))["approvals"] and
      [x["name"] for x in json.loads(read(APPROVE))["servers"]] == [title, "1c-trade", "amoCRM"], "a server installed after the page follows it from its first start, with no approvals asked for")


def crm_call(name, args):
    code, text = fetch("http://127.0.0.1:8448/mcp", {"Content-Type": "application/json", "Accept": "application/json", "Authorization": "Bearer " + kim, "X-ES-Wait": "120"},
                       json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}}), tries=10)
    r = json.loads(text)["result"]
    return not r.get("isError"), r["content"][0]["text"]


ok, said = crm_call("update_lead", {"id": 410, "fields": {"price": 1500}, "reason": "доплата"})
check(ok and json.loads(said)["outcome"] == "committed" and LEAD["price"] == 1500 and CRM_KEYS[-1] == "Bearer first-key-of-the-check", "a change goes to the system with the key of the file, once, and is read back")


def crm_action():
    code, text = fetch("https://localhost:8096/api/actions?user=kim", auth)
    return next(iter(json.loads(text).get("actions") or []), None) if code == 200 else None


check(waits(lambda: crm_action() is not None) and crm_action()["outcome"] == "committed" and
      crm_action()["what"] == "id 410: price 1000 → 1500" and crm_action()["source"] == "amoCRM", "the manager's page shows what was there and what is there now")
write(crm_etc + "/token.key", "second-key-of-the-check")
crm_pid = pid("esmcp-crm")
check(crm_call("get_lead", {"id": 410})[0] and CRM_KEYS[-1] == "Bearer second-key-of-the-check" and pid("esmcp-crm") == crm_pid,
      "a new key written into its file goes with the next request, without a restart")
# Описание, которого сервер не примет: файлы — как были, а не новые наполовину.
files = {f: read(crm_etc + "/" + f) for f in sorted(os.listdir(crm_etc))}
write(crm + "/from/amocrm.json", read(crm + "/from/amocrm.json").replace('"kind": "update"', '"kind": "delete"'))
write(crm + "/from/token.txt", "third-key-of-the-check")
code, text = run(mcp, "--name", "crm", "--settings", crm + "/mcp.json")
check(code != 0 and "tools.update_lead.kind" in text and {f: read(crm_etc + "/" + f) for f in sorted(os.listdir(crm_etc))} == files and
      mode(crm_etc) == "root:esmcp-crm 0750" and mode(crm_etc + "/token.key") == "root:esmcp-crm 0640",
      "a description the server does not take: what is wrong is on the screen, and the settings, the description and the key are as they were")
os.remove(crm + "/from/token.txt")
code, text = run(mcp, "--name", "crm", "--settings", crm + "/mcp.json")
check(code != 0 and "from/token.txt" in text and {f: read(crm_etc + "/" + f) for f in sorted(os.listdir(crm_etc))} == files, "a file with a key that is not there is refused, nothing written")
code, text = run(mcp, "--name", "crm")
check(code == 0 and active("esmcp-crm") and crm_call("get_lead", {"id": 410})[0], "run again without --settings, the server runs with what it had")

# 5f. Сертификат. Имя, которого установленный сертификат не называет, —
# отказ, пока службы работают; --new-cert делает новый, с новым УЦ.
server_text, old_ca = read(SERVER), read(CA)
code, text = run(install, "--name", "gate.office.example")
check(code != 0 and "was made for localhost, 127.0.0.1" in text and "--new-cert" in text and read(SERVER) == server_text and active("esgate"),
      "a name the installed certificate does not have is refused, the services untouched")
code, text = run(install, "--name", "gate.office.example", "--name", "localhost", "--new-cert")
check(code == 0 and "gate.office.example: the certificate names it" in text and read(CA) != old_ca,
      "--new-cert makes a certificate for the names given, with a new CA")
s = json.loads(read(SERVER))
check(s["names"] == ["gate.office.example", "localhost"] and s["gateway"] == "https://gate.office.example:8443" and s["ca"] == CA,
      "the server file has the new names and the gateway's new address")
check("the page of approvals by this server's earlier name" in text and "./install-mcp.sh --name 1c-trade" in text and "./install-mcp.sh --name pg-shop" in text,
      "the servers whose link to the page of approvals has the earlier name are named")
code, text = run(mcp, "--name", "pg-shop")
urls = [json.loads(read(ETC + "/esmcp/%s/mcp.json" % n))["approvals"]["url"] for n in ("pg-shop", "1c-trade")]
check(code == 0 and urls == ["https://gate.office.example:8098/"] * 2 and active("esmcp-1c-trade"), "install-mcp.sh run again gives both the new address")
check("https://gate.office.example:8444/mcp" in text and "<this server" not in text, "its last lines name the server as the office does (P-1002)")
if os.path.exists(ETC + "/chat/chat.json"):
    check("The chat:         ./install-chat.sh --database pg-shop lets its people work with this server" in text, "and say how the chat gets it")
TLS = ssl.create_default_context(cafile=CA)
check(fetch("https://localhost:8443/healthz", tries=30)[0] == 200 and serves(ETC + "/tls/tls.crt", 8444) and serves(ETC + "/tls/tls.crt", 8098),
      "the gateway answers with the new certificate, and the MCP server and the page of approvals, which were running, take it without a restart")
# Новый файл сотруднику: ivanov решает на странице одобрений, и с его токеном
# файла нет (п. 146), а его агенту — с новым адресом и центром.
as_was = read(USERS)
code, out = run("/usr/local/bin/esgate", "users", "renew", "-name", "ivanov", "-setup", setup_file, quiet=True)
check(code != 0 and "ivanov may use approve, a page for people" in out and "esgate users add -name ivanov-agent -access llm -owner ivanov -setup" in out and
      read(USERS) == as_was and json.loads(read(setup_file))["token"] == ivanov, "a person who decides now gets no new file: the refusal names the command for their agent")
code, out = run("/usr/local/bin/esgate", "users", "add", "-name", "ivanov-agent", "-access", "llm", "-owner", "ivanov", "-setup", setup_file, quiet=True)
e = json.loads(read(setup_file))
check(code == 0 and e["name"] == "ivanov-agent" and e["gateway"] == "https://gate.office.example:8443" and e["ca"] == read(CA) and e["token"] != ivanov,
      "a new file carries the new address and the new CA")
run("/usr/local/bin/esgate", "users", "revoke", "-name", "ivanov-agent", quiet=True)
check(read(USERS) == as_was, "ivanov's agent is off the list again")

# Сертификат файлами, который имени сервера не называет: службы работают, а
# скрипт кончается отказом — клиенты такой сервер не примут.
other, le1, le2 = work + "/other", work + "/le1", work + "/le2"
for d, n in ((other, "other.example"), (le1, "le.example"), (le2, "le.example")):
    run(dist + "/esgate", "cert", "-name", n, "-dir", d, quiet=True)
code, text = run(install, "--tls-cert", other + "/gate.crt", "--tls-key", other + "/gate.key", "--name", "localhost")
check(code != 0 and "localhost: the certificate does NOT name it" in text and "the certificate does not fit" in text and
      active("esgate") and active("esview"), "a certificate that does not name the server: the script says so and exits with an error")
s = json.loads(read(SERVER))
check(s["tls"] == "files" and "ca" not in s and not os.path.exists(CA), "with a certificate given as files the server file names no CA, and the previous CA is gone")

# Сертификат от certbot: из его папки; имя сервера — имя сертификата.
certbot(1, le1)
code, text = run(install, "--letsencrypt", "le.example")
check(code == 0 and "le.example: the certificate names it" in text and "note: this machine does not trust the CA" in text,
      "--letsencrypt takes the certificate certbot keeps; a CA this machine does not know is a note, not an error")
s = json.loads(read(SERVER))
check(s["tls"] == "letsencrypt" and s["letsencrypt"] == LE + "/live/le.example" and s["names"] == ["le.example"] and
      s["gateway"] == "https://le.example:8443" and "ca" not in s, "the server file names certbot's certificate, and no CA for the employees' files")
check(mode(HOOK) == "root:root 0755" and served() == pem(le1 + "/gate.crt"), "the renewal hook is written, and the gateway serves certbot's certificate")
# Продление: certbot кладёт новую версию и зовёт крючок.
gate_pid = pid("esgate")
certbot(2, le2)
code, _ = run("env", "RENEWED_LINEAGE=" + LE + "/live/other.example", HOOK)
check(code == 0 and read(ETC + "/tls/tls.crt") == read(le1 + "/gate.crt"), "the hook leaves the renewal of another certificate alone")
code, _ = run("env", "RENEWED_LINEAGE=" + LE + "/live/le.example", "RENEWED_DOMAINS=le.example", HOOK)
check(code == 0 and read(ETC + "/tls/tls.crt") == read(le2 + "/gate.crt") and read(ETC + "/tls/tls.key") == read(le2 + "/gate.key") and
      mode(ETC + "/tls/tls.crt") == "root:evidencestore 0640" and mode(ETC + "/tls/tls.key") == "root:evidencestore 0640" and
      sorted(os.listdir(ETC + "/tls")) == ["tls.crt", "tls.key"], "after a renewal the hook puts the new certificate and key where the services read them, with the same rights")
check(serves(le2 + "/gate.crt") and serves(le2 + "/gate.crt", 8096) and serves(le2 + "/gate.crt", 8444) and serves(le2 + "/gate.crt", 8098) and pid("esgate") == gate_pid,
      "the gateway, both pages and the MCP server serve the renewed certificate without a restart")
# Сертификат больше не от certbot — крючок убирается; снова от него — пишется.
code, text = run(install, "--tls-cert", le2 + "/gate.crt", "--tls-key", le2 + "/gate.key")
check(code == 0 and not os.path.exists(HOOK) and json.loads(read(SERVER))["tls"] == "files", "with a certificate that is not certbot's the hook is deleted")
code, text = run(install, "--letsencrypt", "le.example")
check(code == 0 and os.path.exists(HOOK), "and written again with certbot's")
code, text = run(install)
check(code == 0 and os.path.exists(HOOK) and json.loads(read(SERVER)) == s, "a run without parameters keeps certbot's certificate, the hook and the server file")

# Новый сервер сразу с одобрениями, одной командой: правила пишет скрипт, и
# общий предел в них выше обычного — больше 50 строк смотрит человек.
fresh = work + "/pg-new.json"
write(fresh, '{"dsn": "host=127.0.0.1 port=9 user=esmcp_bot dbname=new sslmode=disable"}')
code, text = run(mcp, "--name", "pg-new", "--settings", fresh, "--port", "8446", "--title", "New", "--writers", "petrov", "--approve-over", "50")
w = [x for x in json.loads(read(RULES))["rules"] if x["service"] == "pg-new"]
check(code == 0 and w == [{"service": "pg-new", "who": "pg-new-writers", "access": "write", "row_limit": 1000, "approve_over": 50, "window_rows": 1000, "window": "1h", "actions_per_minute": 10, "log_reads": True},
                          {"service": "pg-new", "who": "*", "access": "read", "log_reads": True}] and
      [x["name"] for x in json.loads(read(APPROVE))["servers"]] == [title, "1c-trade", "amoCRM", "New"] and active("esmcp-pg-new") and active("esapprove"),
      "a new server with approvals in one command: its rule lets a person allow up to 1000 rows")

# 5i. Одобрение у системы с HTTP API (пп. 128–130): действие там меняет одну
# запись, поэтому годится только 0 — человек решает о каждом изменении. Он видит
# поле, что в нём было и что станет, а вызов агента ждёт и здесь.
as_was = [read(f) for f in (RULES, APPROVE, crm_etc + "/mcp.json")]
code, text = run(mcp, "--name", "crm", "--approve-over", "50", "--approvers", "petrova")
check(code != 0 and "with --approve-over 0 every change does" in text and [read(f) for f in (RULES, APPROVE, crm_etc + "/mcp.json")] == as_was and active("esmcp-crm"),
      "a number that would never ask anybody is refused for a system where an action changes one record")
code, text = run(mcp, "--name", "crm", "--approve-over", "0", "--approvers", "petrova")
w = [x for x in json.loads(read(RULES))["rules"] if x["service"] == "crm"]
check(code == 0 and w[0] == {"service": "crm", "who": "crm-writers", "access": "write", "row_limit": 1, "approve_over": 0, "window_rows": 50, "window": "1h", "actions_per_minute": 10, "log_reads": True} and
      "an agent changes nothing by itself, up to 1 with a person's approval" in text and [x["name"] for x in json.loads(read(APPROVE))["servers"]] == [title, "1c-trade", "amoCRM", "New"] and
      json.loads(read(crm_etc + "/mcp.json"))["approvals"]["url"] == "https://le.example:8098/", "with 0 every change of the CRM waits for a person, on the same page as the others")
loose = ssl.create_default_context()
loose.check_hostname, loose.verify_mode = False, ssl.CERT_NONE  # сертификат здесь — le.example
desk, sent = {"Authorization": "Bearer " + petrova, "Content-Type": "application/json"}, len(CRM_KEYS)
change = {"id": 410, "fields": {"price": 1700}, "reason": "скидка"}
ok, said = crm_call("update_lead", change)
found = re.search(r"https://le\.example:8098/#(\S+)", said)
check(not ok and "every change needs a person's approval" in said and "nothing was sent" in said and found is not None and LEAD["price"] == 1500 and len(CRM_KEYS) == sent + 1,
      "the CRM is only read, and the agent is given the page of the request")
number, got = found.group(1), []
call = threading.Thread(target=lambda: got.append(crm_call("update_lead", dict(change, approval=number))))
call.start()


def crm_request():
    code, text = fetch("https://localhost:8098/api/requests", desk, ctx=loose)
    return next((r for r in json.loads(text)["requests"] if r["id"] == number), None) if code == 200 else None


check(waits(lambda: crm_request() is not None) and crm_request()["status"] == "waiting" and not got and LEAD["price"] == 1500, "petrova sees the request, and the agent's call waits")
page = "https://localhost:8098/api/requests/" + crm_request()["ref"]
shown = json.loads(fetch(page, desk, ctx=loose)[1])
code, _ = fetch(page, desk, json.dumps({"allow": True, "sum": shown["sum"], "comment": ""}), ctx=loose)
call.join(60)
check(shown["change"]["record"] == "id 410" and shown["change"]["fields"] == [{"name": "price", "before": "1500", "after": "1700"}] and
      code == 200 and got and got[0][0] and json.loads(got[0][1])["outcome"] == "committed" and LEAD["price"] == 1700,
      "she sees the field, what was there and what will be, and allows it: the call that waited makes the change: " + (got[0][1][:80] if got else "nothing"))

# 5j. Хранилище улик (DECISIONS, п. 140). Сначала — на отдельной машине: обе
# здесь — эта.
TLS = loose
SETC, SVAR, CETC, CVAR = ETC + "/store", VAR + "/store", ETC + "/escollect", VAR + "/escollect"
code, text = run(store, "--database", "nope")
check(code != 0 and not os.path.exists(SETC) and not os.path.exists(CETC), "a database without its MCP server is refused, nothing written")
p = subprocess.run([store, "--describe"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
write(work + "/office.json", p.stdout)
names = ["esapprove", "esgate"] + ["esmcp-" + n for n in ("1c-trade", "crm", "pg-new", "pg-shop")]
check(p.returncode == 0 and all('"%s"' % n in p.stdout for n in names) and "PRIVATE" not in p.stdout and not os.path.exists(CETC),
      "--describe names every source of the office, nothing secret, and writes nothing")
tgz = work + "/office.tgz"
code, text = run(store, "--name", "127.0.0.1", "--sources", work + "/office.json", "--out", tgz, "--tsa", "local")
check(code == 0 and active("esstore") and not active("escollect") and mode(tgz) == "root:root 0600", "the store's machine: the store runs, and the bundle is root's alone")


def status(conf):
    code, text = run("/usr/local/bin/evidencestore", "status", "-config", conf, quiet=True)
    return {s["name"]: s["records"] for s in json.loads(text)["sources"]} if code == 0 else {}


def arrived(*sources):
    """Записи этих источников дошли до хранилища: сборщику нечего досылать."""
    for _ in range(60):
        records = status(SETC + "/evidencestore.json")
        if all(records.get(s) for s in sources):
            return True
        time.sleep(1)
    print(records)
    return False


# Хранилище ещё не отвечает (P-1132): сборщик ставится, работает и ждёт его, а
# установщик и состояние говорят, что он ничего не отправил. Поднялось — начинает
# сам, без перезапуска.
run("systemctl", "stop", "esstore", quiet=True)
code, text = run(store, "--bundle", tgz)
check(code != 0 and active("escollect") and "nothing is sent yet: escollect." in text and "waiting for the store" in text and "esmcp-crm" in text,
      "the office's machine: the store does not answer, --bundle installs the collector all the same and says that it waits")
code, text = run(os.path.join(ROOT, "deploy/linux/install.sh"), "--status")
check(code != 0 and re.search(r"(?m)^BAD +collector ", text) is not None and re.search(r"nothing of [^\n]*esgate[^\n]* is sent yet", text) is not None, "--status names the collector that has sent nothing")
was = pid("escollect")
run("systemctl", "start", "esstore", quiet=True)
check(arrived("esgate", "esapprove", "esmcp-crm") and pid("escollect") == was, "the store answers: the collector begins by itself, and the receipts of the gateway, of the approvals and of the CRM are in the store")
code, text = run(store, "--bundle", tgz)
check(code == 0 and active("escollect") and active("esstore"), "run again with the store there, it has nothing to say")
code, text = run(store, "--remove")
check(code == 0 and not active("esstore") and not active("escollect") and not os.path.exists("/usr/local/bin/evidencestore") and os.path.exists(SVAR) and os.path.exists(SETC),
      "install-store.sh --remove deletes the services and the programs, the records and the keys stay")
for d in (SETC, SVAR, CETC, CVAR):
    shutil.rmtree(d)

# На одной машине, одной командой; второй раз — то же, ничего не перезапуская.
code, text = run(store, "--tsa", "local")
check(code == 0 and active("esstore") and active("escollect") and "root of this machine can delete the store whole" in text, "one command puts the store and the collector on this machine and says what that does not protect from")
check(mode(SVAR) == "esstore:esstore 0700" and mode(CVAR) == "escollect:escollect 0700" and mode(CETC + "/pki/esgate.key") == "root:escollect 0640",
      "the records are the store's user's alone, the keys of the certificates are readable by the collector only")
check(arrived("esgate", "esmcp-pg-shop"), "the receipts are in the store")
was = pid("esstore"), pid("escollect")
code, _ = run(store)
check(code == 0 and (pid("esstore"), pid("escollect")) == was, "run again, it changes and restarts nothing")

if psql is not None:
    code, text = run(store, "--database", "pg-shop")
    check(code != 0 and "--tables" in text, "a database without its tables is refused")
    code, text = run(store, "--database", "pg-shop", "--tables", "public.prices", "--setup-db")
    check(code != 0 and "wal_level=replica" in text and "ALTER SYSTEM SET wal_level = logical" in text, "a database whose log cannot be read is refused, and what to set is said")
    psql("ALTER SYSTEM SET wal_level = logical")
    pg_ctl = sorted(glob.glob("/usr/lib/postgresql/*/bin/pg_ctl"))[-1]
    subprocess.run(["runuser", "-u", "postgres", "--", pg_ctl, "-D", work + "/pg/data", "-w", "-m", "fast", "restart"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd="/")
    code, text = run(store, "--database", "pg-shop", "--tables", "public.prices", "--setup-db")
    # Источник отката записал сборщику ещё прошлый запуск, который базу не взял:
    # перезапускает сборщик этот, иначе квитанции отката не дошли бы (P-1152).
    check(code == 0 and active("escollect-db-pg-shop") and "is prepared" in text and "== starting escollect escollect-db-pg-shop" in text and not os.path.exists(ETC + "/esundo/pg-shop-setup.sql"),
          "the database is prepared, its collector runs with that of the receipts, and the file with the passwords is gone")
    check(json.loads(read(mconf)).get("pg_source") == "db-pg-shop", "the server's receipts name the database's source")
    check(mode(ETC + "/esundo/pg-shop.json") == "root:root 0600" and mode(CETC + "/db-pg-shop.json") == "root:escollect 0640", "the undo's settings are root's alone")

    def index(name="index.jsonl"):
        path = CVAR + "/db-pg-shop/index/" + name
        return [json.loads(line) for line in read(path).splitlines()] if os.path.exists(path) else []

    def past():
        """Тревоги о правках мимо сервера; прочие — о прежних действиях агентов."""
        return [s["kind"] for x in index("alerts.jsonl") for s in x["signals"] if s["kind"] == "not-via-gateway"]

    said, bad = execute({"sql": "UPDATE prices SET price = 777 WHERE id <= 3", "reason": "a mistake"})
    xid = json.loads(said)["xid"] if not bad else "0"
    psql("UPDATE prices SET price = 5 WHERE id = 9")
    for _ in range(40):
        if any(str(x.get("xid")) == xid for x in index()):
            break
        time.sleep(1)
    mine = [x for x in index() if str(x.get("xid")) == xid]
    check(not bad and len(mine) == 1 and (mine[0].get("action") or {}).get("agent") == "petrov", "the agent's change is collected whole, with who made it: " + said[:80])
    check(not past(), "a change of the company's own application is no alert without --agents-only")
    undo = ["/usr/local/bin/esundo"]
    code, text = run(*undo, "check", "-config", ETC + "/esundo/pg-shop.json", "-xid", xid, "-out", work + "/plan.json")
    check(code == 0 and psql("SELECT count(*) FROM prices WHERE price = 777") == "3", "esundo check says what the undo will put back and changes nothing")
    code, text = run(*undo, "apply", "-config", ETC + "/esundo/pg-shop.json", "-plan", work + "/plan.json", "-by", "petrova", "-reason", "the prices were wrong")
    check(code == 0 and psql("SELECT count(*) FROM prices WHERE id <= 3 AND price = 110") == "3" and psql("SELECT price FROM prices WHERE id = 9") == "5",
          "esundo apply puts back the prices the agent changed, and nothing else")
    check(any("undone by people" in x.get("name", "") for x in json.loads(read(VIEW))["actions"]) and active("esview"), "the manager's page shows what people undo")
    code, _ = run(store, "--database", "pg-shop", "--agents-only")
    psql("UPDATE prices SET price = 6 WHERE id = 9")
    for _ in range(40):
        if past():
            break
        time.sleep(1)
    check(code == 0 and past() == ["not-via-gateway"], "with --agents-only a change past the server is an alert")
code, text = run(store, "--remove")
check(code == 0 and not any(u.startswith(("esstore", "escollect")) for u in os.listdir(UNITS)) and os.path.exists(SVAR), "install-store.sh --remove takes away every service of the store")

# 5e. Удаление. Сервер, который сняли прежним выпуском, а папку его удалили: страница одобрений
# с ним не запустилась бы, и ни один установщик дальше не пошёл бы (P-1202).
named = lambda: [x["name"] for x in json.loads(read(APPROVE))["servers"]]
a = json.loads(read(APPROVE))
a["servers"].insert(0, {"name": "Gone", "receipts": [VAR + "/esmcp/gone/receipts/receipts.jsonl*"], "gateway_key": hashlib.sha256(b"gone").hexdigest()})
write(APPROVE, json.dumps(a, ensure_ascii=False, indent=2) + "\n")
code, text = run(mcp, "--name", "pg-shop")
check(code == 0 and "the page of approvals no longer has Gone: the folder of its receipts is gone" in text and named() == [title, "1c-trade", "amoCRM", "New"] and active("esapprove"),
      "a server removed by an earlier release, and its folder after it: the page of approvals goes on without it")
for n, shown in (("pg-new", "New"), ("pg-shop", title), ("1c-trade", "1c-trade"), ("crm", "amoCRM")):
    code, _ = run(mcp, "--name", n, "--remove")
    check(code == 0 and not active("esmcp-" + n) and not os.path.exists("%s/esmcp-%s.service" % (UNITS, n)), "install-mcp.sh --name %s --remove deletes the service" % n)
    check(active("esapprove") and shown not in named() if n != "crm" else not active("esapprove"), "the page of approvals " + ("goes on for the other servers, without this one" if n != "crm" else "goes with the last server"))
check(os.path.exists(mconf) and not os.path.exists("/usr/local/bin/esmcp"), "their data stays, the program is removed with the last of them")
check(not os.path.exists(UNIT) and not os.path.exists("/usr/local/bin/esapprove") and os.path.exists(APPROVE) and os.path.exists(adata + "/keys/esapprove.key"),
      "the page's service and program are gone, its key and its decisions stay")
code, _ = run(install, "--remove")
check(code == 0 and not active("esgate") and not active("esview") and not os.path.exists(UNITS + "/esgate.service") and
      not os.path.exists("/usr/local/bin/esgate"), "install-server.sh --remove deletes the services and the programs")
check(os.path.exists(USERS) and os.path.exists(VAR + "/esgate/keys/gate.key") and os.path.exists(SERVER), "the data stays")
check(not os.path.exists(HOOK), "the renewal hook is deleted with the services")
for d in (LE + "/live/le.example", LE + "/archive/le.example"):
    shutil.rmtree(d, ignore_errors=True)
stop_postgres()
shutil.rmtree(work, ignore_errors=True)
print("linux-check: all checks passed")
