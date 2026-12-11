#!/usr/bin/env python3
"""Установщик офисного сервера на Linux (deploy/linux/) — на настоящей машине
с systemd, от начала до конца. Только на одноразовой машине (CI: ubuntu): скрипт
заводит пользователей и службы и пишет в /etc и /var/lib.

    sudo python3 scripts/linux-check.py dist

dist — папка с esgate, esview, esreceipt и esmcp. То же, что
scripts/windows-check.ps1 проверяет на Windows: службы под своими
пользователями стартуют на правах, которые дал установщик; запрос сотрудника
через шлюз доходит до модели без его токена и виден руководителю с ответом;
параметры локальной модели пишут маршруты и раздел private, и запрос со словом
компании идёт к локальной модели с её ключом; настройки, с которыми шлюз не
запустится, — отказ до запуска служб; install-mcp.sh ставит сервер esmcp
службой и вписывает его на вкладку действий страницы; удаление.
"""
import grp
import json
import os
import pwd
import re
import shutil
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
        if u.startswith(("esgate", "esview", "esmcp-")) and u.endswith(".service"):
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
# ней пришло.
SEEN = []


class Model(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode("utf-8")
        SEEN.append({"path": self.path, "auth": self.headers.get("Authorization", ""), "headers": str(self.headers), "body": body})
        answer = json.dumps({"id": "chatcmpl-check", "object": "chat.completion", "created": 1, "model": "gpt-check",
                             "choices": [{"index": 0, "message": {"role": "assistant", "content": "hello from the check"}, "finish_reason": "stop"}],
                             "usage": {"prompt_tokens": 3, "completion_tokens": 4, "total_tokens": 7}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(answer)))
        self.end_headers()
        self.wfile.write(answer)


def fetch(url, headers=None, body=None, tries=1):
    """Ответ по HTTP(S): код и текст. Корень — office-ca.crt проверки."""
    last = None
    for _ in range(tries):
        req = urllib.request.Request(url, data=body.encode("utf-8") if body is not None else None, headers=headers or {})
        try:
            with urllib.request.urlopen(req, context=TLS if url.startswith("https") else None, timeout=20) as r:
                return r.status, r.read().decode("utf-8")
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode("utf-8", "replace")
        except OSError as e:
            last = e
            time.sleep(1)
    return 0, str(last)


def wipe():
    """Следы прежнего прогона: только с --wipe, на своей одноразовой машине."""
    units = [u[:-8] for u in os.listdir(UNITS)] if os.path.isdir(UNITS) else []
    for u in units:
        if u in ("esgate", "esview") or u.startswith("esmcp-"):
            subprocess.run(["systemctl", "disable", "--now", u], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            os.remove("%s/%s.service" % (UNITS, u))
    subprocess.run(["systemctl", "daemon-reload"])
    shutil.rmtree(ETC, ignore_errors=True)
    shutil.rmtree(VAR, ignore_errors=True)
    for p in pwd.getpwall():
        if p.pw_name in ("esgate", "esview") or p.pw_name.startswith("esmcp-"):
            subprocess.run(["userdel", p.pw_name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for g in ("esgate", "esview", "evidencestore"):
        subprocess.run(["groupdel", g], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for f in ("esgate", "esview", "esreceipt", "esmcp"):
        try:
            os.remove("/usr/local/bin/" + f)
        except FileNotFoundError:
            pass


if len(sys.argv) < 2 or os.geteuid() != 0:
    sys.exit("usage: sudo python3 scripts/linux-check.py DIST [--wipe]")
if "--wipe" in sys.argv:
    wipe()
if os.path.exists(ETC) or os.path.exists(VAR):
    sys.exit(ETC + " or " + VAR + " is here already: this check is for a disposable machine (--wipe removes them)")

work = tempfile.mkdtemp(prefix="es-linux-check-")
os.chmod(work, 0o755)
dist = os.path.join(work, "dist")
os.mkdir(dist)
for f in ("esgate", "esview", "esreceipt", "esmcp"):
    shutil.copy2(os.path.join(sys.argv[1], f), dist)
for f in ("install-server.sh", "install-mcp.sh"):
    shutil.copy2(os.path.join(ROOT, "deploy/linux", f), dist)
install, mcp = dist + "/install-server.sh", dist + "/install-mcp.sh"

# Сертификат сервера — как его сделает офис без своего УЦ: esgate cert.
office = work + "/office"
code, _ = run(dist + "/esgate", "cert", "-name", "localhost", "-name", "127.0.0.1", "-dir", office)
check(code == 0 and sorted(os.listdir(office)) == ["gate.crt", "gate.key", "office-ca.crt"], "esgate cert makes the server's certificate and its CA")
TLS = ssl.create_default_context(cafile=office + "/office-ca.crt")
cert = ["--tls-cert", office + "/gate.crt", "--tls-key", office + "/gate.key"]

threading.Thread(target=ThreadingHTTPServer(("127.0.0.1", 18080), Model).serve_forever, daemon=True).start()

# 1. Первая установка.
code, text = run(install, *cert, "--manager", "director")
check(code == 0, "install-server.sh exits with 0")
director = (re.search(r"estk_[A-Za-z0-9_-]{43}", text) or [""])[0]
check(director != "", "the manager's token is printed")
check("ok: the gateway starts with these settings" in text, "the installer checks the gateway's settings before the services start")
check(active("esgate") and active("esview"), "esgate and esview run")
check(mode(USERS) == "root:evidencestore 0640" and mode(GATE) == "root:esgate 0640" and mode(VIEW) == "root:esview 0640",
      "the users file and the settings are root's, readable by the services' groups only")
check(mode(VAR + "/esgate/keys/gate.key").startswith("esgate:esgate 06") and mode(VAR + "/esgate/keys") == "esgate:esgate 0700",
      "the gateway's key is the gateway's user's alone")
check(mode(ETC + "/tls/tls.key") == "root:evidencestore 0640", "the TLS key is readable by the services' group only")
_, out = run("runuser", "-u", "esgate", "--", "/usr/local/bin/esgate", "-config", GATE, "-check", quiet=True)
defaults = [line for line in out.splitlines() if line.startswith("route ")]
check(len(defaults) == 3, "esgate -check names the three routes of a gateway without routes")

# 2. Сотрудник; маршрут /openai — к модели проверки.
code, out = run("/usr/local/bin/esgate", "users", "add", "-file", USERS, "-name", "ivanov", "-access", "llm", "-department", "Sales", quiet=True)
ivanov = out.strip().splitlines()[-1] if out.strip() else ""
check(code == 0 and re.fullmatch(r"estk_[A-Za-z0-9_-]{43}", ivanov) is not None, "esgate users add prints the employee's token")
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

# 5. Ещё раз, без параметров: настройки те же.
before = read(GATE)
code, text = run(install)
check(code == 0 and read(GATE) == before and active("esgate") and active("esview"), "a second run keeps the settings, and the services run")

# 5a. Настройки, с которыми шлюз не запустится (список сотрудников — не JSON):
# отказ до запуска служб, с причиной на экране.
users_text = read(USERS)
write(USERS, "{")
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
        (["--term", "Romashka"], "go with --local-model", "--term without --local-model is refused")):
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

# 5c. install-mcp.sh: сервер esmcp службой, одной командой. Базы нет (порт 9):
# сервер слушает и без неё. Сотрудник с именем сервера в access входит своим
# токеном шлюза.
code, out = run("/usr/local/bin/esgate", "users", "add", "-file", USERS, "-name", "petrov", "-access", "llm,pg-shop", "-department", "Sales", quiet=True)
petrov = out.strip().splitlines()[-1] if out.strip() else ""
check(code == 0 and petrov.startswith("estk_"), "an employee with the server in their access")
pg = work + "/pg-shop.json"
write(pg, '{"dsn": "host=127.0.0.1 port=9 user=esmcp_bot dbname=shop sslmode=disable", "action_row_limit": 500, "listen": "127.0.0.1:1"}')
title = "Склад (PostgreSQL)"
code, text = run(mcp, "--name", "pg-shop", "--settings", pg, "--title", title)
check(code == 0, "install-mcp.sh exits with 0")
check("the script sets itself: listen" in text and "database is unreachable" in text,
      "it says what it set itself, and shows that the server did not reach the database")
mconf = ETC + "/esmcp/pg-shop/mcp.json"
mdata = VAR + "/esmcp/pg-shop"
check(active("esmcp-pg-shop") and mode(mconf) == "root:esmcp-pg-shop 0640" and mode(mdata + "/receipts") == "esmcp-pg-shop:esview 2750",
      "esmcp-pg-shop runs as its own user; its settings are closed, its receipts readable by the page's group")
m = json.loads(read(mconf))
check(m["listen"] == "0.0.0.0:8444" and m["service"] == "pg-shop" and m["users_file"] == USERS and m["tls_key"] == ETC + "/tls/tls.key" and
      m["action_row_limit"] == 500 and m["dsn"].startswith("host=127.0.0.1 port=9 "), "its settings: the office's part as given, the rest from the script")
check(fetch("https://localhost:8444/healthz", tries=10) == (200, "ok\n") or fetch("https://localhost:8444/healthz")[1].strip() == "ok",
      "the server answers over TLS with the server's certificate")
init = '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}'


def session(token):
    return fetch("https://localhost:8444/mcp", {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
                                                "Authorization": "Bearer " + token}, init)


code, text = session(petrov)
check(code == 200 and '"serverInfo"' in text, "the employee's personal token opens an MCP session")
check(session(ivanov)[0] == 401, "an employee without the server in their access gets 401")
_, out = run("runuser", "-u", "esmcp-pg-shop", "--", "/usr/local/bin/esmcp", "-config", mconf, "-pubkey", quiet=True)
view_text = read(VIEW)
v = json.loads(view_text)
check(v.get("actions") == [{"name": title, "receipts": [mdata + "/receipts/receipts.jsonl*"], "gateway_key": out.strip().splitlines()[-1]}],
      "the page's settings name the server, its receipts and its key")
code, text = fetch("https://localhost:8096/api/me", auth, tries=30)
check(active("esview") and code == 200 and re.search(r'"actions":\s*true', text) is not None, "the page runs and has the tab of actions")
code, text = run(mcp, "--name", "pg-shop")
check(code == 0 and read(VIEW) == view_text and json.loads(read(mconf))["listen"] == "0.0.0.0:8444" and active("esmcp-pg-shop"),
      "run again without --settings, it keeps the settings and the page")
code, text = run(mcp, "--name", "pg-shop", "--port", "8450")
check(code != 0 and "together with --settings" in text, "--port without --settings is refused")
# Второй сервер — 1С, на адресе петли: первый при этом работает.
onec = work + "/1c-trade.json"
write(onec, '{"system": "1c", "1c": {"url": "http://127.0.0.1:9/trade/hs/es", "user": "esmcp", "password": "x"}}')
code, text = run(mcp, "--name", "1c-trade", "--settings", onec, "--port", "8445", "--loopback")
check(code == 0 and active("esmcp-1c-trade") and active("esmcp-pg-shop"), "a second server, for 1C, is installed next to the first")
check(fetch("http://127.0.0.1:8445/healthz", tries=10)[1].strip() == "ok", "--loopback: it listens on 127.0.0.1 without TLS")
v = json.loads(read(VIEW))
check([a["name"] for a in v["actions"]] == [title, "1c-trade"] and active("esview"), "the page has both servers")
code, text = run(mcp, "--name", "pg-copy", "--settings", pg, "--port", "8446", "--title", "1c-trade")
check(code != 0 and "already has a server called" in text and not os.path.exists(ETC + "/esmcp/pg-copy") and
      "esmcp-pg-copy" not in [p.pw_name for p in pwd.getpwall()], "a name the page already has is refused before anything is written")

# 5d. --force с локальной моделью: настройки заново, три обычных маршрута с
# адресом локальной модели; серверы действий на странице остаются.
code, text = run(install, "--force", "--local-model", "http://localhost:18080/")
routes = [line.strip() for line in text.splitlines() if line.strip().startswith("route ")]
want = [d + ", private requests -> http://localhost:18080" + ("" if d.startswith("route /anthropic ") else "/v1") for d in defaults]
check(code == 0 and routes == want, "--local-model on new settings: the three routes of the gateway, each with the local model")
check("private" not in json.loads(read(GATE)), "without a key and words there is no private section")
v = json.loads(read(VIEW))
check([a["name"] for a in v["actions"]] == [title, "1c-trade"] and active("esgate") and active("esview"),
      "--force keeps the servers of install-mcp.sh on the page")

# 5e. Удаление.
for n in ("pg-shop", "1c-trade"):
    code, _ = run(mcp, "--name", n, "--remove")
    check(code == 0 and not active("esmcp-" + n) and not os.path.exists("%s/esmcp-%s.service" % (UNITS, n)), "install-mcp.sh --name %s --remove deletes the service" % n)
check(os.path.exists(mconf) and not os.path.exists("/usr/local/bin/esmcp"), "their data stays, the program is removed with the last of them")
code, _ = run(install, "--remove")
check(code == 0 and not active("esgate") and not active("esview") and not os.path.exists(UNITS + "/esgate.service") and
      not os.path.exists("/usr/local/bin/esgate"), "install-server.sh --remove deletes the services and the programs")
check(os.path.exists(USERS) and os.path.exists(VAR + "/esgate/keys/gate.key"), "the data stays")
shutil.rmtree(work, ignore_errors=True)
print("linux-check: all checks passed")
