#!/usr/bin/env python3
"""Глубокая проверка esmcp на живой Jira Cloud — после jira-live-check.py.

Все изменяемые поля и отказы; плохая связь — между esmcp и Jira стоит свой
прокси, который теряет, задерживает и подменяет ответы настоящей Jira; убитый
посреди изменения сервер; пределы правил; одобрение человеком через настоящую
esapprove; чтения с квитанцией и их предел; несколько агентов разом. Правда
спрашивается у самой Jira, мимо esmcp и прокси. Меняется одна задача и
возвращается, как была; с -more — ещё и названные (тоже возвращаются).

    JIRA_SITE=… JIRA_LOGIN=почта:токен python3 scripts/jira-live-deep.py -bin КАТАЛОГ [-issue KAN-1]
        [-more KAN-2,KAN-3] [-aged 200] [-parts fields,network,limits,approvals,reads,together]

-aged N: каждый сервер начинает с состояния, какое бывает у шлюза после суток
работы N агентов (DECISIONS, п. 142), а не с пустого.

Журнал CI видят все: адрес, почта, люди и ключи в печати заменены на ***.
"""
import argparse
import base64
import datetime
import hashlib
import http.client
import http.server
import json
import os
import queue
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

ap = argparse.ArgumentParser()
ap.add_argument("-bin", required=True, help="каталог с esmcp, esreceipt и esapprove")
ap.add_argument("-issue", default="")
ap.add_argument("-more", default="", help="ещё задачи, которые можно менять: для нескольких агентов разом")
ap.add_argument("-aged", type=int, default=0, help="агентов в состоянии шлюза суточной давности")
ap.add_argument("-parts", default="fields,network,limits,approvals,reads,together")
args = ap.parse_args()
root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.abspath(args.bin)
hidden, failed, passed, notes = [], [], 0, []


def clean(text):
    text = str(text)
    for s in sorted(hidden, key=len, reverse=True):
        text = text.replace(s, "***")
    return text


def say(text):
    print(clean(text), flush=True)


def check(name, ok, why=""):
    global passed
    if ok:
        passed += 1
        say("  ok   " + name)
    else:
        failed.append(name)
        say("  FAIL " + name + (f" — {str(why)[:600]}" if why != "" else ""))


def note(text):
    notes.append(text)
    say("  --   " + text)


def stop(text):
    say("СТОП: " + text)
    sys.exit(2)


login = os.environ.get("JIRA_LOGIN", "").strip()
site = os.environ.get("JIRA_SITE", "").strip()
u = urllib.parse.urlsplit(site if "://" in site else "https://" + site)
site, email, token = f"{u.scheme}://{u.netloc}", *login.partition(":")[::2]
if not u.netloc or "@" not in email or not token:
    stop("нет JIRA_SITE или JIRA_LOGIN вида почта:токен")
basic = base64.b64encode(login.encode()).decode()
hidden += [email, token, basic, u.netloc]


def jira(method, path, body=None):
    req = urllib.request.Request(site + "/rest/api/3/" + path, method=method,
                                 data=None if body is None else json.dumps(body).encode(),
                                 headers={"Authorization": "Basic " + basic, "Accept": "application/json",
                                          "Content-Type": "application/json"})
    for attempt in range(4):
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                raw = r.read()
                return r.status, json.loads(raw) if raw else None
        except urllib.error.HTTPError as e:
            if e.code == 429 or (e.code >= 500 and method == "GET"):
                time.sleep(5 * (attempt + 1))
                continue
            return e.code, None
        except (urllib.error.URLError, TimeoutError):
            if method != "GET":
                raise
            time.sleep(3)
    return 0, None


# Вход человека, которого на этом сайте нет: им, а не своей почтой с неверным
# токеном, проверяется почти всё о мёртвом ключе — подряд неудачные входы Jira
# считает и может потребовать у человека слово с картинки.
REASON = "X-Seraph-LoginReason"  # здесь Jira говорит, что вход не принят
STRANGER = base64.b64encode(b"nobody-" + os.urandom(6).hex().encode() + b"@example.com:ATATTwrongtoken0123456789").decode()


def stranger(path, secret):
    """Ответ самой Jira на неверный вход: код, тело и заголовок, где сказано почему."""
    req = urllib.request.Request(site + "/rest/api/3/" + path, headers={"Authorization": "Basic " + secret, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, json.loads(r.read() or b"null"), r.headers.get(REASON)
    except urllib.error.HTTPError as e:
        return e.code, None, e.headers.get(REASON)


def real(field=None, key=""):
    code, a = jira("GET", f"issue/{key or KEY}?fields=status,duedate,priority,summary,assignee")
    if code != 200:
        raise RuntimeError(f"Jira отдала задачу с кодом {code}")
    f = a["fields"]
    r = {"summary": f["summary"], "status": f["status"]["name"], "duedate": f.get("duedate"),
         "priority": (f.get("priority") or {}).get("name"), "assignee": (f.get("assignee") or {}).get("accountId")}
    return r[field] if field else r


def transitions():
    return [(t["id"], t["to"]["name"]) for t in jira("GET", f"issue/{KEY}/transitions")[1]["transitions"]]


def restore():
    """Вернуть задачи мимо esmcp: поля и статус."""
    for key, was in MORE.items():
        if real(key=key) != was:  # их меняет только часть «несколько агентов», и только срок
            jira("PUT", f"issue/{key}", {"fields": {"duedate": was["duedate"]}})
    now = real()
    put = {}
    for f in ("summary", "duedate"):
        if now[f] != START[f]:
            put[f] = START[f]
    if now["priority"] != START["priority"]:
        put["priority"] = {"name": START["priority"]} if START["priority"] else None
    if now["assignee"] != START["assignee"]:
        put["assignee"] = {"accountId": START["assignee"]} if START["assignee"] else None
    if put:
        jira("PUT", f"issue/{KEY}", {"fields": put})
    if now["status"] != START["status"]:
        for i, name in transitions():
            if name == START["status"]:
                jira("POST", f"issue/{KEY}/transitions", {"transition": {"id": i}})
                break
    return real()


code, me = jira("GET", "myself")
if code != 200:
    stop(f"вход в Jira не принят (код {code})")
hidden += [me["accountId"]] + [x for x in (me.get("displayName"), me.get("emailAddress")) if x]
KEY = args.issue.strip().upper()
if not KEY:
    q = urllib.parse.urlencode({"jql": "created >= -30d ORDER BY created ASC", "fields": "status", "maxResults": 1})
    code, a = jira("GET", "search/jql?" + q)
    if code != 200 or not a.get("issues"):
        stop("задач за последние 30 дней нет")
    KEY = a["issues"][0]["key"]
PROJECT = KEY.rsplit("-", 1)[0]
START = real()
MORE = {k: real(key=k) for k in args.more.upper().split(",") if k}
say(f"задача {KEY}, статус «{START['status']}»" + (f", и ещё {len(MORE)}" if MORE else "") +
    (f"; у каждого сервера — состояние суток работы {args.aged} агентов" if args.aged else ""))


# ---- прокси: настоящая Jira, но с плохой связью -------------------------------
class Proxy(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    mode, changes, hold, reads = "", [], threading.Event(), 0

    def log_message(self, *a):
        pass

    def upstream(self, body):
        cls = http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection
        c = cls(u.netloc, timeout=60)
        h = {k: v for k, v in self.headers.items() if k.lower() not in ("host", "connection", "accept-encoding")}
        c.request(self.command, self.path, body, h)
        r = c.getresponse()
        return r.status, r.getheader("Content-Type"), r.read(), r.getheader(REASON)

    def answer(self, code, kind, data, why=None):
        self.send_response(code)
        if kind:
            self.send_header("Content-Type", kind)
        if why:
            self.send_header(REASON, why)
        if code != 204:
            self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        if code != 204:
            self.wfile.write(data)
        self.close_connection = True

    def cut(self):
        self.close_connection = True
        try:
            self.connection.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def do_GET(self):
        Proxy.reads += 1
        self.answer(*self.upstream(None))

    def change(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        mode = Proxy.mode
        Proxy.changes.append(mode)
        if mode == "swallow":  # до Jira не дошло, ответа нет
            return self.cut()
        if mode == "hold-before":  # не дошло, связь висит
            Proxy.hold.wait(60)
            return self.cut()
        if mode == "late":  # ответа нет, а до Jira дойдёт через 6 секунд
            self.cut()
            time.sleep(6)
            self.upstream(body)
            return None
        r = self.upstream(body)
        if mode == "lost":  # дошло и сделано, ответ потерян
            return self.cut()
        if mode == "hold-after":  # сделано, ответ не идёт
            Proxy.hold.wait(60)
            return self.cut()
        if mode == "503":
            return self.answer(503, "text/html", b"<h1>maintenance</h1>")
        if mode == "login-page":
            return self.answer(200, "text/html", b"<h1>please sign in</h1>")
        if mode == "robot":  # сделано, и тут же правило системы ставит своё
            jira("PUT", f"issue/{KEY}", {"fields": {"duedate": ROBOT}})
        if mode == "twice":  # балансировщик послал второй раз, ответ — второго
            r = self.upstream(body)
        return self.answer(*r)

    do_PUT = do_POST = do_PATCH = change


proxy = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Proxy)
threading.Thread(target=proxy.serve_forever, daemon=True).start()
VIA = f"http://127.0.0.1:{proxy.server_address[1]}"

# ---- сервер esmcp ---------------------------------------------------------------
everyone = []


def aged(agents):
    """Состояние шлюза после суток работы стольких агентов: у каждого заняты все корзины окна."""
    now, keep = int(time.time() * 1000), 24 * 3600 * 1000
    out = {}
    for i in range(agents):
        out[f"agent{i:03d}"] = {
            "keep": keep,
            "spent": [{"t": now - k * (keep // 64) - 1000 - i, "r": 270 + i % 20, "n": 112} for k in range(63, 0, -1)],
            "reads": [{"t": now - k * (keep // 32) - 1000 - i, "r": 1365 + i % 50, "b": 73488 + i} for k in range(31, 0, -1)]}
    return out


class Esmcp:
    """Один сервер: своя папка, свой ключ, свои правила. start — новый процесс.
    beside — ещё один процесс того же сервера (та же папка) для другого агента."""

    def __init__(self, base, rule=None, http=None, secret=basic, more=None, desc=str, beside=None, agent="live-check"):
        self.agent = agent
        if beside:
            self.dir, self.pub, self.secret = beside.dir, beside.pub, beside.secret
            self.conf = f"mcp-{agent}.json"
            with open(beside.p(beside.conf), encoding="utf-8") as f:
                self.put(self.conf, json.dumps(dict(json.load(f), agent=agent)))
            self.srv = None
            return self.start()
        self.conf = "mcp.json"
        self.dir = tempfile.mkdtemp()
        os.chmod(self.dir, 0o700)
        os.mkdir(self.p("out"), 0o700)
        with open(os.path.join(root, "configs", "systems", "jira.json"), encoding="utf-8") as f:
            self.put("jira.json", desc(f.read()))
        self.put("jira.login", secret)
        self.secret = secret
        self.pub = keygen(self.p("esmcp.key"))
        r = {"service": "jira", "who": "testers", "access": "write", "row_limit": 1, "window_rows": 500,
             "window": "1h", "actions_per_minute": 200} if rule is None else rule
        self.put("rules.json", json.dumps({"groups": [{"name": "testers", "people": ["live-check"] + AGENTS}], "rules": [r]}))
        self.put("mcp.json", json.dumps({
            "system": "http", "http": {"description": "jira.json", "base_url": base, "secrets": {"login": "jira.login"},
                                       **(http or {})},
            "agent": agent, "service": "jira", "policy": "rules.json", "key": "esmcp.key", "gateway": "esmcp-jira",
            "receipts": self.p("out/receipts.jsonl"), **(more or {})}))
        if args.aged:
            path = os.path.abspath(self.p("out/receipts.jsonl"))
            self.put("esmcp.key.head-" + hashlib.sha256(f"{path}\0esmcp-jira".encode()).hexdigest()[:16], json.dumps({
                "receipts": path, "gateway": "esmcp-jira", "key": self.pub, "seq": 0, "hash": "", "end": 0,
                "state": {"agents": aged(args.aged)}}))
        everyone.append(self)
        self.srv = None
        self.start()

    def p(self, name):
        return os.path.join(self.dir, name)

    def put(self, name, text):
        with open(os.open(self.p(name), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            f.write(text)

    def start(self):
        self.srv = subprocess.Popen([os.path.join(BIN, "esmcp"), "-config", self.p(self.conf)],
                                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=open(self.p("log"), "a"),
                                    text=True, bufsize=1)
        self.seq, self.lock, self.got = 0, threading.Lock(), {}
        threading.Thread(target=self.read, args=(self.srv, self.got), daemon=True).start()
        self.rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                "clientInfo": {"name": "jira-live-deep", "version": "1"}})
        self.srv.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n')

    @staticmethod
    def read(srv, got):
        for line in srv.stdout:
            a = json.loads(line)
            if a.get("id") in got:
                got[a["id"]].put(a)
        for q in list(got.values()):
            q.put(None)

    def send(self, method, params):
        with self.lock:
            self.seq += 1
            n, q = self.seq, queue.Queue()
            self.got[n] = q
            self.srv.stdin.write(json.dumps({"jsonrpc": "2.0", "id": n, "method": method, "params": params}) + "\n")
        return q

    def rpc(self, method, params, wait=200):
        a = self.send(method, params).get(timeout=wait)
        if a is None:
            raise RuntimeError("esmcp остановился: " + open(self.p("log")).read()[-600:])
        return a

    def call(self, tool, **arguments):
        a = self.rpc("tools/call", {"name": tool, "arguments": arguments})
        if "error" in a:
            return True, a["error"].get("message", "")
        text = "".join(c.get("text", "") for c in a["result"]["content"])
        try:
            return bool(a["result"].get("isError")), json.loads(text)
        except ValueError:
            return bool(a["result"].get("isError")), text

    def update(self, reason="проверка", **fields):
        return self.call("update_issue", key=KEY, fields=fields, reason=reason)

    def receipts(self):
        try:
            with open(self.p("out/receipts.jsonl"), encoding="utf-8") as f:
                return [json.loads(x)["body"] for x in f if x.strip()]
        except FileNotFoundError:
            return []

    def last(self):
        """Последняя квитанция этого агента."""
        r = [x for x in self.receipts() if x.get("agent") == self.agent]
        return r[-1] if r else {}

    def end(self):
        if self.srv.poll() is None:
            self.srv.stdin.close()
            try:
                self.srv.wait(timeout=60)
            except subprocess.TimeoutExpired:
                self.srv.kill()


AGENTS = ["live-2", "live-3", "live-4"]


def keygen(path):
    out = subprocess.run([os.path.join(BIN, "esreceipt"), "keygen", "-key", path], check=True, capture_output=True, text=True)
    return out.stdout.split()[-1]


def committed(name, s, res, **want):
    bad, a = res
    check(f"{name}: сделано", not bad and isinstance(a, dict) and a.get("outcome") == "committed", a)
    now = real()
    check(f"{name}: в Jira то же", all(now[f] == v for f, v in want.items()), {f: now[f] for f in want})
    r = s.last()
    check(f"{name}: квитанция сходится", r.get("outcome") == "committed" and
          all(f in r.get("change", {}).get("after", {}) and r["change"]["after"][f] == v for f, v in want.items()),
          {k: r.get(k) for k in ("outcome", "seen", "now")})


def refused(name, attempt):
    """Отказ, в Jira всё прежнее. attempt — функция: прежнее снимается до попытки."""
    before = real()
    bad, a = attempt()
    check(f"{name}: отказ", bad, a)
    now = real()
    check(f"{name}: в Jira ничего не изменилось", now == before, [f for f in now if now[f] != before[f]])
    return str(a)


day = lambda n: str(datetime.date.today() + datetime.timedelta(days=n))  # noqa: E731
ROBOT = day(200)
QUICK = {"action_timeout": "10s", "settle_wait": "15s"}


def fields():
    say("\n1. Все поля")
    s = Esmcp(site)
    for what, text in (("название по-русски", "Проверка: ёж, №7 — «тест»"), ("название со знаками", '"a\\b" <b>&amp;</b> {id} {token} ${x} %d; DROP'),
                       ("название с эмодзи и казахским", "Әлем 🚀 қазақша"), ("название в 255 знаков", "я" * 255)):
        committed(what, s, s.update(summary=text), summary=text)
    refused("название в 256 знаков", lambda: s.update(summary="я" * 256))
    refused("название из двух строк", lambda: s.update(summary="раз\nдва"))
    refused("пустое название", lambda: s.update(summary=""))
    bad, a = s.update(summary="  с пробелами по краям  ")
    note(f"пробелы по краям: Jira записала «{real('summary')}», esmcp ответил: " +
         str({k: a.get(k) for k in ("outcome", "after", "now", "note")} if isinstance(a, dict) else a)[:400])
    check("пробелы по краям: ответ не врёт", (real("summary") == "  с пробелами по краям  ") == (s.last().get("seen") == "new"), s.last())
    meta = jira("GET", f"issue/{KEY}/editmeta")[1]["fields"]
    if "priority" in meta:
        names = [p["name"] for p in meta["priority"]["allowedValues"]]
        for p in [x for x in names if x != real("priority")][:2]:
            committed(f"приоритет {p}", s, s.update(priority=p), priority=p)
    else:
        note("приоритета нет на экране проекта, но у сайта он есть")
        names = [p["name"] for p in jira("GET", "priority")[1]]
        new = next(x for x in names if x != real("priority"))
        before = real("priority")
        bad, a = s.update(priority=new)
        ok = not bad and s.last().get("outcome") == "committed"
        check("приоритет вне экрана: ответ esmcp совпал с Jira", real("priority") == (new if ok else before), a)
        note("приоритет вне экрана Jira " + ("приняла" if ok else "не приняла"))
    refused("неизвестный приоритет", lambda: s.update(priority="Самый-самый"))
    committed("исполнитель", s, s.update(assignee=me["accountId"]), assignee=me["accountId"])
    refused("неизвестный исполнитель", lambda: s.update(assignee="712020:00000000-0000-0000-0000-000000000000"))
    committed("исполнитель снят (null)", s, s.update(assignee=None), assignee=None)
    committed("срок в прошлом", s, s.update(duedate="2020-02-29"), duedate="2020-02-29")
    committed("срок убран (null)", s, s.update(duedate=None), duedate=None)
    n = len(s.receipts())
    bad, a = s.update(duedate=None, assignee=None)
    check("убрать то, чего нет: ничего не послано", "unchanged" in str(a) and len(s.receipts()) == n, a)
    refused("приоритет не очистить: null", lambda: s.update(priority=None))
    for d in ("2026-02-30", "завтра", "31.12.2026"):
        refused(f"срок {d}", lambda: s.update(duedate=d))
    committed("два поля сразу", s, s.update(summary="Два поля", duedate=day(3)), summary="Два поля", duedate=day(3))
    refused("хорошее поле вместе с плохим", lambda: s.update(duedate=day(4), assignee="нет-такого"))
    refused("поле не из описания", lambda: s.update(description="подмена"))
    refused("изменение без полей", lambda: s.update())

    say("\n2. Все статусы")
    seen = {real("status")}
    for _ in range(6):
        ahead = [n for _, n in transitions() if n not in seen]
        if not ahead:
            break
        before = real("status")
        bad, a = s.call("move_issue", key=KEY, fields={"status": ahead[0]}, reason="обход статусов")
        committed(f"{before} → {ahead[0]}", s, (bad, a), status=ahead[0])
        seen.add(ahead[0])
    n = len(s.receipts())
    here = real("status")
    bad, a = s.call("move_issue", key=KEY, fields={"status": here}, reason="туда же")
    check("перевод в тот же статус: ничего не послано", "unchanged" in str(a) and len(s.receipts()) == n, a)
    refused("чужой номер перехода", lambda: s.call("move_issue", key=KEY, transition="99999", fields={"status": START["status"]}, reason="x"))
    bad, a = s.call("move_issue", key=KEY, fields={"status": START["status"]}, reason="назад")
    committed("обратно", s, (bad, a), status=START["status"])

    say("\n3. Чтение и попытки обойти описание")
    for k in ("../myself", KEY + "/transitions", KEY + "?expand=names", KEY.lower(), KEY + "%2F..%2F..", ""):
        bad, a = s.call("get_issue", key=k)
        check(f"номер задачи «{k}» не принят", bad, a)
    bad, a = s.call("find_issues", jql="это не JQL ((")
    check("неверный JQL: отказ со словами Jira", bad and len(str(a)) > 20, a)
    note("слова Jira о неверном JQL: " + str(a)[:300])
    bad, a = s.call("find_issues", jql=f'project = "{PROJECT}" AND summary ~ "нетакогослова12345"')
    check("поиск без находок: пустой список, а не ошибка", not bad and a == {"records": []}, a)
    bad, a = s.call("find_issues", jql=f'project = "{PROJECT}" ORDER BY created ASC')
    many = len(a["records"]) if not bad else 0
    # Журнал публичный: чужие задачи проекта в нём не нужны — только их число.
    check("поиск по проекту: задачи есть, и список целый", 0 < many < 50 and "truncated" not in a, a if bad else many)
    one = Esmcp(site, desc=lambda t: t.replace('"maxResults": "50"', '"maxResults": "1"'))
    bad, a = one.call("find_issues", jql=f'project = "{PROJECT}" ORDER BY created ASC')
    if many > 1:
        check("в проекте задач больше, чем отдано: так и сказано", not bad and len(a["records"]) == 1 and a.get("truncated") is True,
              a if bad else {k: v if k != "records" else len(v) for k, v in a.items()})
    else:
        note("в проекте одна задача: «есть ещё» проверить не на чем")
    one.end()
    bad, a = s.call("find_issues", jql=f'project = "{PROJECT}"&fields=*all&expand=names')
    check("добавка в JQL не становится параметром запроса", bad or "description" not in str(a), a)
    t = time.time()
    bads = sum(s.call("get_issue", key=KEY)[0] for _ in range(30))
    check("30 чтений подряд", bads == 0, f"отказов {bads}")
    note(f"30 чтений — {time.time() - t:.0f} с")
    s.end()


def network():
    say("\n4. Плохая связь (настоящая Jira за прокси)")
    s = Esmcp(VIA, http=QUICK)
    n = [20]

    def go(mode):
        n[0] += 1
        Proxy.mode, Proxy.changes[:] = mode, []
        t = time.time()
        res = s.update(duedate=day(n[0]))
        Proxy.mode = ""
        check(f"{mode}: запрос ушёл один раз", len(Proxy.changes) == 1, Proxy.changes)
        return res, day(n[0]), time.time() - t

    for mode, what in (("", "прокси без помех"), ("lost", "ответ потерян, а изменение сделано"), ("503", "сделано, а ответ 503"),
                       ("login-page", "сделано, а вместо ответа страница входа с кодом 200"), ("late", "ответ потерян, изменение дошло через 6 с"),
                       ("hold-after", "сделано, ответ завис"), ("twice", "балансировщик послал дважды")):
        res, want, spent = go(mode)
        committed(what, s, res, duedate=want)
        if mode in ("lost", "503", "login-page", "late", "hold-after"):
            check(f"{what}: выяснено по записи", bool(s.last().get("settled")), s.last())
        note(f"{what}: {spent:.0f} с")
    before = real()
    (bad, a), want, _ = go("swallow")
    check("до Jira не дошло, ответа нет: исход неизвестен", bad and s.last().get("outcome") == "unknown", a)
    check("до Jira не дошло: в Jira прежнее", real() == before)
    count = len(s.receipts())
    bad, a = s.update(duedate=want)
    check("повтор после неизвестного исхода остановлен", bad and s.last().get("cause") == "repeated" and real() == before, a)
    committed("другое изменение после неизвестного идёт", s, s.update(duedate=day(60)), duedate=day(60))
    check("квитанций прибавилось", len(s.receipts()) > count)
    (bad, a), want, _ = go("robot")
    r = s.last()
    check("правило Jira поставило своё: сделано, и видно иное", not bad and r.get("outcome") == "committed" and r.get("seen") == "other"
          and (r.get("now") or {}).get("duedate") == ROBOT, r)
    Proxy.mode = "twice"
    other = next(x for _, x in transitions() if x != real("status"))
    bad, a = s.call("move_issue", key=KEY, fields={"status": other}, reason="дважды")
    Proxy.mode = ""
    committed("перевод, посланный дважды", s, (bad, a), status=other)
    s.end()
    dead = Esmcp("http://127.0.0.1:9", http=QUICK)
    before = real()
    refused("Jira недоступна", lambda: dead.update(duedate=day(70)))
    dead.end()

    say("\n5. Сервер убит посреди изменения")
    for mode, made in (("hold-after", True), ("hold-before", False)):
        s = Esmcp(VIA, http=QUICK)
        want = day(80 + made)
        Proxy.hold.clear()
        Proxy.mode, Proxy.changes[:] = mode, []
        s.send("tools/call", {"name": "update_issue", "arguments": {"key": KEY, "fields": {"duedate": want}, "reason": "kill"}})
        for _ in range(100):
            if Proxy.changes and (not made or real("duedate") == want):
                break
            time.sleep(0.2)
        s.srv.kill()
        s.srv.wait()
        Proxy.mode = ""
        Proxy.hold.set()
        check(f"kill -9, {'сделано' if made else 'не дошло'}: до него записано только намерение", s.last().get("outcome") == "pending", s.last())
        s.start()
        s.call("get_issue", key=KEY)
        for _ in range(60):
            if s.last().get("outcome") != "pending":
                break
            time.sleep(1)
        r = s.last()
        want_out = "committed" if made else "unknown"
        check(f"после запуска исход выяснен: {want_out}", r.get("outcome") == want_out and (real("duedate") == want) == made,
              {k: r.get(k) for k in ("outcome", "cause", "settled")})
        s.end()

    s = Esmcp(VIA, http=QUICK)
    want = day(82)
    Proxy.hold.clear()
    Proxy.mode, Proxy.changes[:] = "hold-after", []
    s.send("tools/call", {"name": "update_issue", "arguments": {"key": KEY, "fields": {"duedate": want}, "reason": "kill"}})
    for _ in range(100):
        if Proxy.changes and real("duedate") == want:
            break
        time.sleep(0.2)
    s.srv.kill()
    s.srv.wait()
    Proxy.mode = ""
    Proxy.hold.set()
    s.put("jira.login", STRANGER)
    s.start()
    bad, a = s.call("get_issue", key=KEY)
    time.sleep(3)
    check("kill -9, сделано, а ключ к запуску мёртв: исход ждёт", bad and s.last().get("outcome") == "pending", s.last())
    s.put("jira.login", basic)
    for _ in range(90):  # сервер спрашивает снова сам: через 5, 10, 20… секунд
        if s.last().get("outcome") != "pending":
            break
        time.sleep(1)
    check("ключ заменён в файле, без перезапуска: исход выяснен: committed", s.last().get("outcome") == "committed" and real("duedate") == want, s.last())
    s.end()


def limits():
    say("\n6. Правила и ключ")
    base = {"service": "jira", "who": "testers", "access": "write", "row_limit": 1, "window_rows": 2, "window": "1h", "actions_per_minute": 100}
    s = Esmcp(site, rule=base)
    for i in (91, 92):
        committed(f"предел 2 записи в час: {i - 90}-я", s, s.update(duedate=day(i)), duedate=day(i))
    refused("предел 2 записи в час: 3-я", lambda: s.update(duedate=day(93)))
    check("причина — предел окна", s.last().get("cause") == "window-rows", s.last())
    s.end()
    s = Esmcp(site, rule=dict(base, window_rows=50, actions_per_minute=1))
    committed("одно действие в минуту: первое", s, s.update(duedate=day(94)), duedate=day(94))
    refused("одно действие в минуту: второе", lambda: s.update(duedate=day(95)))
    s.end()
    s = Esmcp(site, rule={"service": "jira", "who": "testers", "access": "read"})
    bad, a = s.call("get_issue", key=KEY)
    check("только чтение: читать можно", not bad, a)
    refused("только чтение: менять нельзя", lambda: s.update(duedate=day(96)))
    s.end()
    wrong = base64.b64encode((email + ":ATATTwrongtoken0123456789").encode()).decode()
    s = Esmcp(site, secret=wrong)
    said = refused("отозванный ключ", lambda: s.update(duedate=day(97)))
    note("что агент узнаёт об отозванном ключе: " + said[:300])
    check("отозванный ключ: назван ключ", "did not accept the key of this server" in said, said)
    # Сама Jira на такой токен отвечает как незнакомцу: поиску — 200 и пустым
    # списком. Признак — заголовок; его и читает esmcp (key_refused).
    q = urllib.parse.urlencode({"jql": f'project = "{PROJECT}"', "fields": "status", "maxResults": 1})
    code, a, why = stranger("search/jql?" + q, wrong)
    note(f"Jira на отозванный токен, поиск: код {code}, задач {len((a or {}).get('issues', []))}, {REASON}: {why}")
    code, a, why = stranger(f"issue/{KEY}", STRANGER)
    note(f"Jira на чужой вход, задача: код {code}, {REASON}: {why}")
    bad, a = s.call("find_issues", jql=f'project = "{PROJECT}"')
    check("отозванный ключ: поиск — отказ, а не «ничего не найдено»", bad and "did not accept the key of this server" in str(a), a)
    s.put("jira.login", STRANGER)
    for what, tool, arg in (("поиск", "find_issues", {"jql": f'project = "{PROJECT}"'}), ("чтение", "get_issue", {"key": KEY}),
                            ("переходы", "list_transitions", {"key": KEY})):
        bad, a = s.call(tool, **arg)
        check(f"чужой вход, {what}: отказ, и назван ключ", bad and "did not accept the key of this server" in str(a), a)
    s.put("jira.login", basic)
    committed("ключ заменён в файле, без перезапуска", s, s.update(duedate=day(98)), duedate=day(98))
    s.end()
    a, b = Esmcp(site), Esmcp(site)
    qs = [x.send("tools/call", {"name": "update_issue", "arguments": {"key": KEY, "fields": {"duedate": day(d)}, "reason": "разом"}})
          for x, d in ((a, 101), (b, 102))]
    for q in qs:
        q.get(timeout=120)
    outs = [(x.last().get("outcome"), x.last().get("seen"), x.last()["change"]["after"]["duedate"]) for x in (a, b)]
    check("два сервера меняют одну задачу разом: каждый сказал о своём", real("duedate") in (day(101), day(102)) and
          all(o in ("committed", "unknown") for o, _, _ in outs), outs)
    note(f"разом: {[(o, s) for o, s, _ in outs]}")
    a.end()
    b.end()


def approvals():
    say("\n7. Одобрение человеком (esapprove)")
    d = tempfile.mkdtemp()
    os.chmod(d, 0o700)
    os.mkdir(d + "/out", 0o700)
    pub = keygen(d + "/esapprove.key")
    tok = {n: "estk_" + base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("=") for n in ("boss", "live-owner")}
    hidden.extend(tok.values())
    with socket.socket() as x:
        x.bind(("127.0.0.1", 0))
        port = x.getsockname()[1]
    url = f"http://127.0.0.1:{port}"
    decisions = d + "/out/decisions.jsonl"
    s = Esmcp(site, rule={"service": "jira", "who": "testers", "access": "write", "row_limit": 1, "approve_over": 0,
                          "window_rows": 50, "window": "1h", "actions_per_minute": 100},
              more={"owner": "live-owner", "approvals": {"receipts": decisions, "gateway_key": pub, "url": url + "/", "wait": "60s"}})

    def put(name, v):
        with open(os.open(d + "/" + name, os.O_WRONLY | os.O_CREAT, 0o600), "w") as f:
            json.dump(v, f)
    put("users.json", {"users": [{"name": n, "token_sha256": hashlib.sha256(t.encode()).hexdigest(), "access": ["approve"], "sees": ["*"]}
                                 for n, t in tok.items()]})
    put("approve.json", {"listen": f"127.0.0.1:{port}", "users_file": "users.json", "key": "esapprove.key", "receipts": decisions,
                         "servers": [{"name": "Jira", "receipts": [s.p("out/receipts.jsonl")], "gateway_key": s.pub}]})
    page = subprocess.Popen([os.path.join(BIN, "esapprove"), "-config", d + "/approve.json"], stderr=open(d + "/log", "w"))

    def ask(who, path, body=None):
        req = urllib.request.Request(url + path, None if body is None else json.dumps(body).encode(),
                                     {"Authorization": "Bearer " + tok[who], "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, None
        except urllib.error.URLError:
            return 0, None

    def request(number, who="boss"):
        for _ in range(60):
            code, a = ask(who, "/api/requests")
            for r in (a or {}).get("requests", []):
                if r["id"] == number:
                    return ask(who, "/api/requests/" + r["ref"])[1]
            time.sleep(0.5)
        return None

    def decide(number, allow, who="boss"):
        r = request(number, who)
        return ask(who, "/api/requests/" + r["ref"], {"allow": allow, "sum": r["sum"], "comment": "проверка"})[0] if r else 0

    try:
        before, want = real(), day(110)
        said = refused("изменение без одобрения", lambda: s.update(duedate=want))
        check("агент узнал, где решают", url in said and s.last().get("cause") == "needs-approval", said)
        number = s.last()["action_id"]
        r = request(number)
        check("человек видит запись, «было» и «станет»", r is not None and KEY in json.dumps(r.get("change")) and want in json.dumps(r.get("change")), r)
        check("хозяин агента сам себе не разрешит", decide(number, True, "live-owner") == 403)
        got = []
        th = threading.Thread(target=lambda: got.append(s.call("update_issue", key=KEY, fields={"duedate": want}, reason="проверка", approval=number)))
        th.start()
        time.sleep(3)
        check("вызов с номером ждёт решения, в Jira прежнее", not got and real() == before, got)
        check("человек разрешил", decide(number, True) == 200)
        th.join(90)
        committed("разрешённое изменение", s, got[0] if got else (True, "нет ответа"), duedate=want)
        jira("PUT", f"issue/{KEY}", {"fields": {"duedate": before["duedate"]}})
        refused("то же одобрение второй раз", lambda: s.call("update_issue", key=KEY, fields={"duedate": want}, reason="ещё", approval=number))

        s.update(duedate=day(111))
        number = s.last()["action_id"]
        check("человек запретил", decide(number, False) == 200)
        refused("запрещённое изменение", lambda: s.call("update_issue", key=KEY, fields={"duedate": day(111)}, reason="x", approval=number))

        s.update(duedate=day(112))
        number = s.last()["action_id"]
        decide(number, True)
        refused("одобрено одно, а просит другое", lambda: s.call("update_issue", key=KEY, fields={"duedate": day(113)}, reason="x", approval=number))
        jira("PUT", f"issue/{KEY}", {"fields": {"duedate": day(5)}})
        refused("пока думали, запись поправил человек: спросить заново",
                lambda: s.call("update_issue", key=KEY, fields={"duedate": day(112)}, reason="x", approval=number))
        s.update(duedate=None)
        number = s.last()["action_id"]
        r = request(number)
        check("человек видит, что срок станет пустым", r is not None and
              [f for f in r["change"]["fields"] if f["name"] == "duedate" and f["before"] == day(5) and f["after"] is None], r and r.get("change"))
        decide(number, True)
        committed("разрешённая очистка срока", s, s.call("update_issue", key=KEY, fields={"duedate": None}, reason="x", approval=number), duedate=None)
        v = subprocess.run([os.path.join(BIN, "esreceipt"), "verify", "-file", decisions, "-gateway-key", pub], capture_output=True, text=True)
        check("решения подписаны, цепочка цела", v.returncode == 0, (v.stdout + v.stderr)[-300:])
    finally:
        page.kill()
        if any("одобр" in f or "человек" in f for f in failed):
            say(open(d + "/log").read()[-1200:])
        s.end()


def reads():
    say("\n8. Чтения: квитанция без данных и предел за окно")
    rule = {"service": "jira", "who": "testers", "access": "write", "row_limit": 1, "window_rows": 50, "window": "1h",
            "actions_per_minute": 100, "log_reads": True}
    s = Esmcp(site, rule=rule)
    bad, a = s.call("get_issue", key=KEY)
    r, summary = s.last(), real("summary")
    check("чтение с квитанцией: ответ пришёл", not bad and summary in json.dumps(a, ensure_ascii=False), a)
    check("в квитанции — кто, чем, что и сколько", r.get("outcome") == "read" and r.get("tool") == "get_issue" and r["read"]["rows"] == 1 and
          r["read"]["bytes"] > 100 and KEY in json.dumps(r), r)
    check("самих данных в квитанции нет", summary not in json.dumps(r, ensure_ascii=False), r)
    bad, a = s.call("find_issues", jql=f'project = "{PROJECT}" ORDER BY created ASC')
    found = s.last()["read"]["rows"]
    check("поиск: сосчитаны все найденные задачи", not bad and found == len(re.findall(rf'"{PROJECT}-[0-9]+"', json.dumps(a))) and found > 1, (found, str(a)[:200]))
    bad, a = s.call("find_issues", jql="такого языка нет")
    check("отказ Jira на чтение: квитанция есть, её слов в ней нет", bad and s.last().get("outcome") == "failed" and "JQL" not in json.dumps(s.last().get("error", "")), s.last())
    s.end()

    Proxy.reads, Proxy.mode = 0, ""
    s = Esmcp(VIA, rule=dict(rule, window_read_rows=found + 2, max_rows=found + 2))
    for i in (1, 2):
        bad, a = s.call("get_issue", key=KEY)
        check(f"предел {found + 2} записей в час: чтение {i}", not bad, a)
    bad, a = s.call("find_issues", jql=f'project = "{PROJECT}" ORDER BY created ASC')
    check("поиск ровно до предела проходит", not bad, a)
    asked = Proxy.reads
    bad, a = s.call("get_issue", key=KEY)
    r = s.last()
    check("следующее чтение — отказ со словами о пределе", bad and "the limit is" in str(a) and r.get("cause") == "read-limit", a)
    check("людям об этом — тревога, и одна", r.get("alerted") is True and s.call("get_issue", key=KEY)[0] and not s.last().get("alerted"), s.last())
    check("Jira за пределом не спрошена", Proxy.reads == asked, Proxy.reads - asked)
    check("данных в отказе нет", summary not in json.dumps(a, ensure_ascii=False), a)
    s.srv.kill()
    s.srv.wait()
    s.start()
    bad, a = s.call("get_issue", key=KEY)
    check("сервер убит и поднят: счёт чтений не забыт", bad and s.last().get("cause") == "read-limit" and Proxy.reads == asked, a)
    committed("менять можно и за пределом чтений", s, s.update(duedate=day(120)), duedate=day(120))
    s.end()

    s = Esmcp(site, rule=dict(rule, window_read_rows=found, max_rows=found))
    s.call("get_issue", key=KEY)
    bad, a = s.call("find_issues", jql=f'project = "{PROJECT}" ORDER BY created ASC')
    check("поиск больше остатка предела: отказ, и ни одной задачи в ответе", bad and f"{PROJECT}-" not in str(a) and s.last()["read"]["rows"] == found, a)
    s.end()


def together():
    say("\n9. Несколько агентов разом: четыре процесса одной цепочки квитанций")
    a = Esmcp(site, rule={"service": "jira", "who": "testers", "access": "write", "row_limit": 1, "window_rows": 4, "window": "1h", "actions_per_minute": 100})
    team = [a] + [Esmcp(site, beside=a, agent=n) for n in AGENTS]
    keys = (list(MORE) + [KEY])[:len(team)]

    def round_(n, target):
        qs = [(s, k, day(n + i), s.send("tools/call", {"name": "update_issue", "arguments": {"key": k, "fields": {"duedate": day(n + i)}, "reason": "разом"}}))
              for i, (s, k) in enumerate(zip(team, target))]
        for s, k, want, q in qs:
            q.get(timeout=180)
        return qs

    if len(keys) == len(team):
        for turn, n in enumerate((130, 140)):
            qs = round_(n, keys)
            check(f"каждый свою задачу, круг {turn + 1}: сделано у всех", all(s.last().get("outcome") == "committed" for s, *_ in qs), [s.last().get("outcome") for s, *_ in qs])
            check(f"каждый свою задачу, круг {turn + 1}: в Jira то, что просил каждый", all(real("duedate", k) == want for _, k, want, _ in qs), [(want, real("duedate", k)) for _, k, want, _ in qs])
    qs = round_(150, [KEY] * len(team))
    outs = [(s.last().get("outcome"), s.last().get("seen")) for s, *_ in qs]
    check("все одну задачу: каждый сказал о своём, в Jira — одно из просимых", real("duedate") in [w for _, _, w, _ in qs] and
          all(o in ("committed", "unknown") for o, _ in outs), outs)
    note(f"все одну задачу: {outs}")
    left = 4 - 3 if len(keys) == len(team) else 4 - 1
    for _ in range(left):
        a.update(duedate=day(160))
    refused("предел у каждого свой и общий для всех процессов: пятое изменение", lambda: a.update(duedate=day(161)))
    check("причина — предел окна", a.last().get("cause") == "window-rows", a.last())
    for s in team[1:]:
        s.end()
    a.end()


try:
    parts = dict(fields=fields, network=network, limits=limits, approvals=approvals, reads=reads, together=together)
    for part in [parts[x] for x in args.parts.split(",")]:
        try:
            part()
        except Exception as e:  # noqa: BLE001 — остальные части и возврат задачи нужны при любом сбое
            check(f"часть «{part.__name__}» дошла до конца", False, f"{type(e).__name__}: {e}, строка {e.__traceback__.tb_next and e.__traceback__.tb_next.tb_lineno}")
        restore()
finally:
    say("\n10. Итог по квитанциям")
    for s in everyone:
        s.end()
    broken = leaks = 0
    for s in everyone:
        path = s.p("out/receipts.jsonl")
        text = open(s.p("log")).read()
        if os.path.exists(path):
            v = subprocess.run([os.path.join(BIN, "esreceipt"), "verify", "-file", path, "-gateway-key", s.pub], capture_output=True, text=True)
            if v.returncode:
                broken += 1
                say("       " + (v.stdout + v.stderr)[-300:])
            text += open(path, encoding="utf-8").read()
        leaks += any(x in text for x in (token, basic))
    check(f"подписи и цепочки целы у всех серверов ({len(everyone)})", not broken, broken)
    check("ключа Jira нет ни в квитанциях, ни в журналах", not leaks, leaks)
    check("задача возвращена, как была", restore() == START, "верните поля руками")
    if MORE:
        check("остальные задачи возвращены", {k: real(key=k) for k in MORE} == MORE, "верните сроки руками")
    say(f"\nИТОГ: сошлось {passed}, не сошлось {len(failed)}")
    for f in failed:
        say("  - " + f)
sys.exit(1 if failed else 0)
