#!/usr/bin/env python3
"""Чат под нагрузкой: сколько людей спрашивают разом и что из этого выходит — на настоящем Open
WebUI (DECISIONS, п. 172). Только на одноразовой машине: скрипт ставит службы и пишет в /etc и /var/lib.

    sudo python3 scripts/chat-load.py dist [--people N] [--image ОБРАЗ] [--wipe] [--keep] [--only ИМЯ,…] [--out ФАЙЛ]

dist — папка с программами. Офис ставят установщики из deploy/linux: шлюз, страница
руководителя и чат — образом Open WebUI, который назвал install-chat.sh (или --image). У
каждого из N человек своя запись, открытая страница (живое соединение, по которому чат шлёт
слова ответа) и свой вопрос; спрашивают все в один миг.

Модели подставные: облако отвечает всем сразу, своя — скольким сказано, а остальных держит у
себя, как Ollama. Слова идут с той же скоростью, что у настоящих, поэтому видно, что добавили
чат, шлюз и очередь, а что — сама модель. Чего стоит настоящая модель на своей видеокарте,
этот прогон не скажет.

--keep оставляет офис, и следующий запуск с --keep начинает сразу с вопросов. --out — числа в JSON.
"""
import asyncio
import base64
import hashlib
import hmac
import json
import os
import random
import re
import shutil
import signal
import sqlite3
import ssl
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ETC, VAR, UNITS = "/etc/evidencestore", "/var/lib/evidencestore", "/etc/systemd/system"
OWN, CLOUD = 18501, 18502
CHAT = "https://localhost:8447"
TLS = None


def sh(*args, text=None):
    p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, input=text)
    return p.returncode, p.stdout


def must(*args, text=None):
    print("---- " + " ".join(args)[:200], flush=True)
    code, out = sh(*args, text=text)
    if code:
        sys.exit("exit %d\n%s" % (code, out))
    return out


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def write(path, value):
    with open(path, "w", encoding="utf-8") as f:
        f.write(value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, indent=2) + "\n")


def fetch(url, token="", body=None, method=None, timeout=300):
    req = urllib.request.Request(url, data=None if body is None else json.dumps(body, ensure_ascii=False).encode(), method=method,
                                 headers=dict({"Content-Type": "application/json"}, **({"Authorization": "Bearer " + token} if token else {})))
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=TLS)).open(req, timeout=timeout) as r:
            code, text = r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        code, text = e.code, e.read().decode("utf-8", "replace")
    except OSError as e:
        return 0, str(e)
    try:
        return code, json.loads(text)
    except ValueError:
        return code, text


# ---- подставная модель: свой процесс, чтобы слова шли ровно, что бы ни делал остальной скрипт

class Model:
    """Chat Completions. places — скольким отвечает разом (0 — всем), остальные ждут по порядку;
    begin — секунд до первого слова, rate — слов в секунду, words — слов в ответе. Служебные
    запросы чата (заголовок, метки, продолжения) короткие: brief слов."""

    def __init__(self, ids):
        self.ids, self.seen, self.now, self.most = ids, [], 0, 0
        self.set({"places": 0, "begin": 0.5, "rate": 50, "words": 300, "brief": 20})

    def set(self, how):
        self.how = dict(getattr(self, "how", {}), **how)
        self.gate = asyncio.Semaphore(self.how["places"] or 10**6)
        self.seen, self.most = [], 0

    async def serve(self, reader, writer):
        try:
            while True:
                head = (await reader.readuntil(b"\r\n\r\n")).decode("latin-1")
                method, path = head.split(" ", 2)[:2]
                size = int((re.search(r"(?i)\ncontent-length: *(\d+)", head) or [0, 0])[1])
                body = json.loads(await reader.readexactly(size)) if size else {}
                if path == "/set":
                    self.set(body)
                    await self.reply(writer, {})
                elif path == "/seen":
                    await self.reply(writer, {"seen": self.seen, "most": self.most})
                elif method == "GET":
                    await self.reply(writer, {"object": "list", "data": [{"id": i, "object": "model"} for i in self.ids]})
                else:
                    await self.answer(writer, body)
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()

    async def reply(self, writer, value):
        raw = json.dumps(value).encode()
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n" % len(raw) + raw)
        await writer.drain()

    async def answer(self, writer, body):
        last = next((m["content"] for m in reversed(body["messages"]) if m["role"] == "user"), "")
        last = last if isinstance(last, str) else " ".join(p.get("text", "") for p in last)
        task = "### Task:" in last
        step = self.step(body, last) if body.get("tools") and "[row" in last else None
        note = {"label": (re.findall(r"\[q\d+\]", last) or [""])[-1], "task": task, "came": time.time()}
        self.seen.append(note)
        async with self.gate:
            self.now += 1
            self.most = max(self.most, self.now)
            try:
                await asyncio.sleep(self.how["begin"])
                words = self.how["brief" if task or step else "words"]
                said = json.dumps({"title": "Вопрос", "tags": ["работа"], "follow_ups": ["Что дальше?"]}, ensure_ascii=False) if task else ""
                usage = {"prompt_tokens": 50, "completion_tokens": words, "total_tokens": 50 + words}
                note["first"] = time.time()
                if not body.get("stream"):
                    await asyncio.sleep(words / self.how["rate"])
                    return await self.reply(writer, {"id": "c", "object": "chat.completion", "created": 1, "model": body["model"], "usage": usage,
                                                     "choices": [{"index": 0, "message": {"role": "assistant", "content": said or "слово " * words}, "finish_reason": "stop"}]})
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n")
                start = time.time()
                for i in range(words):
                    await self.piece(writer, body, step if step and i == 0 else {"content": said if task and i == 0 else "" if task or step else "слово "}, None)
                    await asyncio.sleep(max(0, start + (i + 1) / self.how["rate"] - time.time()))
                await self.piece(writer, body, {}, "tool_calls" if step else "stop")
                if (body.get("stream_options") or {}).get("include_usage"):
                    await self.chunk(writer, {"id": "c", "object": "chat.completion.chunk", "created": 1, "model": body["model"], "choices": [], "usage": usage})
                writer.write(b"e\r\ndata: [DONE]\n\n\r\n0\r\n\r\n")
                await writer.drain()
            finally:
                note["end"] = time.time()
                self.now -= 1

    def step(self, body, last):
        """Задание помощнику с базой: прочитать строку, изменить её, прочитать заново — и ответить словами."""
        row = int(re.search(r"\[row(\d+)\]", last)[1])
        n = sum(1 for m in body["messages"] if m["role"] == "assistant" and m.get("tool_calls"))
        calls = [("pg-shop_query", {"sql": "SELECT id, name, price FROM products WHERE id = %d" % row}),
                 ("pg-shop_execute", {"sql": "UPDATE products SET price = price + 1 WHERE id = %d" % row, "reason": "просьба сотрудника"}),
                 ("pg-shop_query", {"sql": "SELECT price FROM products WHERE id = %d" % row})]
        if n >= len(calls):
            return None
        return {"tool_calls": [{"index": 0, "id": "call_%s" % uuid.uuid4().hex[:12], "type": "function", "function": {"name": calls[n][0], "arguments": json.dumps(calls[n][1], ensure_ascii=False)}}]}

    async def piece(self, writer, body, delta, finish):
        await self.chunk(writer, {"id": "c", "object": "chat.completion.chunk", "created": 1, "model": body["model"], "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]})

    async def chunk(self, writer, value):
        raw = b"data: " + json.dumps(value, ensure_ascii=False).encode() + b"\n\n"
        writer.write(b"%x\r\n" % len(raw) + raw + b"\r\n")
        await writer.drain()


async def models():
    for port, ids in ((OWN, ["office-model"]), (CLOUD, ["cloud-model"])):
        await asyncio.start_server(Model(ids).serve, "127.0.0.1", port, limit=1 << 24)
    await asyncio.Event().wait()


# ---- страница чата: живое соединение Socket.IO, каким его держит браузер

class Page:
    """Открытая страница человека: по ней чат шлёт слова ответа."""

    def __init__(self, name, token):
        self.name, self.token, self.heard = name, token, {}

    async def open(self):
        host, port = CHAT.split("//")[1].split(":")
        self.reader, self.writer = await asyncio.open_connection(host, int(port), ssl=TLS, server_hostname=host, limit=1 << 24)
        self.writer.write(("GET /ws/socket.io/?EIO=4&transport=websocket HTTP/1.1\r\nHost: %s:%s\r\nOrigin: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                           "Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n" % (host, port, CHAT, base64.b64encode(os.urandom(16)).decode())).encode())
        head = await self.reader.readuntil(b"\r\n\r\n")
        if b" 101 " not in head.split(b"\r\n")[0]:
            sys.exit("FAILED: the chat does not open a live connection: " + head.decode("latin-1"))
        self.ready = asyncio.get_running_loop().create_future()
        self.task = asyncio.create_task(self.listen())
        self.sid = await asyncio.wait_for(self.ready, 60)
        await self.say('42["user-join",%s]' % json.dumps({"auth": {"token": self.token}}))

    async def say(self, text, kind=b"\x81"):
        raw, mask = text if isinstance(text, bytes) else text.encode(), os.urandom(4)
        n = len(raw)
        size = bytes([0x80 | n]) if n < 126 else b"\xfe" + struct.pack(">H", n) if n < 65536 else b"\xff" + struct.pack(">Q", n)
        self.writer.write(kind + size + mask + bytes(c ^ mask[i % 4] for i, c in enumerate(raw)))
        await self.writer.drain()

    async def frame(self):
        text = b""
        while True:
            a, b = await self.reader.readexactly(2)
            n = b & 127
            if n == 126:
                n = struct.unpack(">H", await self.reader.readexactly(2))[0]
            elif n == 127:
                n = struct.unpack(">Q", await self.reader.readexactly(8))[0]
            part = await self.reader.readexactly(n)
            if a & 15 == 8:
                raise ConnectionError("the chat closed the connection: %r" % part[2:])
            if a & 15 == 9:  # жив ли клиент: браузер отвечает сам
                await self.say(part, b"\x8a")
            if a & 15 < 3:
                text += part
                if a & 128:
                    return text.decode()

    async def listen(self):
        try:
            while True:
                m = await self.frame()
                if m.startswith("0{"):
                    await self.say("40" + json.dumps({"token": self.token}))
                elif m.startswith("40"):
                    self.ready.set_result(json.loads(m[2:] or "{}").get("sid", ""))
                elif m == "2":
                    await self.say("3")
                elif m.startswith("42"):
                    name, v = (json.loads(m[2:]) + [None])[:2]
                    if name == "events" and v.get("message_id") and isinstance(v.get("data"), dict):
                        self.event(v["message_id"], v["data"])
        except Exception as e:  # соединение кончилось — или сообщение, какого здесь не ждут
            self.broken = repr(e)
            print("   the page of %s has lost its connection: %s" % (self.name, self.broken), flush=True)
            if not self.ready.done():
                self.ready.set_exception(ConnectionError(self.broken))

    def event(self, message, e):
        h = self.heard.setdefault(message, {"text": "", "error": "", "pieces": 0, "over": asyncio.Event()})
        kind, d = e.get("type"), e.get("data") or {}
        if kind == "response:completion" and str(d.get("type", "")).endswith("text.delta") and d.get("delta"):
            h.setdefault("first", time.time())
            h["text"] += d["delta"]
            h["pieces"] += 1
        if kind == "chat:message:error":
            h["error"] = (d.get("error") or {}).get("content") or str(d)
        if kind == "chat:completion" and d.get("error"):
            h["error"] = (d["error"].get("content") or str(d["error"])) if isinstance(d["error"], dict) else str(d["error"])
        if h["error"] or kind == "chat:completion" and d.get("done"):
            h.setdefault("end", time.time())
            h["over"].set()

    async def ask(self, model, text, first=True, wait=900):
        """Вопрос в новом разговоре, как его шлёт страница: с просьбой о заголовке, метках и продолжениях."""
        q, a = str(uuid.uuid4()), str(uuid.uuid4())
        h = self.heard.setdefault(a, {"text": "", "error": "", "pieces": 0, "over": asyncio.Event()})
        tasks = {"follow_up_generation": True, **({"title_generation": True, "tags_generation": True} if first else {})}
        out = {"who": self.name, "model": model, "label": text.split(" ")[0], "asked": time.time()}
        code, v = await asyncio.to_thread(fetch, CHAT + "/api/chat/completions", self.token, {
            "stream": True, "model": model, "params": {}, "features": {}, "variables": {}, "background_tasks": tasks, "session_id": self.sid, "id": a, "parent_id": None,
            "tool_ids": ["server:mcp:pg-shop"] if model == "office-agent" else [],
            "message_ids": [{"model_id": model, "message_id": a, "modelIdx": 0}],
            "user_message": {"id": q, "parentId": None, "childrenIds": [a], "role": "user", "content": text, "timestamp": int(time.time()), "models": [model]}})
        out["taken"] = time.time()
        if code != 200:
            return dict(out, end=out["taken"], error="%d %s" % (code, v), text="")
        try:
            await asyncio.wait_for(h["over"].wait(), wait)
        except asyncio.TimeoutError:
            h["error"], h["end"] = "no end of the answer in %d s%s" % (wait, getattr(self, "broken", "")), time.time()
        return dict(out, first=h.get("first"), end=h["end"], error=h["error"], text=h["text"], pieces=h["pieces"])


# ---- офис

def email(name):
    return name + "@office.example"


def sql(q, db="shop"):
    return must("runuser", "-u", "postgres", "--", "psql", "-XAtq", "-v", "ON_ERROR_STOP=1", "-d", db, "-c", q).strip()


def session(name):
    """Вход человека без его пароля, каким чат сам делает поручённое ему (вид automation)."""
    db = sqlite3.connect("file:%s/chat/webui.db?mode=ro" % VAR, uri=True)
    who, stamp = db.execute("SELECT u.id, a.session_stamp FROM user u JOIN auth a ON a.id = u.id WHERE u.email = ?", (email(name),)).fetchone()
    db.close()
    b64 = lambda v: base64.urlsafe_b64encode(v).rstrip(b"=")
    now = int(time.time())
    body = b64(b'{"alg":"HS256","typ":"JWT"}') + b"." + b64(json.dumps({"id": who, "typ": "automation", "session_stamp": stamp, "iat": now, "exp": now + 7200, "jti": str(uuid.uuid4())}).encode())
    return (body + b"." + b64(hmac.new(read(ETC + "/chat/session.key").strip().encode(), body, hashlib.sha256).digest())).decode()


def wipe():
    """Следы прежнего прогона: только с --wipe, на своей одноразовой машине."""
    for f in sorted(os.listdir(UNITS), reverse=True):
        if f.endswith((".service", ".timer")) and f.startswith(("esgate", "esview", "esapprove", "eschat", "esmcp-", "esstore", "escollect", "esgrafana", "esmetrics", "esbackup")):
            sh("systemctl", "disable", "--now", f)
            os.remove(UNITS + "/" + f)
    sh("systemctl", "daemon-reload")
    sh("docker", "rm", "-f", "evidencestore-chat")
    for d in (ETC, VAR):
        shutil.rmtree(d, ignore_errors=True)
    for path, command in (("/etc/passwd", "userdel"), ("/etc/group", "groupdel")):
        for line in read(path).splitlines():
            if re.match(r"(es(gate|view|approve|store|collect|mcp-.*)|evidencestore)$", line.split(":")[0]):
                sh(command, line.split(":")[0])


def option(name, default=None):
    return sys.argv[sys.argv.index(name) + 1] if name in sys.argv else default


class Watch:
    """Чего стоит прогон: процессор и память чата и шлюза, и сколько ждёт посторонний запрос к чату."""

    def __enter__(self):
        self.pids = {"chat": int(must("docker", "inspect", "-f", "{{.State.Pid}}", "evidencestore-chat").strip()),
                     "gateway": int(must("systemctl", "show", "-p", "MainPID", "--value", "esgate").strip())}
        self.memory, self.pings, self.stop = {}, [], threading.Event()
        self.start, self.cpu = time.time(), {k: self.spent(p) for k, p in self.pids.items()}
        self.threads = [threading.Thread(target=f, daemon=True) for f in (self.look, self.ping)]
        for t in self.threads:
            t.start()
        return self

    def tree(self, top):
        parents = {}
        for p in filter(str.isdigit, os.listdir("/proc")):
            try:
                parents[int(p)] = int(read("/proc/%s/stat" % p).rsplit(")", 1)[1].split()[1])
            except OSError:
                pass
        out = [top]
        for p in out:
            out += [c for c, of in parents.items() if of == p]
        return out

    def spent(self, top):
        total = 0
        for p in self.tree(top):
            try:
                f = read("/proc/%d/stat" % p).rsplit(")", 1)[1].split()
                total += int(f[11]) + int(f[12])
            except OSError:
                pass
        return total / os.sysconf("SC_CLK_TCK")

    def look(self):
        while not self.stop.wait(1):
            for k, top in self.pids.items():
                kb = 0
                for p in self.tree(top):
                    try:
                        kb += int((re.search(r"VmRSS:\s+(\d+)", read("/proc/%d/status" % p)) or [0, 0])[1])
                    except OSError:
                        pass
                self.memory[k] = max(self.memory.get(k, 0), kb // 1024)

    def ping(self):
        while not self.stop.is_set():
            t = time.time()
            code = fetch(CHAT + "/health", timeout=60)[0]
            self.pings.append((time.time() - t) if code == 200 else 60.0)
            self.stop.wait(0.2)

    def __exit__(self, *_):
        self.stop.set()
        self.took = time.time() - self.start
        self.cpu = {k: round(self.spent(p) - self.cpu[k], 1) for k, p in self.pids.items()}
        for t in self.threads:
            t.join()


def spread(values):
    """Половина, девять из десяти, худшее."""
    v = sorted(x for x in values if x is not None)
    return [round(x, 1) for x in (statistics.median(v), v[max(0, -(-len(v) * 9 // 10) - 1)], v[-1])] if v else None


BUSY = re.compile("is busy|занята")


def told(name, asked, watch, seen):
    """Строки итога и они же числами."""
    notes, last = {}, {}  # первый и последний запрос к модели ради вопроса: у задания с базой их несколько
    for s in seen:
        if not s["task"]:
            notes.setdefault(s["label"], s)
            last[s["label"]] = s
    good = [r for r in asked if r["text"] and not r["error"]]
    busy = [r for r in asked if BUSY.search(r["error"] + r["text"])]
    bad = [r for r in asked if r not in good and r not in busy]
    out = {"name": name, "asked": len(asked), "answered": len(good), "busy": len(busy), "failed": len(bad), "seconds": round(watch.took, 1),
           "first_word": spread([r["first"] - r["asked"] for r in good if r.get("first")]), "whole_answer": spread([r["end"] - r["asked"] for r in good]),
           "told_busy_after": spread([r["end"] - r["asked"] for r in busy]),
           # Сколько добавили чат и шлюз: вопрос до модели и первое слово от неё до страницы.
           "question_to_model": spread([notes[r["label"]]["came"] - r["asked"] for r in good if r["label"] in notes]),
           "word_to_page": spread([r["first"] - last[r["label"]]["first"] for r in good if r.get("first") and last.get(r["label"], {}).get("first")]),
           "service_requests": sum(s["task"] for s in seen), "cpu_seconds": watch.cpu, "memory_mb": watch.memory, "chat_reply": spread(watch.pings)}
    print("\n== " + name)
    print("   asked %(asked)d: answered %(answered)d, told that the model is busy %(busy)d, failed %(failed)d; %(seconds)s s in all" % out)
    for k, words in (("first_word", "the first word after"), ("whole_answer", "the whole answer after"), ("told_busy_after", "told so after"), ("question_to_model", "the question on its way to the model"),
                     ("word_to_page", "the first word on its way to the page"), ("chat_reply", "another request to the chat meanwhile")):
        if out[k]:
            print("   %-40s half %6.1f s, nine of ten %6.1f s, the slowest %6.1f s" % (words, *out[k]))
    print("   processor: chat %(chat)s s, gateway %(gateway)s s" % watch.cpu + "; memory: chat %s MB, gateway %s MB" % (watch.memory.get("chat"), watch.memory.get("gateway")) + "; the chat's own requests to the models: %d" % out["service_requests"])
    for r in bad[:3]:
        print("   FAILED %s after %.1f s: %s" % (r["who"], r["end"] - r["asked"], (r["error"] or "no words in the answer")[:120]))
    sys.stdout.flush()
    return out


def models_set(**how):
    for port, name in ((OWN, "own"), (CLOUD, "cloud")):
        if name in how:
            fetch("http://127.0.0.1:%d/set" % port, body=how[name])


def models_seen():
    got = [fetch("http://127.0.0.1:%d/seen" % p)[1] for p in (OWN, CLOUD)]
    return got[0]["seen"] + got[1]["seen"], got[0]["most"]


def gateway(**settings):
    """Шлюз с этими настройками; None убирает настройку."""
    path = ETC + "/esgate/gate.json"
    was = json.loads(read(path))
    now = {k: v for k, v in dict(was, **settings).items() if v is not None}
    if now != was:
        write(path, now)
        must("systemctl", "restart", "esgate")
        for _ in range(100):
            if fetch("https://localhost:8443/healthz")[0] == 200:
                return
            time.sleep(0.2)
        sys.exit("FAILED: the gateway does not answer after a change of its settings")


count = 0


def question(text="Привет, расскажи коротко, что входит в договор поставки"):
    global count
    count += 1
    return "[q%d] %s" % (count, text)


# Что страница чата спрашивает у него, когда её открывают (Open WebUI 0.14.3, записано в Chrome);
# прочее — скрипты и стили — браузер держит у себя с первого раза.
OPENING = ["/api/config", "/api/version", "/api/v1/users/user/settings", "/api/v1/notifications/inbox/count", "/api/v1/configs/banners", "/api/v1/tools/", "/api/v1/machines/", "/api/v1/functions/",
           "/api/v1/skills/", "/api/models", "/api/v1/chats/all/tags", "/api/v1/pins/", "/api/v1/chats/?page=1&sort_by=updated_at&status=active", "/api/v1/chats/pinned", "/api/v1/folders/",
           "/api/v1/activity/?limit=7", "/api/v1/folders/active", "/api/v1/machines/templates/connections"]


async def morning(names):
    """Все входят паролем и открывают страницу в один миг."""
    lanes = ThreadPoolExecutor(6 * len(names))

    async def one(name):
        loop, start = asyncio.get_running_loop(), time.time()
        code, v = await loop.run_in_executor(lanes, lambda: fetch(CHAT + "/api/v1/auths/signin", body={"email": email(name), "password": "Check-%s-1" % name}))
        out = {"who": name, "asked": start, "label": "", "text": "", "error": "" if code == 200 else "sign-in: %s %s" % (code, v), "end": time.time()}
        if code != 200:
            return out
        out["first"], turns = time.time(), asyncio.Semaphore(6)  # у браузера шесть соединений на сайт

        async def get(path):
            async with turns:
                code, v = await loop.run_in_executor(lanes, lambda: fetch(CHAT + path, v_token))
                if code != 200:
                    out["error"] = "%s: %s %s" % (path, code, v)
        v_token = v["token"]
        await asyncio.gather(*(get(p) for p in OPENING))
        return dict(out, end=time.time(), text="open")

    with Watch() as w:
        got = await asyncio.gather(*(one(n) for n in names))
    good, bad = [r for r in got if not r["error"]], [r for r in got if r["error"]]
    out = {"name": "%d people sign in with their passwords and open the page at once" % len(names), "asked": len(got), "answered": len(good), "failed": len(bad), "signed_in": spread([r["first"] - r["asked"] for r in good]),
           "page_open": spread([r["end"] - r["asked"] for r in good]), "cpu_seconds": w.cpu, "memory_mb": w.memory, "chat_reply": spread(w.pings)}
    print("\n== " + out["name"])
    print("   %d of %d have the page" % (len(good), len(got)))
    for k, words in (("signed_in", "signed in after"), ("page_open", "the page is there after"), ("chat_reply", "another request to the chat meanwhile")):
        if out[k]:
            print("   %-40s half %6.1f s, nine of ten %6.1f s, the slowest %6.1f s" % (words, *out[k]))
    print("   processor: chat %(chat)s s, gateway %(gateway)s s" % w.cpu)
    for r in bad[:3]:
        print("   FAILED %s: %s" % (r["who"], r["error"][:200]))
    return out


async def crowd(name, plan, settle=3):
    """Все вопросы plan (страница, модель, слова) — в один миг. settle — сколько ещё ждать служебных запросов."""
    with Watch() as w:
        got = await asyncio.gather(*(p.ask(model, text) for p, model, text in plan))
    await asyncio.sleep(settle)
    seen, most = models_seen()
    return dict(told(name, got, w, seen), most_at_own=most)


if "--models" in sys.argv:
    asyncio.run(models())
signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))  # иначе подставные модели остались бы работать
if len(sys.argv) < 2 or os.geteuid() != 0:
    sys.exit("usage: sudo python3 scripts/chat-load.py DIST [--people N] [--image IMAGE] [--wipe] [--keep] [--only NAME,...] [--out FILE]")
N = int(option("--people", "30"))
if "--wipe" in sys.argv:
    wipe()
ready = "--keep" in sys.argv and os.path.exists(ETC)
if not ready and (os.path.exists(ETC) or os.path.exists(VAR)):
    sys.exit(ETC + " or " + VAR + " is here already: this check is for a disposable machine (--wipe removes them)")
if fetch("http://127.0.0.1:%d/v1/models" % CLOUD)[0]:
    sys.exit("the port %d is taken: the models of another run?" % CLOUD)
stand = subprocess.Popen([sys.executable, os.path.abspath(__file__), "--models"])
names = ["p%02d" % i for i in range(1, N + 1)]
try:
    for _ in range(100):
        if fetch("http://127.0.0.1:%d/v1/models" % CLOUD)[0] == 200:
            break
        time.sleep(0.1)
    if not ready:
        work = tempfile.mkdtemp(prefix="es-chat-load-")
        dist = work + "/dist"
        shutil.copytree(sys.argv[1], dist)
        for f in os.listdir(ROOT + "/deploy/linux"):
            if f.endswith(".sh"):
                shutil.copy2(ROOT + "/deploy/linux/" + f, dist)
        sh("systemctl", "start", "postgresql")
        for _ in range(100):
            if sh("runuser", "-u", "postgres", "--", "psql", "-Atqc", "SELECT 1")[0] == 0:
                break
            time.sleep(0.2)
        sql("DROP DATABASE IF EXISTS shop WITH (FORCE)", "postgres")
        sql("CREATE DATABASE shop", "postgres")
        sql("CREATE TABLE products (id int PRIMARY KEY, name text, price numeric); INSERT INTO products SELECT i, 'товар ' || i, 100 FROM generate_series(1, 1000) i")
        must(dist + "/install-server.sh", "--name", "localhost", "--name", "127.0.0.1", "--manager", "director")
        must(dist + "/install-mcp.sh", "--name", "pg-shop", "--database", "host=127.0.0.1 dbname=shop sslmode=disable", "--tables", "public.products", "--setup-db", "--writers", "director", "--port", "8444")
        write(work + "/key", "sk-check\n")
        image = ["--image", option("--image")] if "--image" in sys.argv else []
        must(dist + "/install-chat.sh", "--admin", email("admin"), "--local-model", "http://127.0.0.1:%d" % OWN, "--model", "office-model", "--cloud", "http://127.0.0.1:%d/v1" % CLOUD,
                   "--cloud-key", work + "/key", "--cloud-model", "cloud-model", "--private-model", "office-model", "--no-cloud-group", "--cloud-limit", "1000000", "--port", "8447", "--language", "ru", "--database", "pg-shop", "--agent-model", "cloud-model", *image)
    TLS = ssl.create_default_context(cafile=ETC + "/tls/office-ca.crt")
    admin = session("admin")
    for n in names:
        code, v = fetch(CHAT + "/api/v1/auths/add", admin, {"name": n, "email": email(n), "password": "Check-%s-1" % n, "role": "user"})
        if code == 200:  # с базой работает тот, кто есть в списке людей; остальным довольно почты
            must("/usr/local/bin/esgate", "users", "add", "-name", n, "-access", "llm,pg-shop", "-department", "Sales", "-email", email(n))
        elif "already" not in str(v) and "taken" not in str(v):
            sys.exit("FAILED: no account for %s: %s %s" % (n, code, v))
    rules = json.loads(read(ETC + "/rules.json"))
    for r in rules["rules"]:
        if r["service"] == "pg-shop":
            r.update(who="*", access="write", row_limit=1, window_rows=1000, window="1h", actions_per_minute=60)
            r.pop("max_rows", None)
    write(ETC + "/rules.json", rules)

    async def run():
        # По умолчанию потоков шесть, и вопросы уходили бы по шесть.
        asyncio.get_running_loop().set_default_executor(ThreadPoolExecutor(4 * N))
        await asyncio.to_thread(gateway, max_local_requests=None, max_local_queue=None, local_wait_seconds=None)  # прежний прогон оставил свои
        pages = [Page(n, session(n)) for n in names]
        t = time.time()
        await asyncio.gather(*(p.open() for p in pages))
        print("%d pages are open after %.1f s" % (len(pages), time.time() - t), flush=True)
        results, only = [], (option("--only") or "").split(",") if "--only" in sys.argv else None
        fast, slow = {"places": 0, "begin": 0.8, "rate": 60, "words": 300}, {"begin": 0.5, "rate": 40, "words": 200, "brief": 20}

        async def scene(key, name, plan, before=0, **how):
            """before — сколько вопросов задано до толпы, по четыре разом: шлюз знает по ним, сколько
            идёт ответ своей модели, — как в любой день, кроме первой минуты после его запуска."""
            if only and key not in only:
                return
            models_set(cloud=fast, **how)
            for i in range(0, before, 4):
                await asyncio.gather(*(p.ask(model, text) for p, model, text in plan()[:4]))
            await asyncio.sleep(8 if before else 0)  # её же метки и продолжения
            models_set(cloud=fast, **how)
            results.append(dict(await crowd(name, plan()), key=key))

        if not only or "morning" in only:
            results.append(dict(await morning(names), key="morning"))
        await scene("cloud", "%d people ask the cloud" % N, lambda: [(p, "cloud-model", question()) for p in pages])
        before = int(sql("SELECT sum(price) FROM products"))
        await scene("agent", "%d people give the assistant a task in the database: read a row, change it, read it again" % N,
                    lambda: [(p, "office-agent", question("[row%d] Подними цену на рубль" % (i + 1))) for i, p in enumerate(pages)])
        print("   rows changed: %d" % (int(sql("SELECT sum(price) FROM products")) - before))
        await scene("own4", "%d people ask the office's own model, which answers 4 at once; no queue in the gateway" % N, lambda: [(p, "office-model", question()) for p in pages], own=dict(slow, places=4))
        await asyncio.to_thread(gateway, max_local_requests=4)
        await scene("own4q", "the same with max_local_requests 4", lambda: [(p, "office-model", question()) for p in pages], before=16, own=dict(slow, places=4))
        await asyncio.to_thread(gateway, max_local_requests=None)
        await scene("own1", "%d people ask the office's own model, which answers one at a time; no queue in the gateway" % N, lambda: [(p, "office-model", question()) for p in pages], own=dict(slow, places=1))
        await asyncio.to_thread(gateway, max_local_requests=1)
        await scene("own1q", "the same with max_local_requests 1", lambda: [(p, "office-model", question()) for p in pages], before=16, own=dict(slow, places=1))
        return results

    results = asyncio.run(run())
    if "--out" in sys.argv:
        write(option("--out"), results)
finally:
    stand.terminate()
