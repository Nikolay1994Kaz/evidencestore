#!/usr/bin/env python3
"""Заглушка Open WebUI 0.14 для проверки install-chat.sh.

Делает то, что установщик и scripts/linux-check.py берут у настоящего чата:
слушает HOST:PORT по HTTPS с сертификатом из --ssl-certfile и --ssl-keyfile;
на пустых данных заводит администратора из WEBUI_ADMIN_EMAIL и
WEBUI_ADMIN_PASSWORD; ходит к моделям по адресам OPENAI_API_BASE_URLS с
ключами OPENAI_API_KEYS и заголовками OPENAI_API_CONFIGS, называя человека в
X-OpenWebUI-User-Email и его группы — в заголовках с {{USER_GROUPS}} и
{{USER_GROUP_IDS}}; сертификат шлюза сверяет с корнями из
AIOHTTP_CLIENT_SSL_CERT_FILE. К вопросу, как из браузера (с session_id),
добавляет описания своих инструментов, если их не выключают
DEFAULT_MODEL_METADATA и DEFAULT_MODEL_PARAMS, а документы вопроса и базы
знаний помощника кладёт в вопрос текстом, только если они это велят: как
настоящий, без слов о том, что модель чего-то не получила. Регистрирует при
ENABLE_SIGNUP, с любой почтой.

  GET  /health
  POST /api/v1/auths/signin                {email, password} -> {token}
  POST /api/v1/auths/signup                {name, email, password} -> {token, role}
  POST /api/v1/auths/add                   администратор: {name, email, password, role}
  GET  /api/v1/users/all                   администратор
  POST /api/v1/users/ID/update             администратор: {role, …}
  GET  /api/v1/groups/                     администратор
  POST /api/v1/groups/create               администратор: {name}
  POST /api/v1/groups/id/ID/users/add      администратор: {user_ids}
  POST /api/v1/files/                      документ, формой (multipart) -> {id}
  GET  /api/v1/files/ID                    обработан ли: {data: {status}}
  GET  /api/v1/files/ID/content            сам документ
  POST /api/v1/chats/new                   сохранить переписку: {chat} -> {id, chat}
  GET  /api/v1/chats/ID                    своя переписка
  POST /api/v1/knowledge/create            администратор: {name} -> {id}
  POST /api/v1/knowledge/ID/file/add       администратор: {file_id}
  POST /api/v1/models/create               помощник: {id, base_model_id, meta, params}
  GET  /api/models                         модели всех подключений и помощники
  POST /api/chat/completions               вопрос к модели, от имени вошедшего

Данные — /app/backend/data/webui.db, как у настоящего: SQLite с журналом WAL и
открытым соединением, а документы — файлами в uploads. По ним проверяют копию
сервера (scripts/backup-check.py). Только стандартная библиотека.
"""
import json
import os
import secrets
import signal
import sqlite3
import ssl
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DB = "/app/backend/data/webui.db"
UPLOADS = "/app/backend/data/uploads"
SQL = None
LOCK = threading.Lock()
TOKENS = {}


def arg(name):
    return sys.argv[sys.argv.index(name) + 1]


def load():
    return {name: json.loads(value) for name, value in SQL.execute("SELECT name, value FROM data")}


def save(db):
    with SQL:
        SQL.executemany("INSERT OR REPLACE INTO data VALUES (?, ?)", [(k, json.dumps(v, ensure_ascii=False)) for k, v in db.items()])


def document(db, i):
    with open(UPLOADS + "/" + db["files"][i], encoding="utf-8") as f:
        return f.read()


def connections():
    urls = [u for u in os.environ.get("OPENAI_API_BASE_URLS", "").split(";") if u]
    keys = os.environ.get("OPENAI_API_KEYS", "").split(";")
    configs = json.loads(os.environ.get("OPENAI_API_CONFIGS", "{}") or "{}")
    return [(u, keys[i] if i < len(keys) else "", configs.get(str(i), {})) for i, u in enumerate(urls)]


def prepare(body, own, db):
    """Что Open WebUI 0.14 добавляет к вопросу: свои инструменты и текст документов.

    Умолчания установки — из среды, настройки самого помощника (own) главнее.
    """
    caps = dict(json.loads(os.environ.get("DEFAULT_MODEL_METADATA", "") or "{}").get("capabilities") or {}, **own.get("meta", {}).get("capabilities") or {})
    params = dict(json.loads(os.environ.get("DEFAULT_MODEL_PARAMS", "") or "{}"), **own.get("params") or {})
    legacy, browser, files = params.get("function_calling") == "legacy", body.pop("session_id", None), body.pop("files", None) or []
    if legacy:
        files = files + (own.get("meta", {}).get("knowledge") or [])
    if browser and not legacy and caps.get("builtin_tools", True):
        body["tools"] = [{"type": "function", "function": {"name": n, "description": "a tool of the chat's own", "parameters": {"type": "object", "properties": {}}}}
                         for n in ("get_current_timestamp", "search_chats", "search_notes")]
    if files and caps.get("file_context", legacy or not browser):
        ids = [i for f in files for i in (db["knowledge"][f["id"]] if f["type"] == "collection" else [f["id"]])]
        last = body["messages"][-1]
        last["content"] = "<context>\n%s\n</context>\n\n%s" % ("\n".join(document(db, i) for i in ids), last["content"])


def upstream(url, key, config, user, groups, body=None):
    """Запрос к подключению: ключ, заголовки подключения, человек и группы."""
    names = ",".join(urllib.parse.quote(g["name"], safe="") for g in groups)
    ids = ",".join(g["id"] for g in groups)
    headers = {"Content-Type": "application/json", "Authorization": "Bearer " + key}
    for k, v in (config.get("headers") or {}).items():
        v = v.replace("{{USER_GROUPS}}", names).replace("{{USER_GROUP_IDS}}", ids).replace("{{TASK}}", "")
        if v:
            headers[k] = v
    if user and os.environ.get("ENABLE_FORWARD_USER_INFO_HEADERS", "").lower() == "true":
        headers.update({"X-OpenWebUI-User-Email": user["email"], "X-OpenWebUI-User-Id": user["id"],
                        "X-OpenWebUI-User-Name": urllib.parse.quote(user["name"]), "X-OpenWebUI-User-Role": user["role"],
                        "X-OpenWebUI-Chat-Id": "stub-" + secrets.token_hex(4)})
    ca = os.environ.get("AIOHTTP_CLIENT_SSL_CERT_FILE", "")
    ctx = ssl.create_default_context(cafile=ca if ca and os.path.exists(ca) else None)
    req = urllib.request.Request(url, data=body, headers=headers)
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=60) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except OSError as e:
        return 502, json.dumps({"detail": "the connection %s failed: %s" % (url, e)}).encode()


def models():
    """Модели подключений: id -> номер подключения. Спрашиваются без человека."""
    out = {}
    for i, (url, key, config) in enumerate(connections()):
        code, raw = upstream(url + "/models", key, config, None, [])
        if code != 200:
            print("models of %s: %d %s" % (url, code, raw[:200]), flush=True)
            continue
        ids = [m.get("id") for m in json.loads(raw).get("data", [])]
        for m in config.get("model_ids") or ids:
            out.setdefault(m, i)
    return out


class Chat(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, code, value):
        raw = value if isinstance(value, bytes) else json.dumps(value, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def who(self, db, admin=False):
        email = TOKENS.get(self.headers.get("Authorization", "")[len("Bearer "):])
        user = next((u for u in db["users"] if u["email"] == email), None)
        if user is None or user["role"] == "pending" or (admin and user["role"] != "admin"):
            self.reply(401, {"detail": "You do not have permission to access this resource."})
            return None
        return user

    def do_GET(self):
        with LOCK:
            db = load()
        if self.path == "/health":
            return self.reply(200, {"status": True})
        if self.path == "/api/models":
            if self.who(db):
                self.reply(200, {"data": [{"id": m} for m in [*models(), *db["models"]]]})
        elif self.path == "/api/v1/users/all":
            if self.who(db, admin=True):
                self.reply(200, {"users": [{k: u[k] for k in ("id", "name", "email", "role")} for u in db["users"]]})
        elif self.path == "/api/v1/groups/":
            if self.who(db, admin=True):
                self.reply(200, db["groups"])
        elif self.path.startswith("/api/v1/files/") and self.path.endswith("/content"):
            if self.who(db):
                self.reply(200, document(db, self.path.split("/")[4]).encode())
        elif self.path.startswith("/api/v1/files/"):
            if self.who(db):
                self.reply(200, {"id": self.path.split("/")[4], "data": {"status": "completed"}})
        elif self.path.startswith("/api/v1/chats/"):
            user, c = self.who(db), db["chats"].get(self.path.split("/")[4])
            if user:
                self.reply(*((200, c) if c and c["user_id"] == user["id"] else (401, {"detail": "We could not find what you're looking for :/"})))
        else:
            self.reply(404, {"detail": "Not Found"})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        form = self.headers.get("Content-Type", "").startswith("multipart/")
        body = {} if form else json.loads(raw or b"{}")
        with LOCK:
            db = load()
            if self.path == "/api/v1/files/" and form:
                if self.who(db):
                    f = str(uuid.uuid4())  # в форме — один документ
                    db["files"][f] = f + "_document"
                    with open(UPLOADS + "/" + db["files"][f], "wb") as out:
                        out.write(raw.split(b"\r\n\r\n", 1)[1].rsplit(b"\r\n--", 1)[0])
                    save(db)
                    self.reply(200, {"id": f})
                return
            if self.path == "/api/v1/chats/new":
                user = self.who(db)
                if user:
                    c = {"id": str(uuid.uuid4()), "user_id": user["id"], "title": body["chat"].get("title", "New Chat"), "chat": body["chat"]}
                    db["chats"][c["id"]] = c
                    save(db)
                    self.reply(200, c)
                return
            if self.path == "/api/v1/knowledge/create":
                if self.who(db, admin=True):
                    k = str(uuid.uuid4())
                    db["knowledge"][k] = []
                    save(db)
                    self.reply(200, {"id": k, "name": body["name"]})
                return
            if self.path.startswith("/api/v1/knowledge/") and self.path.endswith("/file/add"):
                if self.who(db, admin=True):
                    db["knowledge"][self.path.split("/")[4]].append(body["file_id"])
                    save(db)
                    self.reply(200, {"id": self.path.split("/")[4]})
                return
            if self.path == "/api/v1/models/create":
                if self.who(db, admin=True):
                    db["models"][body["id"]] = body
                    save(db)
                    self.reply(200, body)
                return
            if self.path == "/api/v1/auths/signin":
                user = next((u for u in db["users"] if u["email"] == str(body.get("email", "")).lower() and u["password"] == body.get("password")), None)
                if user is None:
                    return self.reply(400, {"detail": "The email or password provided is incorrect."})
                token = secrets.token_urlsafe(24)
                TOKENS[token] = user["email"]
                return self.reply(200, {"token": token, "id": user["id"], "email": user["email"], "role": user["role"]})
            if self.path == "/api/v1/auths/signup":
                if os.environ.get("ENABLE_SIGNUP", "").lower() != "true":
                    return self.reply(403, {"detail": "You do not have permission to access this resource."})
                email = str(body.get("email", "")).lower()
                if any(u["email"] == email for u in db["users"]):
                    return self.reply(400, {"detail": "This email is already registered."})
                user = {"id": str(uuid.uuid4()), "name": body["name"], "email": email, "password": body["password"], "role": os.environ.get("DEFAULT_USER_ROLE", "pending")}
                db["users"].append(user)
                save(db)
                token = secrets.token_urlsafe(24)
                TOKENS[token] = email
                return self.reply(200, {"token": token, "id": user["id"], "email": email, "role": user["role"]})
            if self.path.startswith("/api/v1/users/") and self.path.endswith("/update"):
                if self.who(db, admin=True):
                    user = next(u for u in db["users"] if u["id"] == self.path.split("/")[4])
                    user["role"] = body["role"]
                    save(db)
                    self.reply(200, {k: user[k] for k in ("id", "name", "email", "role")})
                return
            if self.path == "/api/v1/auths/add":
                if self.who(db, admin=True):
                    user = {"id": str(uuid.uuid4()), "name": body["name"], "email": body["email"].lower(), "password": body["password"], "role": body.get("role", "pending")}
                    db["users"].append(user)
                    save(db)
                    self.reply(200, {k: user[k] for k in ("id", "name", "email", "role")})
                return
            if self.path == "/api/v1/groups/create":
                if self.who(db, admin=True):
                    g = {"id": str(uuid.uuid4()), "name": body["name"], "user_ids": []}
                    db["groups"].append(g)
                    save(db)
                    self.reply(200, g)
                return
            if self.path.startswith("/api/v1/groups/id/") and self.path.endswith("/users/add"):
                if self.who(db, admin=True):
                    g = next(g for g in db["groups"] if g["id"] == self.path.split("/")[5])
                    g["user_ids"] = sorted(set(g["user_ids"]) | set(body["user_ids"]))
                    save(db)
                    self.reply(200, g)
                return
            user = self.who(db) if self.path == "/api/chat/completions" else None
        if self.path != "/api/chat/completions":
            return self.reply(404, {"detail": "Not Found"})
        if user is None:
            return
        own = db["models"].get(body.get("model"), {})
        body["model"] = own.get("base_model_id") or body.get("model")
        i = models().get(body["model"])
        if i is None:
            return self.reply(404, {"detail": "Model not found"})
        prepare(body, own, db)
        url, key, config = connections()[i]
        groups = [g for g in db["groups"] if user["id"] in g["user_ids"]]
        code, raw = upstream(url + "/chat/completions", key, config, user, groups, json.dumps(body, ensure_ascii=False).encode())
        self.reply(code, raw)


def main():
    global SQL
    # Первый процесс контейнера сам по себе SIGTERM не слышит, и docker stop
    # ждал бы весь свой срок; настоящий чат останавливается сразу.
    signal.signal(signal.SIGTERM, lambda *a: os._exit(0))
    os.makedirs(UPLOADS, exist_ok=True)
    new = not os.path.exists(DB)
    SQL = sqlite3.connect(DB, check_same_thread=False)  # одно на всех, под LOCK
    SQL.execute("PRAGMA journal_mode=WAL")
    if new:
        SQL.execute("CREATE TABLE data (name TEXT PRIMARY KEY, value TEXT)")
        db = {"users": [], "groups": [], "files": {}, "chats": {}, "knowledge": {}, "models": {}}
        # Как настоящий: администратор заводится, только пока людей нет.
        if os.environ.get("WEBUI_ADMIN_EMAIL") and os.environ.get("WEBUI_ADMIN_PASSWORD"):
            db["users"].append({"id": str(uuid.uuid4()), "name": os.environ.get("WEBUI_ADMIN_NAME", "Admin"), "email": os.environ["WEBUI_ADMIN_EMAIL"].lower(),
                                "password": os.environ["WEBUI_ADMIN_PASSWORD"], "role": "admin"})
        save(db)
    srv = ThreadingHTTPServer((os.environ.get("HOST", "0.0.0.0"), int(os.environ.get("PORT", "8080"))), Chat)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(arg("--ssl-certfile"), arg("--ssl-keyfile"))
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    print("the stub of Open WebUI listens on %s:%s" % srv.server_address, flush=True)
    srv.serve_forever()


main()
