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
ENABLE_SIGNUP, с любой почтой; а пока в чате никого — первого же, и администратором,
что бы ни было в настройках. Заведя администратора при запуске, закрывает регистрацию до
следующего запуска. Страница / — index.html образа, с политикой из
CONTENT_SECURITY_POLICY в каждом ответе.

Помощник с режимом Native и подключениями (meta.toolIds вида server:mcp:NAME) работает
агентом (п. 157): инструменты берутся у серверов из TOOL_SERVER_CONNECTIONS, вызов идёт
туда с токеном подключения и почтой человека, результат возвращается модели — и так до
CHAT_RESPONSE_MAX_TOOL_CALL_ITERATIONS кругов. Сервер не отвечает — вопрос идёт без его
инструментов. Номер разговора (chat_id), ответа (id) и сообщения перед вопросом
(parent_id) берутся из вопроса, как их шлёт страница чата. Что ответили инструменты —
в ответе, полем tool_results: у настоящего это видно на странице.

Вход, подписанный WEBUI_SECRET_KEY, заглушка принимает, как настоящий: таким скрипт
установки заводит помощника. Для него же люди лежат ещё и в таблицах user и auth.

Вход учётной записью компании (п. 158) идёт, как у настоящего, по переменным
GOOGLE_*, MICROSOFT_* и OAUTH_*: человек уходит на страницу входа и возвращается с
кодом, код меняется на токен, запись находится по номеру человека у входа, потом по почте
(OAUTH_MERGE_ACCOUNTS_BY_EMAIL), а нет её — заводится (ENABLE_OAUTH_SIGNUP) с ролью
DEFAULT_USER_ROLE. Домены, кроме OAUTH_ALLOWED_DOMAINS, не пускаются, email_verified не
смотрится. Сертификат входа сверяется с SSL_CERT_FILE. Подпись токена заглушка не
проверяет: он пришёл ей от самого входа. ENABLE_PASSWORD_AUTH=False закрывает пароли.

  GET  /health
  GET  /oauth/ИМЯ/login                    на страницу входа (google, microsoft, oidc)
  GET  /oauth/ИМЯ/callback                 вернулся: печенье token и адрес чата, а не
                                           вышло — адрес с error=
  GET  /api/v1/auths/                      кто вошёл
  POST /api/v1/auths/signin                {email, password} -> {token}
  POST /api/v1/auths/signup                {name, email, password} -> {token, role}
  POST /api/v1/auths/add                   администратор: {name, email, password, role}
  GET  /api/v1/users/all                   администратор
  POST /api/v1/users/ID/update             администратор: {role, password}; первую запись
                                           меняет только она сама
  DELETE /api/v1/users/ID                  администратор: удалить запись, но не первую
  POST /api/v1/users/ID/sessions/revoke    администратор: закончить входы человека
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
  GET  /api/v1/models/model?id=ID          помощник, каким он сохранён
  POST /api/v1/models/model/update         администратор: сохранить помощника заново
  GET  /api/models                         модели всех подключений и помощники
  POST /api/chat/completions               вопрос к модели, от имени вошедшего

Со STUB_DIES заглушка падает при запуске, успев завести базу, но не администратора.

Данные — /app/backend/data/webui.db, как у настоящего: SQLite с журналом WAL и
открытым соединением, а документы — файлами в uploads. По ним проверяют копию
сервера (scripts/backup-check.py). Только стандартная библиотека.
"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import signal
import sqlite3
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DB = "/app/backend/data/webui.db"
UPLOADS = "/app/backend/data/uploads"
PAGE = "/app/build/index.html"
SQL = None
OPEN = True  # регистрация: до следующего запуска её закрывает первый администратор
LOCK = threading.Lock()
TOKENS = {}
STATES = set()  # начатые входы учётной записью компании
KNOWN = set()  # помощники, которых чат уже перечислил: до этого он их не знает
FINAL = "Tool use has stopped for this response. Answer with what you have."


def arg(name):
    return sys.argv[sys.argv.index(name) + 1]


def load():
    return {name: json.loads(value) for name, value in SQL.execute("SELECT name, value FROM data")}


def save(db):
    with SQL:
        SQL.executemany("INSERT OR REPLACE INTO data VALUES (?, ?)", [(k, json.dumps(v, ensure_ascii=False)) for k, v in db.items()])
        # Как у настоящего: люди — в user, их входы — в auth.
        for t in ("user", "auth"):
            SQL.execute("DELETE FROM " + t)
        SQL.executemany("INSERT INTO user VALUES (?, ?, ?, ?, ?)", [(u["id"], u["email"], u["role"], i, json.dumps(u["oauth"]) if u.get("oauth") else None) for i, u in enumerate(db["users"])])
        SQL.executemany("INSERT INTO auth VALUES (?, ?)", [(u["id"], stamp(u)) for u in db["users"]])


def stamp(user):
    return hashlib.sha256((user["id"] + user["password"] + str(user.get("ended", 0))).encode()).hexdigest()[:16]


def signed(db, token):
    """Человек, за которого действует вход, подписанный ключом чата (HS256), или None. Вид —
    automation: входу вида session с 0.14.1 нужна строка в базе чата, а её здесь не заводят."""
    try:
        head, body, sign = token.split(".")
        raw = lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
        if not hmac.compare_digest(hmac.new(os.environ["WEBUI_SECRET_KEY"].encode(), (head + "." + body).encode(), hashlib.sha256).digest(), raw(sign)):
            return None
        v = json.loads(raw(body))
        user = next(u for u in db["users"] if u["id"] == v["id"])
        return user if v["typ"] == "automation" and v["exp"] > time.time() and v["session_stamp"] == stamp(user) else None
    except (ValueError, KeyError, StopIteration):
        return None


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


def upstream(url, key, config, user, groups, body=None, talk=None, timeout=60):
    """Запрос к подключению: ключ, заголовки подключения, человек, группы и разговор."""
    names = ",".join(urllib.parse.quote(g["name"], safe="") for g in groups)
    ids = ",".join(g["id"] for g in groups)
    talk = talk or {"chat": "stub-" + secrets.token_hex(4), "answer": str(uuid.uuid4()), "after": "", "model": ""}
    headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream", "Authorization": "Bearer " + key}
    for k, v in (config.get("headers") or {}).items():
        for name, value in (("USER_GROUPS", names), ("USER_GROUP_IDS", ids), ("TASK", ""), ("MODEL_ID", talk["model"]), ("USER_MESSAGE_PARENT_ID", talk["after"])):
            v = v.replace("{{%s}}" % name, value)
        headers[k] = v  # и пустым: настоящий шлёт заголовок в любом случае
    if user and os.environ.get("ENABLE_FORWARD_USER_INFO_HEADERS", "").lower() == "true":
        headers.update({"X-OpenWebUI-User-Email": user["email"], "X-OpenWebUI-User-Id": user["id"],
                        "X-OpenWebUI-User-Name": urllib.parse.quote(user["name"]), "X-OpenWebUI-User-Role": user["role"],
                        "X-OpenWebUI-Chat-Id": talk["chat"], "X-OpenWebUI-Message-Id": talk["answer"]})
    ca = os.environ.get("AIOHTTP_CLIENT_SSL_CERT_FILE", "")
    ctx = ssl.create_default_context(cafile=ca if ca and os.path.exists(ca) else None)
    req = urllib.request.Request(url, data=body, headers=headers)
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=timeout) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except OSError as e:
        return 502, json.dumps({"detail": "the connection %s failed: %s" % (url, e)}).encode()


class Server:
    """Подключение к серверу MCP от имени человека."""

    def __init__(self, conn, user, groups, talk):
        self.conn, self.id = conn, conn["info"]["id"]
        self.who, self.n = (user, groups), 0
        self.talk = talk
        self.words = self.ask("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "mcp", "version": "stub"}}).get("instructions", "")
        self.tools = {re.sub(r"[^a-zA-Z0-9_-]", "_", self.id + "_" + t["name"]): t for t in self.ask("tools/list", {})["tools"]}

    def ask(self, method, params):
        self.n += 1
        body = json.dumps({"jsonrpc": "2.0", "id": self.n, "method": method, "params": params}, ensure_ascii=False).encode()
        code, raw = upstream(self.conn["url"], self.conn["key"], self.conn, *self.who, body, self.talk, timeout=3600)
        text = raw.decode("utf-8")
        # Ответ — телом или потоком: в нём знаки, что вызов жив, и сам ответ последним.
        found = [json.loads(line[5:]) for line in text.splitlines() if line.startswith("data:") and line[5:].strip()] or [json.loads(text)] if code == 200 else []
        answer = next((v for v in found if v.get("id") == self.n), None)
        if not answer or "result" not in answer:
            raise OSError("%s: %d %s" % (self.id, code, text[:300]))
        return answer["result"]

    def call(self, name, args):
        try:
            return "\n".join(c.get("text", "") for c in self.ask("tools/call", {"name": self.tools[name]["name"], "arguments": args})["content"])
        except OSError as e:
            return "Error: %s" % e


def agent(send, body, own, user, groups, talk):
    """Помощник с режимом Native: модель просит инструмент, чат его зовёт и возвращает ей ответ."""
    wanted = [t[len("server:mcp:"):] for t in own.get("meta", {}).get("toolIds") or [] if t.startswith("server:mcp:")]
    servers, results = [], []
    for conn in json.loads(os.environ.get("TOOL_SERVER_CONNECTIONS", "") or "[]"):
        if conn["info"]["id"] in wanted and conn["config"]["enable"] and (user["role"] == "admin" or conn["config"].get("access_grants")):
            try:
                servers.append(Server(conn, user, groups, talk))
            except (OSError, ValueError) as e:
                print("Failed to connect to MCP server %s: %s" % (conn["info"]["id"], e), flush=True)
    words = "\n\n".join([own.get("params", {}).get("system") or ""] + [s.words for s in servers]).strip()
    if words:
        body["messages"].insert(0, {"role": "system", "content": words})
    tools = [{"type": "function", "function": {"name": n, "description": t.get("description", ""), "parameters": t["inputSchema"]}} for s in servers for n, t in s.tools.items()]
    if tools:
        body["tools"] = tools
    left = int(os.environ.get("CHAT_RESPONSE_MAX_TOOL_CALL_ITERATIONS", "1024"))
    while True:
        code, raw = send(body)
        m = json.loads(raw)["choices"][0]["message"] if code == 200 else {}
        if not m.get("tool_calls"):
            return code, dict(json.loads(raw), tool_results=results) if code == 200 else raw
        body["messages"].append(m)
        for c in m["tool_calls"]:
            name = c["function"]["name"]
            s = next((s for s in servers if name in s.tools), None)
            results.append(s.call(name, json.loads(c["function"]["arguments"] or "{}")) if s else 'Error: Tool "%s" not found.' % name)
            body["messages"].append({"role": "tool", "tool_call_id": c["id"], "content": results[-1]})
        left -= 1
        if left <= 0:
            body["messages"].append({"role": "user", "content": FINAL})
            body["tool_choice"] = "none"


def on(name):
    return os.environ.get(name, "").lower() == "true"


def ways():
    """Входы учётной записью компании, заданные средой: имя -> описание, номер чата, секрет, адрес возврата."""
    e, well = os.environ, "/.well-known/openid-configuration"
    out = {}
    if e.get("GOOGLE_CLIENT_ID") and e.get("GOOGLE_CLIENT_SECRET"):
        out["google"] = ("https://accounts.google.com" + well, e["GOOGLE_CLIENT_ID"], e["GOOGLE_CLIENT_SECRET"], e.get("GOOGLE_REDIRECT_URI"))
    if e.get("MICROSOFT_CLIENT_ID") and e.get("MICROSOFT_CLIENT_SECRET") and e.get("MICROSOFT_CLIENT_TENANT_ID"):
        out["microsoft"] = ("https://login.microsoftonline.com/%s/v2.0%s?appid=%s" % (e["MICROSOFT_CLIENT_TENANT_ID"], well, e["MICROSOFT_CLIENT_ID"]),
                            e["MICROSOFT_CLIENT_ID"], e["MICROSOFT_CLIENT_SECRET"], e.get("MICROSOFT_REDIRECT_URI"))
    if e.get("OAUTH_CLIENT_ID") and e.get("OAUTH_CLIENT_SECRET") and e.get("OPENID_PROVIDER_URL"):
        out["oidc"] = (e["OPENID_PROVIDER_URL"], e["OAUTH_CLIENT_ID"], e["OAUTH_CLIENT_SECRET"], e.get("OPENID_REDIRECT_URI"))
    return {k: (*v[:3], v[3] or "%s/oauth/%s/callback" % (e.get("WEBUI_URL", ""), k)) for k, v in out.items()}


def ask_way(url, form=None, basic=""):
    """Запрос ко входу: корни — из SSL_CERT_FILE, а не из AIOHTTP_CLIENT_SSL_CERT_FILE, как у настоящего."""
    headers = {"Accept": "application/json"}
    if basic:
        headers["Authorization"] = "Basic " + base64.b64encode(basic.encode()).decode()
    req = urllib.request.Request(url, data=urllib.parse.urlencode(form).encode() if form else None, headers=headers)
    with urllib.request.urlopen(req, context=ssl.create_default_context(cafile=os.environ.get("SSL_CERT_FILE")), timeout=20) as r:
        return json.loads(r.read())


def came_back(db, name, query):
    """Человек вернулся от входа: его запись — прежняя, та же по почте или новая. Отказ — ValueError."""
    at, cid, secret, back = ways()[name]
    if query.get("state") not in STATES or "code" not in query:
        raise ValueError("a sign-in nobody has begun")
    STATES.discard(query["state"])
    got = ask_way(ask_way(at)["token_endpoint"], {"grant_type": "authorization_code", "code": query["code"], "redirect_uri": back}, cid + ":" + secret)
    part = got["id_token"].split(".")[1]
    claims = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    email = str(claims.get("email") or "").lower()
    allowed = [d.strip() for d in os.environ.get("OAUTH_ALLOWED_DOMAINS", "*").split(",")]
    if not email or "*" not in allowed and email.split("@")[-1] not in allowed:
        raise ValueError("no email, or not of an allowed domain: " + email)
    user = next((u for u in db["users"] if u.get("oauth", {}).get(name) == claims["sub"]), None)
    same = next((u for u in db["users"] if u["email"] == email), None)
    if user is None and same is not None:
        if not on("OAUTH_MERGE_ACCOUNTS_BY_EMAIL"):
            raise ValueError("this email is taken: " + email)
        user = same
    if user is None:
        if not on("ENABLE_OAUTH_SIGNUP"):
            raise ValueError("nobody new comes in this way")
        user = {"id": str(uuid.uuid4()), "name": claims.get("name") or email, "email": email, "password": secrets.token_hex(16), "role": os.environ.get("DEFAULT_USER_ROLE", "pending") if db["users"] else "admin"}
        db["users"].append(user)
    user.setdefault("oauth", {})[name] = claims["sub"]
    save(db)
    token = secrets.token_urlsafe(24)
    TOKENS[token] = user["email"]
    return token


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

    def end_headers(self):
        if os.environ.get("CONTENT_SECURITY_POLICY"):
            self.send_header("Content-Security-Policy", os.environ["CONTENT_SECURITY_POLICY"])
        super().end_headers()

    def go(self, url, *cookies):
        self.send_response(302)
        self.send_header("Location", url)
        self.send_header("Content-Length", "0")
        for c in cookies:
            self.send_header("Set-Cookie", c)
        self.end_headers()

    def company(self, db):
        """Вход учётной записью компании: туда и обратно."""
        u = urllib.parse.urlsplit(self.path)
        _, _, name, step = u.path.split("/", 3)
        if name not in ways() or step not in ("login", "callback"):
            return self.reply(404, {"detail": "Not Found"})
        home = os.environ.get("WEBUI_URL", "") + "/auth"
        try:
            if step == "login":
                at, cid, _, back = ways()[name]
                page, state = ask_way(at)["authorization_endpoint"], secrets.token_urlsafe(16)
                STATES.add(state)
                return self.go(page + ("&" if "?" in page else "?") + urllib.parse.urlencode({"response_type": "code", "client_id": cid, "redirect_uri": back, "scope": "openid email profile", "state": state}))
            token = came_back(db, name, dict(urllib.parse.parse_qsl(u.query)))
        except (OSError, ValueError, KeyError) as e:
            print("Error during OAuth process: %s" % e, flush=True)
            if step == "login":
                return self.reply(500, b"Internal Server Error")
            return self.go(home + "?" + urllib.parse.urlencode({"error": "Sign-in with your identity provider failed."}))
        self.go(home, "token=%s; Path=/" % token)

    def reply(self, code, value, kind="application/json"):
        raw = value if isinstance(value, bytes) else json.dumps(value, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def who(self, db, admin=False):
        token = self.headers.get("Authorization", "")[len("Bearer "):]
        user = next((u for u in db["users"] if u["email"] == TOKENS.get(token)), None) or signed(db, token)
        if user is None or user["role"] == "pending" or (admin and user["role"] != "admin"):
            self.reply(401, {"detail": "You do not have permission to access this resource."})
            return None
        return user

    def do_GET(self):
        with LOCK:
            db = load()
        if self.path == "/health":
            return self.reply(200, {"status": True})
        if self.path == "/":
            with open(PAGE, "rb") as f:
                return self.reply(200, f.read(), "text/html; charset=utf-8")
        if self.path.startswith("/oauth/"):
            with LOCK:
                return self.company(load())
        if self.path == "/api/v1/auths/":
            token = self.headers.get("Authorization", "")[len("Bearer "):]
            user = next((u for u in db["users"] if u["email"] == TOKENS.get(token)), None)
            if user is None and signed(db, token):
                return self.reply(403, {"detail": "A human session is required."})
            return self.reply(*((200, {k: user[k] for k in ("id", "name", "email", "role")}) if user else (401, {"detail": "401 Unauthorized"})))
        if self.path == "/api/models":
            if self.who(db):
                own = [m for m, v in db["models"].items() if v.get("is_active", True)]
                KNOWN.update(own)
                self.reply(200, {"data": [{"id": m} for m in models()] + [{"id": m, "name": db["models"][m].get("name", m)} for m in own]})
        elif self.path.startswith("/api/v1/models/model?id="):
            if self.who(db):
                m = db["models"].get(urllib.parse.unquote(self.path.split("=", 1)[1]))
                self.reply(*((200, m) if m else (404, {"detail": "We could not find what you're looking for :/"})))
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

    def do_DELETE(self):
        with LOCK:
            db = load()
            me = self.who(db, admin=True)
            if me is None:
                return
            user = next((u for u in db["users"] if self.path == "/api/v1/users/" + u["id"]), None)
            if user in (None, db["users"][0], me):
                return self.reply(403, {"detail": "This action is prohibited."})
            db["users"].remove(user)
            save(db)
            self.reply(200, True)

    def do_POST(self):
        global OPEN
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
            if self.path in ("/api/v1/models/create", "/api/v1/models/model/update"):
                if self.who(db, admin=True):
                    db["models"][body["id"]] = body
                    save(db)
                    self.reply(200, body)
                return
            if self.path == "/api/v1/auths/signin":
                if os.environ.get("ENABLE_PASSWORD_AUTH", "True").lower() != "true":
                    return self.reply(403, {"detail": "The requested action has been restricted as a security measure."})
                user = next((u for u in db["users"] if u["email"] == str(body.get("email", "")).lower() and u["password"] == body.get("password")), None)
                if user is None:
                    return self.reply(400, {"detail": "The email or password provided is incorrect."})
                token = secrets.token_urlsafe(24)
                TOKENS[token] = user["email"]
                return self.reply(200, {"token": token, "id": user["id"], "email": user["email"], "role": user["role"]})
            if self.path == "/api/v1/auths/signup":
                if db["users"] and not (OPEN and on("ENABLE_SIGNUP")):
                    return self.reply(403, {"detail": "You do not have permission to access this resource."})
                email = str(body.get("email", "")).lower()
                if any(u["email"] == email for u in db["users"]):
                    return self.reply(400, {"detail": "This email is already registered."})
                user = {"id": str(uuid.uuid4()), "name": body["name"], "email": email, "password": body["password"], "role": os.environ.get("DEFAULT_USER_ROLE", "pending") if db["users"] else "admin"}
                OPEN = OPEN and bool(db["users"])
                db["users"].append(user)
                save(db)
                token = secrets.token_urlsafe(24)
                TOKENS[token] = email
                return self.reply(200, {"token": token, "id": user["id"], "email": email, "role": user["role"]})
            if self.path.startswith("/api/v1/users/") and self.path.endswith("/sessions/revoke"):
                if self.who(db, admin=True):
                    user = next(u for u in db["users"] if u["id"] == self.path.split("/")[4])
                    user["ended"] = user.get("ended", 0) + 1
                    for t in [t for t, email in TOKENS.items() if email == user["email"]]:
                        del TOKENS[t]
                    save(db)
                    self.reply(200, True)
                return
            if self.path.startswith("/api/v1/users/") and self.path.endswith("/update"):
                me = self.who(db, admin=True)
                if me:
                    user = next(u for u in db["users"] if u["id"] == self.path.split("/")[4])
                    if user is db["users"][0] and me is not user:
                        return self.reply(403, {"detail": "This action is prohibited."})
                    user.update({k: body[k] for k in ("role", "password") if body.get(k)})
                    if body.get("password"):
                        for t in [t for t, email in TOKENS.items() if email == user["email"]]:
                            del TOKENS[t]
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
        talk = {"chat": body.pop("chat_id", "") or str(uuid.uuid4()), "answer": body.pop("id", "") or str(uuid.uuid4()), "after": body.pop("parent_id", "") or "", "model": body.get("model", "")}
        if own and (body["model"] not in KNOWN or not own.get("is_active", True)):
            return self.reply(400, {"detail": "Model not found"})
        body["model"] = own.get("base_model_id") or body.get("model")
        i = models().get(body["model"])
        if i is None:
            return self.reply(404, {"detail": "Model not found"})
        prepare(body, own, db)
        url, key, config = connections()[i]
        groups = [g for g in db["groups"] if user["id"] in g["user_ids"]]
        send = lambda b: upstream(url + "/chat/completions", key, config, user, groups, json.dumps(b, ensure_ascii=False).encode(), talk)
        if own.get("params", {}).get("function_calling") == "native" and own.get("meta", {}).get("toolIds"):
            return self.reply(*agent(send, body, own, user, groups, talk))
        self.reply(*send(body))


def main():
    global SQL, OPEN
    # Первый процесс контейнера сам по себе SIGTERM не слышит, и docker stop
    # ждал бы весь свой срок; настоящий чат останавливается сразу.
    signal.signal(signal.SIGTERM, lambda *a: os._exit(0))
    os.makedirs(UPLOADS, exist_ok=True)
    new = not os.path.exists(DB)
    SQL = sqlite3.connect(DB, check_same_thread=False)  # одно на всех, под LOCK
    SQL.execute("PRAGMA journal_mode=WAL")
    if new:
        SQL.execute("CREATE TABLE data (name TEXT PRIMARY KEY, value TEXT)")
        SQL.execute("CREATE TABLE user (id TEXT PRIMARY KEY, email TEXT, role TEXT, created_at INTEGER, oauth TEXT)")
        SQL.execute("CREATE TABLE auth (id TEXT PRIMARY KEY, session_stamp TEXT)")
        save({"users": [], "groups": [], "files": {}, "chats": {}, "knowledge": {}, "models": {}})
    if os.environ.get("STUB_DIES"):
        sys.exit("the stub dies at its start, as STUB_DIES says")
    # Как настоящий: администратор заводится, пока людей нет, и регистрация с ним закрывается.
    db = load()
    if not db["users"] and os.environ.get("WEBUI_ADMIN_EMAIL") and os.environ.get("WEBUI_ADMIN_PASSWORD"):
        db["users"].append({"id": str(uuid.uuid4()), "name": os.environ.get("WEBUI_ADMIN_NAME", "Admin"), "email": os.environ["WEBUI_ADMIN_EMAIL"].lower(),
                            "password": os.environ["WEBUI_ADMIN_PASSWORD"], "role": "admin"})
        save(db)
        OPEN = False
    srv = ThreadingHTTPServer((os.environ.get("HOST", "0.0.0.0"), int(os.environ.get("PORT", "8080"))), Chat)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(arg("--ssl-certfile"), arg("--ssl-keyfile"))
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    print("the stub of Open WebUI listens on %s:%s" % srv.server_address, flush=True)
    srv.serve_forever()


main()
