#!/usr/bin/env python3
"""Заглушка Open WebUI 0.14 для проверки install-chat.sh.

Делает то, что установщик и scripts/linux-check.py берут у настоящего чата:
слушает HOST:PORT по HTTPS с сертификатом из --ssl-certfile и --ssl-keyfile;
на пустых данных заводит администратора из WEBUI_ADMIN_EMAIL и
WEBUI_ADMIN_PASSWORD; ходит к моделям по адресам OPENAI_API_BASE_URLS с
ключами OPENAI_API_KEYS и заголовками OPENAI_API_CONFIGS, называя человека в
X-OpenWebUI-User-Email и его группы — в заголовках с {{USER_GROUPS}} и
{{USER_GROUP_IDS}}; сертификат шлюза сверяет с корнями из
AIOHTTP_CLIENT_SSL_CERT_FILE.

  GET  /health
  POST /api/v1/auths/signin                {email, password} -> {token}
  POST /api/v1/auths/add                   администратор: {name, email, password, role}
  GET  /api/v1/users/all                   администратор
  GET  /api/v1/groups/                     администратор
  POST /api/v1/groups/create               администратор: {name}
  POST /api/v1/groups/id/ID/users/add      администратор: {user_ids}
  GET  /api/models                         модели всех подключений
  POST /api/chat/completions               вопрос к модели, от имени вошедшего

Данные — /app/backend/data/webui.db (JSON). Только стандартная библиотека.
"""
import json
import os
import secrets
import ssl
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DB = "/app/backend/data/webui.db"
LOCK = threading.Lock()
TOKENS = {}


def arg(name):
    return sys.argv[sys.argv.index(name) + 1]


def load():
    with open(DB, encoding="utf-8") as f:
        return json.load(f)


def save(db):
    with open(DB + ".new", "w", encoding="utf-8") as f:
        json.dump(db, f, ensure_ascii=False)
    os.replace(DB + ".new", DB)


def connections():
    urls = [u for u in os.environ.get("OPENAI_API_BASE_URLS", "").split(";") if u]
    keys = os.environ.get("OPENAI_API_KEYS", "").split(";")
    configs = json.loads(os.environ.get("OPENAI_API_CONFIGS", "{}") or "{}")
    return [(u, keys[i] if i < len(keys) else "", configs.get(str(i), {})) for i, u in enumerate(urls)]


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
                self.reply(200, {"data": [{"id": m} for m in models()]})
        elif self.path == "/api/v1/users/all":
            if self.who(db, admin=True):
                self.reply(200, {"users": [{k: u[k] for k in ("id", "name", "email", "role")} for u in db["users"]]})
        elif self.path == "/api/v1/groups/":
            if self.who(db, admin=True):
                self.reply(200, db["groups"])
        else:
            self.reply(404, {"detail": "Not Found"})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))) or b"{}")
        with LOCK:
            db = load()
            if self.path == "/api/v1/auths/signin":
                user = next((u for u in db["users"] if u["email"] == str(body.get("email", "")).lower() and u["password"] == body.get("password")), None)
                if user is None:
                    return self.reply(400, {"detail": "The email or password provided is incorrect."})
                token = secrets.token_urlsafe(24)
                TOKENS[token] = user["email"]
                return self.reply(200, {"token": token, "id": user["id"], "email": user["email"], "role": user["role"]})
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
        i = models().get(body.get("model"))
        if i is None:
            return self.reply(404, {"detail": "Model not found"})
        url, key, config = connections()[i]
        groups = [g for g in db["groups"] if user["id"] in g["user_ids"]]
        code, raw = upstream(url + "/chat/completions", key, config, user, groups, json.dumps(body, ensure_ascii=False).encode())
        self.reply(code, raw)


def main():
    os.makedirs(os.path.dirname(DB), exist_ok=True)
    if not os.path.exists(DB):
        db = {"users": [], "groups": []}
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
