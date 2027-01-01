#!/usr/bin/env python3
"""Подставной вход OpenID Connect для проверок чата (DECISIONS, п. 158).

    signin.py ПАПКА

Стоит на месте Google, Microsoft 365 и сервера компании: чат шлёт к нему человека,
получает код, меняет его на подписанный токен. Настоящих учётных записей здесь нет.
Нужны только стандартная библиотека и программа openssl — ею подписывается токен.

ПАПКА/signin.json читается на каждый запрос, и проверка меняет его на ходу:

    {"listen": ["127.0.0.1:9444"], "cert": "…crt", "key": "…key",
     "clients": {"НОМЕР": {"secret": "…", "redirects": ["https://…/oauth/oidc/callback"]}},
     "people": {"ivanov": {"sub": "1", "email": "ivanov@office.example", "name": "Ivanov"}}}

Кто сидит за браузером, говорит его печенье person: настоящий вход спросил бы пароль.
Каким входом быть, решает имя, по которому пришли: accounts.google.com — Google,
login.microsoftonline.com/ОРГАНИЗАЦИЯ — Microsoft, прочие — сервер компании.
С "plain": АДРЕС вход называет свои адреса без TLS, по http://АДРЕС: так называет себя
сервер за прокси, которому не сказали, что снаружи он https. Каждый запрос — строкой в ПАПКА/signin.log.

Проверкам отсюда нужны ещё setup (папка, люди и служба за один вызов), start (вход
отдельной программой, до конца проверки), browse — браузер человека, который входит в
чат этим входом, и enter — то же почтой и паролем."""
import atexit
import base64
import contextlib
import http.cookiejar
import http.server
import json
import os
import secrets
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import uuid
from urllib.parse import parse_qs, parse_qsl, unquote, urlencode, urljoin, urlsplit

HOME = KEY = ""
codes, tokens, lock = {}, {}, threading.Lock()


def conf():
    with open(HOME + "/signin.json", encoding="utf-8") as f:
        return json.load(f)


def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def openssl(*args, data=None):
    return subprocess.run(["openssl", *args], input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True).stdout


def jwks():
    n = bytes.fromhex(openssl("rsa", "-in", KEY, "-noout", "-modulus").decode().strip().split("=", 1)[1])
    return {"keys": [{"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "stub", "n": b64(n), "e": "AQAB"}]}


def signed(claims):
    body = b64(b'{"alg":"RS256","typ":"JWT","kid":"stub"}') + "." + b64(json.dumps(claims).encode())
    return body + "." + b64(openssl("dgst", "-sha256", "-sign", KEY, data=body.encode()))


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def answer(self, code, body, kind="application/json", headers=()):
        raw = body.encode() if isinstance(body, str) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(raw)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)
        with lock, open(HOME + "/signin.log", "a", encoding="utf-8") as f:
            f.write(json.dumps({"host": self.headers.get("Host"), "path": self.path.split("?")[0], "asked": getattr(self, "asked", {}), "status": code}, ensure_ascii=False) + "\n")

    def refuse(self, code, error, text):
        self.answer(code, {"error": error, "error_description": text})

    def issuer(self, tenant=""):
        base = "https://" + (self.headers.get("Host") or "")
        return base + "/" + tenant + "/v2.0" if tenant else base

    def do_GET(self):
        u = urlsplit(self.path)
        q = self.asked = {k: v[0] for k, v in parse_qs(u.query).items()}
        parts = [p for p in u.path.split("/") if p]
        tenant = ""
        if (self.headers.get("Host") or "").startswith("login.microsoftonline.com") and parts and parts[0] != "stub":
            tenant, parts = parts[0], parts[2:] if len(parts) > 1 and parts[1] == "v2.0" else []
        if parts == [".well-known", "openid-configuration"]:
            # Общие входы Microsoft называют в issuer не организацию, а место для неё.
            iss = self.issuer("{tenantid}" if tenant in ("common", "organizations") else tenant)
            base = ("http://" + conf()["plain"] if conf().get("plain") else self.issuer()) + "/stub"
            self.answer(200, {"issuer": iss, "authorization_endpoint": base + "/authorize" + ("?t=" + tenant if tenant else ""), "token_endpoint": base + "/token",
                              "userinfo_endpoint": base + "/userinfo", "jwks_uri": base + "/jwks", "response_types_supported": ["code"], "subject_types_supported": ["pairwise"],
                              "id_token_signing_alg_values_supported": ["RS256"], "scopes_supported": ["openid", "email", "profile"],
                              "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic"]})
        elif parts == ["stub", "jwks"]:
            self.answer(200, jwks())
        elif parts == ["stub", "authorize"]:
            c = conf()
            client = c["clients"].get(q.get("client_id", ""))
            if client is None or q.get("redirect_uri") not in client["redirects"]:
                # Адреса возврата, которого вход не знает, он не зовёт — говорит сам.
                return self.answer(400, "<h1>redirect_uri_mismatch</h1>" if client else "<h1>invalid_client</h1>", "text/html")
            who = {k.strip(): v for k, _, v in (x.partition("=") for x in (self.headers.get("Cookie") or "").split(";"))}.get("person")
            if who not in c["people"]:
                return self.answer(200, "<h1>Sign in</h1>", "text/html")
            code = secrets.token_urlsafe(16)
            with lock:
                codes[code] = {"client": q["client_id"], "who": who, "nonce": q.get("nonce"), "redirect": q["redirect_uri"], "iss": self.issuer(q.get("t", ""))}
            self.answer(302, "", headers=[("Location", q["redirect_uri"] + "?" + urlencode({"code": code, "state": q.get("state", "")}))])
        elif parts == ["stub", "userinfo"]:
            who = tokens.get((self.headers.get("Authorization") or "").removeprefix("Bearer "))
            self.answer(200, conf()["people"][who]) if who else self.refuse(401, "invalid_token", "no such token")
        else:
            self.answer(404, {"error": "not_found"})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        form = {k: v[0] for k, v in parse_qs(raw).items()}
        self.asked = {k: v for k, v in form.items() if k not in ("client_secret", "code")}
        if urlsplit(self.path).path != "/stub/token":
            return self.answer(404, {"error": "not_found"})
        cid, secret = form.get("client_id", ""), form.get("client_secret", "")
        if (self.headers.get("Authorization") or "").startswith("Basic "):
            cid, _, secret = (unquote(x) if x != ":" else x for x in base64.b64decode(self.headers["Authorization"][6:]).decode().partition(":"))
        client = conf()["clients"].get(cid)
        if client is None or not secrets.compare_digest(secret, client["secret"]):
            return self.refuse(401, "invalid_client", "the client is unknown or its secret is wrong")
        with lock:
            code = codes.pop(form.get("code", ""), None)
        if form.get("grant_type") != "authorization_code" or code is None or code["client"] != cid or code["redirect"] != form.get("redirect_uri"):
            return self.refuse(400, "invalid_grant", "the code is not one of this client")
        now, person = int(time.time()), conf()["people"][code["who"]]
        claims = dict(person, iss=code["iss"], aud=cid, iat=now, exp=now + 3600)
        if code["nonce"]:
            claims["nonce"] = code["nonce"]
        access = secrets.token_urlsafe(24)
        tokens[access] = code["who"]
        self.answer(200, {"access_token": access, "token_type": "Bearer", "expires_in": 3600, "scope": "openid email profile", "id_token": signed(claims)})


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        # Клиент, который не поверил сертификату и ушёл, — это проверка, а не ошибка.
        if not isinstance(sys.exc_info()[1], OSError):
            super().handle_error(request, client_address)


class Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def browser(roots):
    """Браузер: как он ходит по адресам и его печенье."""
    jar = http.cookiejar.CookieJar()
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=roots)), urllib.request.HTTPCookieProcessor(jar), Stay()), jar


def post(go, chat, path, body):
    req = urllib.request.Request(chat + path, data=json.dumps(body).encode(), headers={"Content-Type": "application/json", "Origin": chat})
    try:
        return json.loads(go.open(req, timeout=60).read() or b"null")
    except urllib.error.HTTPError as e:
        if e.code != 428:
            raise
        return json.loads(e.read())["detail"]


def has(go, chat, jar, ends=None):
    """Токен вошедшего браузера. С 0.14.2 чат даёт его не сразу: браузер заводит себе ключ и
    подписывает им слово чата (Web Crypto: P-256, подпись — r и s подряд). Токену — четверть
    часа, а весь вход живёт, пока жив второй, refresh_token: его конец — в ends[токен]."""
    have = lambda name: {c.name: c.value for c in jar}.get(name, "")
    if not have("token") and have("refresh_token"):
        at, number = "/api/v1/auths/sessions/refresh/browser", str(uuid.uuid4())
        asked = post(go, chat, at, {"request_id": number})
        with tempfile.NamedTemporaryFile() as key:
            openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", key.name)
            der = openssl("dgst", "-sha256", "-sign", key.name, data=asked["challenge"].encode())
            point = openssl("ec", "-in", key.name, "-pubout", "-outform", "DER", "-conv_form", "uncompressed")[-65:]
        r = der[4:4 + der[3]]
        s = der[6 + der[3]:]
        raw = b"".join(x.lstrip(b"\0").rjust(32, b"\0") for x in (r, s))
        post(go, chat, at, {"request_id": number, "proof": {"issued_at": asked["issued_at"], "signature": base64.b64encode(raw).decode(), "public_key": base64.b64encode(point).decode()}})
    if ends is not None and have("refresh_token"):
        body = have("refresh_token").split(".")[1]
        ends[have("token")] = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))["exp"]
    return have("token")


def enter(chat, email, password, roots, ends=None):
    """Человек входит в чат в браузере почтой и паролем; возвращает токен чата."""
    go, jar = browser(roots)
    post(go, chat, "/api/v1/auths/signin", {"email": email, "password": password})
    return has(go, chat, jar, ends)


def browse(chat, way, person, roots, steps=None, ends=None):
    """Человек person входит в чат chat входом way (google, microsoft, oidc) в своём браузере.

    Возвращает токен чата и чем кончилось: "in", "error: …" — слова чата на странице
    входа — или код ответа, на котором всё встало. roots — корни, которым верит браузер;
    steps — список, куда лягут пройденные адреса; ends — когда вход кончится (has)."""
    home, url = urlsplit(chat).netloc, "%s/oauth/%s/login" % (chat, way)
    go, jar = browser(roots)
    for _ in range(8):
        if steps is not None:
            steps.append(url)
        req = urllib.request.Request(url)
        if urlsplit(url).netloc != home:
            req.add_header("Cookie", "person=" + person)
        try:
            r = go.open(req, timeout=60)
        except urllib.error.HTTPError as e:
            r = e
        if r.status not in (302, 303, 307):
            return "", "%d %s" % (r.status, r.read(300).decode("utf-8", "replace"))
        url = urljoin(url, r.headers["Location"])
        if urlsplit(url).netloc == home and urlsplit(url).path == "/auth":
            said = dict(parse_qsl(urlsplit(url).query))
            token = has(go, chat, jar, ends)
            return ("", "error: " + said["error"]) if "error" in said else (token, "in" if token else "no token")
    return "", "it goes round in circles"


def setup(home, cert, key, back, people, listen=("127.0.0.1:9447",), secret="the secret of the chat"):
    """Папка входа: чат chat с этим секретом и адресами возврата back и люди people — имя: почта."""
    os.makedirs(home, exist_ok=True)
    write(home, {"listen": list(listen), "cert": cert, "key": key, "clients": {"chat": {"secret": secret, "redirects": list(back)}},
                 "people": {n: {"sub": "id-of-" + n, "email": e, "name": n.capitalize(), "email_verified": True} for n, e in people.items()}})
    with open(home + "/client.secret", "w", encoding="utf-8") as f:
        f.write(secret + "\n")


def write(home, v):
    with open(home + "/signin.json.new", "w", encoding="utf-8") as f:
        json.dump(v, f, ensure_ascii=False, indent=1)
    os.replace(home + "/signin.json.new", home + "/signin.json")


def start(home):
    """Вход отдельной программой: она уже слушает, а с концом проверки уходит и она."""
    with contextlib.suppress(FileNotFoundError):
        os.remove(home + "/listens")
    p = subprocess.Popen([sys.executable, "-B", os.path.abspath(__file__), home], stdout=subprocess.DEVNULL)
    atexit.register(p.terminate)
    while not os.path.exists(home + "/listens"):
        if p.poll() is not None:
            sys.exit("the stand-in for a sign-in does not start: exit code %d" % p.returncode)
        time.sleep(0.1)
    return p


def main():
    global HOME, KEY
    HOME, KEY = sys.argv[1], sys.argv[1] + "/signing.pem"
    if not os.path.exists(KEY):
        old = os.umask(0o077)
        openssl("genrsa", "-out", KEY, "2048")
        os.umask(old)
    c = conf()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(c["cert"], c["key"])
    servers = []
    for at in c["listen"]:
        host, _, port = at.rpartition(":")
        s = Server((host, int(port)), Handler)
        s.socket = ctx.wrap_socket(s.socket, server_side=True, do_handshake_on_connect=False)
        servers.append(s)
        print("the stand-in for a sign-in answers at https://%s" % at, flush=True)
    for s in servers[1:]:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    with open(HOME + "/listens", "w", encoding="utf-8"):
        pass
    servers[0].serve_forever()


if __name__ == "__main__":
    main()
