#!/usr/bin/env python3
"""owui.py — администратор Open WebUI 0.14.0 для стенда групп (DECISIONS
п. 107): группы, доступ к модели по группе, учётные записи и их роль;
имя и описание модели в чате (п. 109).

  owui.py ВХОД groups                          группы, их номера и люди
  owui.py ВХОД group-add ИМЯ ПОЧТА…            завести группу (если нет), добавить людей
  owui.py ВХОД group-remove ИМЯ ПОЧТА…         убрать людей из группы
  owui.py ВХОД group-rename ИМЯ НОВОЕ          переименовать группу
  owui.py ВХОД model-access МОДЕЛЬ ГРУППА|*    кто видит модель: группа или все
  owui.py ВХОД model-describe МОДЕЛЬ ИМЯ ТЕКСТ  имя модели в чате и описание (экран нового разговора);
                                               запись модели — от model-access, доступ не меняется
  owui.py ВХОД user-add ФАЙЛ ИМЯ               учётная запись из ФАЙЛА (почта и пароль; нет — заводится)
  owui.py ВХОД user-role ПОЧТА pending|user    отключить или одобрить

ВХОД — файл администратора: две строки, почта и пароль (~/es-test-chat/admin.txt).
Адрес Open WebUI — OWUI (по умолчанию http://127.0.0.1:3000). Только
стандартная библиотека Python.
"""
import json
import os
import secrets
import sys
import urllib.error
import urllib.parse
import urllib.request

BASE = os.environ.get("OWUI", "http://127.0.0.1:3000").rstrip("/")


def call(token, method, path, body=None):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(BASE + path, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            raw = r.read()
    except urllib.error.HTTPError as e:
        sys.exit(f"{method} {path}: {e.code} {e.read().decode(errors='replace')[:300]}")
    return json.loads(raw) if raw else None


def login(path):
    email, password = open(path, encoding="utf-8").read().split("\n")[:2]
    return call(None, "POST", "/api/v1/auths/signin", {"email": email.strip(), "password": password.strip()})["token"]


def users(token):
    out = call(token, "GET", "/api/v1/users/all")
    return out["users"] if isinstance(out, dict) else out


def user_id(token, email):
    for u in users(token):
        if u["email"].lower() == email.lower():
            return u["id"]
    sys.exit(f"нет учётной записи {email}")


def groups(token):
    out = call(token, "GET", "/api/v1/groups/")
    return out["items"] if isinstance(out, dict) else out


def group(token, name):
    for g in groups(token):
        if g["name"] == name:
            return g
    return None


def members(token, g):
    out = call(token, "POST", f"/api/v1/groups/id/{g['id']}/users", {})
    return sorted(u["email"] for u in (out or []))


def main(argv):
    if len(argv) < 3:
        sys.exit(__doc__)
    token, cmd, args = login(argv[1]), argv[2], argv[3:]
    if cmd == "groups":
        for g in groups(token):
            parent = g.get("parent_group_id") or ""
            print(f"{g['name']!r}  {g['id']}  parent={parent}  {', '.join(members(token, g))}")
    elif cmd in ("group-add", "group-remove") and len(args) >= 2:
        g = group(token, args[0])
        if g is None and cmd == "group-add":
            g = call(token, "POST", "/api/v1/groups/create", {"name": args[0], "description": "стенд п. 107"})
        if g is None:
            sys.exit(f"нет группы {args[0]!r}")
        ids = [user_id(token, e) for e in args[1:]]
        op = "add" if cmd == "group-add" else "remove"
        call(token, "POST", f"/api/v1/groups/id/{g['id']}/users/{op}", {"user_ids": ids})
        print(f"{args[0]!r}: {', '.join(members(token, g))}")
    elif cmd == "group-rename" and len(args) == 2:
        g = group(token, args[0]) or sys.exit(f"нет группы {args[0]!r}")
        call(token, "POST", f"/api/v1/groups/id/{g['id']}/update",
             {"name": args[1], "description": g.get("description") or "", "parent_group_id": g.get("parent_group_id")})
        print(f"{args[0]!r} -> {args[1]!r}")
    elif cmd == "model-access" and len(args) == 2:
        if args[1] == "*":
            grant = {"principal_type": "user", "principal_id": "*", "permission": "read"}
        else:
            g = group(token, args[1]) or sys.exit(f"нет группы {args[1]!r}")
            grant = {"principal_type": "group", "principal_id": g["id"], "permission": "read"}
        call(token, "POST", "/api/v1/models/model/access/update", {"id": args[0], "name": args[0], "access_grants": [grant]})
        print(f"{args[0]}: read — {args[1]}")
    elif cmd == "model-describe" and len(args) == 3:
        # Обновление записи модели доступ не трогает (models.py, _write_model):
        # он задан model-access. Остальное — как было: meta и params записи.
        m = call(token, "GET", "/api/v1/models/model?id=" + urllib.parse.quote(args[0], safe=""))
        if not m:
            sys.exit(f"у {args[0]} нет записи в Open WebUI: сначала model-access")
        meta = dict(m.get("meta") or {})
        meta["description"] = args[2]
        call(token, "POST", "/api/v1/models/model/update",
             {"id": m["id"], "name": args[1], "meta": meta, "params": m.get("params") or {}})
        print(f"{args[0]}: «{args[1]}» — {args[2]}")
    elif cmd == "user-add" and len(args) == 2:
        path, name = args
        if not os.path.exists(path):
            email = os.path.basename(path).removeprefix("user-").removesuffix(".txt")
            sys.exit(f"нет {path}: две строки — почта и пароль (например, {email}@example.com)")
        lines = open(path, encoding="utf-8").read().split("\n")
        email = lines[0].strip()
        password = lines[1].strip() if len(lines) > 1 and lines[1].strip() else ""
        if not password:
            password = secrets.token_urlsafe(12)
            fd = os.open(path, os.O_WRONLY | os.O_TRUNC, 0o600)
            os.write(fd, f"{email}\n{password}\n".encode())
            os.close(fd)
        call(token, "POST", "/api/v1/auths/add", {"name": name, "email": email, "password": password, "role": "pending"})
        print(f"{email}: заведена, роль pending")
    elif cmd == "user-role" and len(args) == 2 and args[1] in ("pending", "user"):
        uid = user_id(token, args[0])
        call(token, "POST", f"/api/v1/users/{uid}/update", {"role": args[1]})
        print(f"{args[0]}: {args[1]}")
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv)
