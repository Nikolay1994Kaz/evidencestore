#!/usr/bin/env python3
"""Проверка описания configs/systems/jira.json на живой Jira Cloud.

Запускает настоящий esmcp по stdio, зовёт его инструменты и после каждого
шага сам спрашивает Jira, мимо esmcp: сходится ли запись с ответом агенту и с
квитанцией. Меняет одну задачу — срок и статус — и возвращает прежнее.

    JIRA_SITE=https://имя.atlassian.net JIRA_LOGIN=почта:токен \\
        python3 scripts/jira-live-check.py -bin КАТАЛОГ_С_ПРОГРАММАМИ [-issue KAN-1]

Журнал запуска в CI публичного репозитория видят все, поэтому печатаются
только имена полей, статусы и сроки: ни адреса, ни почты, ни людей, ни названий.
"""
import argparse
import base64
import datetime
import json
import os
import queue
import subprocess
import sys
import tempfile
import threading
import urllib.error
import urllib.parse
import urllib.request

ap = argparse.ArgumentParser()
ap.add_argument("-bin", required=True, help="каталог с esmcp и esreceipt")
ap.add_argument("-issue", default="", help="какую задачу менять; пусто — самую раннюю за 30 дней")
args = ap.parse_args()
root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def stop(text):
    print("СТОП: " + text)
    sys.exit(2)


login = os.environ.get("JIRA_LOGIN", "").strip()
site = os.environ.get("JIRA_SITE", "").strip()
if not site or not login:
    stop("нет секрета JIRA_SITE или JIRA_LOGIN")
u = urllib.parse.urlsplit(site if "://" in site else "https://" + site)
site = f"{u.scheme}://{u.netloc}"
email, colon, token = login.partition(":")
if not colon or "@" not in email or not token or any(c.isspace() for c in login):
    stop("JIRA_LOGIN должен быть вида почта:токен, без пробелов")
basic = base64.b64encode(login.encode()).decode()
if os.environ.get("GITHUB_ACTIONS"):
    for secret in (email, token, basic, u.netloc):
        print("::add-mask::" + secret)


def jira(method, path, body=None):
    """Запрос к Jira мимо esmcp: код и разобранный ответ."""
    req = urllib.request.Request(site + "/rest/api/3/" + path, method=method,
                                 data=None if body is None else json.dumps(body).encode(),
                                 headers={"Authorization": "Basic " + basic, "Accept": "application/json",
                                          "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            raw = r.read()
            return r.status, json.loads(raw) if raw else None
    except urllib.error.HTTPError as e:
        return e.code, None
    except (urllib.error.URLError, TimeoutError, ValueError) as e:
        stop(f"Jira не ответила как надо: {type(e).__name__}. Проверьте JIRA_SITE")


def real(key):
    code, a = jira("GET", f"issue/{key}?fields=status,duedate,priority,summary")
    if code != 200:
        stop(f"Jira отдала задачу {key} с кодом {code}")
    f = a["fields"]
    return {"status": f["status"]["name"], "duedate": f.get("duedate"),
            "priority": (f.get("priority") or {}).get("name"), "summary": f["summary"]}


code, _ = jira("GET", "myself")
if code != 200:
    stop(f"вход в Jira не принят (код {code}): проверьте почту и токен в JIRA_LOGIN, токен нужен без scopes")
print("вход в Jira принят")

key = args.issue.strip().upper()
if not key:
    q = urllib.parse.urlencode({"jql": "created >= -30d ORDER BY created ASC", "fields": "status", "maxResults": 1})
    code, a = jira("GET", "search/jql?" + q)
    if code != 200 or not a.get("issues"):
        stop(f"задач за последние 30 дней не нашлось (код {code}): создайте задачу или назовите её")
    key = a["issues"][0]["key"]
start = real(key)
print(f"задача {key}: статус «{start['status']}», срок {start['duedate']}")

tmp = tempfile.mkdtemp()
os.chmod(tmp, 0o700)


def path(name):
    return os.path.join(tmp, name)


def put(name, text):
    with open(os.open(path(name), os.O_WRONLY | os.O_CREAT, 0o600), "w") as f:
        f.write(text)


exe = {n: os.path.join(os.path.abspath(args.bin), n) for n in ("esmcp", "esreceipt")}
os.mkdir(path("out"), 0o700)
put("jira.login", basic)
with open(os.path.join(root, "configs", "systems", "jira.json"), encoding="utf-8") as f:
    put("jira.json", f.read())
pub = subprocess.run([exe["esreceipt"], "keygen", "-key", path("esmcp.key")],
                     check=True, capture_output=True, text=True).stdout.split()[-1]
put("rules.json", json.dumps({"groups": [{"name": "testers", "people": ["live-check"]}],
                              "rules": [{"service": "jira", "who": "testers", "access": "write",
                                         "row_limit": 1, "window_rows": 20, "window": "1h"}]}))
put("mcp.json", json.dumps({"system": "http",
                            "http": {"description": "jira.json", "base_url": site, "secrets": {"login": "jira.login"}},
                            "agent": "live-check", "service": "jira", "policy": "rules.json",
                            "key": "esmcp.key", "receipts": path("out/receipts.jsonl")}))

log = open(path("esmcp.log"), "w+")
srv = subprocess.Popen([exe["esmcp"], "-config", path("mcp.json")], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                       stderr=log, text=True, bufsize=1)
lines = queue.Queue()
threading.Thread(target=lambda: [lines.put(x) for x in srv.stdout] + [lines.put(None)], daemon=True).start()
seq = 0


def rpc(method, params):
    global seq
    seq += 1
    srv.stdin.write(json.dumps({"jsonrpc": "2.0", "id": seq, "method": method, "params": params}) + "\n")
    while True:
        line = lines.get(timeout=150)
        if line is None:
            raise RuntimeError("esmcp остановился")
        a = json.loads(line)
        if a.get("id") == seq:
            return a


def call(tool, **arguments):
    """Вызов инструмента: отказ ли это и что в ответе (JSON, если это он)."""
    a = rpc("tools/call", {"name": tool, "arguments": arguments})
    if "error" in a:
        return True, a["error"].get("message", "")
    text = "".join(c.get("text", "") for c in a["result"]["content"])
    try:
        text = json.loads(text)
    except ValueError:
        pass
    return bool(a["result"].get("isError")), text


def receipts():
    try:
        with open(path("out/receipts.jsonl"), encoding="utf-8") as f:
            return [json.loads(x) for x in f if x.strip()]
    except FileNotFoundError:
        return []


failed = 0


def check(name, ok, why=""):
    global failed
    failed += not ok
    print(("  ok   " if ok else "  FAIL ") + name + ("" if ok or not why else f" — {why}"))


def changed(name, bad, a, field, want, before):
    """Изменение: ответ агенту, сама Jira и квитанция говорят одно."""
    got = a if isinstance(a, dict) else {}
    check(f"{name}: esmcp говорит «сделано»", not bad and got.get("outcome") == "committed", "ответ: " + str(a)[:300])
    now = real(key)[field]
    check(f"{name}: в самой Jira — {want}", now == want, f"там {now}")
    last = receipts()[-1]["body"] if receipts() else {}
    ch = last.get("change", {})
    check(f"{name}: квитанция — {before} → {want}",
          last.get("outcome") == "committed" and last.get("seen") == "new"
          and ch.get("before", {}).get(field) == before and ch.get("after", {}).get(field) == want,
          json.dumps({k: last.get(k) for k in ("outcome", "seen", "now", "change")}, ensure_ascii=False)[:400])


try:
    rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                       "clientInfo": {"name": "jira-live-check", "version": "1"}})
    srv.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
    tools = {t["name"] for t in rpc("tools/list", {})["result"]["tools"]}

    print("\nПрава")
    check("все инструменты описания на месте",
          {"get_issue", "find_issues", "list_transitions", "update_issue", "move_issue"} <= tools, str(sorted(tools)))
    bad, _ = call("delete_issue", key=key)
    check("удалить задачу нечем", bad)

    print("\nЧтение")
    bad, a = call("get_issue", key=key)
    diff = [f for f in start if not isinstance(a, dict) or a.get(f) != start[f]]
    check("задача прочтена как в Jira", not bad and not diff, "не сошлись поля: " + ", ".join(diff))
    project = key.rsplit("-", 1)[0]
    bad, a = call("find_issues", jql=f'project = "{project}" ORDER BY created ASC')
    check("поиск находит эту задачу", not bad and f'"{key}"' in json.dumps(a), "отказ" if bad else "в списке её нет")
    bad, _ = call("get_issue", key=f"{project}-99999999")
    check("несуществующая задача — отказ", bad)

    print("\nСрок")
    due = datetime.date.today() + datetime.timedelta(days=7)
    if str(due) == start["duedate"]:
        due += datetime.timedelta(days=1)
    due = str(due)
    bad, a = call("update_issue", key=key, fields={"duedate": due}, reason="проверка на живой Jira")
    changed("новый срок", bad, a, "duedate", due, start["duedate"])
    n = len(receipts())
    bad, a = call("update_issue", key=key, fields={"duedate": due}, reason="то же ещё раз")
    check("тот же срок ещё раз — ничего не послано", not bad and "unchanged" in json.dumps(a) and len(receipts()) == n,
          "ответ: " + str(a)[:300])

    print("\nСтатус")
    bad, a = call("move_issue", key=key, fields={"status": "Нет такого статуса"}, reason="проверка отказа")
    check("несуществующий статус — отказ", bad, str(a)[:300])
    check("статус в Jira прежний", real(key)["status"] == start["status"])
    _, ts = jira("GET", f"issue/{key}/transitions")
    other = [t["to"]["name"] for t in ts["transitions"] if t["to"]["name"] != start["status"]]
    if not other:
        check("есть, куда перевести задачу", False, "Jira не даёт ни одного перехода")
    else:
        bad, a = call("move_issue", key=key, fields={"status": other[0]}, reason="проверка на живой Jira")
        changed("перевод", bad, a, "status", other[0], start["status"])
        bad, a = call("move_issue", key=key, fields={"status": start["status"]}, reason="вернуть как было")
        changed("возврат", bad, a, "status", start["status"], other[0])

    print("\nКвитанции")
    srv.stdin.close()
    srv.wait(timeout=60)
    v = subprocess.run([exe["esreceipt"], "verify", "-file", path("out/receipts.jsonl"), "-gateway-key", pub],
                       capture_output=True, text=True)
    check("подписи и цепочка целы", v.returncode == 0, (v.stdout + v.stderr)[-400:])
    log.seek(0)
    with open(path("out/receipts.jsonl"), encoding="utf-8") as f:
        written = f.read() + log.read()
    check("ключа Jira нет ни в квитанциях, ни в журнале", token not in written and basic not in written)
except Exception as e:  # noqa: BLE001 — задачу надо вернуть при любом сбое
    check("проверка дошла до конца", False, f"{type(e).__name__}: {e}")
    log.seek(0)
    print(log.read()[-1500:])
finally:
    if srv.poll() is None:
        srv.kill()
    now = real(key)
    if now["duedate"] != start["duedate"]:
        jira("PUT", f"issue/{key}", {"fields": {"duedate": start["duedate"]}})
    if now["status"] != start["status"]:
        _, ts = jira("GET", f"issue/{key}/transitions")
        for t in ts["transitions"]:
            if t["to"]["name"] == start["status"]:
                jira("POST", f"issue/{key}/transitions", {"transition": {"id": t["id"]}})
                break
    now = real(key)
    check("задача возвращена, как была", now == start, "верните срок и статус руками")

print("\nИТОГ: " + ("всё сошлось" if not failed else f"не сошлось: {failed}"))
sys.exit(1 if failed else 0)
