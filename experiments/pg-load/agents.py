#!/usr/bin/env python3
"""Агенты: agents.py СЕАНСОВ СЕКУНД ПАУЗА ЖУРНАЛ — каждый под своим токеном, через
esmcp по HTTP и PgBouncer. Пауза — между действиями, с разбросом ±50 %; 0 — подряд.
Каждое действие: заметка со своим номером и правка клиента (2–4 строки); каждый
третий вызов — чтение. Журнал — что агенту ответили на действие."""
import http.client, json, os, random, re, sys, threading, time
n, secs, pause, path = int(sys.argv[1]), float(sys.argv[2]), float(sys.argv[3]), sys.argv[4]
W = os.path.expanduser("~/es-load/run"); tok = json.load(open(W + "/tokens.json"))
run = "%x" % int(time.time()); log = open(path, "a"); lock = threading.Lock(); lat = {"execute": [], "query": []}; told = {}
stop = time.time() + secs
class S:
    def __init__(s, who): s.who, s.c = who, None
    def call(s, tool, **a):
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": a}})
        try:
            if s.c is None: s.c = http.client.HTTPConnection("127.0.0.1", 18444, timeout=120)
            s.c.request("POST", "/mcp", body, {"Authorization": "Bearer " + tok[s.who], "Content-Type": "application/json", "Accept": "application/json, text/event-stream"})
            r = s.c.getresponse(); t = r.read().decode()
        except (OSError, http.client.HTTPException) as e:
            s.c = None; return None, "нет ответа: %r" % e
        m = re.search(r"^data: (.*)$", t, re.M)
        try: v = json.loads(m[1] if m else t)
        except ValueError: return None, t[:300]
        if "result" not in v: return None, json.dumps(v)[:300]
        return not v["result"].get("isError"), v["result"]["content"][0]["text"]
def verdict(ok, t):
    if ok: return "committed"
    if ok is None: return "lost"
    if "may have been committed" in t or "unknown" in t: return "unknown"
    return "failed"
def one(k):
    who = "agent%02d" % k; s = S(who); i = 0; rnd = random.Random(k)
    if pause: time.sleep(rnd.random() * pause)
    while time.time() < stop:
        i += 1; c = rnd.randint(1, 49990); t0 = time.time()
        if i % 3 == 0:
            tool = "query"; ok, t = s.call("query", sql="SELECT id, name, city, visits FROM customers WHERE id BETWEEN %d AND %d" % (c, c + 20))
        else:
            tool, mark, rows = "execute", "%s-%s-%d" % (run, who, i), rnd.choice((1, 1, 1, 3))
            ok, t = s.call("execute", sql="WITH u AS (UPDATE customers SET phone = '+7702%07d' WHERE id BETWEEN %d AND %d RETURNING id) INSERT INTO customer_notes(customer_id, agent, n, body) SELECT min(id), '%s', '%s', 'позвонить' FROM u" % (rnd.randint(0, 9999999), c, c + rows - 1, who, mark), reason="нагрузка " + mark)
            x = re.search(r'"xid":\s*"(\d+)"', t); v = verdict(ok, t)
            with lock:
                told[v] = told.get(v, 0) + 1
                log.write(json.dumps({"t": round(t0, 3), "n": mark, "told": v, "xid": x and x[1], "changes": 1 + rows, "ms": round((time.time() - t0) * 1000, 1), "say": "" if v == "committed" else t[:200]}, ensure_ascii=False) + "\n"); log.flush()
        with lock: lat[tool].append((time.time() - t0) * 1000)
        if ok is None: time.sleep(0.5)
        if pause: time.sleep(pause * (0.5 + rnd.random()))
ts = [threading.Thread(target=one, args=(k,)) for k in range(n)]; t0 = time.time()
[t.start() for t in ts]; [t.join() for t in ts]; d = time.time() - t0
def p(v, q): v = sorted(v); return round(v[min(len(v) - 1, int(len(v) * q))], 1) if v else None
print(json.dumps({"сеансов": n, "действий": len(lat["execute"]), "в секунду": round(len(lat["execute"]) / d, 1), "ответы": told,
  "изменение мс": [p(lat["execute"], .5), p(lat["execute"], .95), p(lat["execute"], .99)], "чтение мс": [p(lat["query"], .5), p(lat["query"], .95), p(lat["query"], .99)]}, ensure_ascii=False))
