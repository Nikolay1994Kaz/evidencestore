#!/usr/bin/env python3
"""Чтения вживую: квитанция без данных, предел строк и байт, отказ, тревога раз в окно,
предел переживает перезапуск. readcheck.py 1 | 2 (2 — после перезапуска шлюза)."""
import http.client, json, os, re, sys, glob
W = os.path.expanduser("~/es-load/run"); tok = json.load(open(W + "/tokens.json"))
def call(who, tool, **a):
    c = http.client.HTTPConnection("127.0.0.1", 18444, timeout=60)
    c.request("POST", "/mcp", json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": a}}),
      {"Authorization": "Bearer " + tok[who], "Content-Type": "application/json", "Accept": "application/json, text/event-stream"})
    t = c.getresponse().read().decode(); m = re.search(r"^data: (.*)$", t, re.M); v = json.loads(m[1] if m else t)["result"]
    return not v.get("isError"), v["content"][0]["text"]
def rec(): return [json.loads(l) for f in sorted(glob.glob(W + "/mcp/receipts.jsonl*")) if not f.endswith(".lock") for l in open(f)]
bad = 0
def ok(what, cond, more=""):
    global bad; bad += not cond; print(("да   " if cond else "НЕТ  ") + what, "" if cond else str(more)[:400])
R = "SELECT id, name, phone FROM customers WHERE id BETWEEN %d AND %d"
if sys.argv[1] == "1":
    g, t = call("agent40", "query", sql=R % (1, 100)); ok("первое чтение 100 строк", g, t)
    phone = re.search(r"\+7\d{10}", t); ok("телефоны агент видит", bool(phone), t)
    g, t = call("agent40", "query", sql=R % (101, 200)); ok("второе чтение 100 строк", g, t)
    g, t = call("agent40", "query", sql=R % (201, 260)); ok("сверх 250 строк за час — отказ без данных", not g and not re.search(r"\+7\d{10}", t), t); print("     агенту:", t[:300])
    g, t = call("agent40", "query", sql="SELECT count(*) FROM customers"); ok("итог одной строкой в остаток проходит", g, t)
    g, t = call("agent41", "query", sql="SELECT string_agg(phone, ',') FROM customers WHERE id <= 1000"); ok("тысяча телефонов одной строкой — отказ по байтам", not g and not re.search(r"\+7\d{10}", t), t); print("     агенту:", t[:300])
    g, t = call("agent42", "query", sql=R % (1, 20)); ok("агент без предела читает", g, t)
    L = [json.dumps(r, ensure_ascii=False) for r in rec()]; mine = [l for l in L if '"agent40"' in l or '"agent41"' in l or '"agent42"' in l]
    ok("квитанции есть", len(mine) >= 6, len(mine)); ok("в квитанциях нет данных", not any(re.search(r"\+7\d{10}", l) for l in mine))
    for l in mine[:2]: print("     ", l[:700])
else:
    g, t = call("agent40", "query", sql=R % (1, 60)); ok("после перезапуска предел помнит", not g, t)
print("код", bad); sys.exit(bool(bad))
