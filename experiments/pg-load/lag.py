#!/usr/bin/env python3
"""lag.py ЗАМЕРЫ [С ПО] — отставание сборщика: байты журнала и секунды (когда база
была на том месте, до которого сборщик подтвердил), процессор и память служб."""
import json, sys
r = [json.loads(l) for l in open(sys.argv[1])]
if len(sys.argv) > 3: r = [x for x in r if float(sys.argv[2]) <= x["t"] <= float(sys.argv[3])]
d = [x for x in r if x.get("db") and x["db"].get("slot")]
pts = [(x["at_db"], x["db"]["lsn"]) for x in d]
def when(lsn):
    p = None
    for t, l in pts:
        if l >= lsn: return t if p is None or l == p[1] else p[0] + (t - p[0]) * (lsn - p[1]) / (l - p[1])
        p = (t, l)
    return pts[-1][0]
sec = [max(0, x["at_db"] - when(x["db"]["lsn"] - x["db"]["slot"]["lag"])) for x in d]
mx = lambda f: max((f(x) for x in r if f(x) is not None), default=None)
g = lambda *k: (lambda x: (lambda v: v)(__import__("functools").reduce(lambda a, b: a.get(b) if a else None, k, x)))
q = lambda v, p: round(sorted(v)[min(len(v) - 1, int(len(v) * p))], 1) if v else None
avg = lambda f: (lambda v: round(sum(v) / len(v), 2) if v else None)([f(x) for x in r if f(x) is not None])
m = [x["m_db"] for x in r if x.get("m_db")]
print(json.dumps({"замеров": len(r), "отставание МБ [50,макс]": [q([x["db"]["slot"]["lag"] / 1e6 for x in d], .5), q([x["db"]["slot"]["lag"] / 1e6 for x in d], 1)],
  "отставание с [50,95,макс]": [q(sec, .5), q(sec, .95), q(sec, 1)], "в конце с": round(sec[-1], 1) if sec else None,
  "журнал МБ/с": round((pts[-1][1] - pts[0][1]) / 1e6 / max(1, pts[-1][0] - pts[0][0]), 2) if len(pts) > 1 else None,
  "сборщик ядер [ср,макс]": [avg(g("p_db", "cpu")), mx(g("p_db", "cpu"))], "хранилище ядер": [avg(g("p_store", "cpu")), mx(g("p_store", "cpu"))], "шлюз ядер": [avg(g("p_esmcp", "cpu")), mx(g("p_esmcp", "cpu"))],
  "память МБ сборщик/хранилище/шлюз/квитанции": [mx(g("p_db", "rss")), mx(g("p_store", "rss")), mx(g("p_esmcp", "rss")), mx(g("p_mcp", "rss"))],
  "отпечатков": (m[-1]["transactions_fingerprinted_total"] - m[0]["transactions_fingerprinted_total"]) if m else None, "целиком": (m[-1]["transactions_captured_total"] - m[0]["transactions_captured_total"]) if m else None,
  "ждут отправки макс": mx(g("m_db", "spool_pending_records"))}, ensure_ascii=False))
