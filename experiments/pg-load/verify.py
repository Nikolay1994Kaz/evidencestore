#!/usr/bin/env python3
"""Сверка: база против хранилища. verify.py [С(UTC) ПО(UTC)] — по умолчанию всё от настройки
стенда до «две минуты назад» (ближе хранилище окна не закрывает).
База: tx_log — каждая транзакция приложения с числом её изменений; customer_notes — действия агентов.
Хранилище: его доказательство по окну времени, проверенное esverify, тела записей — оттуда."""
import base64, collections, datetime as dt, glob, gzip, json, os, shutil, subprocess, sys, tempfile, time
H = os.path.expanduser("~/es-load/"); W, B = H + "run", H + "dist/"; os.chdir(W)
env = dict(os.environ, PGPASSWORD="stand")
def sh(*a):
    p = subprocess.run(a, capture_output=True, text=True, env=env)
    if p.returncode: sys.exit("%s: %s" % (" ".join(a)[:120], (p.stdout + p.stderr)[-600:]))
    return p.stdout
psql = lambda q: [l.split("|") for l in sh("psql", "host=127.0.0.1 port=55100 user=postgres dbname=shop", "-XAtc", q).splitlines()]
iso = lambda t: dt.datetime.fromtimestamp(t, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
unix = lambda s: dt.datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
a = unix(sys.argv[1]) if len(sys.argv) > 1 else os.stat("store.pub").st_mtime - 60
b = unix(sys.argv[2]) if len(sys.argv) > 2 else time.time() - 125
for _ in range(2):  # вторая метка закрывает окно одного источника
    sh(B + "evidencestore", "stamp", "-config", "store.json"); time.sleep(1.2)
if not os.path.exists("tsa.crt"): sh(B + "evidencestore", "tsa-root", "-config", "store.json", "-out", "tsa.crt")
key = open("store.pub").read().strip()
parts = collections.defaultdict(dict)
fp, whole, dup, records, size = {}, collections.Counter(), 0, 0, 0
STEP = float(os.environ.get("STEP", 1800)); t = a
while t < b:
    e = min(b, t + STEP); d = tempfile.mkdtemp(dir=W)
    try:
        sh(B + "evidencestore", "proof", "-config", "store.json", "-source", "db", "-from", iso(t), "-to", iso(e), "-dek", "-out", d + "/p.json")
        os.mkdir(d + "/b"); size += os.stat(d + "/p.json").st_size
        sh(B + "esverify", "-proof", d + "/p.json", "-store-key", key, "-tsa-trust", "tsa.crt", "-bodies", d + "/b")
        for f in glob.glob(d + "/b/*"):
            records += 1; r = json.loads(open(f, "rb").read())
            if r.get("xid") == "pack":
                for l in gzip.decompress(base64.b64decode(r["gz"])).splitlines():
                    x = json.loads(l); dup += x["xid"] in fp; fp[x["xid"]] = x["changes"]
            else: parts[r["xid"]][r["part"]] = base64.b64decode(r["gz"])
    finally: shutil.rmtree(d)
    t = e
for x, ps in parts.items():  # строки изменений транзакции, без служебных
    whole[x] = sum(json.loads(l)["t"] in ("I", "U", "D") for l in gzip.decompress(b"".join(ps[k] for k in sorted(ps))).splitlines())
# База: транзакции, зафиксированные до конца окна с запасом (пачка отпечатков ждёт до минуты).
till = b - 70; since = a
app = {int(x): int(c) for x, c in psql("select (xid::text::bigint %% 4294967296), changes from tx_log where changes > 0 and at <= to_timestamp(%f) and at > to_timestamp(%f)" % (till, since))}
notes = {n: int(x) for n, x in psql("select n, xmin from customer_notes")}
told = {}
for f in glob.glob("out/*.told"):
    for l in open(f): r = json.loads(l); told[r["n"]] = r
recent = {n for n, r in told.items() if not since < r["t"] < till}
# Действие без журнала (другой прогон его не вёл): его место — по номеру транзакции среди транзакций окна.
if app: recent |= {n for n, x in notes.items() if n not in told and not min(app) <= x <= max(app)}
ag = {x for n, x in notes.items() if n not in recent}
miss = [x for x in app if x not in fp and x not in whole]; wrong = [x for x, c in app.items() if x in fp and fp[x] != c]
amiss = [x for x in ag if x not in whole]; aswhole = {x: whole[x] for x in ag if x in whole}
want = {notes[n]: r["changes"] for n, r in told.items() if n in notes and n not in recent}
awrong = [x for x in ag if x in whole and x in want and whole[x] != want[x]]
extra = [x for x in whole if x not in ag and x not in {notes[n] for n in notes}]
say = collections.Counter(r["told"] for n, r in told.items() if n not in recent)
lost = [n for n, r in told.items() if r["told"] == "committed" and n not in notes]; ghost = [n for n, r in told.items() if r["told"] == "failed" and n in notes]
print(json.dumps({"окно": [iso(a), iso(b)], "записей хранилища": records, "доказательство МБ": round(size / 1e6, 1),
  "приложение": {"транзакций в базе": len(app), "нет в хранилище": len(miss), "другое число изменений": len(wrong), "изменений в базе": sum(app.values()), "в хранилище": sum(fp.get(x, whole.get(x, 0)) for x in app)},
  "агенты": {"действий в базе": len(ag), "нет целиком в хранилище": len(amiss), "из них отпечатком": sum(x in fp for x in amiss), "другое число изменений": len(awrong), "изменений в хранилище": sum(aswhole.values()), "должно быть": sum(want.get(x, 0) for x in ag)},
  "агентам сказано": say, "сказано committed, а в базе нет": len(lost), "сказано failed, а в базе есть": len(ghost), "целиком, но не от агентов": len(extra), "дважды в пачках": dup}, ensure_ascii=False, indent=1))
sys.exit(1 if miss or wrong or amiss or awrong or lost or ghost else 0)
