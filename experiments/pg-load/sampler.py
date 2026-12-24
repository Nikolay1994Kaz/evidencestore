#!/usr/bin/env python3
"""Замеры: sampler.py ФАЙЛ ШАГ_СЕК — строка JSON за раз, пока не остановят."""
import json, os, subprocess, sys, time, urllib.request
W = os.path.expanduser("~/es-load/run"); out, step = open(sys.argv[1], "a"), float(sys.argv[2]); hz = os.sysconf("SC_CLK_TCK"); last = {}
env = dict(os.environ, PGPASSWORD="stand", PGCONNECT_TIMEOUT="3")
SQL = "select json_build_object('lsn', pg_current_wal_lsn() - '0/0', 'slot', (select json_build_object('lag', pg_current_wal_lsn() - confirmed_flush_lsn, 'keep', pg_current_wal_lsn() - restart_lsn, 'status', wal_status, 'active', active) from pg_replication_slots where slot_name = 'evidence_tap'), 'commits', (select xact_commit from pg_stat_database where datname = 'shop'), 'tl', (select timeline_id from pg_control_checkpoint()), 'db_mb', pg_database_size('shop') / 1048576, 'conns', (select count(*) from pg_stat_activity))"
def pid(u):
    return int(subprocess.run(["systemctl", "--user", "show", "-p", "MainPID", "--value", "es-load-" + u], capture_output=True, text=True).stdout or 0)
def proc(u):
    p = pid(u)
    try:
        f = open("/proc/%d/stat" % p).read().rsplit(")", 1)[1].split(); cpu = (int(f[11]) + int(f[12])) / hz; rss = int(f[21]) * 4096 // 1048576
    except OSError: return None
    now = time.time(); was = last.get(u); last[u] = (p, cpu, now)
    fd = len(os.listdir("/proc/%d/fd" % p))
    return {"rss": rss, "cpu": round((cpu - was[1]) / (now - was[2]), 2) if was and was[0] == p else None, "fd": fd, "pid": p}
def metrics(port):
    try: t = urllib.request.urlopen("http://127.0.0.1:%d/metrics" % port, timeout=3).read().decode()
    except OSError: return None
    keep = {}
    for l in t.splitlines():
        if l[:1] != "#" and l.split("{")[0].split(" ")[0] in ("escollect_postgres_connected", "escollect_postgres_transactions_captured_total", "escollect_postgres_transactions_fingerprinted_total", "escollect_postgres_alerts_total", "escollect_postgres_slot_lag_bytes", "escollect_spool_pending_records", "escollect_acked_seq", "escollect_issued_seq"):
            k, v = l.rsplit(" ", 1); keep[k.split("{")[0].replace("escollect_", "").replace("postgres_", "")] = float(v)
    return keep
def du(d): return int(subprocess.run(["du", "-sm", W + "/" + d], capture_output=True, text=True).stdout.split()[0])
i = 0
while True:
    t0 = time.time(); r = {"t": round(t0, 2)}
    try:
        p = subprocess.run(["psql", "host=127.0.0.1 port=55100 user=postgres dbname=shop", "-XAtc", SQL], capture_output=True, text=True, env=env, timeout=5)
        r["db"] = json.loads(p.stdout) if p.returncode == 0 else None
    except (subprocess.TimeoutExpired, ValueError): r["db"] = None
    r["at_db"] = round(time.time(), 2)
    for u in ("store", "db", "mcp", "esmcp"): r["p_" + u] = proc(u)
    r["m_db"], r["m_mcp"] = metrics(18767), metrics(18768)
    if i % max(1, int(10 / step)) == 0:
        r["disk"] = {d: du(d) for d in ("data", "index", "spool", "mcp")}; m = open("/proc/meminfo").read().split(); r["free"] = int(m[m.index("MemAvailable:") + 1]) // 1024
        r["load"] = os.getloadavg()[0]; s = os.statvfs(W); r["disk_free_gb"] = s.f_bavail * s.f_frsize >> 30
    out.write(json.dumps(r) + "\n"); out.flush(); i += 1
    time.sleep(max(0, step - (time.time() - t0)))
