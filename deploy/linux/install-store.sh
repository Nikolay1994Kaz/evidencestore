#!/usr/bin/env bash
# Хранилище улик, сборщики и откат на офисном сервере Linux за один запуск
# (DECISIONS, п. 140): квитанции шлюза, серверов баз и страницы одобрений
# уходят в хранилище, а с --database — и сами изменения таблиц из журнала
# PostgreSQL, и тогда их можно откатить (esundo). Хранилище — на этой же
# машине или на отдельной. Справка — install-store.sh --help.
set -euo pipefail

usage() {
	cat <<'EOF'
Installs the evidence store of evidencestore on the office server in one run:
the store (evidencestore), the collectors that send it the receipts of the
gateway, of the MCP servers and of the page of approvals (escollect), and, for
a PostgreSQL database, the rows before and after every change of its tables
with the undo of an agent's action (esundo).

Run it as root on the machine where install-server.sh has run, in the folder
of the release's archive. Run it again after install-mcp.sh has added a
server: what is new is added, what is there is kept, the programs are updated.

  ./install-store.sh
  ./install-store.sh --database pg-shop --tables public.customers,public.orders --setup-db

The store on a machine of its own, which the administrator of the office
server does not administer (a store on the same machine shows a change made
later, but whoever is root there can delete all of it):

  ./install-store.sh --describe >office.json                          # on the office server
  ./install-store.sh --name logs.office.example --sources office.json --out office.tgz    # on the store's machine
  ./install-store.sh --bundle office.tgz                              # on the office server

Without parameters on the store's machine it updates the programs there. The
sources stay as they are.

  --database NAME
        also keep the changes of the database behind the MCP server NAME
        (install-mcp.sh --name NAME, PostgreSQL): who made each, and the rows
        before and after it. Needs PostgreSQL 14 or newer with
        wal_level=logical.
  --tables SCHEMA.TABLE,...
        the tables to watch: those the agents change. On a later run without
        it the tables stay as they were.
  --setup-db
        prepare the database here: run the SQL as the user postgres of this
        machine. It creates two roles with passwords of their own (the
        collector's, with REPLICATION, and the undo's), sets REPLICA IDENTITY
        FULL on the tables and makes the publication. Without --setup-db the
        script writes that SQL to a file and says how to run it as the
        database's superuser.
  --agents-only
        nothing but the MCP server writes these tables: raise an alert on
        every other transaction. Without it such transactions, those of the
        company's own applications and people, are kept as fingerprints, with
        no alert. Goes with --database; the choice stays on later runs, and
        require_gateway in the collector's settings changes it.
  --db-address "host=... port=..."
        the address of the database itself, when the MCP server reaches it
        through a connection pooler: the log is not read through a pooler. In
        a cluster, the address of its current primary.
  --tsa digicert|nca|local
        who time-stamps the store: DigiCert (the default), the National
        Certification Authority of Kazakhstan, or the demo service built into
        the store, for a trial without the internet. Read on the first run.
  --backup DIR, --mirror DIR
        where the copy of the keyring (--backup) and the copy of the root keys
        that open it (--mirror) go: existing folders on two other disks, both
        secret. By default both are next to the data, and a broken disk takes
        them together. Read on the first run.
  --retention-months N
        how long the records of new sources are kept before their keys are
        offered for destruction; 24 by default, 0 is forever.
  --port N
        the store's port; 8465 by default. On the same machine the store
        listens on 127.0.0.1 only. Read on the first run.
  --describe
        print what this machine would send: names of sources and public keys,
        nothing secret. For --sources on the store's machine. With --database
        NAME, that database too.
  --name NAME, --sources FILE, --out FILE
        on the store's machine: the name or address the office server reaches
        it by, the file from --describe, and where to write the bundle. The
        bundle holds the collectors' private keys: carry it over a safe way
        and delete it once it is installed. A later run adds only the sources
        that are new, and their bundle holds only those.
  --bundle FILE
        on the office server: install the collectors for a store on another
        machine. esundo is not set up then: it takes the evidence from the
        store itself (docs/postgres.md). Later runs here need no --bundle
        until there is something new to send.
  --bin DIR
        the folder with the programs; the folder of this script by default.
  --remove
        delete the services and programs of this script. The records, the keys
        and the settings stay. The slot in the database stays too, and the
        database keeps its log for it: the script prints how to drop it.

The settings are in /etc/evidencestore/store, .../escollect and .../esundo,
the data in /var/lib/evidencestore/store and .../escollect. The logs go to the
journal (journalctl -u esstore, -u escollect).
EOF
}

say() { printf '== %s\n' "$*"; }
die() {
	printf 'install-store.sh: %s\n' "$*" >&2
	exit 1
}

database="" tables="" setup_db=0 db_address="" tsa="" backup="" mirror="" retention=24 port=""
agents_only=0 describe=0 host="" sources="" out="" bundle="" remove=0
bin=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
need() { [ $# -ge 2 ] && [ -n "$2" ] || die "$1 needs a value"; }
while [ $# -gt 0 ]; do
	case $1 in
	--database) need "$@"; database=$2; shift 2 ;;
	--tables) need "$@"; tables=$(printf '%s' "$2" | tr -d ' '); shift 2 ;;
	--setup-db) setup_db=1; shift ;;
	--agents-only) agents_only=1; shift ;;
	--db-address) need "$@"; db_address=$2; shift 2 ;;
	--tsa) need "$@"; tsa=$2; shift 2 ;;
	--backup) need "$@"; backup=$2; shift 2 ;;
	--mirror) need "$@"; mirror=$2; shift 2 ;;
	--retention-months) need "$@"; retention=$2; shift 2 ;;
	--port) need "$@"; port=$2; shift 2 ;;
	--describe) describe=1; shift ;;
	--name) need "$@"; host=$2; shift 2 ;;
	--sources) need "$@"; sources=$2; shift 2 ;;
	--out) need "$@"; out=$2; shift 2 ;;
	--bundle) need "$@"; bundle=$2; shift 2 ;;
	--bin) need "$@"; bin=$2; shift 2 ;;
	--remove) remove=1; shift ;;
	-h | --help) usage; exit 0 ;;
	*) die "unknown argument $1 (see --help)" ;;
	esac
done

[ "$(id -u)" -eq 0 ] || die "run this script as root"
for tool in systemctl useradd usermod install python3 tar; do
	command -v "$tool" >/dev/null || die "no $tool on this machine: the script needs systemd, the shadow tools, tar and python3"
done

programs=/usr/local/bin
etc=/etc/evidencestore
var=/var/lib/evidencestore
units=/etc/systemd/system
store_etc=$etc/store
store_var=$var/store
store_conf=$store_etc/evidencestore.json
col_etc=$etc/escollect
col_var=$var/escollect
undo_etc=$etc/esundo
undo_var=$var/esundo
view_conf=$etc/esview/view.json
gate_conf=$etc/esgate/gate.json

if [ "$remove" -eq 1 ]; then
	gone=()
	for u in "$units"/escollect.service "$units"/escollect-db-*.service "$units"/esstore.service; do
		[ -e "$u" ] && grep -qs 'deploy/linux/install-store.sh' "$u" || continue
		s=$(basename "$u" .service)
		systemctl disable --now "$s" >/dev/null 2>&1 || true
		rm -f "$u" "$etc/monitoring/programs/$s.json"
		gone+=("$s")
	done
	if [ ${#gone[@]} -eq 0 ]; then
		say "no services of this script"
		exit 0
	fi
	systemctl daemon-reload
	rm -f "$programs/evidencestore" "$programs/escollect" "$programs/esundo" "$programs/esverify"
	say "deleted: ${gone[*]} and their programs"
	say "the records, the keys and the settings stay in $store_var, $store_etc, $col_etc and $undo_etc"
	for c in "$col_etc"/db-*.json; do
		[ -e "$c" ] || continue
		slot=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["postgres"]["slot"])' "$c")
		say "the database of $(basename "$c" .json) keeps its log for the collector until the slot is dropped, and its disk fills up: SELECT pg_drop_replication_slot('$slot');"
	done
	exit 0
fi

# Кто это: машина хранилища (--sources), офисный сервер с хранилищем на другой
# машине (--bundle) или обе роли на одной.
mode=both
[ -z "$sources" ] || mode=store
[ -z "$bundle" ] || mode=office
# Сборщики уже отправляют в хранилище на другой машине: своего здесь не ставят.
if [ "$mode" = both ] && [ -e "$col_etc/connection.json" ] && [ ! -e "$store_conf" ]; then mode=office; fi
# Хранилище стоит, а шлюза здесь нет: его собственная машина. Без --sources на
# ней обновляются программы, источники — прежние (P-1055).
keep=0
if [ "$mode" = both ] && [ -e "$store_conf" ] && [ ! -e "$gate_conf" ]; then mode=store keep=1; fi
[ "$describe" -eq 0 ] || mode=describe
if [ "$mode" = store ] && [ "$keep" -eq 1 ]; then
	[ -z "$database$tables$db_address" ] && [ "$setup_db" -eq 0 ] || die "--database, --tables, --db-address and --setup-db are for the office server, and this machine holds the store alone"
	[ -z "$host$out" ] || die "--name and --out go with --sources, the file from install-store.sh --describe on the office server"
elif [ "$mode" = store ]; then
	[ -n "$host" ] && [ -n "$out" ] || die "--sources needs --name, the name the office server reaches this machine by, and --out, the file for the bundle"
	[ -f "$sources" ] || die "--sources $sources: no such file"
	[ -z "$bundle$database$tables$db_address" ] && [ "$setup_db" -eq 0 ] || die "--bundle, --database, --tables, --db-address and --setup-db are for the office server, --sources is for the store's machine"
	printf '%s' "$host" | grep -Eq '^[A-Za-z0-9.:-]+$' || die "--name $host: a DNS name or an address alone, without a scheme and a port"
	case $out in /*) ;; *) out=$PWD/$out ;; esac
	[ ! -e "$out" ] || die "--out $out: the file is there already"
elif [ -n "$host$out" ]; then
	die "--name and --out go with --sources, on the store's machine"
fi
if [ "$mode" = office ]; then
	[ -z "$bundle" ] || [ -f "$bundle" ] || die "--bundle $bundle: no such file"
	[ -z "$tsa$backup$mirror$port" ] || die "--tsa, --backup, --mirror and --port are for the store's machine: the collectors of this one send to a store on another"
fi
case $tsa in "" | digicert | nca | local) ;; *) die "--tsa: digicert, nca or local: $tsa" ;; esac
case $retention in *[!0-9]* | ?????*) die "--retention-months is a number of months: $retention" ;; esac
if [ -n "$port" ]; then
	case $port in *[!0-9]* | ??????*) die "--port is a number: $port" ;; esac
	[ "$port" -ge 1 ] && [ "$port" -le 65535 ] || die "--port is 1 to 65535: $port"
fi
for d in "$backup" "$mirror"; do
	if [ -n "$d" ]; then
		case $d in /*) ;; *) die "--backup and --mirror are absolute paths: $d" ;; esac
		[ -d "$d" ] || die "$d: no such folder. Mount the disk first"
	fi
done
if [ -n "$database" ]; then
	printf '%s' "$database" | grep -Eq '^[a-z0-9][a-z0-9_-]{0,25}$' || die "--database: the name of the MCP server, as in install-mcp.sh --name: $database"
	[ -f "$etc/esmcp/$database/mcp.json" ] || die "--database $database: no $etc/esmcp/$database/mcp.json. Run install-mcp.sh --name $database first"
	if [ -n "$tables" ] && ! printf '%s' "$tables" | grep -Eq '^[A-Za-z0-9_$-]+\.[A-Za-z0-9_$-]+(,[A-Za-z0-9_$-]+\.[A-Za-z0-9_$-]+)*$'; then
		die "--tables: tables with their schema, separated by commas, such as public.customers,public.orders"
	fi
	[ "$mode" = describe ] || [ -n "$tables" ] || [ -f "$col_etc/db-$database.json" ] || die "--database needs --tables: the tables the agents change, such as public.customers,public.orders"
elif [ -n "$tables$db_address" ] || [ "$setup_db" -eq 1 ] || [ "$agents_only" -eq 1 ]; then
	die "--tables, --db-address, --setup-db and --agents-only go with --database"
fi
if [ "$mode" != store ] && { [ ! -x "$programs/esreceipt" ] || [ ! -f "$gate_conf" ] || ! getent group esview >/dev/null; }; then
	die "no $gate_conf, $programs/esreceipt or group esview: run install-server.sh on this machine first. This script collects what it has installed"
fi

case $(uname -m) in
x86_64) arch=amd64 ;;
aarch64 | arm64) arch=arm64 ;;
*) arch=$(uname -m) ;;
esac
program() {
	local a="$bin/$1" b="$bin/$1-linux-$arch"
	if [ -f "$a" ] && [ -f "$b" ] && ! cmp -s "$a" "$b"; then
		die "$1 and $1-linux-$arch in $bin are two different programs: keep the one to install"
	fi
	if [ -f "$a" ]; then printf '%s\n' "$a"; elif [ -f "$b" ]; then printf '%s\n' "$b"; fi
}
as_user() {
	local user=$1
	shift
	if command -v runuser >/dev/null; then
		runuser -u "$user" -- "$@"
	else
		setpriv --reuid "$user" --regid "$user" --init-groups "$@"
	fi
}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
py=$work/helper.py
cat >"$py" <<'PY'
import json, os, re, secrets, sys, urllib.parse

def load(path):
    try:
        with open(path, encoding="utf-8-sig") as f:
            return json.load(f)
    except (OSError, ValueError) as e:
        sys.exit("%s: %s" % (path, e))

def save(path, value):
    # На месте: владелец и права файла остаются. То же самое не пишется: по времени
    # файла видно, позже ли он, чем запуск его службы (newer).
    text = json.dumps(value, ensure_ascii=False, indent=2) + "\n"
    try:
        with open(path, encoding="utf-8") as f:
            if f.read() == text:
                return
    except (OSError, ValueError):
        pass
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)

def pairs(dsn):
    """Строка подключения libpq — словарь: key=value с кавычками или URL."""
    if re.match(r"postgres(ql)?://", dsn):
        u = urllib.parse.urlsplit(dsn)
        d = dict(urllib.parse.parse_qsl(u.query))
        for k, v in (("user", u.username), ("password", u.password), ("host", u.hostname), ("port", u.port), ("dbname", u.path[1:])):
            if v:
                d[k] = urllib.parse.unquote(str(v))
        return d
    d = {}
    for m in re.finditer(r"\s*(\w+)\s*=\s*(?:'((?:[^'\\]|\\.)*)'|((?:[^\s\\]|\\.)*))", dsn):
        d[m[1]] = re.sub(r"\\(.)", r"\1", m[2] if m[2] is not None else m[3])
    return d

def dsn_of(d):
    def q(v):
        return v if re.fullmatch(r"[^\s'\\]+", v) else "'" + re.sub(r"(['\\])", r"\\\1", v) + "'"
    return " ".join("%s=%s" % (k, q(str(v))) for k, v in d.items())

cmd = sys.argv[1]
if cmd == "source":
    # Источник — в список: имя, вид, ключ, поле, по которому различают записи.
    path, name, kind, key, subject = sys.argv[2:7]
    v = load(path) if os.path.exists(path) else {"sources": []}
    v["sources"].append({k: x for k, x in (("name", name), ("content_type", kind), ("gateway_key", key), ("subject_field", subject)) if x})
    save(path, v)
elif cmd == "list":
    # Файл пришёл с другой машины: в команды идут только знаки, которым там
    # нечего значить.
    v = load(sys.argv[2])
    if not isinstance(v, dict) or not isinstance(v.get("sources"), list) or not v["sources"]:
        sys.exit("%s: not the file of install-store.sh --describe" % sys.argv[2])
    for s in v["sources"]:
        row = [str(s.get(k, "")) or "-" for k in ("name", "content_type", "gateway_key", "subject_field")]
        for x, want in zip(row, (r"[a-z0-9][a-z0-9_-]{0,62}", r"[a-z0-9/.-]+", r"[0-9a-f]{64}|-", r"[a-z_]+|-")):
            if not re.fullmatch(want, x):
                sys.exit("%s: %s is not a value install-store.sh --describe writes" % (sys.argv[2], json.dumps(x)))
        print(*row)
elif cmd == "system":
    m = load(sys.argv[2])
    print(m.get("system") or "postgres")
elif cmd == "view-has":
    sys.exit(0 if any(isinstance(a, dict) and a.get("name") for a in load(sys.argv[2]).get("actions") or []) else 3)
elif cmd == "receipts":
    # Сборщик квитанций: по источнику на каждую цепочку квитанций машины.
    # Что в файл вписали рукой (metrics_listen, свой источник), в нём и
    # остаётся: пишется он при каждом запуске, и при обновлении (P-1052).
    out, conn, pki, spool = sys.argv[2:6]
    c = load(conn)
    v = load(out) if os.path.getsize(out) else {}
    was = {s.get("cert"): s for s in v.get("sources") or []}
    v.update({"server": c["server"], "ca": pki + "/ca.crt", "store_key": c["store_key"], "sources": []})
    for a in sys.argv[6:]:
        name, mask = a.split("=", 1)
        cert = "%s/%s.crt" % (pki, name)
        v["sources"].append({**was.pop(cert, {}), "cert": cert, "key": "%s/%s.key" % (pki, name), "spool_dir": "%s/%s" % (spool, name),
                             "glob": mask, "from_start": True})
    v["sources"] += was.values()
    save(out, v)
elif cmd == "pg-source":
    # Имя источника базы, на которое ссылаются намерения сервера: у каждой базы
    # своё. 3 — уже такое.
    path, want = sys.argv[2:4]
    m = load(path)
    if m.get("pg_source") == want:
        sys.exit(3)
    m["pg_source"] = want
    save(path, m)
elif cmd == "database":
    # Сборщик журнала базы и настройки esundo. Пароли ролей — свои, случайные;
    # при новом запуске — прежние.
    out, undo_out, conn, pki, spool, mcp, name, tables, address, receipts, server_key, undo_receipts, undo_key, undo_key_file, gate, store_conf, trust, only = sys.argv[2:20]
    c, m = load(conn), load(mcp)
    src = "db-" + name
    tag = re.sub("-", "_", name)
    was = load(out) if os.path.getsize(out) else {}
    pg = was.get("postgres") or {}
    base = pairs(m.get("dsn") or "")
    role = base.get("user")
    if not role or not base.get("dbname"):
        sys.exit("%s: its dsn names no user or no dbname" % mcp)
    old = pairs(pg.get("dsn") or "")
    if address:
        base.update({k: v for k, v in pairs(address).items() if k in ("host", "port", "sslmode", "sslrootcert")})
    elif old:
        base.update({k: old[k] for k in ("host", "port", "sslmode", "sslrootcert") if k in old})
    elif m.get("pooler"):
        sys.exit("the MCP server %s reaches the database through a connection pooler, and the database's log is not read through one: name the database itself in --db-address \"host=... port=...\"" % name)
    for k in [k for k in base if k not in ("host", "hostaddr", "port", "dbname", "sslmode", "sslrootcert", "sslcert", "sslkey", "connect_timeout")]:
        del base[k]
    undo_was = load(undo_out) if undo_out != "-" and os.path.getsize(undo_out) else {}
    login = lambda user, prev: dsn_of(dict(base, user=user, password=pairs(prev or "").get("password") or secrets.token_urlsafe(24)))
    tap, undo = "es_tap_" + tag, "es_undo_" + tag
    files, keys = [receipts], [server_key]
    if undo_out != "-":
        files.append(undo_receipts)
        keys.append(undo_key)
    v = {**was, "server": c["server"], "ca": pki + "/ca.crt", "store_key": c["store_key"], "cert": "%s/%s.crt" % (pki, src), "key": "%s/%s.key" % (pki, src),
         "spool_dir": "%s/%s" % (spool, src),
         "postgres": dict(pg, dsn=login(tap, pg.get("dsn")), slot="es_tap_" + tag, publication="es_pub_" + tag, dir="%s/%s/index" % (spool, src),
                          mcp_roles=[role], undo_roles=[undo], tables=tables.split(",") if tables else pg["tables"],
                          receipts={"files": files, "gateway_keys": keys, "source": src}, require_gateway=only == "1" or pg.get("require_gateway", False))}
    # Тревоги — туда же, куда их шлёт шлюз.
    to = ((load(gate).get("notify") or {}).get("to")) if os.path.exists(gate) else None
    if to and "notify" not in pg:
        v["postgres"]["notify"] = {"to": to}
        if undo_out != "-":
            v["postgres"]["notify"]["undo_hint"] = "esundo check -config %s -xid {xid}" % undo_out
    save(out, v)
    if undo_out != "-":
        b = "/usr/local/bin/"
        save(undo_out, dict(undo_was, dsn=login(undo, undo_was.get("dsn")), index="%s/%s/index/index.jsonl" % (spool, src),
             stamp=[b + "evidencestore", "stamp", "-config", store_conf],
             proof=[b + "evidencestore", "proof", "-config", store_conf, "-source", src, "-dek"],
             verify=[b + "esverify", "-store-key", c["store_key"], "-tsa-trust", trust],
             receipts=undo_receipts, key=undo_key_file, gateway="esundo", pg_source=src))
elif cmd == "passwords":
    # Пароли — отдельными командами к SQL сборщика; в журнал сервера базы они
    # не пишутся.
    print("SET log_statement = 'none'; SET log_min_duration_statement = -1; SET log_min_error_statement = 'panic';")
    for path in sys.argv[2:]:
        d = pairs((load(path).get("postgres") or load(path))["dsn"])
        print("ALTER ROLE %s PASSWORD '%s';" % (d["user"], d["password"]))
elif cmd == "admin":
    d = pairs(load(sys.argv[2])["postgres"]["dsn"])
    print(d.get("host", "127.0.0.1"), d.get("port", "5432"), d["dbname"])
elif cmd == "undo-tab":
    # Откаты людей — свой источник вкладки действий страницы руководителя.
    path, name, receipts, pub = sys.argv[2:6]
    v = load(path)
    acts = v.get("actions") or []
    if any(isinstance(a, dict) and receipts in (a.get("receipts") or []) for a in acts):
        sys.exit(3)
    title = next((a["name"] for a in acts if isinstance(a, dict) and any(("/esmcp/%s/" % name) in r for r in a.get("receipts") or [])), name)
    v["actions"] = acts + [{"name": title + ": undone by people", "receipts": [receipts], "gateway_key": pub}]
    save(path, v)
elif cmd == "acked":
    # Сколько записей каждого источника хранилище подтвердило.
    for d in sys.argv[2:]:
        try:
            print("%s=%d" % (os.path.basename(d), load(d + "/state.json").get("acked", 0)))
        except SystemExit:
            print(os.path.basename(d) + "=0")
elif cmd == "late":
    # Источники сборщика, которые ещё не начинали: до первого ответа хранилища он
    # работает, но ничего не шлёт (P-1132). 3 — такие есть.
    late = []
    for s in load(sys.argv[2]).get("sources") or [load(sys.argv[2])]:
        d = os.path.join(os.path.dirname(sys.argv[2]), s.get("spool_dir") or "")
        try:
            with open(d + "/input.json", encoding="utf-8") as f:
                begun = json.load(f).get("started")
        except (OSError, ValueError):
            begun = os.path.exists(d + "/files.json")
        if not begun:
            late.append(os.path.basename(d.rstrip("/")))
    if late:
        print(", ".join(late))
        sys.exit(3)
PY

# ---- что собирать на этой машине
names=() masks=()
collect_sources() { # файл
	local n key
	add() { # имя, маска, пользователь, ключ
		key=$(as_user "$3" "$programs/esreceipt" pubkey -key "$4" | tail -n 1) || die "the key $4 is not read (above)"
		python3 -I "$py" source "$1" "$2" receipt/v2 "$key" action
	}
	rm -f "$1"
	add "$1" esgate esgate "$var/esgate/keys/gate.key"
	names+=(esgate) masks+=("$var/esgate/receipts/gate.jsonl*")
	if [ -e "$var/esapprove/keys/esapprove.key" ]; then
		add "$1" esapprove esapprove "$var/esapprove/keys/esapprove.key"
		names+=(esapprove) masks+=("$var/esapprove/receipts/decisions.jsonl*")
	fi
	for c in "$etc"/esmcp/*/mcp.json; do
		[ -e "$c" ] || continue
		n=$(basename "$(dirname "$c")")
		add "$1" "esmcp-$n" "esmcp-$n" "$var/esmcp/$n/keys/esmcp.key"
		names+=("esmcp-$n") masks+=("$var/esmcp/$n/receipts/receipts.jsonl*")
	done
	for n in $(databases); do
		python3 -I "$py" source "$1" "db-$n" pg/before-images-v1 "" xid
		if [ "$mode" = both ]; then
			add "$1" "esundo-$n" root "$undo_var/$n/keys/esundo.key"
			names+=("esundo-$n") masks+=("$undo_var/$n/receipts/receipts.jsonl*")
		fi
	done
}
# databases — базы под наблюдением: прежние и названная сейчас.
databases() {
	{
		for c in "$col_etc"/db-*.json; do
			[ -e "$c" ] && basename "$c" .json | sed 's/^db-//'
		done
		printf '%s\n' "$database"
	} | grep . | sort -u || true
}
if [ -n "$database" ] && [ "$(python3 -I "$py" system "$etc/esmcp/$database/mcp.json")" != postgres ]; then
	die "--database $database: the MCP server is not one of PostgreSQL. The changes in 1C and in systems with an HTTP API are in the server's receipts, and those are collected without --database"
fi
if [ "$mode" = describe ]; then
	collect_sources "$work/sources.json" >&2
	cat "$work/sources.json"
	exit 0
fi

# ---- программы
wanted=()
case $mode in
store) wanted=(evidencestore esverify) ;;
office) wanted=(escollect) ;;
both) wanted=(evidencestore esverify escollect esundo) ;;
esac
changed=0
for p in "${wanted[@]}"; do
	src=$(program "$p") || exit 1
	if [ -z "$src" ]; then
		[ -x "$programs/$p" ] || die "no $p (or $p-linux-$arch) in $bin: --bin names the folder with the programs of the release"
	elif ! cmp -s "$src" "$programs/$p" 2>/dev/null; then
		changed=1
	fi
done
ours() { [ -e "$units/$1.service" ] && grep -qs 'deploy/linux/install-store.sh' "$units/$1.service"; }
if [ "$changed" -eq 1 ]; then
	others=() # службы этой машины, которые поднимает не этот режим
	for u in "$units"/escollect.service "$units"/escollect-db-*.service "$units"/esstore.service; do
		[ -e "$u" ] || continue
		s=$(basename "$u" .service)
		if ours "$s" && systemctl is-active --quiet "$s"; then
			say "stopping $s"
			systemctl stop "$s"
			case $mode:$s in store:escollect* | office:esstore) others+=("$s") ;; esac
		fi
	done
	say "the programs to $programs"
	for p in "${wanted[@]}"; do
		src=$(program "$p")
		[ -z "$src" ] || install -m 0755 "$src" "$programs/$p"
	done
	[ ${#others[@]} -eq 0 ] || systemctl start "${others[@]}" || true
fi

unit() { # имя, описание, пользователь, команда, пишет, стоп, ещё строки службы
	cat >"$units/$1.service" <<UNIT
# Написано deploy/linux/install-store.sh; при следующем запуске пишется заново.
[Unit]
Description=$2
Documentation=https://github.com/Nikolay1994Kaz/evidencestore
After=network-online.target${8:+ $8}
Wants=network-online.target
StartLimitIntervalSec=300
StartLimitBurst=5

[Service]
User=$3
Group=$3
ExecStart=$4
Restart=on-failure
RestartSec=5s
TimeoutStopSec=$6
ReadWritePaths=$5
${7:+$7
}UMask=0077
LimitNOFILE=65536
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes

[Install]
WantedBy=multi-user.target
UNIT
}
# newer ФАЙЛ СЛУЖБА — настройки записаны позже, чем запущена служба: прошлый запуск этого
# скрипта записал их и кончился раньше, чем её перезапустил, — так кончается первый
# запуск с базой, у которой wal_level=replica (P-1152).
newer() {
	local at
	at=$(TZ=UTC LC_ALL=C systemctl show -p ActiveEnterTimestamp --value "$2" 2>/dev/null) && [ -n "$at" ] && at=$(LC_ALL=C date -d "$at" +%s 2>/dev/null) || return 1
	[ "$(stat -c %Y "$1")" -gt "$at" ]
}
account() {
	getent passwd "$1" >/dev/null && return 0
	useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$1"
	say "user $1"
}

# ---- хранилище
issued=$store_var/issued
if [ "$mode" != office ]; then
	account esstore
	if [ "$mode" = both ] && [ -n "$database" ]; then
		# Ключ отката нужен раньше источников: открытый ключ — в них.
		install -d -o root -g root -m 0755 "$undo_etc" "$undo_var" "$undo_var/$database"
		install -d -o root -g root -m 0700 "$undo_var/$database/keys"
		install -d -o root -g esview -m 2750 "$undo_var/$database/receipts"
		if [ ! -e "$undo_var/$database/keys/esundo.key" ]; then
			"$programs/esreceipt" keygen -key "$undo_var/$database/keys/esundo.key" >/dev/null
			say "the key of the undo $undo_var/$database/keys/esundo.key"
		fi
		# Файл откатов пишет root, читают страница и сборщик.
		f=$undo_var/$database/receipts/receipts.jsonl
		[ -e "$f" ] || install -o root -g esview -m 0640 /dev/null "$f"
	fi
	if [ "$mode" = both ]; then
		collect_sources "$work/sources.json"
		sources=$work/sources.json
	fi
	list=""
	if [ "$keep" -eq 0 ]; then list=$(python3 -I "$py" list "$sources") || exit 1; fi
	if [ ! -e "$store_conf" ]; then
		tsa=${tsa:-digicert}
		tsa_files=$bin/tsa
		[ -d "$tsa_files" ] || tsa_files=$bin/../../configs/tsa
		[ "$tsa" = local ] || [ -d "$tsa_files" ] || die "no folder tsa in $bin: it holds the certificates of the time-stamping services and comes in the release's archive"
		install -d -o root -g root -m 0755 "$etc" "$var"
		install -d -o esstore -g esstore -m 0700 "$store_etc" "$store_var" "$issued"
		# Без своих дисков копии — рядом с данными; диск назван — в нём своя папка.
		b=$store_var/keyring-copy m=$store_var/roots-copy
		if [ -n "$backup" ]; then b=$backup/evidencestore-keyring; fi
		if [ -n "$mirror" ]; then m=$mirror/evidencestore-roots; fi
		for d in "$b" "$m"; do
			[ ! -e "$d" ] || [ -z "$(ls -A "$d")" ] || die "$d holds files: another store's copy? Name another folder"
			[ ! -e "$d" ] || rmdir "$d"
		done
		cp -r "$tsa_files" "$work/tsa" 2>/dev/null || mkdir -p "$work/tsa"
		chmod 755 "$work"
		chmod -R a+rX "$work/tsa"
		# Папки на чужих дисках заводит root и отдаёт хранилищу: само оно их
		# создать не может.
		owner=$(mktemp -d "$store_var/first.XXXXXX")
		chown esstore:esstore "$owner"
		if [ "$mode" = both ]; then
			reach=127.0.0.1,localhost listen=127.0.0.1:${port:-8465}
		else
			reach=$host listen=0.0.0.0:${port:-8465}
		fi
		if ! as_user esstore "$programs/evidencestore" host init -dir "$store_etc" -data "$store_var/data" -roots "$store_var/roots" \
			-backup "$owner/keyring" -mirror "$owner/roots" -host "$reach" -listen "$listen" -tsa "$tsa" -tsa-files "$work/tsa" >/dev/null; then
			rm -rf "$owner"
			find "$store_etc" -mindepth 1 -delete
			rm -rf "$store_var/data" "$store_var/roots"
			die "the store is not set up (above); nothing of it is left behind"
		fi
		mv "$owner/keyring" "$b"
		mv "$owner/roots" "$m"
		rmdir "$owner"
		python3 -I - "$store_conf" "$b" "$m" <<'PY'
import json, sys
p, b, m = sys.argv[1:]
v = json.load(open(p, encoding="utf-8"))
v["keys"] = {"backup_dir": b, "roots_mirror_dir": m}
open(p, "w", encoding="utf-8").write(json.dumps(v, ensure_ascii=False, indent=2) + "\n")
PY
		say "the store: settings and keys in $store_etc, records in $store_var, time-stamps by $tsa"
	elif [ -n "$tsa$backup$mirror$port" ]; then
		say "NOTE: --tsa, --backup, --mirror and --port are read on the first run only: change them in $store_conf"
	fi
	install -d -o esstore -g esstore -m 0700 "$issued"
	added=()
	while read -r name kind key subject; do
		[ -n "$name" ] || continue
		args=(-config "$store_conf" -name "$name" -content-type "$kind" -out "$issued" -retention-months "$retention")
		[ "$key" = - ] || args+=(-gateway-key "$key")
		[ "$subject" = - ] || args+=(-subject-field "$subject")
		got=$(as_user esstore "$programs/evidencestore" host add-source "${args[@]}") || die "the source $name is not added (above)"
		if [ "$got" = added ]; then added+=("$name"); fi
	done <<<"$list"
	if [ ${#added[@]} -gt 0 ]; then say "new sources: ${added[*]}"; fi
	copies=$(python3 -I -c 'import json,sys; k=json.load(open(sys.argv[1]))["keys"]; print("-"+k["backup_dir"], "-"+k["roots_mirror_dir"])' "$store_conf")
	unit esstore "evidencestore: tamper-evident storage for audit records" esstore "$programs/evidencestore serve -config $store_conf" "$store_var $copies" 60s
	systemctl daemon-reload
	systemctl enable esstore >/dev/null 2>&1
	systemctl reset-failed esstore 2>/dev/null || true
	if [ ${#added[@]} -gt 0 ] || [ "$changed" -eq 1 ] || ! systemctl is-active --quiet esstore; then
		say "starting esstore"
		systemctl restart esstore || true
	fi
	up=0
	for _ in $(seq 40); do
		if "$programs/evidencestore" status -config "$store_conf" >/dev/null 2>&1; then up=1; break; fi
		sleep 0.5
	done
	[ "$up" -eq 1 ] || {
		journalctl -u esstore -n 8 --no-pager -o cat 2>/dev/null | sed 's/^/   /' >&2 || true
		die "the store does not answer: the reason is in journalctl -u esstore"
	}
	# Чем проверять метки: корень службы или, у встроенной, — её собственный.
	if grep -q '"url": "local"' "$store_conf" && [ ! -e "$store_etc/tsa-root.crt" ]; then
		"$programs/evidencestore" tsa-root -config "$store_conf" -out "$store_etc/tsa-root.crt" >/dev/null
	fi
fi
if [ "$keep" -eq 1 ]; then
	say "the store works at $(cat "$store_etc/server.url") with the sources it had. New ones: --name, --sources and --out (see --help)"
	exit 0
fi

# ---- сертификаты сборщиков: из выпущенных здесь или из архива
from=$work/from
mkdir "$from"
if [ "$mode" != office ]; then
	for f in "$issued"/*.crt "$issued"/*.key; do [ ! -e "$f" ] || cp "$f" "$from/"; done
	cp "$store_etc/ca/ca.crt" "$from/ca.crt"
	python3 -I - "$store_etc" "$from/connection.json" <<'PY'
import json, sys
read = lambda n: open(sys.argv[1] + "/" + n, encoding="utf-8").read().strip()
json.dump({"server": read("server.url"), "store_key": read("store.pub")}, open(sys.argv[2], "w"))
PY
fi
if [ "$mode" = store ]; then
	if [ ${#added[@]} -eq 0 ] && ! ls "$issued"/*.crt >/dev/null 2>&1; then
		say "nothing new in $sources: every source is in the store already, and no bundle is written"
		exit 0
	fi
	(umask 077 && tar -C "$from" -czf "$out" .)
	find "$issued" -mindepth 1 -delete
	url=$(cat "$store_etc/server.url")
	cat <<DONE

The store:        $url   log: journalctl -u esstore
Its public key:   $(cat "$store_etc/store.pub") (auditors pass it to esverify -store-key)
The bundle:       $out — it holds the collectors' private keys. On the office server:
                  Linux:    ./install-store.sh --bundle $(basename "$out")
                  Windows:  .\\install-store.ps1 -Bundle $(basename "$out")
                  then delete it on both machines.
The firewall is not touched: open the port ${url##*:} to the office server.
DONE
	exit 0
fi
if [ "$mode" = office ] && [ -z "$bundle" ]; then
	cp "$col_etc/connection.json" "$from/"
	collect_sources "$work/sources.json"
elif [ "$mode" = office ]; then
	# Из архива берутся только файлы с ожидаемыми именами, без папок и ссылок.
	python3 -I - "$bundle" "$from" <<'PY' || die "--bundle $bundle: not a bundle of this script (above)"
import re, sys, tarfile
try:
    with tarfile.open(sys.argv[1]) as t:
        for m in t:
            n = m.name.removeprefix("./")
            if m.isfile() and re.fullmatch(r"(connection\.json|[a-z0-9][a-z0-9_-]{0,62}\.(crt|key))", n) and m.size < 1 << 20:
                open(sys.argv[2] + "/" + n, "wb").write(t.extractfile(m).read())
except (OSError, tarfile.TarError) as e:
    sys.exit(str(e))
PY
	[ -f "$from/connection.json" ] && [ -f "$from/ca.crt" ] || die "--bundle $bundle: no connection.json or ca.crt in it"
	collect_sources "$work/sources.json"
fi

# ---- сборщики
account escollect
# Квитанции шлюза и серверов читает группа esview, решения страницы одобрений —
# группа evidencestore.
usermod -a -G esview,evidencestore escollect
install -d -o root -g escollect -m 0750 "$col_etc" "$col_etc/pki"
install -d -o escollect -g escollect -m 0700 "$col_var"
for f in "$from"/*.crt "$from"/*.key "$from"/connection.json; do
	[ -e "$f" ] || continue
	d=$col_etc/pki
	case $f in */connection.json) d=$col_etc ;; esac
	if ! cmp -s "$f" "$d/$(basename "$f")" 2>/dev/null; then install -o root -g escollect -m 0640 "$f" "$d/"; fi
done
if [ "$mode" = both ]; then find "$issued" -mindepth 1 -delete; fi
missing=()
while read -r name _; do
	[ -f "$col_etc/pki/$name.crt" ] && [ -f "$col_etc/pki/$name.key" ] || missing+=("$name")
done < <(python3 -I "$py" list "$work/sources.json")
if [ ${#missing[@]} -gt 0 ]; then
	if [ "$mode" = both ]; then
		die "the store has the source ${missing[*]}, and its certificate is not in $col_etc/pki. A certificate is given out once: take the source out of $store_conf and run this again"
	fi
	again="--describe"
	case " ${missing[*]} " in *" db-$database "*) again="--describe --database $database" ;; esac
	die "there is no certificate for ${missing[*]}: the store on the other machine does not know it yet. Run $again here, then --sources with that file on the store's machine, then --bundle with what it writes"
fi
rows=()
for i in "${!names[@]}"; do rows+=("${names[$i]}=${masks[$i]}"); done
[ -e "$col_etc/receipts.json" ] || install -o root -g escollect -m 0640 /dev/null "$col_etc/receipts.json"
cp -p "$col_etc/receipts.json" "$work/receipts.before"
python3 -I "$py" receipts "$col_etc/receipts.json" "$col_etc/connection.json" "$col_etc/pki" "$col_var" "${rows[@]}"
hide="SupplementaryGroups=esview evidencestore
InaccessiblePaths=-$etc/users.json -$store_etc -$store_var"
after=""
[ "$mode" != both ] || after=esstore.service
unit escollect "escollect: the receipts of the office to the evidence store" escollect "$programs/escollect -config $col_etc/receipts.json" "$col_var" 30s "$hide" "$after"
restart=()
if [ "$changed" -eq 1 ] || ! cmp -s "$col_etc/receipts.json" "$work/receipts.before" || newer "$col_etc/receipts.json" escollect || ! systemctl is-active --quiet escollect; then restart+=(escollect); fi

trust=$store_etc/tsa-root.crt
if [ "$mode" = both ] && [ ! -e "$trust" ]; then
	trust=$(python3 -I -c 'import json,sys; print(",".join(sys.argv[2]+"/"+t for t in json.load(open(sys.argv[1]))["tsa"]["trust"]))' "$store_conf" "$store_etc")
fi
sql=""
for n in $(databases); do
	c=$col_etc/db-$n.json
	[ -e "$c" ] || install -o root -g escollect -m 0640 /dev/null "$c"
	cp -p "$c" "$work/db.before"
	u=- ukey=-
	if [ "$mode" = both ]; then
		u=$undo_etc/$n.json
		[ -e "$u" ] || install -o root -g root -m 0600 /dev/null "$u"
		ukey=$("$programs/esreceipt" pubkey -key "$undo_var/$n/keys/esundo.key" | tail -n 1)
	fi
	t="" a="" o=0
	if [ "$n" = "$database" ]; then t=$tables a=$db_address o=$agents_only; fi
	skey=$(as_user "esmcp-$n" "$programs/esreceipt" pubkey -key "$var/esmcp/$n/keys/esmcp.key" | tail -n 1)
	if ! python3 -I "$py" database "$c" "$u" "$col_etc/connection.json" "$col_etc/pki" "$col_var" "$etc/esmcp/$n/mcp.json" "$n" "$t" "$a" \
		"$var/esmcp/$n/receipts/receipts.jsonl" "$skey" "$undo_var/$n/receipts/receipts.jsonl" "$ukey" "$undo_var/$n/keys/esundo.key" "$gate_conf" "$store_conf" "$trust" "$o"; then
		[ -s "$work/db.before" ] || rm -f "$c"
		[ "$u" = - ] || [ -s "$u" ] || rm -f "$u"
		die "the collector of the database $n is not set up (above)"
	fi
	unit "escollect-db-$n" "escollect: the changes of the database $n to the evidence store" escollect "$programs/escollect -config $c" "$col_var" 30s "$hide" "$after"
	if [ "$changed" -eq 1 ] || ! cmp -s "$c" "$work/db.before" || newer "$c" "escollect-db-$n" || ! systemctl is-active --quiet "escollect-db-$n"; then restart+=("escollect-db-$n"); fi
	if [ "$n" = "$database" ]; then
		sql=$undo_etc/$n-setup.sql
		[ "$mode" = both ] || sql=$col_etc/$n-setup.sql
		(umask 077 && {
			"$programs/escollect" -config "$c" -setup-sql
			if [ "$u" = - ]; then python3 -I "$py" passwords "$c"; else python3 -I "$py" passwords "$c" "$u"; fi
		} >"$sql") || die "the SQL for the database is not made (above)"
	fi
done
systemctl daemon-reload

# ---- база: роли, права, публикация
db_waits=""
if [ -n "$database" ]; then
	read -r db_host db_port db_name < <(python3 -I "$py" admin "$col_etc/db-$database.json")
	if [ "$setup_db" -eq 1 ]; then
		getent passwd postgres >/dev/null && command -v psql >/dev/null || die "--setup-db: no user postgres or no psql on this machine. Run $sql as the database's superuser: psql -v ON_ERROR_STOP=1 -h $db_host -p $db_port -U postgres -d $db_name -f $sql"
		# Своя машина — через сокет; пути к чужой базе у postgres здесь нет.
		admin() { as_user postgres psql -X -q -w -v ON_ERROR_STOP=1 -p "$db_port" ${sock:+-h "$sock"} -d "$db_name" "$@"; }
		sock="" level=""
		for sock in "" "$db_host"; do
			if level=$(cd / && admin -Atc 'SHOW wal_level' 2>/dev/null); then break; fi
		done
		[ -n "$level" ] || die "--setup-db: the user postgres of this machine does not get into the database $db_name on the port $db_port. Run $sql as its superuser: psql -v ON_ERROR_STOP=1 -h $db_host -p $db_port -U postgres -d $db_name -f $sql"
		[ "$level" = logical ] || die "the database has wal_level=$level, and its log can be read with logical only. Set it and restart PostgreSQL when the office can wait for it: ALTER SYSTEM SET wal_level = logical; then run this script again"
		if ! (cd / && admin -f -) <"$sql" >"$work/sql.log" 2>&1; then
			tail -n 5 "$work/sql.log" | sed 's/^/   /' >&2
			die "the SQL $sql did not run (above)"
		fi
		rm -f "$sql"
		say "the database $db_name is prepared: the roles, REPLICA IDENTITY FULL on the tables, the publication"
	else
		db_waits=1
	fi
	# Намерения сервера ссылаются на базу по имени источника.
	rc=0
	python3 -I "$py" pg-source "$etc/esmcp/$database/mcp.json" "db-$database" || rc=$?
	if [ "$rc" -eq 0 ]; then
		say "restarting esmcp-$database: its receipts name the database as db-$database now"
		systemctl restart "esmcp-$database" || true
	elif [ "$rc" -ne 3 ]; then
		exit 1
	fi
	if [ "$mode" = both ] && [ -f "$view_conf" ]; then
		rc=0
		cp -p "$view_conf" "$work/view.before"
		python3 -I "$py" undo-tab "$view_conf" "$database" "$undo_var/$database/receipts/receipts.jsonl" \
			"$("$programs/esreceipt" pubkey -key "$undo_var/$database/keys/esundo.key" | tail -n 1)" || rc=$?
		if [ "$rc" -eq 0 ]; then
			systemctl reset-failed esview 2>/dev/null || true
			systemctl restart esview || true
			sleep 2
			if ! systemctl is-active --quiet esview || [ "$(systemctl show -p NRestarts --value esview 2>/dev/null || true)" != 0 ]; then
				cat "$work/view.before" >"$view_conf"
				systemctl reset-failed esview 2>/dev/null || true
				systemctl restart esview || true
				die "the manager's page did not start with the undo in its settings: $view_conf is as it was, and the reason is in journalctl -u esview"
			fi
			say "the manager's page shows what people undo"
		fi
	fi
fi

all=(escollect)
for n in $(databases); do all+=("escollect-db-$n"); done
systemctl enable "${all[@]}" >/dev/null 2>&1
if [ ${#restart[@]} -gt 0 ]; then
	say "starting ${restart[*]}"
	systemctl reset-failed "${restart[@]}" 2>/dev/null || true
	systemctl restart "${restart[@]}" || true
fi
sleep 4
failed="" waits=""
[ "$mode" = both ] && all=(esstore "${all[@]}")
for s in "${all[@]}"; do
	state=$(systemctl is-active "$s" 2>/dev/null || true)
	late=""
	case $s in
	escollect) late=$(python3 -I "$py" late "$col_etc/receipts.json") || true ;;
	escollect-db-*) late=$(python3 -I "$py" late "$col_etc/${s#escollect-}.json") || true ;;
	esac
	printf '   %-28s %s\n' "$s" "$state${late:+, but it has sent nothing yet: $late}"
	if [ "$state" != active ]; then
		if [ -n "$db_waits" ] && [ "$s" = "escollect-db-$database" ]; then continue; fi
		failed="$failed $s"
	elif [ -n "$late" ]; then
		waits="$waits $s"
	else
		continue
	fi
	journalctl -u "$s" -n 4 --no-pager -o cat 2>/dev/null | sed 's/^/     /' || true
done
server=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["server"])' "$col_etc/connection.json")
cat <<EOF

The store:        $server   log: journalctl -u esstore
Receipts from:    ${names[*]}
EOF
for n in $(databases); do
	printf 'The database:     %s, as the source db-%s   log: journalctl -u escollect-db-%s\n' "$n" "$n" "$n"
	if [ "$mode" = both ]; then
		printf 'Undo an action:   esundo check -config %s/%s.json -xid N   (the number is in the alert and in the agent'"'"'s receipt)\n' "$undo_etc" "$n"
	fi
done
if [ "$mode" = both ]; then
	cat <<EOF
How it is going:  evidencestore status -config $store_conf
A proof:          evidencestore proof -config $store_conf -source esgate -from T -to T -out FILE, then
                  esverify -proof FILE -store-key $(cat "$store_etc/store.pub") -tsa-trust $trust
EOF
	say "NOTE: the store is on the machine it watches. A later change of a record shows, but root of this machine can delete the store whole. A machine of its own closes that: --describe, --sources, --bundle (see --help)"
	case $(grep -o "$store_var/[a-z]*-copy" "$store_conf" | head -n 1) in ?*) say "NOTE: the copy of the store's keys is on the same disk as the records: without the keys the records are not read. Copy $store_var/keyring-copy to another disk, or name one in keys.backup_dir of $store_conf" ;; esac
	if grep -q '"url": "local"' "$store_conf"; then say "NOTE: the time-stamps are of the demo service built into the store: for a trial only"; fi
fi
if [ -n "$db_waits" ]; then
	say "NOW prepare the database: the collector escollect-db-$database waits for it. As its superuser, with wal_level=logical:"
	printf '   psql -v ON_ERROR_STOP=1 -h %s -p %s -U postgres -d %s -f %s\n' "$db_host" "$db_port" "$db_name" "$sql"
	printf '   systemctl restart escollect-db-%s   and delete that file: it holds the passwords of the two roles\n' "$database"
fi
[ -z "$failed" ] || die "not running:$failed. The reason is in the journal: journalctl -u NAME"
[ -z "$waits" ] || die "nothing is sent yet:$waits. The store at $server has not taken the sources named above, and the reason is in the journal: journalctl -u NAME. If it does not answer, the collector waits for it and goes on by itself: what is written meanwhile is sent then"
