#!/usr/bin/env bash
# Графики офисного сервера evidencestore на Linux за один запуск:
# VictoriaMetrics собирает числа программ этой машины, Grafana показывает их на
# готовых страницах, где срок, разрез и сам запрос меняют на ходу. Обе —
# контейнеры Docker под systemd. Скрипт включает страницу чисел у программ, у
# которых её ещё нет (metrics_listen), называет программы VictoriaMetrics и
# ставит Grafana по HTTPS с сертификатом сервера. Ставится после
# install-server.sh, на той же машине; запуск ещё раз добавляет новые серверы.
# Справка — install-monitoring.sh --help; решения — DECISIONS, п. 150.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
command -v python3 >/dev/null || {
	echo "install-monitoring.sh: no python3 on this machine (Debian, Ubuntu: apt install python3)" >&2
	exit 1
}
py=$(mktemp)
trap 'rm -f "$py"' EXIT
cat >"$py" <<'PY'
import base64, errno, glob, grp, http.client, ipaddress, json, os, pwd, re, secrets, shutil, socket, ssl, stat, subprocess, sys, time

HELP = """Installs the graphs of the office server of evidencestore in one run:
VictoriaMetrics collects the numbers of the programs of this machine, and
Grafana shows them on ready pages: the office at a glance, the requests to the
models, the actions of agents, the evidence store. The period, the breakdown and
the query of every graph can be changed on the page. Both run as Docker
containers under systemd.

Run it as root on the machine where install-server.sh has run. The machine needs
Docker, about 1.5 GB of disk for the two images and about 700 MB of memory.

  ./install-monitoring.sh
  ./install-monitoring.sh --language ru
  ./install-monitoring.sh --remove

Run it again when a server before a database or a system was added: its numbers
join the others. install.sh does this itself.

  --language en|ru
        the language of the pages and of Grafana (en).
  --port N
        the HTTPS port of Grafana, 1024 or higher (8098).
  --name NAME
        how the browsers call the page, a name of the server's certificate; the
        server's first name by default.
  --retention DAYS
        how many days the numbers are kept (90).
  --new-password
        a new password for the administrator of Grafana, shown once: for the day
        the first one is lost.
  --pages-only
        for a Prometheus or VictoriaMetrics you have already: switches the pages
        of numbers on in the programs, writes the list of them and stops. No
        Docker is needed.
  --grafana-image IMAGE, --metrics-image IMAGE
        other images, such as copies in a registry of your own; "default" goes
        back to the ones this version of the script was checked with.
  --bin DIR
        the folder with the folder monitoring of the release (the ready pages);
        the folder of this script by default.
  --remove
        delete the two services and their containers; the numbers, the people of
        Grafana and the settings stay.

Given again, a parameter replaces what the previous run recorded; left out, it
stays. The settings are in /etc/evidencestore/monitoring: extra.env there is your
own settings of Grafana, metrics/own.yml your own scrape targets, and the script
touches neither. The numbers are in /var/lib/evidencestore/monitoring. They name
servers, routes and tools, and no people. The logs are in the journal
(journalctl -u esgrafana, -u esmetrics). The script opens no port in a firewall.
"""

ETC, VAR, UNITS, BIN = "/etc/evidencestore", "/var/lib/evidencestore", "/etc/systemd/system", "/usr/local/bin"
MON, DATA, SERVER = ETC + "/monitoring", VAR + "/monitoring", ETC + "/server.json"
CHOSEN, TARGETS = MON + "/monitoring.json", MON + "/programs"
# Образы, с которыми страницы проверены (docs/testing-log.md).
IMAGES = {"grafana": "docker.io/grafana/grafana:13.4.1", "metrics": "docker.io/victoriametrics/victoria-metrics:v1.159.0"}
USER, BOX = "esmonitor", {"esmetrics": "evidencestore-metrics", "esgrafana": "evidencestore-grafana"}
# Программы и обычные адреса их страниц (docs/monitoring.md). У серверов MCP и
# сборщиков баз их бывает несколько: дальше — первый свободный порт.
PORTS = {"evidencestore": 9464, "escollect": 9465, "esgate": 9466, "esview": 9467, "esapprove": 9468, "esmcp": 9471, "escollect-db": 9481}


def say(text):
    print("== " + text, flush=True)


def stop(text):
    sys.exit("install-monitoring.sh: " + text)


def sh(*a, timeout=600, given=None):
    try:
        p = subprocess.run(a, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace", timeout=timeout,
                           input=given, stdin=subprocess.DEVNULL if given is None else None)
        return p.returncode, p.stdout.strip()
    except (OSError, subprocess.TimeoutExpired) as e:
        return 1, str(e)


def load(path):
    try:
        with open(path, encoding="utf-8-sig") as f:
            v = json.load(f)
    except OSError as e:
        stop("%s: %s" % (path, e.strerror))
    except ValueError as e:
        stop("%s: %s" % (path, e))
    if not isinstance(v, dict):
        stop("%s: a JSON object is expected" % path)
    return v


def text_of(v):
    return json.dumps(v, ensure_ascii=False, indent=2) + "\n"


def fresh(path):
    """Новый файл root'а рядом с path. Остаток прерванного запуска удаляется, а не
    открывается: на его месте могла бы стоять ссылка на чужой файл."""
    try:
        os.unlink(path + ".new")
    except FileNotFoundError:
        pass
    return os.fdopen(os.open(path + ".new", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "w", encoding="utf-8")


def put(path, text, mode, group="root"):
    """Файл root'а целиком, через новый рядом; True — он стал другим."""
    gid = grp.getgrnam(group).gr_gid
    try:
        with open(path, encoding="utf-8") as f:
            same = f.read() == text
    except (OSError, UnicodeDecodeError):
        same = False
    if same:
        os.chown(path, 0, gid)
        os.chmod(path, mode)
        return False
    with fresh(path) as f:
        f.write(text)
        os.fchown(f.fileno(), 0, gid)
        os.fchmod(f.fileno(), mode)
    os.replace(path + ".new", path)
    return True


def rewrite(path, text):
    """Настройки программы: владелец и права — прежние."""
    st = os.stat(path)
    with fresh(path) as f:
        f.write(text)
        os.fchown(f.fileno(), st.st_uid, st.st_gid)
        os.fchmod(f.fileno(), stat.S_IMODE(st.st_mode))
    os.replace(path + ".new", path)


def folder(path, mode, group="root", owner="root"):
    os.makedirs(path, mode=0o755, exist_ok=True)
    os.chown(path, pwd.getpwnam(owner).pw_uid, grp.getgrnam(group).gr_gid)
    os.chmod(path, mode)


def unit(name):
    return "%s/%s.service" % (UNITS, name)


def active(name):
    return sh("systemctl", "is-active", name)[1]


def restarts(name):
    """Сколько раз systemd поднимал службу сам — с её последнего запуска рукой."""
    n = sh("systemctl", "show", "-p", "NRestarts", "--value", name)[1]
    return int(n) if n.isdigit() else 0


def state(name, before=0):
    """Как идёт служба. Та, что падает и тут же поднимается, мгновениями тоже
    active: её выдаёт счётчик перезапусков, если он растёт. before — каким он был:
    одно падение неделю назад — не беда."""
    s = active(name)
    return "keeps stopping" if s in ("active", "activating") and restarts(name) > before else s


def get(address, path, tls=False, password=None, timeout=5, user="evidencestore", body=None):
    """Ответ службы этой машины: код и текст. Мимо прокси окружения; чей
    сертификат, здесь не важно: адрес — петля."""
    host, port = address
    headers = {"Authorization": "Basic " + base64.b64encode(("%s:%s" % (user, password)).encode()).decode()} if password else {}
    if body is not None:
        headers["Content-Type"] = "application/json"
    c = http.client.HTTPSConnection(host, port, timeout=timeout, context=ssl._create_unverified_context()) if tls else http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        c.request("POST" if body is not None else "GET", path, body=body, headers=headers)
        r = c.getresponse()
        return r.status, r.read().decode("utf-8", "replace")
    except (OSError, http.client.HTTPException) as e:
        return 0, str(e) or type(e).__name__
    finally:
        c.close()


def busy(host, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind((host, port))
    except OSError:
        return True
    finally:
        s.close()
    return False


def tail(name, n=12):
    _, text = sh("journalctl", "-u", name, "-n", str(n), "--no-pager", "-o", "cat")
    return "\n".join("     " + line[:300] for line in text.splitlines())


# ---- программы этой машины

def programs():
    """Стоящие программы: служба, программа, файл настроек, job и система."""
    fixed = [("esstore", "evidencestore", ETC + "/store/evidencestore.json", {}), ("escollect", "escollect", ETC + "/escollect/receipts.json", {}),
             ("esgate", "esgate", ETC + "/esgate/gate.json", {}), ("esview", "esview", ETC + "/esview/view.json", {}),
             ("esapprove", "esapprove", ETC + "/esapprove/approve.json", {})]
    for u in sorted(glob.glob(UNITS + "/esmcp-*.service")):
        n = os.path.basename(u)[6:-8]
        fixed.append(("esmcp-" + n, "esmcp", "%s/esmcp/%s/mcp.json" % (ETC, n), {"system": n}))
    for u in sorted(glob.glob(UNITS + "/escollect-db-*.service")):
        n = os.path.basename(u)[13:-8]
        fixed.append(("escollect-db-" + n, "escollect", "%s/escollect/db-%s.json" % (ETC, n), {"system": n}))
    return [{"unit": u, "program": p, "conf": c, "labels": {"job": p, **more}} for u, p, c, more in fixed if os.path.exists(unit(u)) and os.path.exists(c)]


def reached(listen):
    """Куда ходить за числами: страница на всех адресах машины — через петлю."""
    host, _, port = listen.rpartition(":")
    host = host.strip("[]")
    return "127.0.0.1" if host in ("", "0.0.0.0", "::") else host, int(port)


def written(address):
    host, port = address
    return "%s:%d" % ("[%s]" % host if ":" in host else host, port)


def check(p):
    """Проверка настроек самой программой, под её пользователем; у хранилища и
    сборщика такой нет: их покажет запуск."""
    if p["program"] not in ("esgate", "esview", "esapprove", "esmcp"):
        return 0, ""
    _, user = sh("systemctl", "show", "-p", "User", "--value", p["unit"])
    run = ["runuser", "-u", user, "--"] if shutil.which("runuser") else ["setpriv", "--reuid", user, "--regid", user, "--init-groups"]
    return sh(*(run if user else []), BIN + "/" + p["program"], "-config", p["conf"], "-check")


def answers(p, seconds):
    """Страница чисел программы отвечает; служба, что упала или падает, — отказ
    сразу."""
    end, before = time.time() + seconds, 0 if p.get("restarted") else restarts(p["unit"])
    while True:
        code, text = get(p["address"], "/metrics")
        if code == 200:
            return ""
        s = state(p["unit"], before)
        if s not in ("active", "activating"):
            return s
        if time.time() > end:
            return "no answer at http://%s/metrics: %s" % (written(p["address"]), text[:120])
        time.sleep(0.5)


def shut(address):
    """По адресу никто не слушает."""
    s = socket.socket(socket.AF_INET6 if ":" in address[0] else socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(5)
    try:
        return s.connect_ex(address) == errno.ECONNREFUSED
    except OSError:  # имя, которого нет
        return False
    finally:
        s.close()


def pages(found):
    """Страница чисел у каждой программы: где её нет, дописывается свободный
    адрес петли, программа проверяет настройки и перезапускается. Не вышло у
    одной — у всех всё как было. Программу, которая со своими нынешними файлами
    уже не поднялась бы, не трогаем: она работает на прочтённом раньше (P-1053).
    Службу, которую остановили, скрипт не запускает: ей только дописывается адрес,
    а не годятся её настройки — пишем об этом, и из found она уходит."""
    taken, changed = set(), []
    for p in found:
        p["runs"] = active(p["unit"]) in ("active", "activating", "reloading")
        p["settings"] = load(p["conf"])
        if p["settings"].get("metrics_listen"):
            p["address"] = reached(p["settings"]["metrics_listen"])
            taken.add(p["address"][1])
    for p in found:
        if "address" in p:
            continue
        port = PORTS["escollect-db" if p["unit"].startswith("escollect-db-") else p["program"]]
        while port in taken or busy("127.0.0.1", port):
            port += 1
        taken.add(port)
        p["address"] = ("127.0.0.1", port)
        with open(p["conf"], encoding="utf-8-sig") as f:
            p["was"] = f.read()
        changed.append(p)

    def back(why):
        for p in changed:
            if "done" in p:
                rewrite(p["conf"], p["was"])
        again = [p["unit"] for p in changed if p.get("restarted")]
        if again:
            sh("systemctl", "reset-failed", *again)
            sh("systemctl", "restart", *again)
        stop(why + "\nThe settings of the programs are as they were, and nothing else is changed")

    def without(p, said):
        say("WARNING: %s is stopped, and its settings do not suit it: its numbers are left out until they do.\n%s" % (p["unit"], said[-400:]))
        changed.remove(p)
        found.remove(p)

    for p in list(changed):
        rc, said = check(p)
        if rc != 0 and p["runs"]:
            back("%s works on what it read earlier, and would not start again with its files as they are now:\n%s\nCorrect them and run this script again: nothing is stopped" % (p["unit"], said[-600:]))
        if rc != 0:
            without(p, said)
    for p in list(changed):
        rewrite(p["conf"], text_of({**p["settings"], "metrics_listen": written(p["address"])}))
        p["done"] = True
        rc, said = check(p)
        if rc != 0 and p["runs"]:
            old = "\nThe programs of this machine are older than this script: run sudo ./install.sh --update first" if "unknown field" in said else ""
            back("%s refuses its settings with a page of numbers: %s%s" % (p["unit"], said[-400:], old))
        if rc != 0:
            rewrite(p["conf"], p["was"])
            without(p, said)
    # Настройки страницу называют, а программа её не открыла: прежний запуск
    # скрипта прервали до перезапуска, и она работает на прочтённом раньше.
    late = [p for p in found if p not in changed and p["runs"] and shut(p["address"])]
    for p in list(late):
        rc, said = check(p)
        if rc != 0:
            say("WARNING: %s gives no numbers, and would not start again with its files as they are now:\n%s" % (p["unit"], said[-400:]))
            late.remove(p)
    if changed:
        say("the page of numbers is switched on, to this machine only: " + ", ".join("%s (%s)" % (p["unit"], written(p["address"])) for p in changed))
    again = [p for p in changed if p["runs"]] + late
    if again:
        say("restarting " + ", ".join(p["unit"] for p in again))
        for p in again:
            p["restarted"] = True
        sh("systemctl", "reset-failed", *[p["unit"] for p in again])
        sh("systemctl", "restart", *[p["unit"] for p in again])
    for p in found:
        if not p["runs"]:
            say("%s is stopped, and stays so: its numbers come when it runs" % p["unit"])
            continue
        # Хранилище при запуске проверяет все записи: на большом — минуты.
        why = answers(p, 300 if p in again else 5)
        if why and p in changed:
            back("%s does not run with a page of numbers (%s):\n%s" % (p["unit"], why, tail(p["unit"])))
        if why and p in late:
            stop("%s did not start again with the page of numbers that its settings name (%s):\n%s\nCorrect %s and start it: systemctl start %s" % (p["unit"], why, tail(p["unit"]), p["conf"], p["unit"]))
        if why:
            say("WARNING: %s gives no numbers now (%s): journalctl -u %s" % (p["unit"], why, p["unit"]))


def listed(found):
    """Список программ — по файлу на программу, как их читает и Prometheus
    (file_sd_configs): удалённый сервер уносит свой файл с собой."""
    folder(MON, 0o755)
    folder(TARGETS, 0o755)
    for p in found:
        put("%s/%s.json" % (TARGETS, p["unit"]), text_of([{"targets": [written(p["address"])], "labels": p["labels"]}]), 0o644)
    for f in glob.glob(TARGETS + "/*.json"):
        if os.path.basename(f)[:-5] not in [p["unit"] for p in found]:
            os.remove(f)


# ---- настройки двух служб

SCRAPE = """# Written by install-monitoring.sh of evidencestore; its next run writes it anew.
# The programs of this machine are in /etc/evidencestore/monitoring/programs, a
# file for each. What you want to add goes into own.yml next to this file.
global:
  scrape_interval: 15s
scrape_config_files:
  - own.yml
scrape_configs:
  - job_name: evidencestore
    file_sd_configs:
      - files: ["/etc/evidencestore-programs/*.json"]
"""

OWN = """# Your own targets, in the format of scrape_configs of Prometheus. They are read
# within half a minute after a change, without a restart. install-monitoring.sh
# never touches this file. The evidence store on a machine of its own, whose
# settings say "metrics_listen": "10.0.0.7:9464" (its firewall admits this
# machine only):
#
# - job_name: evidencestore-store
#   static_configs:
#     - targets: ["10.0.0.7:9464"]
#       labels: {job: evidencestore}
[]
"""

SOURCE = """# Written by install-monitoring.sh of evidencestore; its next run writes it anew.
apiVersion: 1
datasources:
  - name: evidencestore
    uid: evidencestore
    type: prometheus
    access: proxy
    url: http://127.0.0.1:%(port)s
    isDefault: true
    editable: false
    basicAuth: true
    basicAuthUser: evidencestore
    secureJsonData:
      basicAuthPassword: %(password)s
    jsonData:
      httpMethod: POST
      timeInterval: 15s
"""

PAGES = """# Written by install-monitoring.sh of evidencestore; its next run writes it anew.
# The ready pages are for reading: an update brings new ones in their place. A
# page of your own: open one, Save as copy.
apiVersion: 1
providers:
  - name: evidencestore
    folder: evidencestore
    type: file
    allowUiUpdates: false
    updateIntervalSeconds: 30
    options:
      path: /etc/evidencestore-grafana/pages
"""

EXTRA = """# Your own settings of Grafana, one NAME=value a line; they win over grafana.env.
# The names: https://grafana.com/docs/grafana/latest/setup-grafana/configure-grafana/
# install-monitoring.sh never touches this file. After a change:
#     systemctl restart esgrafana
"""


def page(path):
    """Страница для своей Grafana. В файле выпуска вместо источника чисел — вопрос о
    нём (__inputs): так его задаёт импорт в чужую."""
    with open(path, encoding="utf-8") as f:
        d = json.loads(f.read().replace("${DS_EVIDENCESTORE}", "evidencestore"))
    del d["__inputs"]
    return json.dumps(d, ensure_ascii=False, indent=1) + "\n"


def settings(plan):
    """Настройки Grafana. Наружу она не ходит: ни отчётов, ни проверок версий, ни
    каталога расширений."""
    url = "https://%s:%s/" % ("[%s]" % plan["name"] if ":" in plan["name"] else plan["name"], plan["port"])
    v = {
        "SERVER_PROTOCOL": "https", "SERVER_HTTP_PORT": plan["port"], "SERVER_DOMAIN": plan["name"], "SERVER_ROOT_URL": url,
        "SERVER_CERT_FILE": "/etc/evidencestore-tls/tls.crt", "SERVER_CERT_KEY": "/etc/evidencestore-tls/tls.key",
        # Продлённый сертификат — без перезапуска.
        "SERVER_CERTS_WATCH_INTERVAL": "1m",
        "SECURITY_ADMIN_USER": "admin", "SECURITY_ADMIN_PASSWORD__FILE": "/etc/evidencestore-grafana/admin.password",
        "SECURITY_SECRET_KEY__FILE": "/etc/evidencestore-grafana/secret.key", "SECURITY_COOKIE_SECURE": "true", "SECURITY_DISABLE_GRAVATAR": "true",
        "USERS_DEFAULT_LANGUAGE": {"en": "en-US", "ru": "ru-RU"}[plan["language"]], "USERS_DEFAULT_THEME": "system", "USERS_HOME_PAGE": "/d/es-office",
        # Зритель меняет запрос и вид графика у себя на экране, не сохраняя.
        "USERS_VIEWERS_CAN_EDIT": "true",
        "ANALYTICS_REPORTING_ENABLED": "false", "ANALYTICS_CHECK_FOR_UPDATES": "false", "ANALYTICS_CHECK_FOR_PLUGIN_UPDATES": "false",
        "ANALYTICS_FEEDBACK_LINKS_ENABLED": "false", "SNAPSHOTS_EXTERNAL_ENABLED": "false", "NEWS_NEWS_FEED_ENABLED": "false", "PLUGINS_PREINSTALL_DISABLED": "true",
        # Своя страница чисел Grafana открыта без входа и никому здесь не нужна.
        "METRICS_ENABLED": "false", "LOG_LEVEL": "warn",
        # Страницы спрашивают числа через /api/ds/query. Прямой путь к источнику
        # (/api/datasources/proxy) Grafana открывает и зрителю, а у VictoriaMetrics
        # по нему числа и пишутся, и стираются. Закрывает его список разрешённых
        # адресов, в котором нет ни одного настоящего.
        "SECURITY_DATA_SOURCE_PROXY_WHITELIST": "none.invalid:1",
    }
    return url, "# Written by install-monitoring.sh of evidencestore; its next run writes it anew.\n# Your own settings of Grafana go into extra.env next to it.\n" + "".join("GF_%s=%s\n" % kv for kv in v.items())


RUN = """#!/bin/sh
# Written by install-monitoring.sh of evidencestore; its next run writes it anew.
# %(what)s: systemctl start %(unit)s.
set -eu
%(docker)s rm -f %(box)s >/dev/null 2>&1 || true
# Without rights of its own and with a disk to read only: it writes to its data folder.
exec %(docker)s run --rm --name %(box)s --network host --log-driver none \\
	--user %(uid)d:%(gid)d%(groups)s --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp --memory %(memory)s \\
%(args)s
"""

UNIT = """# Написано deploy/linux/install-monitoring.sh; при следующем запуске пишется заново.
[Unit]
Description=%(about)s
Documentation=https://github.com/Nikolay1994Kaz/evidencestore
After=docker.service network-online.target%(after)s
Requires=docker.service
Wants=network-online.target
StartLimitIntervalSec=300
StartLimitBurst=5

[Service]
ExecStart=%(run)s
ExecStop=%(docker)s stop -t 30 %(box)s
Restart=on-failure
RestartSec=10s
TimeoutStopSec=60s

[Install]
WantedBy=multi-user.target
"""


def service(name, about, what, memory, args, groups="", after=""):
    """Служба с контейнером: скрипт запуска и файл systemd; True — изменилась."""
    docker, who = shutil.which("docker"), pwd.getpwnam(USER)
    run = "%s/run-%s.sh" % (MON, {"esmetrics": "metrics", "esgrafana": "grafana"}[name])
    a = put(run, RUN % {"what": what, "unit": name, "docker": docker, "box": BOX[name], "uid": who.pw_uid, "gid": who.pw_gid, "groups": groups, "memory": memory,
                        "args": " \\\n".join("\t" + x for x in args)}, 0o700)
    b = put(unit(name), UNIT % {"about": about, "after": after, "run": run, "docker": docker, "box": BOX[name]}, 0o644)
    if b:
        sh("systemctl", "daemon-reload")
    return a or b


def start(name, changed, alive, seconds):
    """Запуск, если что-то изменилось или служба не идёт, и ожидание ответа."""
    sh("systemctl", "enable", name)
    before = restarts(name)
    if changed or active(name) != "active":
        say("starting " + name)
        sh("systemctl", "reset-failed", name)
        sh("systemctl", "restart", name)
        before = 0
    end, last = time.time() + seconds, ""
    while time.time() < end:
        code, last = alive()
        if code == 200:
            return
        if state(name, before) not in ("active", "activating"):
            break
        time.sleep(1)
    stop("%s does not run (%s; %s): the reason is in the journal\n%s\nThe settings are written: correct what is named and run this script again" % (name, state(name, before), last[:160], tail(name)))


def names_it(port, name):
    """Сертификат, который отдаёт Grafana, против имени, которым её зовут
    браузеры: корнем — он сам, так что отказ — только из-за имени или срока."""
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=10) as raw, ctx.wrap_socket(raw) as c:
            leaf = ssl.DER_cert_to_PEM_cert(c.getpeercert(binary_form=True))
        ctx = ssl.create_default_context(cadata=leaf)
        ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
        with socket.create_connection(("127.0.0.1", port), timeout=10) as raw, ctx.wrap_socket(raw, server_hostname=name):
            return ""
    except ssl.SSLCertVerificationError as e:
        return e.verify_message
    except OSError as e:
        return str(e)


def numbers(port, password, found):
    """Каких программ числа ещё не дошли: служба и почему."""
    end = time.time() + 60
    while True:
        code, text = get(("127.0.0.1", port), "/api/v1/targets?state=active", password=password)
        seen = {}
        if code == 200:
            for t in json.loads(text)["data"]["activeTargets"]:
                seen[(t["labels"].get("job"), t["labels"].get("system"))] = "" if t["health"] == "up" else t.get("lastError") or "not asked yet"
        late = [(p["unit"], seen.get((p["labels"]["job"], p["labels"].get("system")), "not on the list yet")) for p in found]
        late = [x for x in late if x[1]]
        if not late or time.time() > end:
            return late
        time.sleep(1)


def arguments(argv):
    given, flags, i = {}, set(), 0
    values = {"--language": "language", "--port": "port", "--name": "name", "--retention": "retention", "--grafana-image": "grafana_image", "--metrics-image": "metrics_image", "--bin": "bin"}
    while i < len(argv):
        a = argv[i]
        if a in ("--remove", "--new-password", "--pages-only", "-h", "--help"):
            flags.add(a.lstrip("-"))
            i += 1
        elif a in values:
            if i + 1 >= len(argv):
                stop(a + " needs a value")
            given[values[a]] = argv[i + 1]
            i += 2
        else:
            stop("unknown argument %s (see --help)" % a)
    return given, flags


def planned(given):
    """План: записанное прошлым запуском, поверх — названное сейчас."""
    p = load(CHOSEN) if os.path.exists(CHOSEN) else {}
    p.update({k: v for k, v in given.items() if k != "bin"})
    server = load(SERVER)
    if not server.get("names"):
        stop("%s names no name of this server: run install-server.sh --name NAME first" % SERVER)
    p.setdefault("language", "en")
    p.setdefault("port", "8098")
    p.setdefault("retention", "90")
    p.setdefault("name", server["names"][0])
    if p["language"] not in ("en", "ru"):
        stop("--language %s: en or ru" % p["language"])
    # Порты до 1024 открывает только root, а Grafana здесь без его прав.
    for k, flag, low, high in (("port", "--port", 1024, 65535), ("retention", "--retention", 1, 3650)):
        if not str(p[k]).isdigit() or not low <= int(p[k]) <= high:
            stop("%s %s: a number from %d to %d" % (flag, p[k], low, high))
    try:
        ipaddress.ip_address(p["name"])
    except ValueError:
        if not re.fullmatch(r"(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*", p["name"]):
            stop("--name %s: a DNS name or an address alone, such as gate.office.example" % p["name"])
    for k in ("grafana_image", "metrics_image"):
        if p.get(k) == "default":
            del p[k]
        elif k in p and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/@-]{0,250}", p[k]):
            stop("--%s %s: the name of an image, such as registry.office.example/grafana:13.4.1" % (k.replace("_", "-"), p[k]))
    return p


def ask(port, password):
    """Число, которое Grafana берёт у VictoriaMetrics, — тем же путём, каким его
    спрашивают страницы."""
    q = {"refId": "A", "datasource": {"type": "prometheus", "uid": "evidencestore"}, "expr": "count(up)", "instant": True, "intervalMs": 15000, "maxDataPoints": 100}
    return get(("127.0.0.1", port), "/api/ds/query", tls=True, password=password, user="admin", timeout=20, body=json.dumps({"queries": [q], "from": "now-5m", "to": "now"}))


def remove():
    gone = False
    for n in ("esgrafana", "esmetrics"):
        if os.path.exists(unit(n)):
            sh("systemctl", "disable", "--now", n)
            os.remove(unit(n))
            say("service %s deleted" % n)
            gone = True
    if gone:
        sh("systemctl", "daemon-reload")
    if shutil.which("docker"):
        for b in BOX.values():
            sh("docker", "rm", "-f", b)
    if os.path.exists(SERVER):
        v = load(SERVER)
        if v.pop("monitoring", None):
            rewrite(SERVER, text_of(v))
    say("the numbers and the people of Grafana stay in %s, the settings in %s" % (DATA, MON) if gone else "no graphs on this machine")
    if gone:
        say("the programs keep their pages of numbers, to this machine only (metrics_listen in their settings)")


def main():
    here = sys.argv[1]
    given, flags = arguments(sys.argv[2:])
    if "h" in flags or "help" in flags:
        print(HELP, end="")
        return
    if os.geteuid() != 0:
        stop("run it as root")
    if not os.path.isdir("/run/systemd/system"):
        stop("this machine does not run systemd, and the services need it. To read the numbers with a Prometheus of your own: docs/monitoring.md")
    if "remove" in flags:
        remove()
        return
    if not os.path.exists(SERVER) or not os.path.exists(ETC + "/tls/tls.crt"):
        stop("no %s or no certificate in %s/tls: run install-server.sh on this machine first" % (SERVER, ETC))
    found = programs()
    if not found:
        stop("no program of evidencestore is installed on this machine")
    plan = planned(given)
    if "pages-only" in flags:
        pages(found)
        listed(found)
        print("""
The programs give their numbers to this machine: %s
For Prometheus or VictoriaMetrics on it, under scrape_configs:
  - job_name: evidencestore
    file_sd_configs:
      - files: ["%s/*.json"]
The ready pages for Grafana: import the files of the folder monitoring of the release.""" % (", ".join("%s %s" % (p["unit"], written(p["address"])) for p in found), TARGETS))
        return
    if not shutil.which("docker"):
        stop("no docker on this machine: Grafana and VictoriaMetrics come as container images. Install Docker (Debian, Ubuntu: apt install docker.io) and run this script again")
    if sh("docker", "info")[0] != 0:
        stop("docker does not answer (docker info): start it (systemctl start docker) and run this script again")
    ready = next((d for d in ("%s/monitoring/%s" % (given.get("bin") or here, plan["language"]), "%s/monitoring/%s" % (here, plan["language"]), "%s/../monitoring/%s" % (here, plan["language"])) if glob.glob(d + "/*.json")), None)
    if ready is None:
        stop("no folder monitoring next to this script: it holds the ready pages and comes in the release's archive")
    port = int(plan["port"])
    held = active("esgrafana") == "active" and os.path.exists(CHOSEN) and str(load(CHOSEN).get("port")) == str(port)  # держит сама Grafana
    if not held and busy("0.0.0.0", port):
        stop("the port %d is taken on this machine: --port N names another for Grafana" % port)
    images = {k: plan.get(k + "_image") or v for k, v in IMAGES.items()}
    for image in images.values():
        if sh("docker", "image", "inspect", image)[0] != 0:
            say("pulling " + image)
            if subprocess.run(["docker", "pull", "-q", image], stdin=subprocess.DEVNULL).returncode != 0:
                stop("the image %s is not pulled: the machine needs a way to its registry, or load the image by hand (docker load) and run this script again. Nothing is changed" % image)

    pages(found)
    listed(found)
    try:
        pwd.getpwnam(USER)
    except KeyError:
        rc, said = sh("useradd", "--system", "--user-group", "--no-create-home", "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", USER)
        if rc != 0:
            stop("the user %s is not made: %s" % (USER, said))
        say("user " + USER)
    folder(DATA, 0o755)
    for d in ("metrics", "grafana"):
        folder("%s/%s" % (DATA, d), 0o750, USER, USER)
        folder("%s/%s" % (MON, d), 0o750, USER)

    # VictoriaMetrics: только эта машина, и со своим паролем — без него числа
    # записал или стёр бы любой пользователь машины.
    secret = MON + "/metrics/password"
    if not os.path.exists(secret):
        put(secret, secrets.token_urlsafe(24) + "\n", 0o640, USER)
    with open(secret, encoding="utf-8") as f:
        password = f.read().strip()
    # Порт выбирает скрипт; пока служба стояла, его мог занять и кто-то другой.
    if not plan.get("metrics_port") or active("esmetrics") != "active" and busy("127.0.0.1", plan["metrics_port"]):
        plan["metrics_port"] = next(p for p in range(8428, 8528) if not busy("127.0.0.1", p))
    put(MON + "/metrics/scrape.yml", SCRAPE, 0o640, USER)
    if not os.path.exists(MON + "/metrics/own.yml"):
        put(MON + "/metrics/own.yml", OWN, 0o644, USER)
    changed = service("esmetrics", "esmetrics: VictoriaMetrics, the numbers of evidencestore's programs", "Starts VictoriaMetrics, which keeps the numbers", "512m", [
        "-v %s/metrics:/etc/evidencestore-metrics:ro" % MON, "-v %s:/etc/evidencestore-programs:ro" % TARGETS, "-v %s/metrics:/data" % DATA, images["metrics"],
        # Программа может отдавать числа и на адресе IPv6: без -enableTCP6 туда не сходить.
        "-httpListenAddr=127.0.0.1:%d" % plan["metrics_port"], "-enableTCP6", "-httpAuth.username=evidencestore", "-httpAuth.password=file:///etc/evidencestore-metrics/password",
        "-promscrape.config=/etc/evidencestore-metrics/scrape.yml", "-promscrape.configCheckInterval=15s", "-promscrape.fileSDCheckInterval=15s",
        # Свежее видно сразу, а не через полминуты; с кэшем ответов сутки на графике
        # начинались бы в полночь по Гринвичу, а не по местному времени.
        "-search.latencyOffset=1ms", "-search.disableCache",
        # Последний гигабайт диска — квитанциям, а не графикам.
        "-storageDataPath=/data", "-retentionPeriod=%sd" % plan["retention"], "-storage.minFreeDiskSpaceBytes=1GB", "-memory.allowedBytes=200MB", "-loggerLevel=WARN"])
    metrics = ("127.0.0.1", plan["metrics_port"])
    start("esmetrics", changed, lambda: get(metrics, "/health"), 60)

    # Grafana.
    own = MON + "/grafana"
    if not os.path.exists(own + "/secret.key"):
        put(own + "/secret.key", secrets.token_urlsafe(32), 0o640, USER)
    for d in ("provisioning", "provisioning/datasources", "provisioning/dashboards", "provisioning/plugins", "provisioning/alerting", "pages"):
        folder("%s/%s" % (own, d), 0o750, USER)
    changed = put(own + "/provisioning/datasources/evidencestore.yml", SOURCE % {"port": plan["metrics_port"], "password": password}, 0o640, USER)
    changed |= put(own + "/provisioning/dashboards/evidencestore.yml", PAGES, 0o640, USER)
    names = []
    for f in sorted(glob.glob(ready + "/*.json")):
        put(own + "/pages/" + os.path.basename(f), page(f), 0o640, USER)
        names.append(os.path.basename(f))
    for f in glob.glob(own + "/pages/*.json"):
        if os.path.basename(f) not in names:
            os.remove(f)
    url, env = settings(plan)
    changed |= put(MON + "/grafana.env", env, 0o600)
    if not os.path.exists(MON + "/extra.env"):
        put(MON + "/extra.env", EXTRA, 0o600)
    # Пароль первого администратора показывается один раз, а до того лежит в файле:
    # запуск, который оборвался, покажет его следующий. Когда он показан, в файле
    # уже другой, никому не известный: Grafana без своей базы завела бы
    # администратора заново — и не с паролем admin, как обычно.
    hidden = own + "/admin.password"
    if not os.path.exists(hidden):
        put(hidden, secrets.token_urlsafe(12), 0o640, USER)
    shown = ""
    if "new-password" in flags:
        shown = secrets.token_urlsafe(12)
    elif not plan.get("password_shown"):
        with open(hidden, encoding="utf-8") as f:
            shown = f.read().strip()
    changed |= service("esgrafana", "esgrafana: Grafana, the graphs of evidencestore", "Starts Grafana, the page of the graphs", "1g", [
        "--env-file %s/grafana.env --env-file %s/extra.env" % (MON, MON), "-v %s:/etc/evidencestore-grafana:ro" % own, "-v %s/provisioning:/etc/grafana/provisioning:ro" % own,
        "-v %s/tls:/etc/evidencestore-tls:ro" % ETC, "-v %s/grafana:/var/lib/grafana" % DATA, images["grafana"]],
        groups=" --group-add %d" % grp.getgrnam("evidencestore").gr_gid, after=" esmetrics.service")
    put(CHOSEN, text_of(plan), 0o600)
    start("esgrafana", changed, lambda: get(("127.0.0.1", port), "/api/health", tls=True), 180)
    # Пароль в файле — не тот, с которым Grafana завела администратора: его меняют,
    # или папку настроек удалили, а люди Grafana остались.
    if shown and get(("127.0.0.1", port), "/api/user", tls=True, password=shown, user="admin", timeout=20)[0] == 401:
        rc, said = sh("docker", "exec", "-i", BOX["esgrafana"], "grafana", "cli", "--homepath", "/usr/share/grafana", "admin", "reset-admin-password", "--password-from-stdin", given=shown + "\n")
        if rc != 0:
            stop("the password is not changed: " + said[-400:])

    def told():
        """Пароль показан: второй раз его не узнать ни здесь, ни из файла."""
        plan["password_shown"] = True
        put(CHOSEN, text_of(plan), 0o600)
        put(hidden, secrets.token_urlsafe(24), 0o640, USER)

    try:
        wrong = summary(plan, port, url, password, found, shown)
    except BaseException:
        if shown:
            print("Sign in as:        admin, password (shown only now; change it after the first sign-in): " + shown, file=sys.stderr, flush=True)
            told()
        raise
    if shown:
        told()
    if wrong:
        stop(wrong)


def summary(plan, port, url, password, found, shown):
    """Что вышло: идут ли числа, адрес страницы и как войти. Возвращает, что не
    так, хотя графики уже есть; "" — всё так."""
    server = load(SERVER)
    if server.get("monitoring") != url.rstrip("/"):
        server["monitoring"] = url.rstrip("/")
        rewrite(SERVER, text_of(server))

    say("the numbers of the programs, every 15 seconds")
    late = numbers(plan["metrics_port"], password, [p for p in found if p["runs"]])
    print("   %d of %d programs give them" % (len([p for p in found if p["runs"]]) - len(late), len(found)))
    for u, why in late:
        print("   WARNING: %s does not: %s" % (u, why))
    if shown:
        code, said = ask(port, shown)
        if code != 200:
            stop("Grafana does not get the numbers from VictoriaMetrics: %d %s" % (code, said[:300]))
    wrong = names_it(port, plan["name"])
    account = "admin, password (shown only now; change it after the first sign-in): " + shown if shown else "admin (the password of the first run; --new-password makes another)"
    print("""
The graphs:        %s   log: journalctl -u esgrafana
Sign in as:        %s
What is there:     the office at a glance, the requests to the models, the actions of agents, the evidence store
More people:       Administration > Users and access > Users > New user. A viewer sees all the numbers of the office
The numbers:       kept for %s days in %s; they name servers and routes, and no people
The firewall is not touched: open the port %d to the machines of those who look at the graphs.""" % (url.rstrip("/"), account, plan["retention"], DATA, port))
    return "Grafana runs, but the server's certificate does not suit the name %s (%s): --name names one it has, or install-server.sh --new-cert --name ... makes a certificate with this name too" % (plan["name"], wrong) if wrong else ""


main()
PY
# -I: иначе python искал бы модули рядом с временным файлом, в общем /tmp.
python3 -I "$py" "$here" "$@"
