#!/usr/bin/env python3
"""Панели Grafana офисного сервера: пишет deploy/monitoring/<язык>/<панель>.json.

  python3 scripts/dashboards.py           записать панели
  python3 scripts/dashboards.py --check   сверить: файлы те же, что даёт скрипт;
                                          каждый показатель, который они
                                          спрашивают, и каждое значение метки,
                                          которое они называют, есть в коде;
                                          каждый показатель программ описан в
                                          docs/monitoring.md, и лишних там нет
  python3 scripts/dashboards.py --exprs   запросы панелей, по одному в строке

Панели одни на обоих языках: слова — парами T(английский, русский). Правят
скрипт, а не JSON. Источник — любой, кто понимает PromQL: VictoriaMetrics,
которую ставит deploy/linux/install-monitoring.sh, или свой Prometheus.

Имён людей и агентов в показателях нет и на панелях быть не может: Grafana не
знает отделов, а кто что делал — на странице руководителя (DECISIONS, п. 150).

Код возврата --check: 1 — есть что чинить.
"""
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "deploy", "monitoring")
LANGS = ("en", "ru")
TAG = "evidencestore"

# Цвета проверены на обоих фонах Grafana (#181b1f и #ffffff) на различимость, в
# том числе при дальтонизме, — у соседей: столбики стоят друг на друге в том
# порядке, в каком их назвал запрос (у «sum by» — по алфавиту метки). Не ставить
# рядом: синий с фиолетовым; жёлтый с оранжевым и зелёным; розовый с красным и
# зелёно-голубым; зелёный с оранжевым, красным и зелёно-голубым. Цвет закреплён за
# сущностью, а не за местом в списке: облако — синий, своя модель —
# зелёно-голубой, сделано — синий, отказано — жёлтый, сломалось — розовый, никто не
# знает — красный.
BLUE, ORANGE, AQUA, YELLOW, MAGENTA, GREEN, VIOLET, RED = (
    "#338ced", "#e76624", "#00a888", "#d28e05", "#e24d8b", "#0aac23", "#9887ef", "#eb6263")
# Состояния — только ими и только вместе со словом.
GOOD, WARN, SERIOUS, CRITICAL = "#0aac23", "#fbb315", "#f18a59", "#dc3c3d"

lang = "en"


def T(en, ru):
    return ru if lang == "ru" else en


# --- части панелей -----------------------------------------------------------

# Откуда числа: в чужую Grafana страницу импортируют, и она спрашивает источник
# сама (__inputs); в свою его вписывает install-monitoring.sh.
INPUT = "DS_EVIDENCESTORE"
DS = {"type": "prometheus", "uid": "${%s}" % INPUT}


def query(ref, expr, legend="", instant=False, table=False):
    """Число за промежуток ([$__interval]) точка показывает за время после себя, а
    не до: иначе последний промежуток, ещё не полный, на график не попадает — при
    шаге в полдня это всё сегодняшнее. Длину промежутка задаёт шаг страницы (step):
    сама Grafana берёт и 2,5 минуты, а в запрос пишет «2m» — пятая часть чисел
    пропала бы между столбиками."""
    q = {"refId": ref, "datasource": DS, "expr": expr.replace("[$__interval]", "[$__interval] offset -$__interval"), "legendFormat": legend or "__auto",
         "editorMode": "code", "range": not instant, "instant": instant}
    if "$__interval" in expr:
        q["interval"] = "$step"
    if table:
        q["format"] = "table"
    return q


def queries(exprs, **kw):
    """exprs — пары (запрос, имя ряда) по порядку."""
    return [query(chr(ord("A") + i), e, n, **kw) for i, (e, n) in enumerate(exprs)]


def override(name, *props):
    return {"matcher": {"id": "byName", "options": name}, "properties": [{"id": k, "value": v} for k, v in props]}


def fixed(color):
    return {"mode": "fixed", "fixedColor": color}


DASH = ("custom.lineStyle", {"fill": "dash", "dash": [8, 6]})


def paint(series):
    """series — (имя ряда, цвет, подпись[, ещё свойства])."""
    return [override(name, ("color", fixed(color)), ("displayName", label), *more) for name, color, label, *more in series]


def steps(*pairs):
    """Пороги: (от какого значения, цвет); первый — от минус бесконечности."""
    return {"mode": "absolute", "steps": [{"value": v, "color": c} for v, c in pairs]}


def AGO():
    return T("dtdurations", "dthms")


def words(table):
    """Значение → слово (и цвет)."""
    return [{"type": "value", "options": {str(k): {"text": t, "index": i, **({"color": c} if c else {})} for i, (k, (t, c)) in enumerate(table.items())}}]


def panel(kind, title, about, targets, defaults, options, overrides=(), **more):
    return {"type": kind, "title": title, "description": about, "datasource": DS, "targets": targets,
            "fieldConfig": {"defaults": defaults, "overrides": list(overrides)}, "options": options, **more}


def tile(title, about, expr, unit="locale", decimals=0, mappings=(), thresholds=None):
    """Одно число: сейчас или за весь период ([$__range]) — одним запросом, а не
    суммой точек графика: та начинается с целого промежутка. Без ответа — «—»;
    «ничего не было» говорит сам запрос (or vector(0)): слово вместо ответа,
    который не пришёл, было бы неправдой."""
    assert "$__interval" not in expr, title
    d = {"unit": unit, **({} if decimals is None else {"decimals": decimals}), "noValue": "—", "mappings": list(mappings),
         "color": {"mode": "thresholds"} if thresholds else fixed("text"), "thresholds": thresholds or steps((None, "text"))}
    return panel("stat", title, about, [query("A", expr, "", instant=True)], d,
                 {"reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False},
                  "colorMode": "value" if thresholds else "none", "graphMode": "none",
                  "textMode": "value", "justifyMode": "auto", "orientation": "auto", "wideLayout": True, "text": {"valueSize": 34}})


def chart(title, about, exprs, series=(), bars=False, unit="locale", decimals=None, calcs=None):
    """Ход во времени: bars — сколько за каждый промежуток, столбиками друг на
    друге; иначе — линии."""
    custom = {"drawStyle": "bars" if bars else "line", "lineWidth": 0 if bars else 2, "fillOpacity": 90 if bars else 0,
              "gradientMode": "none", "showPoints": "never" if bars else "auto", "pointSize": 6, "spanNulls": False, "axisSoftMin": 0, "axisSoftMax": 1 if unit in ("s", "bytes") else 4, "axisBorderShow": False,
              "stacking": {"mode": "normal" if bars else "none", "group": "A"}, "insertNulls": False}
    if bars:
        # Точка стоит в начале своего промежутка (query): столбик — за ней.
        custom.update(barAlignment=1, barWidthFactor=0.85)
    d = {"unit": unit, "min": 0, "color": {"mode": "palette-classic-by-name"}, "custom": custom}
    if decimals is not None:
        d["decimals"] = decimals
    calcs = calcs if calcs is not None else (["sum"] if bars else ["lastNotNull", "max"])
    several = len(series) != 1 or len(exprs) > 1
    return panel("timeseries", title, about, queries(exprs), d,
                 {"legend": {"showLegend": several, "displayMode": "table" if several and calcs else "list", "placement": "bottom", "calcs": calcs if several else []},
                  "tooltip": {"mode": "multi", "sort": "none", "hideZeros": True}}, paint(series))


NAMED, ROUTES = [], []  # значения меток, у которых на странице есть слова: их сверяет check


def ranks(title, about, counter, by, names=()):
    """Чего больше за период: полосы одного цвета, по убыванию. names — (значение
    метки by, слова). Ничего не было — одна строка «нет»: её даёт сам запрос."""
    NAMED.append((title, by, [k for k, _ in names]))
    expr = 'sort_desc((sum by (%s) (increase(%s[$__range])) > 0) or on() label_replace(vector(0), "%s", "none", "", ""))' % (by, counter, by)
    return panel("bargauge", title, about, [query("A", expr, "{{%s}}" % by, instant=True)],
                 {"unit": "locale", "decimals": 0, "min": 0, "color": fixed(BLUE), "thresholds": steps((None, BLUE)), "noValue": "—",
                  # Без этого единственная полоса осталась бы без названия.
                  "displayName": "${__field.labels.%s}" % by},
                 {"displayMode": "basic", "orientation": "horizontal", "valueMode": "text", "showUnfilled": False, "namePlacement": "top", "sizing": "manual",
                  "minVizHeight": 36, "minVizWidth": 8, "maxVizHeight": 36, "text": {"titleSize": 13, "valueSize": 14},
                  "reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False},
                  "legend": {"showLegend": False, "displayMode": "list", "placement": "bottom", "calcs": []}},
                 [override(k, ("displayName", v)) for k, v in [*names, ("none", T("none", "нет"))]])


def grid(title, about, by, columns, sort=None, desc=True):
    """Таблица: строка на значение меток by, столбцы — (заголовок, запрос,
    свойства столбца). by — (метка, заголовок[, свойства])."""
    targets = [query(chr(ord("A") + i), expr, instant=True, table=True) for i, (_, expr, _) in enumerate(columns)]
    names, order, over = {}, {}, []
    for i, (label, head, *props) in enumerate(by):
        names[label], order[label] = head, i
        over.append(override(head, ("custom.width", 140), *props))
    for i, (head, _, props) in enumerate(columns):
        # Одна колонка — «Value», несколько — «Value #A», «Value #B»…
        key = "Value" if len(columns) == 1 else "Value #" + chr(ord("A") + i)
        names[key], order[key] = head, len(by) + i
        if props:
            over.append(override(head, *props))
    return panel("table", title, about, targets,
                 {"color": fixed("text"), "unit": "locale", "decimals": 0, "noValue": "", "custom": {"align": "auto", "cellOptions": {"type": "auto"}, "filterable": False, "minWidth": 80, "wrapHeaderText": True}},
                 {"showHeader": True, "cellHeight": "sm", "sortBy": [{"displayName": sort, "desc": desc}] if sort else []}, over,
                 transformations=[{"id": "merge", "options": {}}, {"id": "organize", "options": {"excludeByName": {"Time": True}, "renameByName": names, "indexByName": order}}])


def state(good, bad, bad_color=CRITICAL):
    """Свойства столбца-состояния: 1 — good, 0 — bad."""
    return (("mappings", words({1: (good, GOOD), 0: (bad, bad_color)})), ("custom.cellOptions", {"type": "color-text"}), ("color", {"mode": "thresholds"}))


def alarm(color=SERIOUS):
    """Столбец, где важно любое число больше нуля."""
    return (("thresholds", steps((None, "text"), (1, color))), ("custom.cellOptions", {"type": "color-text"}), ("color", {"mode": "thresholds"}))


def ago():
    """Сколько прошло. По-русски — часами: слова у Grafana только английские."""
    return (("unit", AGO()), ("decimals", 0))


def rows(*lines):
    """Раскладка: строка — (высота, [(ширина, панель)…]) или заголовок."""
    out, y, n = [], 0, 1
    for line in lines:
        if isinstance(line, str):
            out.append({"type": "row", "title": line, "collapsed": False, "panels": [], "id": n, "gridPos": {"h": 1, "w": 24, "x": 0, "y": y}})
            y, n = y + 1, n + 1
            continue
        h, items = line
        x = 0
        for w, p in items:
            out.append({**p, "id": n, "gridPos": {"h": h, "w": w, "x": x, "y": y}})
            x, n = x + w, n + 1
        assert x == 24, "ширина строки %d, а не 24: %s" % (x, [p["title"] for _, p in items])
        y += h
    return out


def tiles(*items):
    """Плитки рядами по три: и на ноутбуке заголовок помещается целиком."""
    assert len(items) % 3 == 0
    return [(3, [(8, p) for p in items[i:i + 3]]) for i in range(0, len(items), 3)]


def variable(name, label, expr):
    return {"type": "query", "name": name, "label": label, "datasource": DS, "query": {"qryType": 1, "query": expr, "refId": "V"}, "definition": expr,
            "multi": True, "includeAll": True, "allValue": ".*", "current": {"text": ["All"], "value": ["$__all"]}, "refresh": 2, "sort": 1, "hide": 0, "regex": "", "options": []}


STEPS = ("1m", "5m", "10m", "30m", "1h", "3h", "12h", "1d", "7d")


def dashboard(uid, title, about, panels, variables=(), cloud=False):
    # Шаг: за сколько времени один столбик. Сам — чтобы их было около семидесяти.
    auto = {"text": "auto", "value": "$__auto", "selected": True}
    step = {"type": "interval", "name": "step", "label": T("Step", "Шаг"), "query": ",".join(STEPS), "auto": True, "auto_count": 72, "auto_min": "1m", "refresh": 2, "hide": 0,
            "current": auto, "options": [auto] + [{"text": x, "value": x, "selected": False} for x in STEPS]}
    # Минутный отказ виден и на графике за месяц: окно — весь промежуток.
    down = {"name": T("The cloud does not answer", "Облако не отвечает"), "enable": True, "hide": False, "datasource": DS, "iconColor": CRITICAL,
            "expr": "max(max_over_time(esgate_cloud_down[$__interval] offset -$__interval)) == 1", "step": "60s", "titleFormat": T("The cloud does not answer", "Облако не отвечает"), "useValueForTime": False}
    asked = {"name": INPUT, "label": "evidencestore", "description": T("The Prometheus or VictoriaMetrics that reads the numbers of the office server", "Prometheus или VictoriaMetrics, которая читает показатели офисного сервера"),
             "type": "datasource", "pluginId": "prometheus", "pluginName": "Prometheus"}
    return {"__inputs": [asked], "uid": uid, "title": title, "description": about, "tags": [TAG], "schemaVersion": 41, "version": 1, "editable": True, "graphTooltip": 1,
            "time": {"from": "now-24h", "to": "now"}, "refresh": "30s", "timezone": "browser", "weekStart": "monday", "fiscalYearStartMonth": 0, "liveNow": False,
            "timepicker": {"refresh_intervals": ["15s", "30s", "1m", "5m", "15m", "1h"]},
            "links": [{"type": "dashboards", "tags": [TAG], "asDropdown": False, "keepTime": True, "includeVars": False, "targetBlank": False, "title": "", "icon": "external link", "tooltip": "", "url": ""}],
            "templating": {"list": [*variables, step]}, "annotations": {"list": [down] if cloud else []}, "panels": panels}


# --- слова -------------------------------------------------------------------

def to_series():
    return [("cloud", BLUE, T("cloud", "облако")), ("local", AQUA, T("own model", "своя модель"))]


def outcome_series():
    return [("committed", BLUE, T("done", "сделано")), ("failed", MAGENTA, T("failed", "не вышло")),
            ("refused", YELLOW, T("stopped by the rules", "остановлено правилами")), ("unknown", RED, T("outcome unknown", "исход неизвестен"))]


def causes():
    return [("needs-approval", T("waits for a person", "ждёт решения человека")), ("row-limit", T("too many rows at once", "слишком много строк за раз")),
            ("window-rows", T("too many rows over time", "слишком много строк за час")), ("rate", T("too often", "слишком часто")),
            ("read-only", T("may only read", "можно только читать")), ("no-rule", T("no rule lets it in", "нет правила, которое пускает")),
            ("no-undo", T("may not undo", "нельзя откатывать")), ("not-approved", T("the approval does not fit", "разрешение не подходит")),
            ("denied", T("a person said no", "человек запретил")), ("read-limit", T("read too much", "прочитано слишком много")),
            ("repeated", T("already done before", "уже сделано раньше")), ("asked-again", T("the answer is given again", "ответ дают заново")),
            ("stopped", T("people have stopped the agents", "агентов остановили люди"))]


def refusals():
    return [("limit", T("the requests of the day are used up", "исчерпан предел на день")), ("tokens", T("the tokens of the day are used up", "исчерпан предел токенов на день")), ("rule", T("no rule lets the person use it", "нет правила, которое пускает")),
            ("sender", T("no valid token", "нет годного токена")), ("vouch", T("the chat named somebody unknown", "чат назвал незнакомого")),
            ("busy", T("too many requests at once", "слишком много запросов сразу")), ("person", T("one person sent too many at once", "слишком много сразу от одного")),
            ("body", T("the request is too large or broken", "запрос слишком большой или оборван")), ("path", T("no such address", "нет такого адреса")),
            ("receipt", T("the receipt was not written", "квитанция не легла")), ("no-tools", T("the chat's assistant had no systems", "помощник чата без своих систем")),
            ("private", T("private data that no label can stand for", "личное, которое меткой не закрыть")),
            ("local-busy", T("your own model was busy", "своя модель была занята"))]


def kinds():
    return [("iin", T("personal and company numbers (IIN, BIN)", "ИИН и БИН")), ("card", T("bank cards", "банковские карты")), ("phone", T("phones", "телефоны")), ("email", T("emails", "почта")),
            ("iban", T("bank accounts", "счета (IBAN)")), ("doc", T("passports", "паспорта")), ("secret", T("keys and passwords", "ключи и пароли")),
            ("term", T("words of the company", "слова компании")), ("listed", T("names and numbers from the company's lists", "имена и номера из списков компании")),
            ("template", T("text of the company's templates", "текст шаблонов компании")), ("marker", T("papers marked confidential", "документы с грифом")),
            ("attachment", T("attached files and pictures", "вложенные файлы и картинки"))]


def stood_in():
    """Почему вместо облака ответила своя модель."""
    return [("unreachable", T("no connection to the cloud", "нет связи с облаком")), ("overloaded", T("the cloud said that it is overloaded", "облако сказало, что перегружено")), ("sticky", T("talks that had moved over before", "разговоры, перешедшие раньше")),
            *(("status %d" % n, T("the cloud refused (%d)" % n, "облако отказало (%d)" % n)) for n in (502, 503, 504, 520, 521, 522, 523, 524, 525, 526, 529, 530))]


def programs():
    return ("mappings", words({"esgate": (T("gateway to the models", "шлюз к моделям"), None), "esmcp": (T("actions of agents", "действия агентов"), None),
                               "esapprove": (T("approval page", "страница одобрений"), None), "esview": (T("manager's page", "страница руководителя"), None),
                               "evidencestore": (T("evidence store", "хранилище улик"), None), "escollect": (T("collectors", "сборщики"), None)}))


JOBS = "esgate|esview|esapprove|esmcp|evidencestore|escollect"
# Никто не знает, что сделано: связь оборвалась на фиксации или SQL агента закрыл
# транзакцию сервера сам, и часть изменений прошла без проверки.
NOBODY_KNOWS = "unknown|escaped"


def quantiles(metric, by, match=""):
    """Половина и девять из десяти — по каждому значению метки by."""
    return [('histogram_quantile(%s, sum by (%s, le) (increase(%s_bucket{%s}[$__interval])))' % (q, by, metric, match), "{{%s}} %s" % (by, q)) for q in ("0.5", "0.9")]


def disk_left():
    """Самый полный из дисков: программа пишет на свой, и они бывают разными."""
    return 'min({__name__=~"(esgate|esmcp|evidencestore)_disk_free_bytes"} / {__name__=~"(esgate|esmcp|evidencestore)_disk_size_bytes"})'


# --- панели ------------------------------------------------------------------

def done_per_interval(match=""):
    return [('sum by (outcome) (increase(esmcp_actions_total{outcome=~"committed|failed|refused"%s}[$__interval]))' % match, "{{outcome}}"),
            ('sum(increase(esmcp_actions_total{outcome=~"%s"%s}[$__interval]))' % (NOBODY_KNOWS, match), "unknown")]


def office():
    return dashboard("es-office", T("Office: overview", "Офис: обзор"),
                     T("Is everything running, what waits for a person, and how much the models and the agents did.",
                       "Всё ли работает, что ждёт человека и сколько сделали модели и агенты."),
                     rows(
        (3, [
            (6, tile(T("Programs", "Программы"), T("How many programs of the office server do not answer. Which ones: the table below.", "Сколько программ сервера не отвечает. Какие — в таблице ниже."),
                     'count(up{job=~"%s"} == 0) or 0 * count(up{job=~"%s"})' % (JOBS, JOBS), mappings=words({0: (T("all run", "работают"), GOOD)}), thresholds=steps((None, GOOD), (1, CRITICAL)))),
            (6, tile(T("The cloud", "Облако"), T("Whether the cloud models answer. One that does not is enough for a warning here.",
                                                 "Отвечают ли облачные модели. Довольно одной, которая не отвечает."),
                     'max(esgate_cloud_down) or -max(up{job="esgate"} == 1)',
                     mappings=words({-1: (T("no cloud", "облака нет"), None), 0: (T("answers", "отвечает"), GOOD), 1: (T("no answer", "нет ответа"), CRITICAL)}),
                     thresholds=steps((None, "text")))),
            (6, tile(T("Wait for a decision", "Ждут решения"), T("Changes of agents that wait for a person now: the approval page.", "Изменения агентов, которые сейчас ждут человека: страница одобрений."),
                     'sum(esapprove_waiting) or (vector(0) unless on() up{job="esapprove"})', thresholds=steps((None, "text"), (1, WARN)))),
            (6, tile(T("Free disk space", "Свободно на диске"), T("On a full disk the gateway refuses every request and no agent can change anything: a receipt has nowhere to go.",
                                                                 "На полном диске шлюз отказывает каждому запросу, а агенты ничего не меняют: квитанцию некуда записать."),
                     disk_left(), unit="percentunit", thresholds=steps((None, CRITICAL), (0.1, WARN), (0.2, "text")))),
        ]),
        (3, [
            (6, tile(T("Private to the cloud", "Личное в облако"), T("Requests of this period that went to a cloud model with something private in them. Who sent them: the manager's page.",
                                                                             "Запросы за период, которые ушли облачной модели с личными данными. Кто их послал — на странице руководителя."),
                     "sum(increase(esgate_private_to_cloud_requests_total[$__range])) or vector(0)", thresholds=steps((None, "text"), (1, CRITICAL)))),
            (6, tile(T("Outcome unknown", "Исход неизвестен"), T("Changes of this period about which it is not clear whether they happened, all of them or a part: a person has to look into the system.",
                                                               "Изменения за период, о которых неясно, сделаны ли они целиком: человеку надо посмотреть в системе."),
                     'sum(increase(esmcp_actions_total{outcome=~"%s"}[$__range])) or vector(0)' % NOBODY_KNOWS, thresholds=steps((None, "text"), (1, SERIOUS)))),
            (6, tile(T("Broken receipts", "Битые квитанции"), T("Receipts whose signature or link does not fit: somebody changed or removed them. The manager's page and esverify name them.",
                                                                     "Квитанции, у которых не сходится подпись или связь: их меняли или удаляли. Какие — на странице руководителя и у esverify."),
                     # О квитанциях серверов говорят обе страницы, и об одних и тех же: складывать нельзя.
                     "sum(esview_receipts_not_intact) + (sum(esview_action_receipts_not_intact) or sum(esapprove_receipts_not_intact) or vector(0))", thresholds=steps((None, "text"), (1, CRITICAL)))),
            (6, tile(T("Receipts not written", "Квитанции не легли"), T("Requests and changes of this period without their receipt: a full or failing disk. The log of the program says which.",
                                                                      "Запросы и изменения за период, оставшиеся без квитанции: диск полон или сбоит. Какие — в журнале программы."),
                     "(sum(increase(esgate_receipts_unwritten_total[$__range])) or vector(0)) + (sum(increase(esmcp_receipts_unwritten_total[$__range])) or vector(0))",
                     thresholds=steps((None, "text"), (1, CRITICAL)))),
        ]),
        (4, [
            (6, tile(T("Requests to models", "Запросов к моделям"), T("Requests passed on to the models in this period.", "Сколько запросов ушло к моделям за период."),
                     "sum(increase(esgate_requests_total[$__range])) or vector(0)")),
            (6, tile(T("By your own model", "Своей моделью"), T("Share of the requests that stayed inside the company.", "Доля запросов, которые не вышли из компании."),
                     '(sum(increase(esgate_requests_total{to="local"}[$__range])) or vector(0)) / (sum(increase(esgate_requests_total[$__range])) > 0)', unit="percentunit", decimals=None)),
            (6, tile(T("Changes by agents", "Изменений агентов"), T("Changes that agents made in the systems of the company in this period.", "Сколько изменений агенты сделали в системах компании за период."),
                     'sum(increase(esmcp_actions_total{outcome="committed"}[$__range])) or vector(0)')),
            (6, tile(T("Stopped by the rules", "Остановили правила"), T("Changes and reads that the rules did not let through, with those that were sent to a person first.",
                                                                       "Изменения и чтения, которые не пропустили правила, вместе с отправленными на решение человеку."),
                     'sum(increase(esmcp_actions_total{outcome="refused"}[$__range])) or vector(0)')),
        ]),
        (9, [
            (12, chart(T("Requests to models", "Запросы к моделям"), T("Where the requests went: to the cloud or to your own model.", "Куда уходили запросы: в облако или к своей модели."),
                       [("sum by (to) (increase(esgate_requests_total[$__interval]))", "{{to}}")], to_series(), bars=True, decimals=0)),
            (12, chart(T("Changes that agents asked for", "Изменения, о которых просили агенты"), T("What became of each change: done, stopped by the rules, failed in the system, or not known.",
                                                                                                "Чем кончилось каждое: сделано, остановлено правилами, не вышло в системе или неизвестно."),
                       done_per_interval(), outcome_series(), bars=True, decimals=0)),
        ]),
        (10, [
            (12, chart(T("How long people wait for an answer", "Сколько ждут ответа модели"), T("Solid line: half of the answers were faster. Dashed line: nine of ten were faster.",
                                                                                             "Сплошная линия: половина ответов быстрее. Пунктир: девять из десяти быстрее."),
                       quantiles("esgate_answer_seconds", "to"), speed_series(), unit="s", calcs=["lastNotNull", "max"])),
            (12, grid(T("Programs of the server", "Программы сервера"), T("Whether each program answers now. Those that do not come first.", "Отвечает ли каждая программа сейчас. Сначала те, что не отвечают."),
                      [("job", T("Program", "Программа"), programs(), ("custom.width", 190)), ("system", T("System", "Система"))],
                      [(T("State", "Состояние"), 'min by (job, system) (up{job=~"%s"})' % JOBS, state(T("runs", "работает"), T("does not answer", "не отвечает")))],
                      sort=T("State", "Состояние"), desc=False)),
        ]),
    ), cloud=True)


def speed_series():
    return [("cloud 0.5", BLUE, T("cloud, half", "облако, половина")), ("cloud 0.9", BLUE, T("cloud, 9 of 10", "облако, 9 из 10"), DASH),
            ("local 0.5", AQUA, T("own model, half", "своя модель, половина")), ("local 0.9", AQUA, T("own model, 9 of 10", "своя модель, 9 из 10"), DASH)]


def models():
    r = 'route=~"$route"'
    answer = lambda st: 'sum(increase(esgate_answers_total{%s, status=~"%s"}[$__interval]))' % (r, st)
    routes = [("/anthropic", BLUE, "/anthropic (Claude)"), ("/browser", GREEN, T("/browser (sites, past the gateway)", "/browser (сайты, мимо шлюза)")),
              ("/chatgpt", MAGENTA, "/chatgpt (Codex)"), ("/cloud", YELLOW, T("/cloud (chat)", "/cloud (чат)")), ("/local", AQUA, T("/local (chat, own model)", "/local (чат, своя модель)")),
              ("/openai", ORANGE, "/openai"), ("/otel", VIOLET, T("/otel (programs, past the gateway)", "/otel (программы, мимо шлюза)"))]
    ROUTES[:] = [path for path, *_ in routes]
    # Выбор маршрута наверху страницы у них ничего не меняет: такой метки нет.
    every = T(" All routes together, whichever is chosen above.", " По всем маршрутам, какой бы ни был выбран наверху.")
    return dashboard("es-models", T("Requests to models", "Запросы к моделям"),
                     T("Who answers, how fast, at what cost in tokens, and what the gateway did not let through.", "Кто отвечает, как быстро, сколько токенов это стоит и чего шлюз не пропустил."),
                     rows(
        *tiles(
            tile(T("Requests", "Запросов"), T("Requests passed on to the models in this period.", "Сколько запросов ушло к моделям за период."), "sum(increase(esgate_requests_total{%s}[$__range])) or vector(0)" % r),
            tile(T("From the chat", "Из чата"), T("Questions of people in the chat (Open WebUI).", "Вопросы людей в чате (Open WebUI).") + every, "sum(increase(esgate_requests_vouched_total[$__range])) or vector(0)"),
            tile(T("Tokens read by the cloud", "Токенов прочло облако"), T("What the cloud read: the questions with the whole conversation and the files. This is most of the bill.",
                                                                              "Сколько прочло облако: вопросы вместе со всей перепиской и файлами. Это большая часть счёта."),
                     'sum(increase(esgate_tokens_total{%s, to="cloud", kind=~"in|cache"}[$__range])) or vector(0)' % r, unit="short", decimals=None),
            tile(T("Tokens written by the cloud", "Токенов написало облако"), T("What the cloud wrote in its answers.", "Сколько облако написало в ответах."),
                     'sum(increase(esgate_tokens_total{%s, to="cloud", kind="out"}[$__range])) or vector(0)' % r, unit="short", decimals=None),
            tile(T("Answers with an error", "Ответов с ошибкой"), T("Share of the requests a model refused or did not answer.", "Доля запросов, на которые модель ответила ошибкой или не ответила."),
                     '((sum(increase(esgate_answers_total{%s, status!~"2.."}[$__range])) or vector(0)) + (sum(increase(esgate_upstream_failures_total{%s}[$__range])) or vector(0)))'
                     ' / (sum(increase(esgate_requests_total{%s}[$__range])) > 0)' % (r, r, r),
                     unit="percentunit", decimals=1, thresholds=steps((None, "text"), (0.05, WARN), (0.2, SERIOUS))),
            tile(T("Being handled now", "Идёт сейчас"), T("Requests that wait for a model at this moment.", "Сколько запросов ждут модель в эту минуту.") + every, "sum(esgate_requests_in_flight)"),
        ),
        (9, [
            (12, chart(T("Where they went", "Куда уходили"), T("The cloud or your own model.", "В облако или к своей модели."), [("sum by (to) (increase(esgate_requests_total{%s}[$__interval]))" % r, "{{to}}")], to_series(), bars=True, decimals=0)),
            (12, chart(T("By route", "По маршрутам"), T("Which address of the gateway the requests came to.", "На какой адрес шлюза приходили запросы."), [("sum by (route) (increase(esgate_requests_total{%s}[$__interval])) > 0" % r, "{{route}}")], routes, bars=True, decimals=0)),
        ]),
        (10, [
            (12, chart(T("How long people wait for an answer", "Сколько ждут ответа"), T("Solid line: half of the answers were faster. Dashed line: nine of ten were faster. Without the requests that went past the gateway.", "Сплошная линия: половина ответов быстрее. Пунктир: девять из десяти быстрее. Без запросов, которые прошли мимо шлюза."),
                       quantiles("esgate_answer_seconds", "to", r), speed_series(), unit="s", calcs=["lastNotNull", "max"])),
            (12, chart(T("How the models answered", "Как отвечали модели"), T("4xx: the model refused the request (a wrong key, a limit of the account). 5xx: the model broke. No answer: the network or the address.",
                                                                             "4xx: модель отказала (неверный ключ, предел учётной записи). 5xx: модель сломалась. Нет ответа: сеть или адрес."),
                       [(answer("2.."), "ok"), (answer("5.."), "5xx"), (answer("4.."), "4xx"), ("sum(increase(esgate_upstream_failures_total{%s}[$__interval]))" % r, "none")],
                       [("ok", BLUE, T("answered", "ответила")), ("5xx", MAGENTA, T("broke (5xx)", "сломалась (5xx)")), ("4xx", YELLOW, T("refused (4xx)", "отказала (4xx)")), ("none", RED, T("no answer", "нет ответа"))],
                       bars=True, decimals=0)),
        ]),
        (9, [
            (12, chart(T("How long until the answer begins", "Через сколько начинается ответ"), T("Until the first word, thought or call of a tool. Solid line: half of the answers began sooner. Dashed line: nine of ten. Only answers that come piece by piece.",
                                                                                          "До первого слова, размышления или вызова инструмента. Сплошная линия: половина ответов началась раньше. Пунктир: девять из десяти. Только ответы, которые приходят по частям."),
                       quantiles("esgate_first_token_seconds", "to", r), speed_series(), unit="s", calcs=["lastNotNull", "max"])),
            (12, chart(T("The queue to your own model", "Очередь к своей модели"), T("How many requests it answers at once, how many wait for their turn, and how many it may get (max_local_requests). Empty when that limit is not set.",
                                                                                "Сколько запросов она отвечает разом, сколько ждут своей очереди и сколько ей можно (max_local_requests). Пусто, если предел не задан.") + every,
                       [("sum(max_over_time(esgate_local_in_flight[$__interval]))", "busy"), ("sum(max_over_time(esgate_local_waiting[$__interval]))", "waiting"), ("sum(esgate_local_limit)", "limit")],
                       [("busy", AQUA, T("being answered", "отвечает")), ("waiting", ORANGE, T("waiting", "ждут")), ("limit", AQUA, T("may get at once", "можно разом"), DASH)], decimals=0, calcs=["lastNotNull", "max"])),
        ]),
        (8, [
            (12, chart(T("Tokens read", "Токенов прочитано"), T("Questions with the whole conversation, the files and what came from the model's cache.", "Вопросы со всей перепиской, файлами и тем, что взято из кэша модели."),
                       [('sum by (to) (increase(esgate_tokens_total{%s, kind=~"in|cache"}[$__interval]))' % r, "{{to}}")], to_series(), bars=True, unit="short")),
            (12, chart(T("Tokens written", "Токенов написано"), T("The answers of the models.", "Ответы моделей."), [('sum by (to) (increase(esgate_tokens_total{%s, kind="out"}[$__interval]))' % r, "{{to}}")], to_series(), bars=True, unit="short")),
        ]),
        (7, [
            (12, ranks(T("Private data in the cloud", "Личное в облаке"), T("What was found in requests that went to a cloud model. A request with two kinds counts in both.", "Что нашлось в запросах, ушедших облачной модели. Запрос с двумя видами — в обоих.") + every,
                       "esgate_private_to_cloud_total", "kind", kinds())),
            (12, ranks(T("Private data behind labels", "Личное под метками"), T("What went to a cloud model as a label, such as [IIN-1]: the cloud did not see it. A request with two kinds counts in both.",
                                                                             "Что ушло облачной модели меткой вроде [ИИН-1]: самого личного облако не видело. Запрос с двумя видами — в обоих.") + every,
                       "esgate_private_labelled_total", "kind", kinds())),
        ]),
        (7, [
            (12, ranks(T("What the gateway refused", "Кому отказал шлюз"), T("Requests that did not leave, by reason.", "Запросы, которые не ушли, по причинам.") + every, "esgate_refused_total", "why", refusals())),
            (12, ranks(T("Your own model stood in for the cloud", "Своя модель заменила облако"), T("Requests your own model answered because the cloud did not, by the reason.", "Запросы, на которые ответила своя модель, потому что облако не отвечало, по причинам."),
                       "esgate_down_to_local_total{%s}" % r, "why", stood_in())),
        ]),
    ), [variable("route", T("Route", "Маршрут"), "label_values(esgate_requests_total, route)")], cloud=True)


def agents():
    s = 'system=~"$system"'
    per = lambda expr: "%s or 0 * max by (system) (esmcp_up{%s})" % (expr, s)
    act = lambda what: per('sum by (system) (increase(esmcp_actions_total{%s, outcome=~"%s"}[$__range]))' % (s, what))
    # У страницы одобрений система — под своим именем, и выбор наверху её не касается.
    every = T(" All systems together, whichever is chosen above.", " По всем системам, какая бы ни была выбрана наверху.")
    return dashboard("es-agents", T("Actions of agents", "Действия агентов"),
                     T("What agents changed in the systems of the company, what the rules stopped, and what waited for a person.", "Что агенты меняли в системах компании, что остановили правила и что ждало человека."),
                     rows(
        *tiles(
            tile(T("Changes made", "Сделано изменений"), T("Changes the systems took.", "Изменения, которые системы приняли."), 'sum(increase(esmcp_actions_total{%s, outcome="committed"}[$__range])) or vector(0)' % s),
            tile(T("Rows changed", "Изменено строк"), T("Rows of tables, documents or records that these changes touched.", "Сколько строк таблиц, документов и записей они затронули."), "sum(increase(esmcp_rows_changed_total{%s}[$__range])) or vector(0)" % s),
            tile(T("Rows read", "Прочитано строк"), T("Rows the agents received. A sudden jump: an agent takes out more than its work needs.", "Сколько строк получили агенты. Резкий скачок: агент забирает больше, чем нужно для дела."),
                     "sum(increase(esmcp_rows_read_total{%s}[$__range])) or vector(0)" % s),
            tile(T("Outcome unknown", "Исход неизвестен"), T("Nobody can say whether the change happened, all of it or a part: look into the system.", "Никто не знает, сделано ли изменение целиком: посмотрите в системе."),
                     'sum(increase(esmcp_actions_total{%s, outcome=~"%s"}[$__range])) or vector(0)' % (s, NOBODY_KNOWS), thresholds=steps((None, "text"), (1, SERIOUS))),
            tile(T("Wait for a decision", "Ждут решения"), T("Changes that wait for a person now.", "Изменения, которые сейчас ждут человека.") + every, 'sum(esapprove_waiting) or (vector(0) unless on() up{job="esapprove"})', thresholds=steps((None, "text"), (1, WARN))),
            tile(T("The oldest waits", "Самый старый ждёт"), T("A request waits a day at most, then the agent has to ask again.", "Запрос ждёт не дольше суток, потом агенту надо спросить заново.") + every,
                     'max(esapprove_waiting_oldest_seconds) or (vector(0) unless on() up{job="esapprove"})', unit=AGO(), thresholds=steps((None, "text"), (3600, WARN), (14400, SERIOUS))),
        ),
        (11, [
            (12, chart(T("What became of the changes", "Чем кончились изменения"), T("Done, stopped by the rules, failed in the system, or not known.", "Сделано, остановлено правилами, не вышло в системе или неизвестно."),
                       done_per_interval(", " + s), outcome_series(), bars=True, decimals=0)),
            (12, ranks(T("Why the rules stopped them", "Почему остановили правила"), T("The reason named in the receipt of each refusal.", "Причина, названная в квитанции каждого отказа."),
                       'esmcp_actions_total{%s, outcome="refused"}' % s, "cause", causes())),
        ]),
        (10, [
            (24, grid(T("Systems", "Системы"), T("The period chosen above, system by system.", "Выбранный период по каждой системе."), [("system", T("System", "Система"))], [
                (T("Server", "Сервер"), 'min by (system) (up{job="esmcp", %s})' % s, state(T("runs", "работает"), T("does not answer", "не отвечает"))),
                (T("Calls", "Вызовов"), per("sum by (system) (increase(esmcp_calls_total{%s}[$__range]))" % s), (("custom.width", 86),)),
                (T("Made", "Сделано"), act("committed"), ()),
                (T("Stopped", "Отказано"), act("refused"), ()),
                (T("Failed", "Не вышло"), act("failed"), (("custom.width", 86),)),
                (T("Unknown", "Неизвестно"), act(NOBODY_KNOWS), alarm()),
                (T("Rows changed", "Строк изменено"), per("sum by (system) (increase(esmcp_rows_changed_total{%s}[$__range]))" % s), ()),
                (T("Rows read", "Строк прочитано"), per("sum by (system) (increase(esmcp_rows_read_total{%s}[$__range]))" % s), ()),
                (T("9 of 10 within", "9 из 10 — за"), "histogram_quantile(0.9, sum by (system, le) (increase(esmcp_call_seconds_bucket{%s}[$__range])))" % s, (("unit", "s"), ("decimals", 1))),
            ], sort=T("Made", "Сделано"))),
        ]),
        (9, [
            (8, chart(T("Waited for a person", "Ждали человека"), T("How many requests waited at each moment.", "Сколько запросов ждало в каждый момент.") + every, [("sum(esapprove_waiting)", "wait")], [("wait", BLUE, T("requests", "запросов"))], decimals=0)),
            (8, chart(T("What people decided", "Что решили люди"), T("Decisions on the approval page.", "Решения на странице одобрений.") + every, [("sum by (decision) (increase(esapprove_decisions_total[$__interval]))", "{{decision}}")],
                      [("allowed", BLUE, T("allowed", "разрешили")), ("denied", ORANGE, T("denied", "запретили"))], bars=True, decimals=0)),
            (8, chart(T("How long the decision took", "Сколько ждали решения"), T("From the request of the agent to the decision. Solid line: half were faster. Dashed line: nine of ten.", "От запроса агента до решения. Сплошная линия: половина быстрее. Пунктир: девять из десяти.") + every,
                      [("histogram_quantile(%s, sum by (le) (increase(esapprove_decision_seconds_bucket[$__interval])))" % q, q) for q in ("0.5", "0.9")],
                      [("0.5", BLUE, T("half", "половина")), ("0.9", BLUE, T("9 of 10", "9 из 10"), DASH)], unit="s", calcs=["lastNotNull"])),
        ]),
    ), [variable("system", T("System", "Система"), "label_values(esmcp_up, system)")])


def store():
    s = 'source=~"$from"'
    bad = [(None, GOOD), (1, CRITICAL)]
    return dashboard("es-store", T("Evidence store", "Хранилище улик"),
                     T("Whether the records reach the store, are sealed in time and copied.", "Доходят ли записи до хранилища, заверяются ли вовремя и копируются ли."),
                     rows(
        *tiles(
            tile(T("Chain of records", "Цепочка записей"), T("If it is broken, the store takes nothing: the monitoring page of the documentation says what to do.", "Если нарушена, хранилище ничего не принимает: что делать, сказано в документации о наблюдении."),
                     'clamp_max(max(evidencestore_chain_failed) + max(evidencestore_log_failed), 1) or (vector(-1) unless on() up{job="evidencestore"})',
                     mappings=words({-1: (T("no store", "нет хранилища"), "text"), 0: (T("whole", "цела"), GOOD), 1: (T("broken", "нарушена"), CRITICAL)}), thresholds=steps(*bad)),
            tile(T("Collectors that went silent", "Замолчали сборщики"), T("Sources whose collector has not been in touch. Records wait on its machine.", "Источники, чей сборщик не выходит на связь. Записи ждут на его машине."),
                     "sum(evidencestore_source_contact_lost)", mappings=words({0: (T("none", "нет"), GOOD)}), thresholds=steps(*bad)),
            tile(T("Broken receipts", "Битые квитанции"), T("Receipts whose signature or link does not fit: somebody changed or removed them. esverify names each.", "Квитанции, у которых не сходится подпись или связь: их меняли или удаляли. Каждую называет esverify."),
                     "sum(increase(evidencestore_gateway_problems_total[$__range]))", mappings=words({0: (T("none", "нет"), GOOD)}), thresholds=steps(*bad)),
            tile(T("Last time-stamp", "Последняя метка времени"), T("How long ago an outside service confirmed the time of the records.", "Как давно время записей подтвердила внешняя служба."),
                     "(time() - max(evidencestore_tsa_last_stamp_timestamp_seconds > 0)) or max(evidencestore_tsa_last_stamp_timestamp_seconds == 0) - 1", unit=AGO(),
                     mappings=words({-1: (T("none yet", "ещё не было"), "text")}), thresholds=steps((None, "text"), (7200, WARN), (86400, SERIOUS))),
            tile(T("Records received", "Принято записей"), T("Records that came to the store in this period.", "Сколько записей пришло в хранилище за период."), "sum(increase(evidencestore_records{%s}[$__range])) or vector(0)" % s),
            tile(T("Free disk space", "Свободно на диске"), T("On a full disk the store takes nothing. Records wait at the collectors.", "На полном диске хранилище ничего не принимает. Записи ждут у сборщиков."),
                     "min(evidencestore_disk_free_bytes / evidencestore_disk_size_bytes)", unit="percentunit", thresholds=steps((None, CRITICAL), (0.1, WARN), (0.2, "text"))),
        ),
        (11, [
            (24, grid(T("Sources", "Источники"), T("Everything that writes to the store. Last record and last contact: how long ago.", "Всё, что пишет в хранилище. Последняя запись и последняя связь — сколько времени назад."), [("source", T("Source", "Источник"))], [
                (T("Collector", "Сборщик"), "1 - max by (source) (evidencestore_source_contact_lost{%s})" % s, state(T("in touch", "на связи"), T("silent", "молчит"))),
                (T("Records in all", "Записей всего"), "sum by (source) (evidencestore_records{%s})" % s, ()),
                (T("In this period", "За период"), "sum by (source) (increase(evidencestore_records{%s}[$__range]))" % s, ()),
                (T("Last record", "Последняя запись"), "time() - max by (source) (evidencestore_source_last_record_timestamp_seconds{%s} > 0)" % s, ago()),
                (T("Last contact", "Последняя связь"), "time() - max by (source) (evidencestore_source_last_contact_timestamp_seconds{%s} > 0)" % s, ago()),
                (T("Broken receipts", "С нарушением"), "sum by (source) (increase(evidencestore_gateway_problems_total{%s}[$__range]))" % s, alarm(CRITICAL)),
                (T("Conflicts", "Противоречий"), "sum by (source) (increase(evidencestore_records_conflict_total{%s}[$__range]))" % s, alarm(CRITICAL)),
            ], sort=T("Records in all", "Записей всего"))),
        ]),
        (8, [
            (12, chart(T("Records received", "Принято записей"), T("All sources together.", "Все источники вместе."), [("sum(increase(evidencestore_records{%s}[$__interval]))" % s, "records")], [("records", BLUE, T("records", "записей"))], bars=True, decimals=0)),
            (12, chart(T("Records that wait at the collectors", "Записи ждут у сборщиков"), T("They wait when the store is down or slow. They are not lost.", "Ждут, когда хранилище не отвечает или не успевает. Они не потеряны."), [("sum(escollect_spool_pending_records)", "wait")], [("wait", BLUE, T("records", "записей"))], decimals=0)),
        ]),
        (9, [
            (12, chart(T("The log the database keeps for the collector", "Журнал, который база держит для сборщика"), T("At the limit (max_slot_wal_keep_size) the database drops it, and changes past the servers are lost.", "На пределе (max_slot_wal_keep_size) база его выбросит, и изменения мимо серверов потеряются."),
                       [("max(escollect_postgres_slot_retained_bytes)", "log")], [("log", BLUE, T("log", "журнал"))], unit="bytes")),
            (12, chart(T("Failed attempts", "Неудачные попытки"), T("Copies to the second place, time-stamps, witnesses. A few after a broken connection are normal.", "Копии во второе место, метки времени, свидетели. Несколько после обрыва связи — обычное дело."),
                       [("sum(increase(evidencestore_replica_errors_total[$__interval]))", "copy"), ("sum(increase(evidencestore_tsa_errors_total[$__interval]))", "stamp"), ("sum(increase(evidencestore_witness_errors_total[$__interval]))", "witness")],
                       [("copy", BLUE, T("copy", "копия")), ("stamp", ORANGE, T("time-stamp", "метка времени")), ("witness", AQUA, T("witness", "свидетель"))], bars=True, decimals=0)),
        ]),
    ), [variable("from", T("Source", "Источник"), "label_values(evidencestore_records, source)")])


PAGES = {"office": office, "models": models, "agents": agents, "store": store}


def built():
    """путь → текст файла."""
    global lang
    out = {}
    for lang in LANGS:
        for name, make in PAGES.items():
            out[os.path.join(OUT, lang, name + ".json")] = json.dumps(make(), ensure_ascii=False, indent=1) + "\n"
    return out


def exprs(value):
    if isinstance(value, dict):
        for k, v in value.items():
            if k in ("expr", "definition") and isinstance(v, str):
                yield v
            else:
                yield from exprs(v)
    elif isinstance(value, list):
        for v in value:
            yield from exprs(v)


NAME = r"(?:es(?:gate|view|mcp|approve|collect)|evidencestore)_[a-z0-9_]*[a-z0-9]"


def served():
    """Показатели, которые отдают программы: имена — из их кода."""
    names = set()
    for path in subprocess.run(["git", "-C", ROOT, "ls-files", "-co", "--exclude-standard", "internal", "cmd"], capture_output=True, text=True, check=True).stdout.split():
        if not path.endswith(".go") or path.endswith("_test.go") or not os.path.isfile(os.path.join(ROOT, path)):
            continue
        with open(os.path.join(ROOT, path), encoding="utf-8") as f:
            text = f.read()
        if "internal/metrics" in text:
            names |= set(re.findall('"(%s)"' % NAME, text))
    return names


def in_code():
    """Значения меток, какими их пишут программы: метка → множество. Панель
    называет их словами, и опечатка или вид, которого больше нет, показали бы
    человеку голую метку, а запрос с ними — вечный ноль."""
    def package(name):
        out = ""
        for f in sorted(os.listdir(os.path.join(ROOT, "internal", name))):
            if f.endswith(".go") and not f.endswith("_test.go"):
                with open(os.path.join(ROOT, "internal", name, f), encoding="utf-8") as g:
                    out += g.read()
        return out, dict(re.findall(r'^\s*(?:const )?(\w+)\s*=\s*"([^"]*)"', out, re.M))
    gate, words_ = package("llmgate")
    prints = package("fingerprint")[1]
    words_.update({k: prints[v] for k, v in re.findall(r"^\s*(\w+)\s*=\s*fingerprint\.(\w+)", gate, re.M)})

    def listed(name):
        return {words_.get(x, x.strip('"')) for x in re.search(r"\b%s\s*= \[\]\w+\{([^}]*)\}" % name, gate).group(1).split(", ")}
    core, causes_ = package("mcpcore")
    decisions = package("approver")[1]
    finds = listed("allFinds")
    return {"route": {words_["TelemetryRoute"], words_["BrowserRoute"]}, "to": {"cloud", "local"},
            "outcome": set(re.findall(r'\{"(\w+)", (?:Cause\w+|"")\}', core + package("mcpserver")[0])),
            "kind": finds | listed("tokenKinds"), "kind of private data": finds,
            "why": listed("refusals"), "why the own model": {words_["WhyUnreachable"], words_["WhyOverloaded"], words_["whySticky"]} | {"status " + n for n in listed("downStatuses")},
            "cause": {causes_[c] for c in re.findall(r'"refused", (Cause\w+)', core)}, "decision": {decisions["Allowed"], decisions["Denied"]}}


def check():
    bad = 0
    files = built()
    known = in_code()
    # Слова — у каждого значения, которое бывает, и ни у одного лишнего.
    lists = {"kind": "kind of private data", "why": "why"}
    seen = set()
    for title, by, names in NAMED:
        of = "why the own model" if "unreachable" in names else lists.get(by, by)
        seen.add(of)
        for word, odd in (("no words for", known[of] - set(names)), ("words for what never is:", set(names) - known[of])):
            for v in sorted(odd):
                bad += 1
                print("%s: %s %s=%r" % (title, word, by, v))
    assert seen == {"kind of private data", "why", "why the own model", "cause"}, seen
    for v in sorted(known["route"] - set(ROUTES)):
        bad += 1
        print("no words for the route %s of the gateway itself" % v)
    for path, text in files.items():
        try:
            with open(path, encoding="utf-8") as f:
                same = f.read() == text
        except OSError:
            same = False
        if not same:
            bad += 1
            print("%s: not what scripts/dashboards.py makes: run it" % os.path.relpath(path, ROOT))
        for p in json.loads(text)["panels"]:
            if p["type"] in ("stat", "bargauge") and p["fieldConfig"]["defaults"]["noValue"] != "—":
                bad += 1
                print("%s: %s: a word in place of a value that did not come" % (os.path.relpath(path, ROOT), p["title"]))
            for t in p.get("targets", []):
                if t["expr"].count("[$__interval]") != t["expr"].count("[$__interval] offset -$__interval"):
                    bad += 1
                    print("%s: %s: the newest part of the period would be missing" % (os.path.relpath(path, ROOT), p["title"]))
    labels, known = known, served()
    parts = {n + tail for n in known for tail in ("_bucket", "_sum", "_count")} | {"up"}
    asked = set()
    for text in files.values():
        for e in exprs(json.loads(text)):
            for label, values in re.findall(r'\b(to|outcome|kind|cause|decision)=~?"([^"$]*)"', e):
                for v in values.split("|"):
                    if v not in labels[label]:
                        bad += 1
                        print("%s: no program gives %s=%r" % (e, label, v))
            body = re.sub(r'"[^"]*"', '""', e)
            asked |= set(re.findall(r"\b((?:es[a-z]+|evidencestore)_[a-z0-9_]+)\b", body))
            for names, tail in re.findall(r'__name__=~"\(([a-z|]+)\)(_[a-z_]+)"', e):
                asked |= {n + tail for n in names.split("|")}
    for name in sorted(asked - known - parts):
        bad += 1
        print("%s: no program gives this number" % name)
    told = {}
    for page in ("monitoring.md", "graphs.md"):
        with open(os.path.join(ROOT, "docs", page), encoding="utf-8") as f:
            # «evidencestore_cosigner_…» — семейство, а не имя.
            told[page] = set(re.findall(r"\b(%s)\b(?!_)" % NAME, f.read()))
    for page, names in told.items():
        for name in sorted(names - known - parts):
            bad += 1
            print("docs/%s: %s: no program gives this number" % (page, name))
    for name in sorted(known - told["monitoring.md"]):
        bad += 1
        print("docs/monitoring.md does not say what %s is" % name)
    print("dashboards: %d files, %d numbers asked for" % (len(files), len(asked)))
    return 1 if bad else 0


def main():
    if "--exprs" in sys.argv:
        seen = {}
        for text in built().values():
            seen.update(dict.fromkeys(exprs(json.loads(text))))
        print("\n".join(seen))
        return 0
    if "--check" in sys.argv:
        return check()
    for path, text in built().items():
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        print(os.path.relpath(path, ROOT), len(text))
    return 0


if __name__ == "__main__":
    sys.exit(main())
