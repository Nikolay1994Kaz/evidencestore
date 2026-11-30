#!/usr/bin/env python3
"""Журнал регистрации 1С (текстовый формат «1CV8LOG(ver 2.0)») для демо.

  lgp.py cut    — «подчистка»: вырезать из файлов .lgp транзакции пользователя,
                  в которых есть заданное событие (так поступил бы тот, кто
                  заметает след и имеет доступ к каталогу журнала);
  lgp.py report — расследование: события из тел, которые esverify проверил и
                  выписал из хранилища, против журнала 1С на диске.

Формат: словарь 1Cv8.lgf (пользователи, компьютеры, приложения, события,
объекты метаданных — каждому номер) и записи *.lgp, которые ссылаются на
словарь номерами. Значение — {список}, "строка" (кавычка внутри удвоена) или
голый токен; записи разделены запятой и переводом строки.

Разбор — для демо: проверен на журнале учебной платформы 8.3.27, на двух
сотнях событий. В продукт он в таком виде не идёт.
"""
import argparse
import glob
import json
import os
import re
import sys
import xml.etree.ElementTree as ET

REC = re.compile(r"^\{\d{14},", re.M)  # начало записи: {ГГГГММДДЧЧММСС,
ENTRY = re.compile(r"^\{\d+,", re.M)  # начало строки словаря


def scan(text, i):
    """Значение-список с позиции i (там «{»); возвращает (список, позиция после «}»)."""
    out = []
    i += 1
    while True:
        c = text[i]
        if c == "{":
            v, i = scan(text, i)
            out.append(v)
        elif c == '"':
            buf, j = [], i + 1
            while True:
                k = text.index('"', j)
                if text[k + 1 : k + 2] == '"':  # удвоенная кавычка — кавычка в строке
                    buf.append(text[j : k + 1])
                    j = k + 2
                else:
                    buf.append(text[j:k])
                    break
            out.append("".join(buf))
            i = k + 1
        elif c == "}":
            return out, i + 1
        elif c in ",\r\n\t ":
            i += 1
        else:
            j = i
            while text[j] not in ",}\r\n":
                j += 1
            out.append(text[i:j])
            i = j


def records(text):
    """Записи журнала: (начало, конец, значение). Оборванная последняя запись не выдаётся."""
    m = REC.search(text)
    while m:
        try:
            v, j = scan(text, m.start())
        except (IndexError, ValueError):
            return
        yield m.start(), j, v
        m = REC.search(text, j)


class Dictionary:
    def __init__(self, text):
        self.users, self.comps, self.apps, self.events, self.meta = {}, {}, {}, {}, {}
        for m in ENTRY.finditer(text):
            try:
                v, _ = scan(text, m.start())
            except (IndexError, ValueError):
                continue
            kind = v[0]
            if kind == "1" and len(v) >= 4:
                self.users[v[3]] = v[2]
            elif kind == "2" and len(v) >= 3:
                self.comps[v[2]] = v[1]
            elif kind == "3" and len(v) >= 3:
                self.apps[v[2]] = v[1]
            elif kind == "4" and len(v) >= 3:
                self.events[v[2]] = v[1]
            elif kind == "5" and len(v) >= 4 and v[2]:  # объект сначала пишется без имени
                self.meta[v[3]] = v[2]


# Поля записи по порядку: время, статус транзакции, транзакция, пользователь,
# компьютер, приложение, соединение, событие, важность, комментарий, объект
# метаданных, данные, представление данных, …
def event(v, d):
    return {
        "ts": v[0],
        "tx": tuple(v[2]),
        "user": d.users.get(v[3], ""),
        "app": d.apps.get(v[5], v[5]),
        "event": d.events.get(v[7], v[7]),
        "comment": v[9],
        "meta": d.meta.get(v[10], ""),
        "pres": v[12],
    }


def key(v):
    """Запись без буквы статуса транзакции: 1С правит её на месте после фиксации."""
    return json.dumps([v[0]] + v[2:], ensure_ascii=False)


def read(path):
    return open(path, "rb").read().decode("utf-8")


def lgp_files(d):
    return sorted(glob.glob(os.path.join(d, "*.lgp")))


# --------------------------------------------------------------------- cut


def cut(args):
    d = Dictionary(read(os.path.join(args.dir, "1Cv8.lgf")))
    removed = 0
    for path in lgp_files(args.dir):
        text = read(path)
        recs = list(records(text))
        if not recs:
            continue
        # Транзакции пользователя, в которых есть искомое событие.
        doomed = set()
        for _, _, v in recs:
            e = event(v, d)
            if e["user"] == args.user and e["event"] == args.event and e["tx"] != ("0", "0"):
                doomed.add((v[3], e["tx"]))
        keep = [text[a:b] for a, b, v in recs if (v[3], tuple(v[2])) not in doomed]
        removed += len(recs) - len(keep)
        head = text[: recs[0][0]]
        # Тот же файл, новое содержимое: как правка в текстовом редакторе.
        with open(path, "wb") as f:
            f.write((head + ",\r\n".join(keep)).encode("utf-8"))
    print(removed)


# ------------------------------------------------------------------ report

EVENTS = {
    "_$Data$_.New": "создание",
    "_$Data$_.Update": "изменение",
    "_$Data$_.Delete": "УДАЛЕНИЕ",
    "Улики.ПередУдалением": "сохранён перед удалением",
    "_$InfoBase$_.EventLogSettingsUpdate": "настройка журнала изменена",
    "_$InfoBase$_.EventLogReduce": "журнал сокращён",
}
APPS = {"1CV8": "клиент 1С", "1CV8C": "клиент 1С", "ODataConnection": "OData", "Designer": "конфигуратор"}


def bodies(d, source):
    """Тела источника по порядку номеров, как их выписал esverify -bodies."""
    out = []
    for name in os.listdir(d):
        src, _, seq = name.rpartition("-")
        if src == source and seq.isdigit():
            out.append((int(seq), name))
    return [open(os.path.join(d, name), "rb").read().decode("utf-8").rstrip("\r\n") for _, name in sorted(out)]


def local(tag):
    return tag.rsplit("}", 1)[-1]


def show_object(xml):
    """Удалённый объект по-человечески: реквизиты и строки табличных частей."""
    root = ET.fromstring(xml)
    lines = [f"    {local(root.tag)}"]
    for el in root:
        if len(el):
            cells = ", ".join(f"{local(c.tag)} = {c.text or ''}" for c in el)
            lines.append(f"      строка «{local(el.tag)}»: {cells}")
        else:
            lines.append(f"      {local(el.tag)} = {el.text or ''}")
    return "\n".join(lines)


def report(args):
    lines = bodies(args.bodies, args.journal_source)
    d = Dictionary("\n".join(bodies(args.bodies, args.dict_source)))
    stored = [v for _, _, v in records("\n".join(lines))]
    disk = set()
    for path in lgp_files(args.dir):
        disk.update(key(v) for _, _, v in records(read(path)))

    # Исход транзакции — из записи фиксации или отмены с тем же номером.
    outcome = {}
    for v in stored:
        ev = d.events.get(v[7], v[7])
        if ev in ("_$Transaction$_.Commit", "_$Transaction$_.Rollback"):
            outcome[(v[3], tuple(v[2]))] = ev.rsplit(".", 1)[1]

    print(f"{'время':<9} {'пользователь':<14} {'откуда':<10} {'событие':<25} {'объект':<51} в журнале 1С сейчас")
    removed, restore = [], []
    for v in stored:
        e = event(v, d)
        if e["event"] not in EVENTS:
            continue
        there = key(v) in disk
        t = e["ts"]
        # «Документ.Заказ» + «Заказ 000000001 от …» — вид объекта дважды: оставить один.
        kind, _, name = e["meta"].partition(".")
        if not e["pres"]:
            obj = e["meta"]
        elif name and e["pres"].startswith(name):
            obj = f"{kind} «{e['pres']}»"
        else:
            obj = f"{e['meta']} «{e['pres']}»"
        note = ""
        if e["tx"] != ("0", "0") and outcome.get((v[3], e["tx"])) == "Rollback":
            note = " (транзакция отменена)"
        print(
            f"{t[8:10]}:{t[10:12]}:{t[12:14]}  {e['user'] or '—':<14} {APPS.get(e['app'], e['app']):<10} "
            f"{EVENTS[e['event']]:<25} {obj[:51]:<51} {'есть' if there else 'ВЫРЕЗАНО'}{note}"
        )
        if not there:
            removed.append(e)
            if e["event"] == "Улики.ПередУдалением":
                restore.append(json.loads(e["comment"]))

    gone = sum(1 for v in stored if key(v) not in disk)
    print()
    print(f"строк журнала в хранилище: {len(lines)}, из них записей журнала: {len(stored)}; все проверены esverify")
    print(f"из них в журнале 1С на диске сейчас нет: {gone} (с началом и концом транзакций)")

    os.makedirs(args.restore_dir, exist_ok=True)
    names = []
    for n, o in enumerate(restore, 1):
        name = f"{args.prefix}{n}.xml"
        with open(os.path.join(args.restore_dir, name), "w", encoding="utf-8") as f:
            f.write(o["object_xml"])
        names.append(name)
        print()
        print(f"удалённый объект {n}: {o['type']} «{o['presentation']}», удалил {o['user']}, {o['time']}")
        print(show_object(o["object_xml"]))
    with open(os.path.join(args.restore_dir, f"{args.prefix}files.txt"), "w", encoding="utf-8") as f:
        f.write("".join(n + "\n" for n in names))
    deleted = [e for e in removed if e["event"] == "_$Data$_.Delete"]
    if len(deleted) != args.expect_removed or len(restore) != args.expect_removed:
        sys.exit(
            f"ОШИБКА: ждали {args.expect_removed} вырезанных удалений с сохранённым объектом;"
            f" удалений {len(deleted)}, сохранённых объектов {len(restore)}"
        )


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("cut")
    c.add_argument("--dir", required=True, help="каталог 1Cv8Log")
    c.add_argument("--user", required=True)
    c.add_argument("--event", default="_$Data$_.Delete")
    c.set_defaults(fn=cut)
    r = sub.add_parser("report")
    r.add_argument("--bodies", required=True, help="каталог esverify -bodies")
    r.add_argument("--dict-source", required=True)
    r.add_argument("--journal-source", required=True)
    r.add_argument("--dir", required=True, help="каталог 1Cv8Log: журнал 1С на диске сейчас")
    r.add_argument("--restore-dir", required=True, help="куда положить XML удалённых объектов")
    r.add_argument("--prefix", default="restore-")
    r.add_argument("--expect-removed", type=int, default=0)
    r.set_defaults(fn=report)
    args = p.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()
