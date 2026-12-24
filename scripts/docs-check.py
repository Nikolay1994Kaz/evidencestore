#!/usr/bin/env python3
"""Проверка документации: то, что ломается молча.

  python3 scripts/docs-check.py

- ссылки страниц ведут на файл, который есть, и на заголовок, который есть;
  ссылки на свой же репозиторий на GitHub (blob/master) — тоже, и те, что
  стоят в программах, скриптах и заметках к выпускам: на них уже ссылаются;
- каждая страница docs/ есть в указателе docs/README.md;
- каждый флаг программы есть в docs/cli.md, и лишних там нет;
- примеры JSON разбираются, кавычки ``` закрыты;
- у каждой таблицы есть шапка с именами столбцов, и столбцов в строке столько
  же, сколько в ней: строка, выпавшая из таблицы, на GitHub видна текстом с
  чертами.

Код возврата 1 — есть что чинить.
"""
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SELF = "https://github.com/Nikolay1994Kaz/evidencestore"
bad = 0


def say(where, what):
    global bad
    bad += 1
    print(f"{where}: {what}")


def read(path):
    with open(os.path.join(ROOT, path), encoding="utf-8-sig") as f:
        return f.read()


def files():
    """Файлы репозитория и новые, ещё не добавленные; без того, что не выпускается."""
    out = subprocess.run(["git", "-C", ROOT, "ls-files", "-co", "--exclude-standard"], capture_output=True, text=True, check=True).stdout
    return [f for f in out.splitlines() if os.path.isfile(os.path.join(ROOT, f))]


def prose(text, where):
    """Текст без блоков кода; блоки JSON — отдельно, с номером строки."""
    out, blocks, fence, lang, start, block = [], [], None, "", 0, []
    for n, line in enumerate(text.split("\n"), 1):
        m = re.match(r"\s*(`{3,}|~{3,})\s*(\S*)", line)
        if m and fence is None:
            fence, lang, start, block = m.group(1)[:3], m.group(2), n, []
            out.append("")
        elif m and line.strip().startswith(fence) and not m.group(2):
            if lang == "json":
                blocks.append((start, "\n".join(block)))
            fence = None
            out.append("")
        elif fence:
            block.append(line)
            out.append("")
        else:
            out.append(line)
    if fence:
        say(f"{where}:{start}", "a code block that is not closed")
    return "\n".join(out), blocks


def slug(head):
    """Якорь заголовка, как его делает GitHub."""
    head = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", head)
    head = re.sub(r"[`*]|<[^>]+>", "", head).strip().lower()
    return "".join(c for c in head if c.isalnum() or c in " -_").replace(" ", "-")


PAGES = {}


def page(path):
    """Проза, блоки JSON и якоря страницы."""
    if path not in PAGES:
        text, blocks = prose(read(path), path)
        anchors, seen = set(), {}
        for line in text.split("\n"):
            m = re.match(r"#{1,6}\s+(.*?)\s*#*$", line)
            if m:
                s = slug(m.group(1))
                n = seen.get(s, 0)
                seen[s] = n + 1
                anchors.add(s if n == 0 else f"{s}-{n}")
            anchors.update(re.findall(r'<a (?:id|name)="([^"]+)"', line))
        PAGES[path] = text, blocks, anchors
    return PAGES[path]


def check_target(where, path, anchor):
    """path — от корня репозитория."""
    full = os.path.join(ROOT, path)
    if not os.path.exists(full):
        say(where, f"no such file: {path}")
    elif anchor and path.endswith(".md") and anchor not in page(path)[2]:
        say(where, f"no such heading: {path}#{anchor}")


def own(url):
    """Ссылка на ветку master своего репозитория — путь и якорь; иначе None."""
    m = re.match(re.escape(SELF) + r"/(?:blob|tree)/master/([^#?)]*)(?:#(.*))?$", url)
    if m:
        return m.group(1).rstrip("/"), m.group(2) or ""
    m = re.match(re.escape(SELF) + r"/?#(.+)$", url)  # страница репозитория показывает README
    return ("README.md", m.group(1)) if m else None


def links(pages):
    for p in pages:
        for n, line in enumerate(page(p)[0].split("\n"), 1):
            line = re.sub(r"`[^`]*`", "``", line)
            found = re.findall(r"\]\(<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\)", line) + re.findall(r'(?:href|src|srcset)="([^"]+)"', line)
            for u in found:
                where = f"{p}:{n}"
                if re.match(r"[a-z][a-z0-9+.-]*:", u):
                    if own(u):
                        check_target(where, *own(u))
                    continue
                f, _, a = u.partition("#")
                check_target(where, os.path.normpath(os.path.join(os.path.dirname(p), f)) if f else p, a)


def links_in_code(all_files):
    for f in all_files:
        if f.endswith((".md", ".svg", ".png")) or f.endswith("_test.go") or f == "scripts/docs-check.py":
            continue
        try:
            text = read(f)
        except (UnicodeDecodeError, OSError):
            continue
        for n, line in enumerate(text.split("\n"), 1):
            for u in re.findall(re.escape(SELF) + r"(?:/blob/master/[A-Za-z0-9_./#-]*|/?#[a-z0-9-]+)", line):
                if own(u.rstrip(".")):
                    check_target(f"{f}:{n}", *own(u.rstrip(".")))
            for path, a in re.findall(r"(?<![\w/.-])(docs/[A-Za-z0-9_/-]+\.md)(?:#([a-z0-9_-]+))?", line):
                if re.search(r"/blob/v[0-9]", line):
                    continue
                check_target(f"{f}:{n}", path, a)


def index(all_files):
    text = page("docs/README.md")[0]
    for f in all_files:
        if re.fullmatch(r"docs/[^/]+\.md", f) and f != "docs/README.md" and f"]({f[5:]}" not in text:
            say("docs/README.md", f"the index does not name {f}")


# Флаги, имена которых программа складывает из частей: в коде их строкой нет.
MADE = {
    "esme": {"no-claude-code", "no-codex"},
}


def flags(all_files):
    text = read("docs/cli.md")
    sections = dict(re.findall(r"(?ms)^## (es\w+|evidencestore)\n(.*?)(?=^## |\Z)", text))
    programs = sorted({f.split("/")[1] for f in all_files if re.match(r"cmd/[^/]+/.*\.go$", f)})
    for prog in programs:
        if prog not in sections:
            say("docs/cli.md", f"no section on {prog}")
            continue
        code = set(MADE.get(prog, ()))
        for f in all_files:
            if f.startswith(f"cmd/{prog}/") and f.endswith(".go") and not f.endswith("_test.go"):
                src = read(f)
                kinds = "Bool|String|Int|Int64|Uint|Uint64|Float64|Duration"
                code |= set(re.findall(rf'\b\w+\.(?:{kinds})\(\s*"([a-z][a-z0-9-]*)",', src))
                code |= set(re.findall(rf'\b\w+\.(?:(?:{kinds}|Text)?Var|Func|BoolFunc)\(\s*(?:&?[\w.]+(?:\([^()]*\))?,\s*)?"([a-z][a-z0-9-]*)",', src))
        named = set()
        for span in re.findall(r"`([^`\n]+)`|^((?:es|sudo|\./)[^\n]*)$", sections[prog], re.M):
            named |= set(re.findall(r"(?<![\w-])-([a-z][a-z0-9-]*)", " ".join(span)))
        for x in sorted(code - named - {"version", "h", "help"}):
            say("docs/cli.md", f"{prog} has the flag -{x}, and the page does not name it")
        for x in sorted(named - code - {"version", "h"}):
            say("docs/cli.md", f"the page gives {prog} the flag -{x}, and the program does not have it")


def tables(pages):
    cells = lambda line: len(re.sub(r"`[^`]*`|\\\|", "", line).strip().strip("|").split("|"))
    for p in pages:
        width, lines = 0, page(p)[0].split("\n") + [""]
        for n, line in enumerate(lines[:-1], 1):
            if not line.lstrip().startswith("|"):
                width = 0
            elif not width:
                width = cells(line)
                if re.fullmatch(r"[|\s]*", line):
                    say(f"{p}:{n}", "the columns of the table have no names")
                if not re.fullmatch(r"\s*\|(\s*:?-+:?\s*\|)+\s*", lines[n]):
                    say(f"{p}:{n}", "a row of a table without the head of the table")
                    width = -1
            elif width > 0 and cells(line) != width:
                say(f"{p}:{n}", f"{cells(line)} columns in a table of {width}")


def examples(pages):
    for p in pages:
        for n, block in page(p)[1]:
            if "…" in block or "..." in block:
                continue
            try:
                json.loads(block)
            except ValueError as e:
                try:  # несколько настроек подряд, без фигурных скобок вокруг
                    json.loads("{" + block.strip().rstrip(",") + "}")
                except ValueError:
                    try:  # по объекту на строку
                        for line in block.strip().split("\n"):
                            json.loads(line)
                    except ValueError:
                        say(f"{p}:{n}", f"the JSON example does not parse: {e}")


def main():
    all_files = files()
    pages = [f for f in all_files if f.endswith(".md")]
    links(pages)
    links_in_code(all_files)
    index(all_files)
    flags(all_files)
    examples([p for p in pages if not p.startswith("docs/dev/")])
    tables([p for p in pages if not p.startswith("docs/dev/")])
    print(f"docs-check: {len(pages)} pages, {'all is well' if not bad else f'{bad} to fix'}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
