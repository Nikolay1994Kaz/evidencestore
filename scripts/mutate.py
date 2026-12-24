#!/usr/bin/env python3
"""Мутационная проверка тестов: портит код по одному месту и ждёт, что
тесты упадут. Выживший мутант = свойство, которое тесты не стерегут.

    python3 scripts/mutate.py keyring          # все мутации пакета
    python3 scripts/mutate.py keyring M1a M6   # только выбранные

В наборе "run" (по желанию) — регулярное выражение go test -run: тогда
идут только эти тесты пакетов набора.

Мутация — точная замена строки. Строка не нашлась ровно один раз — мутация
устарела: код поменялся, и её надо обновить. Все устаревшие мутации набора
называются сразу, до первого прогона; остальные идут своим чередом, а код
выхода — не ноль. Раньше скрипт останавливался на первой такой, и всё, что
стояло в наборе после неё, не прогонялось (P-398).
Компиляционная ошибка мутанта засчитывается как «не собрался», а не как
«пойман»: такой мутант ничего не говорит о тестах.

Вывод тестов читается с заменой байтов не из UTF-8: упавший тест мутанта
может напечатать испорченную строку, и прежде скрипт падал на ней, не
прогнав остаток набора (P-798).
"""
import json, os, pathlib, signal, subprocess, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SETS = ROOT / "scripts" / "mutations"
# Детектору гонок нужен cgo и компилятор C: на Windows в CI набор гоняют без
# него (MUTATE_NO_RACE=1).
RACE = [] if os.environ.get("MUTATE_NO_RACE") == "1" else ["-race"]

def leftovers():
    """Мутанты, оставшиеся в дереве после убитого прогона."""
    found = []
    for spec_path in SETS.glob("*.json"):
        for m in json.loads(spec_path.read_text(encoding="utf-8"))["mutations"]:
            try:
                src = (ROOT / m["file"]).read_text(encoding="utf-8")
            except OSError:
                continue  # файла нет — мутанта в нём нет; мутацию назовёт её набор
            if m["new"] and m["new"] in src and m["old"] not in src:
                found.append(f'{spec_path.name}: {m["name"]} в {m["file"]}')
    return found


def found(m):
    """Сколько раз строка мутации есть в её файле; нет файла — ноль."""
    try:
        return (ROOT / m["file"]).read_text(encoding="utf-8").count(m["old"])
    except OSError:
        return 0


def run(pkg, only):
    left = leftovers()
    if left:
        sys.exit("в дереве остался мутант — сначала верни код:\n  " + "\n  ".join(left))
    spec = json.loads((SETS / f"{pkg}.json").read_text(encoding="utf-8"))
    chosen = [m for m in spec["mutations"] if not only or any(m["name"].startswith(o + " ") for o in only)]
    # Устаревшие — все разом и до прогона: о них узнают сразу, а не через
    # часы, и одна такая не прячет остальной набор.
    stale = [m for m in chosen if found(m) != 1]
    for m in stale:
        print(f'УСТАРЕЛ    {m["name"]}: строка найдена {found(m)} раз в {m["file"]} — обнови мутацию', flush=True)
    # "run" — только тесты, которые стерегут набор: пакет хранилища целиком
    # идёт минуты, а мутанту квитанций нужны его тесты квитанций.
    only_tests = ["-run", spec["run"]] if spec.get("run") else []
    # Без мутантов тесты обязаны быть зелёными: красный тест «ловит» любого
    # мутанта, и прогон врёт (так было 11.10 со снимком дерева посреди правки).
    base = subprocess.run(["go", "test"] + RACE + ["-count=1"] + only_tests + spec["packages"],
                          cwd=ROOT, capture_output=True, text=True, errors="replace", timeout=600)
    if base.returncode != 0:
        fails = [l.strip() for l in (base.stdout + base.stderr).splitlines() if l.startswith("--- FAIL")]
        sys.exit("тесты красные и без мутантов — прогон не начат: " + ", ".join(dict.fromkeys(fails))[:300])
    caught = survived = broken = 0
    for m in chosen:
        if m in stale:
            continue
        name = m["name"]
        path = ROOT / m["file"]
        src = path.read_text(encoding="utf-8")
        path.write_text(src.replace(m["old"], m["new"]), encoding="utf-8")
        # Убьют скрипт сигналом — код вернётся: finally при SIGTERM не сработал бы.
        restore = lambda *_: (path.write_text(src, encoding="utf-8"), sys.exit(130))
        signal.signal(signal.SIGTERM, restore)
        signal.signal(signal.SIGINT, restore)
        try:
            # Сначала только сборка (с тестами): любая ошибка компиляции —
            # «не собрался», а не «пойман». Раньше смотрели текст ошибки vet и
            # пропускали, например, «imported and not used». Собирается то же,
            # что пойдёт дальше (с -race): второй раз не собирать.
            build = subprocess.run(["go", "test"] + RACE + ["-count=1", "-run", "^$"] + spec["packages"],
                                   cwd=ROOT, capture_output=True, text=True, errors="replace", timeout=600)
            if build.returncode != 0:
                broken += 1
                print(f"НЕ СОБРАЛСЯ {name}")
                continue
            try:
                # Сначала пакет самого мутанта: пойман там — остальные не нужны.
                own = "./" + str(pathlib.PurePosixPath(m["file"]).parent) + "/"
                for pkgs in ([p for p in spec["packages"] if p == own], [p for p in spec["packages"] if p != own]):
                    if pkgs:
                        r = subprocess.run(["go", "test"] + RACE + ["-count=1", "-failfast"] + only_tests + pkgs,
                                           cwd=ROOT, capture_output=True, text=True, errors="replace", timeout=600)
                        if r.returncode != 0:
                            break
            except subprocess.TimeoutExpired:
                # Тесты не уложились в 10 минут: мутант их подвесил или
                # замедлил в разы (R3 — каждый проход копии заново целиком).
                # Такую регрессию тоже видно — засчитывается как пойманный.
                r = subprocess.CompletedProcess([], 1, "--- FAIL: таймаут 10 минут", "")
        finally:
            path.write_text(src, encoding="utf-8")
        if r.returncode != 0:
            caught += 1
            fails = [l.strip() for l in (r.stdout + r.stderr).splitlines()
                     if l.startswith("--- FAIL") or "DATA RACE" in l or l.startswith("panic:")]
            print(f"пойман     {name}: {', '.join(dict.fromkeys(fails))[:140]}")
        else:
            survived += 1
            print(f"ВЫЖИЛ      {name}")
    print(f"итого: поймано {caught}, выжило {survived}, не собралось {broken}, устарело {len(stale)}")
    return survived == 0 and broken == 0 and not stale

if __name__ == "__main__":
    ok = run(sys.argv[1], sys.argv[2:])
    sys.exit(0 if ok else 1)
