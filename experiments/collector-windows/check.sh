#!/usr/bin/env bash
# После crash.sh: пакет за всё время проверки из хранилища, esverify (на хосте
# и в самой Windows), сверка строк хранилища с файлами журнала.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
W="${WINVM:-$HOME/win-vm}"
E=$W/e2e
cd "$E"
FROM=$(cat from.txt); TO=$(cat to.txt); TO_AT=$(cat to_at.txt)
REST=$((135 - ($(date +%s) - TO_AT)))
if [ "$REST" -gt 0 ]; then echo "ждём метку времени, закрывающую окно: $REST с"; sleep "$REST"; fi
./bin/evidencestore stamp -config evidencestore.json >/dev/null
sleep 1.2
./bin/evidencestore stamp -config evidencestore.json >/dev/null
./bin/evidencestore proof -config evidencestore.json -from "$FROM" -to "$TO" -source win-app -dek -out window.json >proof.log 2>&1
rm -rf bodies && mkdir bodies
./bin/esverify -proof window.json -store-key "$(cat store.key)" -tsa-trust tsa-root.crt -from "$FROM" -to "$TO" -bodies bodies >esverify.txt 2>&1 &&
  echo "esverify на хосте: VERIFIED" || { echo "esverify на хосте: НЕ ПРОШЁЛ"; tail -5 esverify.txt; exit 1; }
./bin/esverify -proof window.json -store-key "$(cat store.key)" -tsa-trust tsa-root.crt -from "$FROM" -to "$TO" -json >esverify.json
# Тот же пакет — проверяющим под Windows, офлайн.
scp -q -P 2222 -i "$W/ssh/id_ed25519" -o StrictHostKeyChecking=no -o UserKnownHostsFile="$W/ssh/known_hosts" \
  window.json tsa-root.crt store.key es@127.0.0.1:C:/es/
"$HERE/win" "cd /d C:\\es && esverify.exe -proof window.json -store-key store.key -tsa-trust tsa-root.crt -from $FROM -to $TO > esverify-win.txt 2>&1 && echo esverify.exe в Windows: VERIFIED || echo esverify.exe в Windows: НЕ ПРОШЁЛ" | tr -d '\r'

python3 -I - "$E" <<'PY'
import json, os, re, sys
e = sys.argv[1]
rep = json.load(open(f"{e}/esverify.json"))
store = []
for name in os.listdir(f"{e}/bodies"):
    src, _, seq = name.rpartition("-")
    store.append((int(seq), open(f"{e}/bodies/{name}", "rb").read().rstrip(b"\r\n")))
store.sort()
files = {}
for name in sorted(os.listdir(f"{e}/files")):
    files[name] = [l.rstrip(b"\r") for l in open(f"{e}/files/{name}", "rb").read().split(b"\n") if l.rstrip(b"\r")]
in_files = [l for ls in files.values() for l in ls]
print(f"строк в файлах журнала после всех перезагрузок: {len(in_files)} ({', '.join(f'{n}: {len(l)}' for n, l in files.items())})")
print(f"записей в хранилище: {len(store)}; пропусков в нумерации: {rep.get('holes') or 'нет'}")
bodies = [b for _, b in store]
seen, dups = set(), []
for q, b in store:
    if b in seen:
        dups.append((q, b))
    seen.add(b)
missing = [l for l in in_files if l not in seen]
extra = [b for b in bodies if b not in set(in_files)]
odd = [(q, b) for q, b in store if not re.match(rb"^seq=\d+ pid=\d+ time=\S+$", b)]
print(f"задвоено в хранилище: {len(dups)}")
for q, b in dups[:5]:
    print("   ", q, b[:80])
print(f"есть в файлах, нет в хранилище (потеря): {len(missing)}")
for l in missing[:5]:
    print("   ", l[:80])
print(f"есть в хранилище, нет в файлах (Windows не сохранила, сборщик успел прочитать): {len(extra)}")
print(f"записей не вида строки журнала (обрывки, нули): {len(odd)}")
for q, b in odd[:8]:
    print("   ", q, repr(b[:60]), f"({len(b)} байт)")
nums = sorted(int(re.match(rb"seq=(\d+)", b).group(1)) for b in seen if re.match(rb"seq=\d+ ", b))
if nums:
    holes = [n for n in range(nums[0], nums[-1] + 1) if n not in set(nums)]
    print(f"номера строк приложения в хранилище: {nums[0]}–{nums[-1]}, из них отсутствует {len(holes)}{': ' + str(holes[:12]) if holes else ''}")
ok = not dups and not missing
print("ИТОГ:", "каждая строка из файлов журнала лежит в хранилище ровно один раз" if ok else "ЕСТЬ РАСХОЖДЕНИЯ")
sys.exit(0 if ok else 1)
PY
