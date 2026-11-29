#!/usr/bin/env bash
# Проверка сборщика под Windows на живой машине с внезапным выключением.
#
# Круг: «приложение» в Windows пишет журнал (держит его открытым, как логгер
# .NET), сборщик читает его и шлёт в хранилище на хосте; в случайный момент
# виртуальная машина убивается (docker kill -s KILL: QEMU умирает мгновенно —
# всё, что Windows держала в памяти и не отдала диску, пропало). Машина
# поднимается, перед следующим кругом приложение само ротирует журнал.
#
# После всех кругов сборщик дочитывает один, и сверяется: каждая строка, что
# есть в файлах журнала после всех перезагрузок, лежит в хранилище ровно один
# раз. Строки, которые в хранилище есть, а в файлах нет, — не потеря
# сборщика: их не успела сохранить сама Windows (приложение пишет без сброса
# на диск), а сборщик успел прочитать и доставить.
#
# Чего это не изображает: потерю кэша самого диска. Записи, которые Windows
# уже отдала виртуальному диску, переживают убийство QEMU.
#
#   crash.sh [кругов]      (по умолчанию 5)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
W="${WINVM:-$HOME/win-vm}"
E=$W/e2e
ROUNDS=${1:-5}
win() { "$HERE/win" "$@"; }
note() { printf '%s  %s\n' "$(date +%T)" "$*"; }
wait_ssh() {
  for _ in $(seq 60); do
    if win "echo up" 2>/dev/null | grep -q up; then return 0; fi
    sleep 5
  done
  echo "ОШИБКА: Windows не ответила по SSH за 5 минут" >&2; exit 1
}
max_seq() {
  "$E/bin/evidencestore" status -config "$E/evidencestore.json" |
    python3 -I -c 'import json,sys; print(next((s["max_seq"] for s in json.load(sys.stdin)["sources"] if s["name"]=="win-app"), 0))'
}
# Долгие процессы в Windows живут, пока жива сессия SSH, из которой запущены.
start_collector() {
  "$HERE/win" "cd /d C:\\es && escollect.exe -config C:\\es\\collector.json >> C:\\es\\collector.log 2>&1" >/dev/null 2>&1 &
  COLLECTOR=$!
}
start_writer() {
  "$HERE/win" "powershell -NoProfile -ExecutionPolicy Bypass -File C:\\es\\writer.ps1 -IntervalMs 40" >/dev/null 2>&1 &
  WRITER=$!
}

cd "$E"
FROM=${FROM:-$(date -u +%FT%T.%NZ)}
echo "$FROM" >"$E/from.txt"
for k in $(seq "$ROUNDS"); do
  wait_ssh
  start_collector
  sleep 3
  if [ "$k" -gt 1 ]; then
    # Приложение ротирует журнал само: прежний файл закрыт (машина
    # перезагружалась), сборщик держит его открытым и переименованию не мешает.
    win "ren C:\\logs\\app.log app.log.$k" || note "круг $k: журнал не переименован"
  fi
  start_writer
  T=$((12 + RANDOM % 25))
  note "круг $k: приложение пишет, сборщик работает; выключение через $T с"
  sleep "$T"
  note "круг $k: в хранилище $(max_seq) строк; машина выключается"
  docker kill -s KILL es-win >/dev/null
  wait "$COLLECTOR" "$WRITER" 2>/dev/null || true
  docker start es-win >/dev/null
done

wait_ssh
note "последний запуск: приложение молчит, сборщик дочитывает"
start_collector
prev=-1
for _ in $(seq 120); do
  cur=$(max_seq)
  [ "$cur" = "$prev" ] && [ "$cur" -gt 0 ] && same=$((${same:-0} + 1)) || same=0
  [ "${same:-0}" -ge 8 ] && break
  prev=$cur
  sleep 1
done
note "в хранилище $(max_seq) строк; сборщик останавливается"
win "taskkill /im escollect.exe /f" >/dev/null 2>&1 || true
wait "$COLLECTOR" 2>/dev/null || true
"$E/bin/evidencestore" stamp -config "$E/evidencestore.json" >/dev/null
sleep 1.5
date -u +%FT%T.%NZ >"$E/to.txt"
date +%s >"$E/to_at.txt"

rm -rf "$E/files" && mkdir -p "$E/files"
scp -q -P 2222 -i "$W/ssh/id_ed25519" -o StrictHostKeyChecking=no -o UserKnownHostsFile="$W/ssh/known_hosts" \
  'es@127.0.0.1:C:/logs/app.log*' "$E/files/"
scp -q -P 2222 -i "$W/ssh/id_ed25519" -o StrictHostKeyChecking=no -o UserKnownHostsFile="$W/ssh/known_hosts" \
  'es@127.0.0.1:C:/es/collector.log' "$E/collector-win.log"
note "файлы журнала после всех перезагрузок: $(ls "$E/files" | tr '\n' ' ')"
