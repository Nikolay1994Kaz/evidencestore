#!/usr/bin/env bash
# Подготовка сквозной проверки: хранилище на хосте (Linux), сборщик — в
# виртуальной машине Windows. Всё прежнее состояние проверки стирается.
#
# Хранилище слушает на адресе моста Docker (172.17.0.1): машина Windows ходит
# к нему через сеть контейнера. Программы для Windows собираются здесь же, из
# текущего дерева.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
W="${WINVM:-$HOME/win-vm}"
E=$W/e2e # короткий путь: в каталоге лежит сокет хранилища
HOSTIP=${HOSTIP:-172.17.0.1}
PORT=${PORT:-18460}
SCP=(scp -q -P 2222 -i "$W/ssh/id_ed25519" -o StrictHostKeyChecking=no -o UserKnownHostsFile="$W/ssh/known_hosts")

# Прежнее хранилище этой проверки — остановить (ищем по рабочему каталогу).
for pid in $(pgrep -x evidencestore || true); do
  [ "$(readlink "/proc/$pid/cwd")" = "$E" ] && kill "$pid"
done
sleep 1
rm -rf "$E"
mkdir -p "$E/bin" "$E/win"
(cd "$ROOT" && go build -o "$E/bin/" ./cmd/evidencestore ./cmd/esverify &&
  GOOS=windows GOARCH=amd64 go build -o "$E/win/" ./cmd/escollect ./cmd/esverify)

cd "$E"
./bin/evidencestore dev-pki -out pki -source win-app -host "$HOSTIP" -host 127.0.0.1 >/dev/null
cat >evidencestore.json <<EOF
{
  "data_dir": "data",
  "roots_dir": "roots",
  "listen": "$HOSTIP:$PORT",
  "tls": {"cert": "pki/server.crt", "key": "pki/server.key", "client_ca": "pki/ca.crt"},
  "chain": {"tick": "200ms", "promise_mmd": "1m"},
  "tsa": {"url": "local", "every": "1h"},
  "demo": true,
  "keys": {"min_wait": "1s", "backup_dir": "keyring-backup", "roots_mirror_dir": "roots-mirror"},
  "sources": [
    {"name": "win-app", "content_type": "text/log", "retention_months": 36}
  ]
}
EOF
mkdir -p keyring-backup roots-mirror
./bin/evidencestore init -config evidencestore.json | tail -1 >store.key
(setsid ./bin/evidencestore serve -config evidencestore.json >server.log 2>&1 &)
for _ in $(seq 50); do [ -S data/admin.sock ] && break; sleep 0.1; done
./bin/evidencestore stamp -config evidencestore.json >/dev/null # метка до первой строки
./bin/evidencestore tsa-root -config evidencestore.json -out tsa-root.crt >/dev/null 2>&1
cat >collector.json <<EOF
{
  "server": "https://$HOSTIP:$PORT",
  "ca": "ca.crt", "cert": "win-app.crt", "key": "win-app.key",
  "store_key": "$(cat store.key)",
  "spool_dir": "spool", "file": "C:\\\\logs\\\\app.log", "from_start": true, "flush_every": "200ms"
}
EOF

"$HERE/win" 'taskkill /im escollect.exe /f >nul 2>&1 & mkdir C:\es 2>nul & rmdir /s /q C:\logs 2>nul & rmdir /s /q C:\es\spool 2>nul & del /q C:\es\collector.log 2>nul & echo ok' >/dev/null
# C:\es закрыт от других пользователей машины (P-427): каталог в корне C:\
# наследует права, по которым любой пользователь читает ключ сборщика и
# создаёт файлы в буфере, — сборщик с таким ключом не запускается.
"$HERE/win" 'icacls C:\es /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F %USERNAME%:(OI)(CI)F' >/dev/null
"${SCP[@]}" win/escollect.exe win/esverify.exe collector.json "$HERE/writer.ps1" pki/ca.crt pki/win-app.crt pki/win-app.key es@127.0.0.1:C:/es/
# Сбросить диск: файл, скопированный и не сброшенный, после внезапного
# выключения Windows возвращает заполненным нулями (так пропали настройки
# сборщика в первом заходе проверки).
"$HERE/win" 'powershell -NoProfile -Command "Write-VolumeCache -DriveLetter C; Start-Sleep 3"'
echo "хранилище: $HOSTIP:$PORT (каталог $E); сборщик и настройки — в C:\\es машины"
