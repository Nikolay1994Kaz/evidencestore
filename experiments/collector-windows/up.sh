#!/usr/bin/env bash
# Виртуальная машина Windows Server 2025 (Evaluation) для проверки сборщика на
# живой системе: KVM в контейнере dockurr/windows, доступ только с этого хоста.
#   WINVM — каталог стенда вне репозитория (диск машины, ключ SSH, пароль);
#           по умолчанию ~/win-vm.
# Первый запуск скачивает образ Windows с серверов Microsoft (≈7,6 ГБ) и ставит
# её сам, минут двадцать. После установки машину нужно один раз остановить
# штатно (./down.sh): иначе запускалка после мгновенного убийства контейнера
# ставит Windows заново.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
W="${WINVM:-$HOME/win-vm}"
mkdir -p "$W"/{storage,oem,ssh}
chmod 700 "$W" "$W/ssh"
[ -f "$W/ssh/id_ed25519" ] || ssh-keygen -q -t ed25519 -N "" -C es-win-vm -f "$W/ssh/id_ed25519"
[ -f "$W/password.txt" ] || (umask 077; python3 -I -c "import secrets,string; a=string.ascii_letters+string.digits; print('Es'+''.join(secrets.choice(a) for _ in range(14))+'9x')" >"$W/password.txt")
cp "$HERE/oem/install.bat" "$W/oem/install.bat"
cp "$W/ssh/id_ed25519.pub" "$W/oem/authorized_keys"
if docker ps -a --format '{{.Names}}' | grep -qx es-win; then
  docker start es-win >/dev/null
else
  docker run -d --name es-win \
    -e VERSION=2025 -e CPU_CORES=4 -e RAM_SIZE=6G -e DISK_SIZE=64G -e USERNAME=es -e PASSWORD="$(cat "$W/password.txt")" \
    -p 127.0.0.1:8006:8006 -p 127.0.0.1:3389:3389/tcp -p 127.0.0.1:2222:22/tcp \
    --device=/dev/kvm --device=/dev/net/tun --cap-add NET_ADMIN \
    -v "$W/storage:/storage" -v "$W/oem:/oem" \
    --stop-timeout 120 dockurr/windows >/dev/null
fi
echo "экран машины: http://127.0.0.1:8006 ; команды: $HERE/win <команда> ; пользователь es, пароль в $W/password.txt"
