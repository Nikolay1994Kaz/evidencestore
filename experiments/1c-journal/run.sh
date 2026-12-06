#!/usr/bin/env bash
# Запуск команды в контейнере стенда 1С (учебная версия, файловая база).
#   ./run.sh designer <параметры пакетного режима конфигуратора>
#   ./run.sh ent <пользователь> <команда сценария>     — см. cfg/CommonModules/Стенд
#   ./run.sh sh <команда оболочки>
#   ./run.sh web | web-stop                            — веб-сервер с OData
# Платформа — ~/1c-stand/opt, базы — ~/1c-stand/bases; в репозиторий не попадают.
set -euo pipefail
STAND="${STAND:-$HOME/1c-stand}"
HERE="$(cd "$(dirname "$0")" && pwd)"
BIN=/opt/1cv8t/x86_64/8.3.27.1508/1cv8t
BASE="${BASE:-stand}"   # каталог базы внутри ~/1c-stand/bases
RUN=(docker run --rm -u "$(id -u)"
     -v "$STAND/opt:/opt/1cv8t:ro" -v "$STAND/bases:/bases" -v "$STAND/home:/home/usr1c"
     -v "$HERE:/stand:ro" es-1c-stand:22.04)
mode="$1"; shift
case "$mode" in
  designer) # После создания пользователей конфигуратор требует имя: DESIGNER_USER.
            "${RUN[@]}" timeout 300 xvfb-run -a "$BIN" DESIGNER /F "/bases/$BASE" ${DESIGNER_USER:+/N "$DESIGNER_USER"} \
              /DisableStartupDialogs /DisableStartupMessages /Out /bases/out.log "$@" \
              && rc=0 || rc=$?
            cat "$STAND/bases/out.log" 2>/dev/null || true; exit "$rc" ;;
  ent)      user="$1"; cmd="$2"
            args=(/F "/bases/$BASE" /DisableStartupDialogs /DisableStartupMessages /C "$cmd")
            [ -n "$user" ] && args+=(/N "$user")
            "${RUN[@]}" timeout 120 xvfb-run -a "$BIN" ENTERPRISE "${args[@]}" ;;
  sh)       "${RUN[@]}" bash -c "$*" ;;
  web)      # Apache с публикацией базы $BASE: OData на
            # http://127.0.0.1:${WEB_PORT:-18080}/stand/odata/standard.odata (контейнер es1c-web).
            # Учебная версия держит один сеанс: пока веб-сервер работает, ent и designer не запускать.
            docker rm -f es1c-web >/dev/null 2>&1 || true
            mkdir -p "$STAND/bases/www/$BASE" "$STAND/bases/out"
            printf '%s\n' '<?xml version="1.0" encoding="UTF-8"?>' \
              '<point xmlns="http://v8.1c.ru/8.2/virtual-resource-system"' \
              '       xmlns:xs="http://www.w3.org/2001/XMLSchema"' \
              '       xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"' \
              "       base=\"/stand\" ib=\"File=/bases/$BASE;\">" \
              '	<standardOdata enable="true" reuseSessions="autouse" sessionMaxAge="20" poolSize="10" poolTimeout="5"/>' \
              '	<httpServices publishByDefault="true" publishExtensionsByDefault="true"/>' \
              '</point>' >"$STAND/bases/www/$BASE/default.vrd"
            docker run -d --name es1c-web -u "$(id -u)" -e ES1C_BASE="$BASE" -p "127.0.0.1:${WEB_PORT:-18080}:8080" \
              -v "$STAND/opt:/opt/1cv8t:ro" -v "$STAND/bases:/bases" \
              -v "$STAND/home:/home/usr1c" -v "$HERE:/stand:ro" es-1c-stand:22.04 \
              apache2 -f /stand/httpd.conf -DFOREGROUND ;;
  web-stop) docker rm -f es1c-web ;;
  *)        echo "неизвестный режим: $mode" >&2; exit 2 ;;
esac
