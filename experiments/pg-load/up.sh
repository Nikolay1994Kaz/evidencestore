#!/usr/bin/env bash
# Службы стенда — пользовательскими юнитами, как systemd у заказчика.
. $HOME/es-load/stand/lib.sh
run() { systemctl --user reset-failed es-load-$1 2>/dev/null; systemctl --user is-active -q es-load-$1 || systemd-run --user -q --unit es-load-$1 -p WorkingDirectory=$W -p Restart=always -p RestartSec=2 -p LimitNOFILE=65536 -p StandardError=append:$W/$1.log -p MemoryMax=${3:-2G} "$B/$2" "${@:4}"; }
run store evidencestore 3G serve -config store.json; sleep 1
run db escollect 2G -config db.json
run mcp escollect 1G -config mcp.json
run esmcp esmcp 2G -config esmcp.json
sleep 2; for u in store db mcp esmcp; do echo "$u $(systemctl --user is-active es-load-$u)"; done
