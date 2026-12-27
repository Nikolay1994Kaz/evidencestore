#!/usr/bin/env bash
# Бинарники релиза и SHA256SUMS:
#
#   scripts/release.sh OUTDIR
#
# Все программы — под linux. Хранилище, свидетель и откат — только под linux
# (flock, statx). Под Windows — ещё всё, что там работает: esverify
# (проверяющему не обязательно сидеть на Linux), сборщик (п. 51), шлюз перед
# API модели с esreceipt и страница руководителя (пп. 54, 55), MCP-сервер
# esmcp (п. 88): у заказчика журналы, сервер 1С и ПК сотрудников — на
# Windows. Под macOS — esverify и esreceipt. Программа настройки машины
# сотрудника essetup — под Windows и Linux (п. 115). Журнал для себя esme —
# под все три (п. 135): он на машине самого человека.
#
# Офисный сервер — ещё и одним архивом: под Linux на каждый процессор
# (evidencestore-office-linux-amd64.tar.gz, п. 113) и под Windows
# (evidencestore-office-windows-amd64.zip, п. 143). В нём папка
# evidencestore-office с программами сервера под своими именами, установщиками
# (начинать с install.sh и install.cmd), essetup для машин сотрудников,
# описаниями систем с HTTP API (systems) и страницами Grafana (monitoring).
# Версию и коммит go build кладёт в бинарник сам (evidencestore version,
# esverify -version).
set -euo pipefail
cd "$(dirname "$0")/.."
out=${1:?usage: scripts/release.sh OUTDIR}
mkdir -p "$out"

build() { # ос арх команда
	local ext=""
	[ "$1" = windows ] && ext=.exe
	CGO_ENABLED=0 GOOS=$1 GOARCH=$2 go build -trimpath -ldflags "-s -w" -o "$out/$3-$1-$2$ext" "./cmd/$3"
}

for arch in amd64 arm64; do
	for cmd in evidencestore escollect eswitness esverify esreceipt esmcp esundo esgate esview esapprove essetup esme; do
		build linux "$arch" "$cmd"
	done
done
# esverify — у аудитора, esreceipt — у шлюза, esme — у человека на его машине:
# они бывают не на Linux.
for cmd in esverify esreceipt esme; do
	build darwin amd64 "$cmd"
	build darwin arm64 "$cmd"
done
for cmd in esverify escollect esgate esview esapprove esreceipt esmcp essetup esme; do
	build windows amd64 "$cmd" # dist/esgate-windows-amd64.exe и т.д.
done
# Страница проверки доказательства в браузере (п. 136): одна на все системы.
go run ./scripts/verifypage -o "$out/esverify.html"
# Установщик офисного сервера и скрипт машины сотрудника — рядом с
# бинарниками под Windows: их суммы — в SHA256SUMS, происхождение — в
# attestation, как у бинарников.
cp deploy/windows/install.cmd deploy/windows/install.ps1 deploy/windows/install-server.ps1 deploy/windows/install-mcp.ps1 deploy/windows/install-store.ps1 deploy/windows/setup-client.ps1 "$out/"
# Групповая политика: общая папка с файлами сотрудников и сценарий входа.
cp deploy/windows/gpo-share.ps1 deploy/windows/essetup-logon.cmd "$out/"
# То же для Linux: общий установщик и те, кого он зовёт: офисный сервер, сервер
# MCP, чат, хранилище, графики и копия сервера (install-backup.sh и программа
# esbackup.py, которую он ставит, п. 149).
cp deploy/linux/install.sh deploy/linux/install-server.sh deploy/linux/install-mcp.sh deploy/linux/install-chat.sh deploy/linux/install-store.sh deploy/linux/install-monitoring.sh "$out/"
cp deploy/linux/install-backup.sh deploy/linux/esbackup.py "$out/"

# Архив офисного сервера: те же файлы, что лежат рядом, — программы без
# суффикса (установщики ищут их в своей папке). Один и тот же архив из одних
# и тех же файлов: имена по порядку, без времени и владельца сборки.
for arch in amd64 arm64; do
	stage=$(mktemp -d)
	mkdir "$stage/evidencestore-office"
	for cmd in esgate esview esreceipt esmcp esapprove essetup evidencestore escollect esverify esundo; do
		cp "$out/$cmd-linux-$arch" "$stage/evidencestore-office/$cmd"
	done
	cp "$out/essetup-windows-amd64.exe" "$stage/evidencestore-office/essetup.exe"
	cp "$out/gpo-share.ps1" "$out/essetup-logon.cmd" "$stage/evidencestore-office/"
	cp "$out/install.sh" "$out/install-server.sh" "$out/install-mcp.sh" "$out/install-chat.sh" "$out/install-store.sh" "$out/install-monitoring.sh" "$stage/evidencestore-office/"
	cp "$out/install-backup.sh" "$out/esbackup.py" "$stage/evidencestore-office/"
	# Описания систем с HTTP API для install-mcp.sh (п. 130).
	mkdir "$stage/evidencestore-office/systems"
	cp configs/systems/*.json "$stage/evidencestore-office/systems/"
	# Сертификаты служб меток времени для install-store.sh (п. 140).
	cp -r configs/tsa "$stage/evidencestore-office/tsa"
	# Готовые страницы Grafana для install-monitoring.sh (п. 150).
	cp -r deploy/monitoring "$stage/evidencestore-office/monitoring"
	tar --sort=name --mtime='UTC 1970-01-01' --owner=0 --group=0 --numeric-owner --mode=0755 -C "$stage" -cf - evidencestore-office |
		gzip -n >"$out/evidencestore-office-linux-$arch.tar.gz"
	rm -rf "$stage"
done

# Тот же архив для Windows — zip, его открывает Проводник. Пишет его Python:
# zip кладёт в архив время файлов, и двух одинаковых сборок не вышло бы.
stage=$(mktemp -d)
for cmd in esgate esview esreceipt esmcp esapprove essetup escollect esverify; do
	cp "$out/$cmd-windows-amd64.exe" "$stage/$cmd.exe"
done
cp deploy/windows/*.ps1 deploy/windows/*.cmd "$stage/"
mkdir "$stage/systems"
cp configs/systems/*.json "$stage/systems/"
# Страницы Grafana: под Windows её ставят сами, а страницы те же (docs/graphs.md).
cp -r deploy/monitoring "$stage/monitoring"
python3 -I - "$stage" "$out/evidencestore-office-windows-amd64.zip" <<'PY'
import os, sys, zipfile
stage, out = sys.argv[1:3]
names = sorted(os.path.relpath(os.path.join(d, f), stage) for d, _, files in os.walk(stage) for f in files)
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
    for n in names:
        info = zipfile.ZipInfo("evidencestore-office/" + n.replace(os.sep, "/"))  # 1980-01-01
        info.compress_type, info.external_attr = zipfile.ZIP_DEFLATED, 0o644 << 16
        with open(os.path.join(stage, n), "rb") as f:
            z.writestr(info, f.read())
PY
rm -rf "$stage"

# Бинарник из изменённого дерева помечен +dirty (vcs.modified): релиз
# обязан быть ровно коммитом тега. На GitHub Actions это отказ, локально —
# предупреждение.
for f in "$out"/*; do
	case $f in *.ps1 | *.cmd | *.sh | *.py | *.tar.gz | *.zip | *.html) continue ;; esac
	if go version -m "$f" | grep -q 'vcs.modified=true'; then
		echo "release.sh: $f собран из изменённого дерева (+dirty)" >&2
		[ -z "${GITHUB_ACTIONS:-}" ] || exit 1
	fi
done
(cd "$out" && sha256sum -- * >SHA256SUMS)
