#!/usr/bin/env bash
# Ночная копия офисного сервера evidencestore на Linux и сервер из копии
# (DECISIONS, п. 149). Всё делает esbackup.py из этой же папки: install-backup.sh
# кладёт его в /usr/local/bin/esbackup, и ночью папка выпуска не нужна.
# Справка — install-backup.sh --help.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
command -v python3 >/dev/null || {
	echo "install-backup.sh: no python3 on this machine (Debian, Ubuntu: apt install python3)" >&2
	exit 1
}
[ -f "$here/esbackup.py" ] || {
	echo "install-backup.sh: no esbackup.py in $here: unpack the whole archive of the release" >&2
	exit 1
}
exec python3 -I "$here/esbackup.py" install "$@"
