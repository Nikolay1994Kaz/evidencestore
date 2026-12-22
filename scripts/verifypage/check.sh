#!/usr/bin/env bash
# Страница проверки доказательства в настоящем браузере (DECISIONS, п. 129):
# собирает её, как выпуск, открывает с диска без сети и кладёт на неё файлы —
# настоящее доказательство, подделку, без ключа, без корня службы времени, окна.
#
#   CHROME=google-chrome scripts/verifypage/check.sh [СТРАНИЦА] [СНИМОК.png]
#
# Без СТРАНИЦЫ собирает свою. Нужны Go, Node 22 и Chrome (или Chromium).
set -euo pipefail
CHROME=${CHROME:?CHROME: the browser to drive}
export LANG=C.UTF-8 # без UTF-8 Chrome не открывает файлов с русскими именами
cd "$(dirname "$0")/../.."
page=${1:-}
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
if [ -z "$page" ]; then
	page=$T/esverify.html
	go run ./scripts/verifypage -o "$page"
fi
node scripts/verifypage/check.mjs "$CHROME" "$page" internal/verifypage/testdata "${2:-}"
