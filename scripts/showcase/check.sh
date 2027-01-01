#!/usr/bin/env bash
# Витрина в настоящем браузере (DECISIONS, п. 168): собирает её, отдаёт файлами из подпапки, как
# GitHub Pages, и смотрит по-русски и по-английски, глазами троих, с подменённой записью.
#
#   CHROME=google-chrome scripts/showcase/check.sh [ПАПКА_ВИТРИНЫ] [ПАПКА_ДЛЯ_СНИМКОВ]
#
# Без ПАПКИ_ВИТРИНЫ собирает свою. Нужны Go, Node 22 и Chrome (или Chromium).
set -euo pipefail
CHROME=${CHROME:?CHROME: the browser to drive}
export LANG=C.UTF-8
cd "$(dirname "$0")/../.."
site=${1:-}
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
if [ -z "$site" ]; then
	site=$T/site
	go run ./scripts/showcase -o "$site"
fi
node scripts/showcase/check.mjs "$CHROME" "$site" "${2:-}"
