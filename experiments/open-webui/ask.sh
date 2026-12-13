#!/usr/bin/env bash
# ask.sh ПОЧТА МАРШРУТ МОДЕЛЬ "текст" [stream] — запрос к шлюзу стенда так,
# как его шлёт Open WebUI: токен службы webui и почта сотрудника, с 127.0.0.1.
# Печатает код ответа и его начало одной строкой.
#
#   ./ask.sh tkp@example.com /cloud cloud-gpt "Сколько будет 2+2?"
#   ./ask.sh tkp@example.com /cloud cloud-gpt "Позвони по номеру +7 701 123 45 67"   # личное — к локальной модели
#   ./ask.sh ivan@example.com /local qwen3:4b-instruct "Привет"
set -euo pipefail
DIR=${DIR:-$HOME/es-test-chat/rules}
email=$1 route=$2 model=$3 text=$4 stream=${5:-}
body=$(python3 -c 'import json,sys; print(json.dumps({"model": sys.argv[1], "messages": [{"role": "user", "content": sys.argv[2]}], "max_tokens": 8, "stream": sys.argv[3] == "stream"}, ensure_ascii=False))' "$model" "$text" "$stream")
out=$(curl -sS -o - -w '\n%{http_code}' -H "x-es-token: $(cat "$DIR/tokens/webui.txt")" \
	-H "X-OpenWebUI-User-Email: $email" -H "X-OpenWebUI-Chat-Id: ${CHAT_ID:-stand-$RANDOM}" \
	-H "Content-Type: application/json" -H "Authorization: Bearer key-$route" \
	-d "$body" "http://127.0.0.1:8787$route/chat/completions")
code=$(tail -n 1 <<<"$out")
resp=$(head -n -1 <<<"$out" | tr '\n' ' ' | cut -c1-230)
echo "$code $resp"
