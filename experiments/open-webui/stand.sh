#!/usr/bin/env bash
# Стенд: живой Open WebUI против шлюза — доверенная служба с привязкой к адресу
# (DECISIONS п. 104, 105).
#
#   браузер → Open WebUI (порт 3000) → esgate (127.0.0.1:8787, токен службы
#   webui, from 127.0.0.1) → hdrlog.py (127.0.0.1:11435, пишет заголовки,
#   дошедшие до модели) → Ollama (127.0.0.1:11434)
#   страница руководителя — esview (127.0.0.1:8097)
#
#   ./stand.sh up       собрать из дерева, завести список, запустить всё
#   ./stand.sh down     остановить (данные остаются)
#   ./stand.sh status
#
# Учётные записи Open WebUI — в томе es-test-chat прежнего стенда
# (~/chat/test-model/chat.sh, режим «верю заголовку»): admin, friend,
# nikolay, tkp @example.com, пароли — в ~/es-test-chat/*.txt. Шлюз, страница
# и список — в $DIR, отдельно от прежнего стенда: его квитанции не трогаются.
#
# Список сотрудников (заводится при первом up): служба webui; nikolay и tkp с
# почтой; руководитель director (страница). friend@example.com в списке нет —
# на нём проверяется отказ «такого email нет».
#
#   DIR=~/es-test-chat/owui  MODEL=qwen3:4b-instruct  ES_BIN=<готовые бинарники>
set -euo pipefail
umask 077
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"

DIR=${DIR:-$HOME/es-test-chat/owui}
MODEL=${MODEL:-qwen3:4b-instruct}
CHAT_PORT=${CHAT_PORT:-3000}
GATE_PORT=${GATE_PORT:-8787}
VIEW_PORT=${VIEW_PORT:-8097}
HDR_PORT=${HDR_PORT:-11435}
OLLAMA=${OLLAMA:-http://127.0.0.1:11434}
IMAGE=${IMAGE:-ghcr.io/open-webui/open-webui:main}
SECRET=${SECRET:-$HOME/es-test-chat/webui.secret}
NAME=es-test-chat
BIN=$DIR/bin

die() { echo "ОШИБКА: $*" >&2; exit 1; }
say() { echo "• $*"; }

running() { # файл pid, имя программы
	[ -f "$1" ] && [ "$(ps -p "$(cat "$1")" -o comm= 2>/dev/null)" = "$2" ]
}

# background ИМЯ КОМАНДА… — в фоне из $DIR; exec, чтобы в $DIR/ИМЯ.pid лёг
# номер самой программы, а не оболочки, и чтобы она не держала вывод скрипта.
background() {
	local name=$1
	shift
	(cd "$DIR" && exec nohup "$@" </dev/null >>"$DIR/log/$name.out" 2>&1) &
	echo $! >"$DIR/$name.pid"
}

build() {
	mkdir -p "$BIN"
	if [ -n "${ES_BIN:-}" ]; then
		cp "$ES_BIN/esgate" "$ES_BIN/esview" "$ES_BIN/esreceipt" "$BIN/"
	else
		(cd "$ROOT" && go build -o "$BIN/" ./cmd/esgate ./cmd/esview ./cmd/esreceipt)
	fi
	say "программы: $BIN ($(cd "$ROOT" && git rev-parse --short HEAD 2>/dev/null || echo ?))"
}

add() { # имя, файл токена, параметры esgate users add
	local name=$1 file=$2
	shift 2
	if python3 -c 'import json,sys; sys.exit(0 if any(u["name"]==sys.argv[2] for u in json.load(open(sys.argv[1]))["users"]) else 1)' "$DIR/users.json" "$name"; then
		return
	fi
	"$BIN/esgate" users add -file "$DIR/users.json" -name "$name" "$@" 2>/dev/null >"$DIR/tokens/$file"
	say "в списке: $name (токен — $DIR/tokens/$file)"
}

users() {
	mkdir -p "$DIR/tokens"
	[ -f "$DIR/users.json" ] || printf '{"users": []}\n' >"$DIR/users.json"
	add webui webui.txt -access llm -vouches X-OpenWebUI-User-Email -from 127.0.0.1
	add nikolay nikolay.txt -access llm -email nikolay@example.com -department Разработка
	add tkp tkp.txt -access llm -email tkp@example.com -department Продажи
	add director director.txt -access view -sees '*'
}

up() {
	for c in go docker curl python3; do command -v "$c" >/dev/null || die "не найдена программа $c"; done
	curl -fsS "$OLLAMA/v1/models" | grep -qF "\"$MODEL\"" || die "Ollama не отвечает или в ней нет модели $MODEL"
	[ -f "$SECRET" ] || die "нет $SECRET (ключ сеансов Open WebUI прежнего стенда)"
	if docker ps --format '{{.Names}}' | grep -qx "$NAME"; then die "Open WebUI ($NAME) уже запущен: сначала $0 down или ~/chat/test-model/chat.sh stop"; fi
	if curl -fsS "http://127.0.0.1:$GATE_PORT/healthz" >/dev/null 2>&1 && ! running "$DIR/esgate.pid" esgate; then
		die "порт $GATE_PORT занят чужим шлюзом (прежний стенд?)"
	fi
	mkdir -p "$DIR/keys" "$DIR/receipts" "$DIR/log"
	build
	[ -f "$DIR/keys/gate.key" ] || "$BIN/esreceipt" keygen -key "$DIR/keys/gate.key" >/dev/null
	users

	cat >"$DIR/gate.json" <<EOF
{
  "listen": "127.0.0.1:$GATE_PORT",
  "routes": [{"path": "/local", "api": "openai", "upstream": "http://127.0.0.1:$HDR_PORT/v1"}],
  "users_file": "users.json",
  "receipts": "receipts/gate.jsonl",
  "key": "keys/gate.key",
  "log": "log/esgate.log"
}
EOF
	(cd "$DIR" && "$BIN/esgate" -config gate.json -check) || die "esgate -check"
	local pub
	pub=$(cd "$DIR" && "$BIN/esgate" -config gate.json -pubkey | tail -n 1)
	cat >"$DIR/view.json" <<EOF
{
  "listen": "127.0.0.1:$VIEW_PORT",
  "receipts": ["receipts/gate.jsonl*"],
  "gateway_key": "$pub",
  "users_file": "users.json",
  "view_log": "log/views.jsonl",
  "log": "log/esview.log"
}
EOF

	running "$DIR/hdrlog.pid" python3 || background hdrlog python3 "$HERE/hdrlog.py" "127.0.0.1:$HDR_PORT" "$OLLAMA" "$DIR/log/headers.jsonl"
	running "$DIR/esgate.pid" esgate || background esgate "$BIN/esgate" -config gate.json
	running "$DIR/esview.pid" esview || background esview "$BIN/esview" -config view.json
	for _ in $(seq 40); do
		curl -fsS "http://127.0.0.1:$GATE_PORT/healthz" >/dev/null 2>&1 && break
		sleep 0.25
	done
	running "$DIR/esgate.pid" esgate || { tail -n 5 "$DIR/log/esgate.log" >&2; die "шлюз не запустился"; }
	say "шлюз http://127.0.0.1:$GATE_PORT, страница http://127.0.0.1:$VIEW_PORT (токен руководителя — $DIR/tokens/director.txt)"

	# Подключение к шлюзу: ключ модели — в Authorization (Ollama его не
	# смотрит), токен службы и класс служебного запроса — своими заголовками
	# подключения. Служебные запросы (заголовок, метки, продолжения) включены:
	# стенд проверяет, что на странице они не выглядят вопросами.
	local configs
	configs=$(python3 -c 'import json,sys; print(json.dumps({"0": {"enable": True, "headers": {"x-es-token": open(sys.argv[1]).read().strip(), "X-OpenWebUI-Task": "{{TASK}}"}}}))' "$DIR/tokens/webui.txt")
	docker rm -f "$NAME" >/dev/null 2>&1 || true
	OPENAI_API_CONFIGS=$configs WEBUI_SECRET_KEY=$(cat "$SECRET") \
		docker run -d --name "$NAME" --network=host \
		-v es-test-chat:/app/backend/data \
		-e WEBUI_SECRET_KEY -e OPENAI_API_CONFIGS \
		-e PORT="$CHAT_PORT" \
		-e ENABLE_PERSISTENT_CONFIG=False \
		-e ENABLE_SIGNUP=False \
		-e ENABLE_OLLAMA_API=False \
		-e OPENAI_API_BASE_URL="http://127.0.0.1:$GATE_PORT/local" \
		-e OPENAI_API_KEY=local \
		-e ENABLE_FORWARD_USER_INFO_HEADERS=True \
		-e DEFAULT_MODELS="$MODEL" \
		-e BYPASS_MODEL_ACCESS_CONTROL=True \
		"$IMAGE" >/dev/null
	for _ in $(seq 120); do
		curl -fsS "http://127.0.0.1:$CHAT_PORT/health" >/dev/null 2>&1 && break
		sleep 1
	done
	curl -fsS "http://127.0.0.1:$CHAT_PORT/health" >/dev/null 2>&1 || die "Open WebUI не поднялся: docker logs $NAME"
	say "Open WebUI http://127.0.0.1:$CHAT_PORT"
}

down() {
	docker rm -f "$NAME" >/dev/null 2>&1 || true
	for p in esgate esview; do
		if running "$DIR/$p.pid" "$p"; then kill "$(cat "$DIR/$p.pid")"; fi
		rm -f "$DIR/$p.pid"
	done
	if running "$DIR/hdrlog.pid" python3; then kill "$(cat "$DIR/hdrlog.pid")"; fi
	rm -f "$DIR/hdrlog.pid"
	say "остановлено; данные — в $DIR и в томе es-test-chat"
}

status() {
	for p in esgate esview; do
		if running "$DIR/$p.pid" "$p"; then say "$p: работает"; else say "$p: нет"; fi
	done
	if running "$DIR/hdrlog.pid" python3; then say "hdrlog: работает"; else say "hdrlog: нет"; fi
	docker ps --format '{{.Names}} {{.Status}}' | grep -E "^$NAME " || say "Open WebUI: нет"
}

case "${1:-}" in
up | down | status) "$1" ;;
*)
	echo "Использование: $0 up | down | status" >&2
	exit 2
	;;
esac
