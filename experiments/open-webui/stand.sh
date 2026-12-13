#!/usr/bin/env bash
# Стенд: живой Open WebUI против шлюза — доверенная служба с привязкой к адресу
# (DECISIONS п. 104, 105), файл правил (п. 106), группы чата и люди без записи
# (п. 107, CHAT_GROUPS=1).
#
#   браузер → Open WebUI (порт 3000) → hdrlog.py (127.0.0.1:8786, пишет
#   заголовки, которые шлёт Open WebUI) → esgate (127.0.0.1:8787, токен службы
#   webui, from 127.0.0.1)
#     /local (local: true) → hdrlog.py (127.0.0.1:11435, пишет заголовки,
#       дошедшие до модели) → Ollama (127.0.0.1:11434)
#     /cloud → fakecloud.py (127.0.0.1:11436, подставное облако: модель
#       cloud-gpt); личное — по private → hdrlog.py (127.0.0.1:11437, подменяет
#       модель, как LiteLLM) → Ollama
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
# Список сотрудников (заводится при первом up): служба webui; nikolay
# (Разработка), tkp (Продажи) и ivan (Склад) с почтой — у ivan учётной записи
# Open WebUI нет, его запросы шлёт curl с токеном службы; руководитель director
# (страница). friend@example.com в списке нет — на нём проверяется отказ
# «такого email нет».
#
# Правила — rules.json (заводится при первом up, дальше не трогается: его
# правят руками и смотрят, как шлюз подхватывает версию) — пример из справки
# (docs/llm-gateway.md, Rules): pilots (nikolay, petrova) — /cloud 50 в сутки,
# sales (отдел Продажи) — /cloud 10 в сутки, личное — к локальной модели;
# все из списка — /local без предела. RULES=0 — без файла правил.
#
# CHAT_GROUPS=1 — права по группам Open WebUI (п. 107): служба webui называет
# и людей не из списка с почтой example.com и группы человека (заголовки
# X-OpenWebUI-User-Groups и -Group-Ids); правила — группа чата «Сотрудники» —
# /cloud 50 в сутки, личное — к локальной модели, остальные — /local;
# BYPASS_MODEL_ACCESS_CONTROL=False: модели в Open WebUI видны по доступу,
# заданному owui.py (model-access), — облачная только группе «Сотрудники».
# Слова чата (п. 109): короткие отказы по-русски с контактом, пометка в конце
# ответа своей модели на вопрос, ушедший к ней по личному (chat_language,
# chat_contact, chat_note), баннер Open WebUI (WEBUI_BANNERS); имена и описания
# моделей — owui.py model-describe.
# Каталог по умолчанию — ~/es-test-chat/groups.
#
#   DIR=~/es-test-chat/owui  MODEL=qwen3:4b-instruct  ES_BIN=<готовые бинарники>
set -euo pipefail
umask 077
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"

CHAT_GROUPS=${CHAT_GROUPS:-0}
if [ "$CHAT_GROUPS" = 1 ]; then
	DIR=${DIR:-$HOME/es-test-chat/groups}
else
	DIR=${DIR:-$HOME/es-test-chat/owui}
fi
MODEL=${MODEL:-qwen3:4b-instruct}
CHAT_PORT=${CHAT_PORT:-3000}
GATE_PORT=${GATE_PORT:-8787}
VIEW_PORT=${VIEW_PORT:-8097}
HDR_PORT=${HDR_PORT:-11435}
FRONT_PORT=${FRONT_PORT:-8786}
CLOUD_PORT=${CLOUD_PORT:-11436}
PRIV_PORT=${PRIV_PORT:-11437}
CLOUD_MODEL=${CLOUD_MODEL:-cloud-gpt}
RULES=${RULES:-1}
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
	if [ "$CHAT_GROUPS" = 1 ]; then
		add webui webui.txt -access llm -vouches X-OpenWebUI-User-Email -from 127.0.0.1 \
			-domain example.com -groups X-OpenWebUI-User-Groups -group-ids X-OpenWebUI-User-Group-Ids
	else
		add webui webui.txt -access llm -vouches X-OpenWebUI-User-Email -from 127.0.0.1
	fi
	add nikolay nikolay.txt -access llm -email nikolay@example.com -department Разработка
	add tkp tkp.txt -access llm -email tkp@example.com -department Продажи
	add ivan ivan.txt -access llm -email ivan@example.com -department Склад
	add director director.txt -access view -sees '*'
}

rules() {
	[ -f "$DIR/rules.json" ] && return
	if [ "$CHAT_GROUPS" = 1 ]; then
		cat >"$DIR/rules.json" <<'EOF'
{
  "groups": [
    {"name": "staff", "service_groups": ["Сотрудники"]}
  ],
  "rules": [
    {"service": "llm", "who": "staff", "route": "/cloud", "limit": "50/day", "private": "local"},
    {"service": "llm", "who": "*", "route": "/local"}
  ]
}
EOF
		say "правила: $DIR/rules.json (группы чата)"
		return
	fi
	cat >"$DIR/rules.json" <<'EOF'
{
  "groups": [
    {"name": "pilots", "people": ["nikolay", "petrova"]},
    {"name": "sales", "departments": ["Продажи"]}
  ],
  "rules": [
    {"service": "llm", "who": "pilots", "route": "/cloud", "limit": "50/day", "private": "local"},
    {"service": "llm", "who": "sales", "route": "/cloud", "limit": "10/day", "private": "local"},
    {"service": "llm", "who": "*", "route": "/local"}
  ]
}
EOF
	say "правила: $DIR/rules.json"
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
	local policy=""
	if [ "$RULES" = 1 ]; then
		rules
		policy='"policy": "rules.json",'
	fi
	# Слова чата (п. 109) — в режиме групп: он и показывается.
	local chat=""
	[ "$CHAT_GROUPS" = 1 ] && chat='"chat_language": "ru", "chat_contact": "admin@example.com", "chat_note": true,'

	cat >"$DIR/gate.json" <<EOF
{
  "listen": "127.0.0.1:$GATE_PORT",
  "routes": [
    {"path": "/local", "api": "openai", "upstream": "http://127.0.0.1:$HDR_PORT/v1", "local": true},
    {"path": "/cloud", "api": "openai", "upstream": "http://127.0.0.1:$CLOUD_PORT/v1", "private": "http://127.0.0.1:$PRIV_PORT/v1"}
  ],
  "private": {"terms": ["Ромашка"]},
  "users_file": "users.json",
  $policy
  $chat
  "receipts": "receipts/gate.jsonl",
  "key": "keys/gate.key",
  "log": "log/esgate.log",
  "metrics_listen": "127.0.0.1:9787"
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
	running "$DIR/private.pid" python3 || background private python3 "$HERE/hdrlog.py" "127.0.0.1:$PRIV_PORT" "$OLLAMA" "$DIR/log/private.jsonl" "$MODEL"
	running "$DIR/cloud.pid" python3 || background cloud python3 "$HERE/fakecloud.py" "127.0.0.1:$CLOUD_PORT" "$CLOUD_MODEL" "$DIR/log/cloud.jsonl"
	running "$DIR/front.pid" python3 || background front python3 "$HERE/hdrlog.py" "127.0.0.1:$FRONT_PORT" "http://127.0.0.1:$GATE_PORT" "$DIR/log/front.jsonl"
	running "$DIR/esgate.pid" esgate || background esgate "$BIN/esgate" -config gate.json
	running "$DIR/esview.pid" esview || background esview "$BIN/esview" -config view.json
	for _ in $(seq 40); do
		curl -fsS "http://127.0.0.1:$GATE_PORT/healthz" >/dev/null 2>&1 && break
		sleep 0.25
	done
	running "$DIR/esgate.pid" esgate || { tail -n 5 "$DIR/log/esgate.log" >&2; die "шлюз не запустился"; }
	say "шлюз http://127.0.0.1:$GATE_PORT, страница http://127.0.0.1:$VIEW_PORT (токен руководителя — $DIR/tokens/director.txt)"

	# Два подключения к шлюзу через прослойку front: /local (своя модель) и
	# /cloud (подставное облако). Ключ модели — в Authorization (Ollama и
	# подставное облако его не смотрят), токен службы, класс служебного запроса
	# и группы человека в Open WebUI (названия и идентификаторы) — своими
	# заголовками подключения; шлюз читает группы при CHAT_GROUPS=1, прослойка
	# front пишет, во что Open WebUI разворачивает {{USER_GROUPS}} и
	# {{USER_GROUP_IDS}}. Служебные запросы (заголовок, метки,
	# продолжения) включены и идут к модели разговора; на /cloud шлюз
	# отправляет их к локальной модели и в счёт предела не берёт (п. 108).
	local bypass=True
	[ "$CHAT_GROUPS" = 1 ] && bypass=False
	# Баннер над чатом (п. 109): ENABLE_PERSISTENT_CONFIG=False — берётся из
	# окружения при каждом запуске. Картинки проверка личного стенда не читает
	# (в private нет finds с attachment), поэтому баннер их не обещает (P-800).
	local banners='[]'
	[ "$CHAT_GROUPS" = 1 ] && banners='[{"id": "es-private", "type": "info", "title": "", "content": "Вопросы с личными данными (ИИН, номера карт, счетов, телефонов, паспортов), паролями и грифом «конфиденциально» отвечает наша модель на сервере офиса — в облако они не уходят. Картинки и сканы не проверяются: не отправляйте их облаку. Вопросы и ответы записываются.", "dismissible": false, "timestamp": 0}]'

	local configs
	configs=$(python3 -c 'import json,sys; h={"x-es-token": open(sys.argv[1]).read().strip(), "X-OpenWebUI-Task": "{{TASK}}", "X-OpenWebUI-User-Groups": "{{USER_GROUPS}}", "X-OpenWebUI-User-Group-Ids": "{{USER_GROUP_IDS}}"}; print(json.dumps({"0": {"enable": True, "headers": h}, "1": {"enable": True, "headers": h}}))' "$DIR/tokens/webui.txt")
	docker rm -f "$NAME" >/dev/null 2>&1 || true
	OPENAI_API_CONFIGS=$configs WEBUI_SECRET_KEY=$(cat "$SECRET") WEBUI_BANNERS=$banners \
		docker run -d --name "$NAME" --network=host \
		-v es-test-chat:/app/backend/data \
		-e WEBUI_SECRET_KEY -e OPENAI_API_CONFIGS -e WEBUI_BANNERS \
		-e PORT="$CHAT_PORT" \
		-e ENABLE_PERSISTENT_CONFIG=False \
		-e ENABLE_SIGNUP=False \
		-e ENABLE_OLLAMA_API=False \
		-e OPENAI_API_BASE_URLS="http://127.0.0.1:$FRONT_PORT/local;http://127.0.0.1:$FRONT_PORT/cloud" \
		-e OPENAI_API_KEYS="local;cloud" \
		-e ENABLE_FORWARD_USER_INFO_HEADERS=True \
		-e DEFAULT_MODELS="$MODEL" \
		-e BYPASS_MODEL_ACCESS_CONTROL=$bypass \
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
	for p in hdrlog private cloud front; do
		if running "$DIR/$p.pid" python3; then kill "$(cat "$DIR/$p.pid")"; fi
		rm -f "$DIR/$p.pid"
	done
	say "остановлено; данные — в $DIR и в томе es-test-chat"
}

status() {
	for p in esgate esview; do
		if running "$DIR/$p.pid" "$p"; then say "$p: работает"; else say "$p: нет"; fi
	done
	for p in hdrlog private cloud front; do
		if running "$DIR/$p.pid" python3; then say "$p: работает"; else say "$p: нет"; fi
	done
	docker ps --format '{{.Names}} {{.Status}}' | grep -E "^$NAME " || say "Open WebUI: нет"
}

case "${1:-}" in
up | down | status) "$1" ;;
*)
	echo "Использование: $0 up | down | status" >&2
	exit 2
	;;
esac
