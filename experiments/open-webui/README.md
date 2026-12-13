# Стенд: живой Open WebUI против шлюза

Проверка того, что шлюз узнаёт сотрудника чата (`docs/dev/DECISIONS.md`,
п. 104 и 105), на настоящем Open WebUI, а не по его исходникам. Находки —
`docs/dev/FINDINGS.md`, раздел «Живой Open WebUI против шлюза — 13.12».

```
браузер → Open WebUI (:3000) → esgate (127.0.0.1:8787) → hdrlog.py (:11435) → Ollama (:11434)
                                  └─ квитанции → esview (127.0.0.1:8097)
```

- `esgate` — со списком сотрудников: служба `webui` (`vouches
  X-OpenWebUI-User-Email`, `from 127.0.0.1`), люди `nikolay` и `tkp` с почтой,
  руководитель `director` (страница, `sees *`). У `friend@example.com` записи
  нет — на нём проверяется отказ.
- Open WebUI ходит в шлюз токеном службы. Токен и класс служебного запроса —
  свои заголовки подключения, заданные через `OPENAI_API_CONFIGS`
  (`{"0": {"headers": {"x-es-token": "…", "X-OpenWebUI-Task": "{{TASK}}"}}}`).
  Служебные запросы (заголовок, метки, продолжения) включены.
- `hdrlog.py` пишет в `log/headers.jsonl`, какие заголовки дошли до модели.
  Значения `Authorization` и `x-es-token` не пишутся — только то, что они были.
- `browser.mjs` — сотрудник в настоящем Chrome без окна, через протокол
  отладки из Node (24+, пакеты не нужны).

## Как поднять

Нужны Docker, Go, Node 24+, Google Chrome и Ollama с моделью
`qwen3:4b-instruct`. Учётные записи Open WebUI берутся из тома `es-test-chat`
прежнего стенда (`~/chat/test-model/chat.sh`): admin, friend, nikolay, tkp
`@example.com`. Пароли — в `~/es-test-chat/user-*.txt`: две строки, почта и
пароль.

```sh
./stand.sh up        # собрать esgate, esview, esreceipt из дерева, завести список, запустить всё
./stand.sh status
./stand.sh down      # данные остаются: ~/es-test-chat/owui и том es-test-chat
```

Токены — в `~/es-test-chat/owui/tokens/`, по одному на файл. Квитанции — в
`receipts/gate.jsonl`, журнал шлюза — в `log/esgate.log`.

## Проверки

```sh
# вопрос сотрудника: вход, новый разговор, ответ, затем служебные запросы
node browser.mjs ask ~/es-test-chat/user-nikolay.txt "Сколько будет 2+2?" --wait-tasks 150

# человек не из списка; продолжение разговора — --chat НОМЕР
node browser.mjs ask ~/es-test-chat/user-friend.txt "Привет" --wait-tasks 0

# отзыв доступа: через 10 с вопрос tkp получает отказ
~/es-test-chat/owui/bin/esgate users revoke -file ~/es-test-chat/owui/users.json -name tkp

# токен службы с чужого адреса (127.0.0.2) и с адреса сервера (127.0.0.1)
curl --interface 127.0.0.2 -H "x-es-token: $(cat ~/es-test-chat/owui/tokens/webui.txt)" \
  -H "X-OpenWebUI-User-Email: nikolay@example.com" -H "Content-Type: application/json" \
  -d '{"model":"qwen3:4b-instruct","messages":[{"role":"user","content":"да?"}],"max_tokens":3}' \
  http://127.0.0.1:8787/local/chat/completions

# страница руководителя: снимок экрана и видимый текст
node browser.mjs shot http://127.0.0.1:8097/ page.png --token ~/es-test-chat/owui/tokens/director.txt
```

`ask` печатает JSON: номер разговора, ответ или ошибку, заголовок, метки,
продолжения и текст на экране. Первый ответ модели на GTX 1650 — около 40 с.
