# Стенд: живой Open WebUI против шлюза

Проверка на настоящем Open WebUI, а не по его исходникам: шлюз узнаёт
сотрудника чата (`docs/dev/DECISIONS.md`, п. 104 и 105) и решает по файлу
правил (п. 106), а с `CHAT_GROUPS=1` — пускает людей из чата без записи и
даёт права по группам Open WebUI (п. 107). Находки — `docs/dev/FINDINGS.md`,
разделы «Живой Open WebUI против шлюза — 13.12», «Файл правил на стенде —
13.12» и «Группы чата и люди без записи на стенде — 13.12».

```
браузер → Open WebUI (:3000) → hdrlog.py front (:8786) → esgate (127.0.0.1:8787)
   /local (local: true) → hdrlog.py (:11435) → Ollama (:11434)
   /cloud → fakecloud.py (:11436, подставное облако, модель cloud-gpt)
      личное (private) → hdrlog.py (:11437, подменяет модель, как LiteLLM) → Ollama
   квитанции → esview (127.0.0.1:8097)
```

- `esgate` — со списком сотрудников: служба `webui` (`vouches
  X-OpenWebUI-User-Email`, `from 127.0.0.1`), люди `nikolay` (Разработка),
  `tkp` (Продажи) и `ivan` (Склад) с почтой, руководитель `director`
  (страница, `sees *`). У `friend@example.com` записи нет — на нём
  проверяется отказ. У `ivan` нет учётной записи Open WebUI: его запросы шлёт
  `ask.sh` с токеном службы, как Open WebUI.
- Правила — `rules.json`, пример из справки (`docs/llm-gateway.md`, Rules):
  `pilots` (nikolay, petrova) — `/cloud` 50 в сутки, `sales` (отдел Продажи) —
  `/cloud` 10 в сутки, личное — к локальной модели; все из списка — `/local`
  без предела. Файл заводится при первом `up` и дальше не трогается: его
  правят руками. `RULES=0 ./stand.sh up` — без правил.
- `fakecloud.py` стоит на месте облачной модели: отвечает «Ответ подставного
  облака №N» и пишет в `log/cloud.jsonl`, что до него дошло. Настоящего ключа
  и расходов нет.
- Open WebUI ходит в шлюз токеном службы, двумя подключениями: `/local`
  (`qwen3:4b-instruct`) и `/cloud` (`cloud-gpt`). Токен, класс служебного
  запроса и группы человека (названия и идентификаторы) — свои заголовки
  подключения, заданные через `OPENAI_API_CONFIGS` (`"headers":
  {"x-es-token": "…", "X-OpenWebUI-Task": "{{TASK}}",
  "X-OpenWebUI-User-Groups": "{{USER_GROUPS}}", "X-OpenWebUI-User-Group-Ids":
  "{{USER_GROUP_IDS}}"}`). Служебные
  запросы (заголовок, метки, продолжения) включены и идут к модели разговора.
- `hdrlog.py` пишет, какие заголовки прошли: перед моделью
  (`log/headers.jsonl`) — что дошло до неё, перед шлюзом (`log/front.jsonl`) —
  что шлёт сам Open WebUI. Значения `Authorization` и `x-es-token` не
  пишутся — только то, что они были.
- `browser.mjs` — сотрудник в настоящем Chrome без окна, через протокол
  отладки из Node (24+, пакеты не нужны).

## Как поднять

Нужны Docker, Go, Node 24+, Google Chrome и Ollama с моделью
`qwen3:4b-instruct`. Учётные записи Open WebUI берутся из тома `es-test-chat`
прежнего стенда (`~/chat/test-model/chat.sh`): admin, friend, nikolay, tkp
`@example.com`. Пароли — в `~/es-test-chat/user-*.txt`: две строки, почта и
пароль.

```sh
./stand.sh up        # собрать esgate, esview, esreceipt из дерева, завести список и правила, запустить всё
./stand.sh status
./stand.sh down      # данные остаются: ~/es-test-chat/owui и том es-test-chat
```

`DIR=…` — другая папка стенда (этап 2 гонялся в `~/es-test-chat/rules`).
Токены — в `$DIR/tokens/`, по одному на файл. Квитанции — в
`receipts/gate.jsonl`, журнал шлюза — в `log/esgate.log`, показатели —
`http://127.0.0.1:9787/metrics`.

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

## Правила (этап 2)

```sh
D=~/es-test-chat/rules
$D/bin/esgate policy show -config $D/gate.json          # версия, группы, правила
$D/bin/esgate policy can  -config $D/gate.json -name tkp

# предел sales — 10 в сутки: одиннадцатый запрос tkp — 403 со словами отказа
for i in $(seq 11); do DIR=$D ./ask.sh tkp@example.com /cloud cloud-gpt "вопрос $i"; done
# с личным — к локальной модели, в счёт не идёт (и сверх предела)
DIR=$D ./ask.sh tkp@example.com /cloud cloud-gpt "Позвони по номеру +7 701 123 45 67"
# правила на облако у склада нет; своя модель — всем
DIR=$D ./ask.sh ivan@example.com /cloud cloud-gpt "Сколько на складе?"
DIR=$D ./ask.sh ivan@example.com /local qwen3:4b-instruct "Привет"

# в браузере: модель нового разговора — --model
node browser.mjs ask ~/es-test-chat/user-nikolay.txt "План встречи" --model cloud-gpt --wait-tasks 40

# что дошло до облака; какие группы назвал Open WebUI
python3 -c 'import json; [print(json.loads(l)["n"], json.loads(l)["question"][:60]) for l in open("'$D'/log/cloud.jsonl")]'
grep -o '"X-OpenWebUI-User-Groups": "[^"]*"' $D/log/front.jsonl | sort | uniq -c
```

Новая версия правил подхватывается при запросе не раньше чем через 10 с после
прошлой сверки; битая — в журнале строкой `rules not reloaded`, в работе
прежняя. Счёт пределов переживает перезапуск шлюза: он читается из квитанций
этих суток.

## Группы чата и люди без записи (этап 3)

`CHAT_GROUPS=1 ./stand.sh up` — отдельная папка `~/es-test-chat/groups`.
Служба `webui` — с `-domain example.com` и заголовками групп; правила —
группа чата «Сотрудники» — `/cloud` 50 в сутки, личное — к локальной модели,
остальные — `/local`. Open WebUI — с `BYPASS_MODEL_ACCESS_CONTROL=False`:
модель видна только тем, кому администратор дал доступ, поэтому после
первого `up` доступ задаётся руками (P-793). Группы и люди — `owui.py`
(администратор Open WebUI, только стандартная библиотека Python).

```sh
D=~/es-test-chat/groups; A=~/es-test-chat/admin.txt
python3 owui.py $A model-access qwen3:4b-instruct '*'     # своя модель — всем
python3 owui.py $A model-access cloud-gpt Сотрудники      # облачная — группе
python3 owui.py $A group-add Сотрудники tkp@example.com    # группа и люди
python3 owui.py $A groups                                  # группы, номера, люди

# новый человек: пока pending — 401 Open WebUI; одобрен — своя модель;
# в группе «Сотрудники» — и облако. В файле — почта первой строкой; пароля нет —
# заводится и дописывается в файл
printf 'petrova@example.com\n' > ~/es-test-chat/user-petrova.txt
python3 owui.py $A user-add ~/es-test-chat/user-petrova.txt "Петрова"
python3 owui.py $A user-role petrova@example.com user
node browser.mjs ask ~/es-test-chat/user-petrova.txt "Привет" --wait-tasks 0
python3 owui.py $A group-add Сотрудники petrova@example.com
node browser.mjs ask ~/es-test-chat/user-petrova.txt "План встречи" --model cloud-gpt --wait-tasks 0

# запятая или «%» в названии группы: группы не приняты, человек — как без групп
python3 owui.py $A group-rename "Продажи опт" "Продажи, опт"
grep "groups a service named" $D/log/esgate.log | tail -2

# что можно человеку без записи с этими группами — до вопроса
$D/bin/esgate policy can -config $D/gate.json -name friend@example.com -group Склад -group Сотрудники

# чужой домен и занятое имя — 403 шлюза, без квитанции
DIR=$D ./ask.sh guest@other.org /local qwen3:4b-instruct "Привет"
```

`ask.sh` шлёт запрос с токеном службы без заголовков групп — так шлюз видит
человека без групп даже из «Сотрудников»: облако ему закрыто правилами, не
только скрыто в Open WebUI. Группы в квитанции — поля `groups` и
`group_ids`, у людей без записи ещё `email`.

## Облако для чата (этап 4)

Тот же стенд `CHAT_GROUPS=1`: у `/cloud` есть `private`, поэтому служебные
запросы Open WebUI (заголовок, метки, продолжения) шлюз отправляет к локальной
модели — в `log/private.jsonl`, а не в `log/cloud.jsonl`, — и в счёт предела
не берёт (DECISIONS п. 108, справка — «The cloud for the chat»). В квитанциях
служебных — `task: true`. Это не проверено на живом Open WebUI: в этапе 4
запросы чата слал скрипт (FINDINGS, «Повышение в облако через чат — 13.12»).

```sh
D=~/es-test-chat/groups
# один вопрос к облачной модели — в облако только он, служебные — к своей модели
node browser.mjs ask ~/es-test-chat/user-tkp.txt "План встречи" --model cloud-gpt --wait-tasks 20
tail -n 3 $D/log/cloud.jsonl; tail -n 3 $D/log/private.jsonl
grep '"task":true' $D/receipts/gate.jsonl | wc -l
# счёт предела — по вопросам: count в квитанции вопроса растёт на 1, а не на 4
grep -o '"count":[0-9]*' $D/receipts/gate.jsonl | tail -n 2
# личное («Ромашка» — слово компании стенда) — ответ своей модели под именем
# облачной (P-795): как это выглядит в окне чата
node browser.mjs ask ~/es-test-chat/user-tkp.txt "Договор с Ромашка: срок?" --model cloud-gpt --wait-tasks 0
# страница: «через чат», разговор одной строкой, «Отказано»
node browser.mjs shot http://127.0.0.1:8097/ /tmp/page.png --token $D/tokens/director.txt
```

## Слова чата (п. 109)

Тот же стенд `CHAT_GROUPS=1`: в `gate.json` — `chat_language: ru`, контакт
`admin@example.com` и `chat_note`, у Open WebUI — баннер (`WEBUI_BANNERS`).
Отказ сотруднику — одна фраза по-русски с контактом, подробности — в
`log/esgate.log` и квитанции; ответ своей модели на вопрос, ушедший к ней по
личному, — с пометкой в конце (справка — «What the chat's people are told»).
На живом Open WebUI это не проверено: как выглядят отказ, пометка, баннер и
описание модели в окне чата, надо посмотреть глазами.

```sh
D=~/es-test-chat/groups; A=~/es-test-chat/admin.txt
# имена и описания моделей — на экране нового разговора (запись модели — от model-access)
python3 owui.py $A model-describe qwen3:4b-instruct "Наша модель" "Работает на сервере офиса: вопросы не уходят из офиса."
python3 owui.py $A model-describe cloud-gpt "Облако" "Облако. Вопросы с личными данными отвечает наша модель — под её ответом будет пометка."
# личное — ответ своей модели с пометкой; в квитанции ответа — note и ответ без пометки
node browser.mjs ask ~/es-test-chat/user-tkp.txt "Договор с Ромашка: срок?" --model cloud-gpt --wait-tasks 0
grep -c '"note":true' $D/receipts/gate.jsonl
# человек не из группы «Сотрудники» (friend, если его там нет) и облако — короткий
# отказ с контактом; облачную модель ему надо открыть в Open WebUI, иначе он её не видит
node browser.mjs ask ~/es-test-chat/user-friend.txt "План встречи" --model cloud-gpt --wait-tasks 0
grep "refused by the rules" $D/log/esgate.log | tail -n 1
```

Тексты для показа (баннер — тот же, что в `stand.sh`):

- **Баннер.** Вопросы с личными данными (ИИН, номера карт, счетов,
  телефонов, паспортов), паролями и грифом «конфиденциально» отвечает наша
  модель на сервере офиса — в облако они не уходят. Картинки и сканы не
  проверяются: не отправляйте их облаку. Вопросы и ответы записываются.
  Картинки баннер не обещает: проверка личного стенда их не читает (в
  `private` нет `finds` с `attachment`, P-800).
- **Описание облачной модели.** Облако. Вопросы с личными данными отвечает
  наша модель — под её ответом будет пометка.
- **Памятка сотруднику.**
  - В чате две модели. «Наша модель» работает на сервере офиса: вопросы к
    ней не уходят из офиса. «Облако» — модель в интернете, сильнее, но
    вопросов в день у каждого — ограниченное число.
  - Если в вопросе есть личные данные (ИИН, номер карты, счёта, телефона,
    паспорта), пароль или ключ, гриф «конфиденциально» или слово из списка
    компании, ответит наша модель, даже если выбрано облако, — под ответом
    будет пометка. Картинки и сканы не проверяются: не отправляйте их облаку.
  - После такого вопроса разговор остаётся у нашей модели. Чтобы спросить
    облако, начните новый разговор без этих данных.
  - Лимит облака на сегодня исчерпан — спросите нашу модель, облако снова
    откроется завтра.
  - Вопросы и ответы записываются, их видит руководитель: пишите в чат то,
    что написали бы в рабочей почте.
  - Чат отказал, и непонятно почему — обратитесь к администратору: (контакт).
