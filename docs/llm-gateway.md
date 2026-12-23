# A gateway in front of the model API: esgate

[← README](../README.md)

`esgate` stands between AI clients and the models' APIs. It lets every request through unchanged and writes down who asked what and what came back, as [gateway receipts](receipts.md) that a collector hands to the store and the [manager's page](#for-a-manager) shows. It refuses nothing for its content. A [rules file](#rules) can narrow who may use which route and how many requests a day; without one, everyone the users list lets in may use every route. The one thing it decides by content is on a route with [`private`](#private-requests-to-a-local-model), a prototype: a request in which it finds something private goes to the office's own model instead of the cloud. The clients it is written for:

- **Claude Code**, in the Anthropic Messages format;
- **Codex** (the CLI and the IDE extension), in the OpenAI Responses format, with an API key or signed in with ChatGPT;
- **other clients of the OpenAI API** (Chat Completions or Responses): Open WebUI, IDE extensions, scripts.

A developer keeps their own login, API key or subscription, and the gateway forwards it. Every request is recorded under the name of the person who sent it, so one bundle shows everything one employee asked. The gateway runs on Linux and on Windows, where it also runs as a service.

On this page: [what it promises](#what-it-promises), [routes](#routes), a [trial on one machine](#try-it-on-one-machine), the [settings](#settings), [personal tokens](#who-sent-it-personal-tokens), [private requests to a local model](#private-requests-to-a-local-model), the [rules](#rules), the [employees' machines](#on-the-developers-machines), [Open WebUI](#open-webui), [Docker](#in-docker) and [Windows](#on-windows), the receipts' way [to the store](#to-the-store), the [manager's page](#for-a-manager) with [what agents did in the databases](#what-agents-did-in-the-databases), [the receipts](#the-receipts), the [limits](#limits) and [what was checked](#what-was-checked).

It is new and has run against a stand-in for the model APIs and, briefly, against real ones (Codex signed in with ChatGPT, Claude Code with a Claude subscription, Gemini with an API key): see [What was checked](#what-was-checked) before a pilot.

## What it promises

- **A request is recorded before it leaves.** The `request` receipt is on disk (fsync) before the request is forwarded. If it cannot be written, the request is refused with `503` and nothing is sent.
- **The client and the model see each other's bytes.** The request body, the credentials (`authorization`, `x-api-key`, `chatgpt-account-id`), the `anthropic-*` and `openai-*` headers, the response stream, its headers and the bodies of errors pass through as they are. There are two exceptions, both at the office's own model and both set by the administrator: the note `chat_note` adds to the end of the local model's answer to a question of the chat ([What the chat's people are told](#what-the-chats-people-are-told)), whose receipt keeps the answer as the model gave it; and the model's name in a request that goes to the local model of a route with `private_model` ([Private requests to a local model](#private-requests-to-a-local-model)), whose receipt keeps the name the client asked for. What goes to a model API in the cloud is never changed. The gateway removes its own sender header and `Accept-Encoding` from the request (it reads the answer as it passes and asks for it uncompressed), and no `Forwarded`, `X-Forwarded-For`, `X-Forwarded-Host` or `X-Forwarded-Proto` header leaves the office (what a proxy in front of the gateway adds under other names, `X-Forwarded-Port`, `X-Real-IP`, `Via`, passes). The path that leaves is the one from the route's table, not the one the client sent.
- **The answer is streamed, not held.** Each event reaches the client as it arrives.
- **Every answer has an outcome on record.** The `response` receipt is written when the answer ends, breaks off or never comes, and says which.
- **One employee, one bundle.** The receipts' action is the sender's name: a bundle for one subject opens everything one person asked, through every route, and nothing of anyone else's.

What it does not promise is in [Limits](#limits). The first of them: a personal token names whoever holds it, and without a [users file](#who-sent-it-personal-tokens) the sender's name is the client's word.

## Routes

The first segment of a path names the route; the rest is the path at that route's API. A client gets the gateway's address with the route as its base URL, in place of the API's own address, and needs nothing else:

| Route | Format | Upstream | What passes | For |
|---|---|---|---|---|
| `/anthropic` | `anthropic` | `https://api.anthropic.com` | `POST /v1/messages`, `POST /v1/messages/count_tokens`, `GET /v1/models` | Claude Code |
| `/openai` | `openai` | `https://api.openai.com/v1` | `POST /chat/completions`, `POST /responses`, `POST /responses/compact`, `GET /models` | clients with an OpenAI API key, Codex among them |
| `/chatgpt` | `openai` | `https://chatgpt.com/backend-api/codex` | `POST /responses`, `POST /responses/compact`, `GET /models` | Codex signed in with ChatGPT |

So `https://gate.office.example:8443/openai/chat/completions` reaches `https://api.openai.com/v1/chat/completions`. Any other path is refused with `404`. `/openai` and `/chatgpt` speak one format at two addresses: the API takes API keys, the ChatGPT backend takes the token of a ChatGPT sign-in, and neither takes the other's.

A model list (`GET …/models`) passes without receipts and without the sender's name: nothing of the sender's is in it, and Codex and clients like Open WebUI ask for it at start.

`routes` in the settings replaces the list: only the routes it names are served. A model on the office's own server with an OpenAI-compatible API is one more route: `{"path": "/local", "api": "openai", "upstream": "http://127.0.0.1:8000/v1", "local": true}`. `local` says the route's model is on the office's own server: its receipts say so, and the manager's page marks its requests «Локально», not «Облако».

## Try it on one machine

With `esgate` and `esreceipt` on your `PATH`:

```sh
mkdir -p ~/gate-try/keys ~/gate-try/receipts && cd ~/gate-try
esreceipt keygen -key keys/gate.key
cat > gate.json <<'EOF'
{"listen": "127.0.0.1:8787", "receipts": "receipts/gate.jsonl", "key": "keys/gate.key"}
EOF
esgate -config gate.json
```

In another terminal, run Claude Code through it:

```sh
ANTHROPIC_BASE_URL=http://127.0.0.1:8787/anthropic ANTHROPIC_CUSTOM_HEADERS="x-es-user: $USER" claude
```

On Windows, in PowerShell:

```powershell
mkdir $HOME\gate-try\keys, $HOME\gate-try\receipts; cd $HOME\gate-try
esreceipt keygen -key keys\gate.key
'{"listen": "127.0.0.1:8787", "receipts": "receipts/gate.jsonl", "key": "keys/gate.key"}' | Set-Content -Encoding ascii gate.json
esgate -config gate.json
# in another window:
$env:ANTHROPIC_BASE_URL = "http://127.0.0.1:8787/anthropic"; $env:ANTHROPIC_CUSTOM_HEADERS = "x-es-user: $env:USERNAME"; claude
```

For Codex, see [Codex](#codex) below with `http://127.0.0.1:8787/chatgpt` as `base_url`.

This trial has no users file: the gateway takes the sender's name from `x-es-user`, as the client gives it, and warns about that in its log. This works on a loopback address only: on any other address the gateway refuses to start without `users_file`. In an office each person gets a [personal token](#who-sent-it-personal-tokens) instead.

Every request adds two lines to `receipts/gate.jsonl`. `esreceipt verify -gateway-key "$(esgate -config gate.json -pubkey)" -file receipts/gate.jsonl` checks them by the rules of the store.

## Settings

```json
{
  "listen": "0.0.0.0:8443",
  "tls_cert": "/etc/esgate/tls.crt",
  "tls_key": "/etc/esgate/tls.key",
  "routes": [
    {"path": "/anthropic", "api": "anthropic", "upstream": "https://api.anthropic.com"},
    {"path": "/openai", "api": "openai", "upstream": "https://api.openai.com/v1"},
    {"path": "/chatgpt", "api": "openai", "upstream": "https://chatgpt.com/backend-api/codex"}
  ],
  "users_file": "/etc/evidencestore/users.json",
  "receipts": "/var/lib/esgate/receipts/esgate.jsonl",
  "key": "/etc/esgate/esgate.key",
  "gateway": "esgate"
}
```

| Key | Meaning |
|---|---|
| `listen` | the address clients connect to |
| `tls_cert`, `tls_key` | the gateway's certificate and key. Every request carries the client's API key or login token, so without them the gateway listens on a loopback address only. On Windows, `curl.exe` refuses a certificate with no CRL or OCSP address (`CRYPT_E_NO_REVOCATION_CHECK`, or `CERT_TRUST_REVOCATION_STATUS_UNKNOWN` when its CA is given with `--cacert`), so issue it from a CA that publishes one (a certificate from [`esgate cert`](#in-one-run) has none: try it with `curl.exe --ssl-no-revoke`, or from PowerShell); Codex accepts a certificate its CA is trusted for in Windows. A CA limited by name constraints should constrain DNS names only: Claude Code refuses every certificate under a CA constrained by IP addresses (`UNSUPPORTED_CONSTRAINT_TYPE`). A renewed certificate needs no restart: at a new connection, at most every 10 seconds, the gateway reads both files again and takes a changed pair on the same terms as at start. A pair it cannot take (a key that does not match the certificate, a file still being written, on Windows a `tls_key` all users can reach) leaves the previous certificate in use, with the reason in the log |
| `routes` | the routes: `path` (`/` and 1 to 64 lowercase letters, digits and `. _ -`), `api` (`anthropic` or `openai`) and `upstream`, the API's base URL; `private`, the [local model for private requests](#private-requests-to-a-local-model); `local: true` for a route whose `upstream` is a model on the office's own server (it needs no `private`). Without `routes`, the three above. Plain `http` upstream only to a loopback address |
| `users_file` | the [users file](#who-sent-it-personal-tokens): the sender is named by their personal token, and only people with this gateway in their `access` get in. Without it the sender's name is the client's word, from `user_header`, and the gateway listens on a loopback address only: on another address anyone on the network could sign requests with any name |
| `service` | the name of this gateway in the `access` lists of the users file, `llm` by default |
| `policy` | the [rules file](#rules): which routes a person may use and how many requests a day. It needs `users_file`. Without it, everyone with this gateway in `access` may use every route |
| `token_header` | the header that carries the personal token, `x-es-token` by default. The gateway removes it before forwarding, with a users file or without one |
| `user_header` | without a users file (a trial on a loopback address), the header that names the sender, `x-es-user` by default |
| `receipts` | the receipts file; the collector reads it |
| `rotate_mb` | the size in MiB at which the gateway rotates its receipts file, 64 by default, 1 to 4096. Right after the receipt that reaches it, the file becomes `<receipts>.<UTC time>` (`gate.jsonl.20261208-090000`, then `-2`, `-3`… within one second), and receipts go on in a new file at the same path; the chain goes on from its head |
| `collector_spools` | the `spool_dir` of every collector that reads the receipts file: the gateway deletes a rotated file once each of them has sent all of it to the store ([To the store](#to-the-store)). Without it rotated files stay until someone deletes them |
| `key` | the gateway key (`esreceipt keygen`), readable by the gateway's user only; on Windows the gateway refuses a key, a receipts or log directory and a `tls_key` that all users can reach |
| `gateway` | the name of the receipts chain, `esgate` by default |
| `head` | where the gateway keeps the head of its chain; by default next to the key, never in the directory of the receipts file ([Writing receipts](receipts.md#writing-receipts-esreceipt)) |
| `chat_language`, `chat_contact` | the language, `en` or `ru`, of the short words the people of a chat get when the gateway refuses them, and whom to ask, in one line of at most 200 characters ([What the chat's people are told](#what-the-chats-people-are-told)). Without `chat_language`, they get the long English words written for the administrator. `chat_contact` needs `chat_language` |
| `chat_note` | `true`: a question of the chat that the private check sent to the local model ends with a note saying so ([What the chat's people are told](#what-the-chats-people-are-told)) |
| `max_text` | how many bytes of the sender's text and of the answer's text go into a receipt: 65536 by default, at most 131072 |
| `tickets` | the prefixes of the company's task numbers, `["PAY", "CRM"]`: the number a person types goes into the receipts of the session's requests ([Task numbers](#task-numbers)). Without it the gateway looks for none |
| `metrics_listen` | the address of the gateway's `/metrics` page for Prometheus, such as `127.0.0.1:9466`: requests by route and where they went, refusals and why, receipts not written, requests in flight, rotated files waiting ([Monitoring](monitoring.md#the-gateway-for-ai-models)). Without it, no page |
| `max_requests` | how many requests to the models the gateway handles at once, from the body in memory to the end of the answer: 256 by default, 1 to 65536. One more gets `503` at once with `Retry-After: 5` and the error type `overloaded_error`, and Claude Code and Codex repeat it themselves; it leaves no receipt, and the gateway's log counts such refusals in one line a minute. Each request holds its body, up to 40 MiB, and reading it takes up to three times that at its peak, and several times more on a route with `private`: lower the limit on a small server |
| `max_requests_per_person` | how many of them one person may have at once: 16 by default (or `max_requests`, if lower), 1 to `max_requests`. One more from the same person gets `429` at once with `Retry-After: 5` and the error type `rate_limit_error`, and leaves no receipt. Without it one person could take every place — by opening connections and not reading the answers — and everyone else would get `503`. Claude Code with subagents runs several requests at once: raise it if people get `429` in normal work |
| `log` | the gateway's log file, appended to. Without it the log goes to stderr, and a Windows service writes `esgate.log` next to the settings file. A service that stops writes why to its log, as a line that can be copied as it is; when it cannot open the log, to the Windows event log (Application, source `esgate`) |

Relative paths are taken from the directory of the settings file; on Windows, write paths with forward slashes (`C:/ProgramData/esgate/keys/gate.key`) or doubled backslashes. `GET /healthz` answers `ok` for a liveness check.

## Who sent it: personal tokens

Each person gets one token for every service they may use: this gateway, and the MCP servers of the databases ([`esmcp` over the network](postgres.md#over-the-network)). All of them read one users file, so a person has the same name in the receipts of each, and what they asked a model can be put next to what their agent then did in a database (the manager's page does it by the number of the action: [Tasks](#tasks)):

```json
{"users": [
  {"name": "aigerim", "token_sha256": "<esgate -new-token>", "access": ["llm", "pg-shop"], "department": "Продажи"},
  {"name": "kim",     "token_sha256": "<esgate -new-token>", "access": ["llm"], "department": "Склад"},
  {"name": "petrova", "token_sha256": "<esgate -new-token>", "access": ["view"], "department": "Продажи", "sees": ["Продажи"]},
  {"name": "director", "token_sha256": "<esgate -new-token>", "access": ["view"], "sees": ["*"], "expires": "2027-06-30"}
]}
```

- The file is kept with commands, which print a person's token once, on stdout, and write its SHA-256 to the file:

  ```sh
  esgate users add    -file users.json -name aigerim -access llm,pg-shop -department Продажи -expires 180d
  esgate users access -file users.json -name aigerim -access llm # what she may use from now on; the token stays
  esgate users renew  -file users.json -name aigerim            # a new token; the old one stops working
  esgate users revoke -file users.json -name aigerim            # off the list
  esgate users issue  -file users.json -csv people.csv -expires 2027-06-30 > tokens.csv
  esgate users list   -file users.json
  ```

  `issue` takes a CSV whose first line names its columns — `name`, `access`, `department`, `sees`, `expires`, `email`, `owner` (or «Логин», «Доступ», «Отдел», «Видит», «Срок», «Почта», «Ответственный») — and puts everyone on the list or no one. It reads the file as Excel saves it: columns separated by `,`, `;` or a tab, in UTF-8, UTF-16 or Windows-1251; a sheet with letters outside Windows-1251 (Kazakh ones) is saved as «CSV UTF-8». Several services or departments in a cell are separated by `;` or, in a file whose columns are separated by `;`, by `,`. An error names the line of the file. `name` is the person's login (`ivanov`, `a.kim`), not their full name; its output is a CSV of names, tokens and terms, to hand out and delete. A command checks the new list as a service would and writes nothing if it is wrong; the previous file stays next to it as `users.json.bak`. The file is written in place, so its access list (on Windows, the services' right to read it) stays.
- `expires` is the term of a person's token: a date (`2027-06-30`, through the end of that day by the clock of the service's machine) or a time (`2027-06-30T18:00:00+05:00`); `-expires 90d` writes the date 90 days ahead. A token past its term is refused by every service with `403` and a message naming the term, and the services name such people in their log when they read the file; the person stays on the list until a new token is given (`renew -expires …`) or they are taken off it.
- `esgate -new-token` prints a token for the person and its SHA-256 for `token_sha256`, for a file kept by hand (`esmcp -new-token` makes the same kind): the file holds only the hash, so it may be readable by the services' users, but whoever can change it can let anyone in: make it writable by root (on Windows, by administrators) only. A service on a machine of its own reads its own copy of the file. Tokens start with `estk_`. On a route with a [local model](#private-requests-to-a-local-model), the private check finds one in any text, so a token an agent prints (`env`, its own settings) goes to the local model and not to the cloud, and the receipt hides it.
- `access` names the services the person may use. Each service knows its own name — `service` of this gateway (`llm` by default), of each `esmcp`, of the manager's page (`view`) and of the page of [approvals](postgres.md#approval-by-a-person) (`approve`) — and lets in only the people whose `access` has it. A new service is a new name in `access`. What a person may do inside a service (the database role, its tables and limits) is that service's own settings: a person who needs other rights there gets another service, under another name.
- The file is read again without a restart, at a request, at most every 10 seconds: take a person off the list, or a service off their `access`, and every service that reads the file stops letting them in within about 10 seconds, and logs who came and who went. A file it cannot take (broken JSON, an unknown key, the same name or token twice, on Windows a file or directory that all users can change) leaves the previous list in use, with the reason in the log as an error; a file at start that fails stops the gateway from starting. A service that nobody on the list may use warns about it in its log: a name in `access` is checked by no one else.
- A request without a token, with a token not on the list or past its term, or from a person without this gateway in `access` is refused with `403` and a message saying which, and leaves no receipt. The name in `user_header` is not read.
- `department` is the person's department and `sees` the departments whose requests they see on the [manager's page](#for-a-manager), `"*"` for all of them; the other services do not read either. In `-sees` and in a cell of the CSV the departments are separated by `,` or `;`, and a space is part of the name: `-sees "Отдел продаж,Бухгалтерия"`. A department is 1 to 64 letters (of any alphabet), digits, spaces and `. _ - ( )`, without spaces at the ends.
- The request receipt keeps `token_id`, the first 12 characters of the token's `token_sha256`: which token named the sender, after a token was given out again. A receipt without `token_id` has the sender's name from the client.
- A program that signs people in itself, such as [Open WebUI](#open-webui), gets an entry of its own with `vouches` and `from`, and names each person by the `email` on their entry; the receipt is under the person's name, with `via`.
- An agent nobody sits behind, such as a script that runs at night, gets an entry and a token of its own too, with `owner`: the person on the list who answers for it.

  ```json
  {"name": "nightly-report", "token_sha256": "<esgate users add>", "access": ["llm", "pg-shop"], "owner": "aigerim"}
  ```

  `esgate users add -name nightly-report -access llm,pg-shop -owner aigerim` puts it on the list, `esgate users owner -name nightly-report -owner kim` names another person without a new token. Its receipts are under its own name, with `owner`: a script with aigerim's token would sign as aigerim, who was asleep. The rules see an agent by its name, and by its department only if it has one of its own: the rights of a person's department are not their script's. On the manager's page an agent without a department is seen by whoever sees its owner. When the owner is taken off the list (or is not a person), no service lets the agent in until another owner is named, and the services name it in their log: the token of someone who left stops at once, and so do the scripts nobody answers for. An agent has no `email`, no `sees` and no `vouches`.

Who holds a token is who sent the request: a token given to a colleague, or copied from the person's computer, names its owner and not whoever used it.

## Private requests to a local model

A prototype, run on one machine only: see [What was checked](#what-was-checked). A route with a `private` address checks every request before forwarding it. When the request holds something private, it goes to a local model instead of the cloud, and the employee still gets an answer.

```json
"routes": [
  {"path": "/anthropic", "api": "anthropic", "upstream": "https://api.anthropic.com", "private": "http://127.0.0.1:4000"},
  {"path": "/chatgpt", "api": "openai", "upstream": "https://chatgpt.com/backend-api/codex", "private": "http://127.0.0.1:4000/v1"}
],
"private": {"key": "litellm.key", "terms": ["Romashka LLP"], "sticky_hours": 24}
```

On Windows, `install-server.ps1 -LocalModel http://127.0.0.1:4000 -LocalModelKey litellm.key -Terms "Romashka LLP"` writes both parts ([In one run](#in-one-run)); on Linux, `install-server.sh --local-model http://127.0.0.1:4000 --local-model-key litellm.key --term "Romashka LLP"` ([On Linux](#on-linux)), and with `--private-model qwen3:8b` it names the local model's model on those routes too, for Ollama without LiteLLM in front (`--local-model http://127.0.0.1:11434`).

A route without a local model has nowhere to keep a private request: what Claude Code or Codex sends, an IIN or a password in it too, goes to the cloud as it is, and the gateway marks it ([What went to the cloud all the same](#what-went-to-the-cloud-all-the-same)). `install-server.sh` says so in its last lines (`Private data: marked, NOT stopped`), and `esgate -check` shows it for each route: a route with a local model is printed with `private requests -> …`.

`private` of a route is the base URL of a local model that speaks the route's format; [LiteLLM](https://docs.litellm.ai) in front of Ollama speaks all three (Anthropic Messages, Chat Completions, Responses). Set LiteLLM to send every model name to the local model (`model_name: "*"`), so the gateway forwards the body unchanged. An example: [`configs/litellm.local.example.yaml`](../configs/litellm.local.example.yaml). Besides `"*"` it names the model by its own name, since LiteLLM lists only the names written in its settings and `--private-model` and `install-chat.sh` look for theirs in that list; and it drops what the agents ask and the local model does not take: Claude Code's `thinking`, which it answers with `400`, and the agents' limit of an answer, with which a small model wrote for half an hour. The window and the answer's limit are the model's own, from a Modelfile: [`configs/ollama.agent.Modelfile.example`](../configs/ollama.agent.Modelfile.example).

A local model that answers only to the names of its own models, such as Ollama without LiteLLM in front, does not know the cloud model the client asked for. For it, name its model on the route: `"private_model": "qwen3:8b"` next to `private`. What the gateway sends to `private` then leaves under that name: the value of `"model"` at the top of the body is replaced, and every other byte stays. A compressed body and a body without a model's name go as they came. The request receipt keeps the name the client asked for in `model` and has the name the request left with in `model_sent`; its `sha256` is of the body the client sent.

What counts as private, without a model of its own and with checksums where there are any:

- keys and tokens: private keys (PEM, OpenSSH and an exported GPG private key block), AWS, GitHub, GitLab, Google, Anthropic, OpenAI, Slack and Stripe keys, JWTs, the [personal tokens](#who-sent-it-personal-tokens) of this gateway and of esmcp (`estk_…`), a password in a connection string or in quotes, a secret in a shell or `.env` line such as `DB_PASSWORD=…` or `AWS_SECRET_ACCESS_KEY=…` (an upper-case name, no spaces around `=`, a value with both letters and digits that is not a placeholder such as `${DB_PASSWORD}` or `your-key-1`), and a secret on a YAML line without quotes, as in `compose.yaml` or `application.yml`: `password: …`, `POSTGRES_PASSWORD: …`, `api_key: …`, «Пароль: …» (the name ends with the word, the value is the rest of the line and is not code, a path, a URL or a placeholder);
- Kazakhstan's IIN and BIN (the date and the check digit), card numbers (13 to 19 digits written as one number or in groups of four or more, with the first digits and the length of a payment system, and Luhn; a time stamp such as `20261206174701` and numbers in a row are not card numbers), KZ IBANs (mod 97), mobile numbers starting with +7, passport numbers;
- document markings such as "конфиденциально" and "коммерческая тайна", as words of their own («Политика конфиденциальности» is not a marking), and `CONFIDENTIAL` in capitals only (in lower case it is a word of any English text; name it in `markers` to find it in any case); the company's own words from `terms`, found inside longer words too;
- the names and numbers of the company's lists and the text of its templates, from a file of `fingerprints` ([The company's lists and templates](#the-companys-lists-and-templates));
- e-mail addresses only when `finds` names `email`: there is one in every client's system prompt;
- any attachment in base64 (an image, a PDF, a file) only when `finds` names `attachment`: see below.

`finds` narrows the list (`secret`, `iin`, `card`, `iban`, `phone`, `doc`, `email`, `marker`, `term`, `listed`, `template`, `attachment`), and `markers` adds markings. The whole body is checked, history and tool results included: every string, every object key and every number, so an IIN or a card number passed as a JSON number in a tool's arguments is found like the same digits in text. Text written inside text is read too: a tool's output or arguments that are JSON in a string, a row printed by Python or a database dump (`'Иванов\n900101300017'`), a word written as `\u0422\u041e\u041e`, a number in the colours of a terminal (`jq -C`, `grep --color`). Such a string is checked as it is and with its escapes opened, up to three times over (JSON in JSON in JSON); in a receipt the same place is replaced. Text attached in base64 (a `text/plain` document, a file in a `data:…;base64,…` URL) is decoded and checked as text: in UTF-8, in UTF-16 (known by its byte order mark, or, for Russian, Kazakh and English text, by its characters: Latin and Cyrillic letters, punctuation, box drawing) and in Windows-1251, the code page Excel and 1C save CSV and text in on a Russian Windows. A line with more bytes that are not UTF-8 than UTF-8 letters is read as Windows-1251; in the others a broken byte is read as a Windows-1251 letter, so a UTF-8 file with one broken byte is read too. A PDF is not read even when it holds no binary bytes. What is not text is not read: the gateway does not look inside images, PDFs and archives, and a scan of a passport goes to the cloud unless `finds` names `attachment`; then every request with a base64 attachment goes to the local model, which may not understand images. Text that a Windows program read in the wrong code page (UTF-8 taken as Windows-1251, as Windows PowerShell 5.1 reads a file without a BOM) is turned back before markings and words are looked for. Text already broken into replacement characters (`�`) holds no words to find: on Windows, Codex passes Cyrillic it reads through Windows PowerShell that way, and the model gets no Russian from such a file. A session that went to the local model keeps going there for `sticky_hours`, 24 by default. A compressed or unreadable body goes there too, since the gateway cannot read it; a body nested deeper than 10,000 levels counts as unreadable.

The local model gets no client credentials: the gateway removes `Authorization`, `X-Api-Key`, `Api-Key`, cookies and the workspace id, and sends the key from the `key` file instead. The request receipt names where the request went (`upstream`) and why (`private.found`: kinds and counts, never the values). In the text of the question and of the local model's answer what was found is replaced by its kind, such as `[iin]`. So is a value found anywhere in the request wherever the question's text, the answer or the arguments of a tool the local model asks for repeat it, even without what made it recognizable: a password from a connection string, repeated alone, or a value of a file the agent read. A value is looked for whole from six characters and as any piece of eight characters or more, as when an answer breaks off in the middle of it; a shorter one, such as a password of four letters, only by the rules. Up to 1,024 values of a request and 32,768 of their pieces are kept for this while its answer comes; beyond that, only the rules find them (P-704 in [`docs/dev/FINDINGS.md`](dev/FINDINGS.md), in Russian). Of a connection string and of a YAML line only the password is replaced (`postgres://app:[secret]@db.local/shop`, `password: [secret]`); a private key is replaced whole, with its body, and the replacement is made before the text is cut to the length a receipt keeps. The manager's page marks the request «Локально» with its reasons, shows each `[iin]` as «скрыто: ИИН», and lists all the requests that went to the local model for one reason at a click ([For a manager](#for-a-manager)).

To see what the check would find in a real request body, run `esgate -config gate.json -scan body.json`. It exits with 1 when the request would go to the local model.

What the check does not do, on purpose or not yet:

- **An agent that meets private data goes on with the local model, and is not told.** The rows of a database, a deal in the CRM or a file that the agent has read go with its next request; when one of them holds an IIN, that request and the rest of the conversation go to the local model, under the name of the model the agent asked for. A small local model may not finish the task: on 23 December 2026 an agent read a deal with an IIN in its name, and the deal stayed as it was. What the agent did before that is in the receipts, and nothing is done twice. For a process that has to touch such data, take a local model that can do it, or give the agent a view or a [description](http.md#a-description) that leaves these fields out.
- A number written right against a Latin letter, a digit or an underscore is not a find: `client_900101300017.pdf`, `IIN900101300017`, `card_4111111111111111`. Otherwise every identifier with digits in code would be one.
- Without a route that names a local model nothing private stays in the office: what the check finds is marked and goes to the model API of its route ([What went to the cloud all the same](#what-went-to-the-cloud-all-the-same)). `-check` says so of each such route, and `-scan` in a note.
- Which conversations went to the local model is kept in memory: after a restart of the gateway a follow-up without anything private in it goes to the cloud again.
- Ordinary things of a developer's day count as private and send the conversation to the local model for `sticky_hours`: a connection string with a default password (`postgres://postgres:postgres@localhost`), an `export …_API_KEY=…` line, about one EAN-13 barcode in ten with the prefixes 487, 460 or 400 (13 digits that pass as a card number), one 12-digit time stamp `YYMMDDhhmmss` in seventeen (as an IIN). A company word of three Latin letters in `terms` is found by chance in base64 fields: name longer words.
- Reading a body for this check takes more memory than reading it for the receipt: about 9 times the body for plain text and up to 40 times for text made of digits, measured on bodies of 39 MiB (P-738 in [`docs/dev/FINDINGS.md`](dev/FINDINGS.md)). Count on that when choosing `max_requests_per_person`. On a route without a local model, where the check runs beside the request, bodies over 4 MiB are checked one at a time.

### The company's lists and templates

`terms` holds a handful of words, in the gateway's settings as they are. A company's customers, contracts and its forms of a commercial offer are thousands of names and pages of text, which the gateway should not keep. `esgate fingerprint` turns them into a file of salted hashes:

```
esgate fingerprint -values customers.csv -column Наименование -column БИН -template tkp.txt -out fingerprints.json
```

```json
"private": {"key": "litellm.key", "fingerprints": "fingerprints.json"}
```

- `-values` takes a CSV as Excel or 1C saves it (UTF-8, UTF-16 or Windows-1251; a comma, a semicolon or a tab between cells): every cell is a value, or with `-column` (given as many times as needed) every cell of those columns. Without `-column`, a first line of headings only («Наименование», «БИН/ИИН», «Телефон») is skipped, and the command says so: a heading taken for a value would be found in every table pasted into a request. A `.txt` file holds one value a line. A value is a name or a number of 1 to 12 words, compared word by word: letters and digits, in any case, «ё» as «е», quotes and punctuation left out, and a Russian word of five letters or more without its ending, so «ТОО «Ромашка»» is found in «ТКП для ТОО Ромашка на 12 млн» and in «отправь Ромашке счёт», and «Иванов» in «с Ивановым». A letter written as two characters («й» as «и» and a mark, as macOS names files), a soft hyphen or an invisible space inside a word, and full-width Latin letters do not change a word. A name with a legal form (ТОО, ООО, АО, ИП, ЖШС, АҚ, ЖК, LLP, LLC…) as its first or last word is found without it too. A value of one word with letters is found only where it is written with a capital letter: «Ромашке», not «стихи о ромашках»; at the start of a sentence every word has one, so a name that is also a common word («Прогресс», «Сервис») is better given with its legal form, as a value of two words. Values shorter than 4 letters and numbers shorter than 6 digits are not taken, and the command names them.
- `-template` takes the text of a template, UTF-8 or Windows-1251 (save a Word or Excel form as text). A request holds the template when it has enough different runs of 8 words of the template: a tenth of them, from 30 to 60, about three sentences in a row; a sentence of the template repeated many times counts once. The command prints how many a template has and how many a request needs. A sentence or two of a template is not a find; the template pasted and filled in is. A template of fewer than 30 runs (under about 40 words) is found only whole and unchanged, and the command says so. A file made by an earlier version, with the lower count of then, is read with this one.
- What is found counts as `listed` and `template` in a request receipt, sends the request to the local model like any other find, and is hidden in receipts as `[listed]` and `[template]`. The page shows them as «из списка компании» and «шаблон компании».
- The file holds no value as text, but whoever has it can check a guess (a salted hash of «ТОО Ромашка» is computed by anyone who knows the salt in the file): keep it as closed as the gateway's settings. The command writes it readable by its owner and group only; on a server that `install-server.sh` installed, put it next to `gate.json` and give it to the gateway's group: `sudo chgrp esgate /etc/evidencestore/esgate/fingerprints.json`.
- The gateway reads the file when it starts: restart it after a new one. `esgate -check` names the file and how many values and templates it has, and `esgate -scan` shows what it finds in a request.
- Matching is exact up to case, punctuation and endings: a misspelled name and a shortened one («Ромашка» for «Ромашка-Строй») are not found.

### What went to the cloud all the same

On three paths private data goes to a cloud model and the gateway can only say so: a route without a local model, a question of [observation](#observation-only) and what a person sends on an AI site in the [browser](#the-browser-what-is-sent-on-ai-sites). Nothing is refused or changed for it: the body reaches the model byte for byte.

- **The receipts say what it was.** On a route without a local model, `exposed` of the request receipt counts what the check found in the sender's new text, and `exposed` of the response receipt what it found in the whole body: earlier turns of the conversation and the files the agent read too. `checked` in the response receipt means that the whole body was read and nothing was found. In observation and in the browser the same is `seen.found`. In the texts of the receipts — the question, the answer, the arguments of the tools — the value is replaced by its kind (`[iin]`), and so is a value the answer repeats; the text of a request the [rules](#rules) refused is hidden as well.
- **The request does not wait for the check.** Before the request receipt only the new text is read, tens of kilobytes; the whole body is checked while the model answers, and the response receipt is written once that is done. The check takes about 0.3 s of one core per megabyte of text and holds the body, and the person's place under `max_requests_per_person`, until it ends; as many bodies are checked at once as the machine has cores, those over 4 MiB one at a time.
- **The page** counts these requests in «Личное ушло в облако» above the list, with the kinds; a click leaves them in the list, and the card says what went and why it could not be kept.
- **An alert** tells a person of it, with `notify` in the gateway's settings:

  ```json
  "notify": {
    "to": [{"type": "telegram", "token": "<from @BotFather>", "chat": "-1001234567890"}],
    "kinds": ["iin", "card", "secret", "listed"],
    "every_minutes": 60,
    "language": "ru",
    "page": "https://view.office.example:8096/"
  }
  ```

  | Key | Meaning |
  |---|---|
  | `to` | where alerts go: `telegram` (`token` and `chat`; the bot must be in the chat), `slack` (`url` of an incoming webhook; Mattermost and Rocket.Chat take the same) or `json` (`url` of your own: `{"text", "title", "events"}`). Several of one type need a `name` each. Plain `http` to a loopback address only |
  | `kinds` | which kinds of finds raise an alert, all the check looks for by default |
  | `every_minutes` | an alert about one person and one kind comes at most this often, 60 by default; the next one says how many conversations passed in between |
  | `language` | `en` (the default) or `ru` |
  | `page` | the address of the [manager's page](#for-a-manager): the message then ends with a link that opens the request there. The page shows it to those who may see that person |
  | `file` | the queue, `alerts.jsonl` next to the receipts file by default. An alert is written there first and then sent, so a messenger that is down gets it later |

  One conversation raises one alert for a kind: an agent sends the whole conversation with every step, and the same IIN goes with each. A message names the person, their department, the program and the kinds — for an [agent nobody sits behind](#who-sent-it-personal-tokens) also the person who answers for it —, never the value or the question: it passes through someone else's messenger. `esgate -config gate.json -notify-test` sends a test message to every target and says which did not take it. `/metrics` counts the requests by kind (`esgate_private_to_cloud_total`) and shows a target that does not answer ([Monitoring](monitoring.md#the-gateway-for-ai-models)).
- **Off**: `"mark": false` in `private` leaves the routes without a local model unchecked, and what is private lies in their receipts as it was typed. A body that comes compressed is not read, here as elsewhere.

## Rules

A rules file narrows what the users list allows: which routes a person may use, how many requests a day, and that what is private goes to the local model. Without one, everyone with this gateway in their `access` may use every route. `policy` in the settings names the file; it needs a `users_file`, since the rules speak of the people on it.

```json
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
```

With the routes `/cloud` (a model API, with `private`) and `/local` (the office's own model, `"local": true`), these three rules let each pilot send 50 requests a day to the cloud and each person of the sales department 10, with what is private in them sent to the local model instead; everyone the users list lets in may use the local model without a limit; nobody else reaches the cloud.

- A group names people by their `name` on the users list, departments by their `department`, and groups a service such as Open WebUI puts the person in by their name there (`service_groups`, see [Groups of Open WebUI](#people-without-an-entry-and-groups-of-open-webui)); a person may be in several groups. `who` is a group or `"*"`, everyone the gateway lets in (with a service's `domain`, the people it names without an entry too). `route` is a route of the gateway or `"*"`, every route.
- The first rule that matches the person and the route decides. When none matches, the request is refused. Rules only narrow: a person still needs this gateway in their `access`.
- `limit` is `"N/day"`, 1 to 1,000,000 requests a day for each person on the route, counted by the day of the gateway's clock. A request counts when it goes to the route's model; one the private check sends to the local model does not, nor does a service request of Open WebUI that goes there ([The cloud for the chat](#the-cloud-for-the-chat)). The counts are kept in memory and read back from the day's receipts when the gateway starts; the receipts files rotated that day are kept until it ends, even once the collectors have sent them. Without `limit` there is no limit.
- `private: "local"` makes the route check for private data and send it to the local model: a rule with it on a route without `private` (and not `local`) is an error. Nothing else may follow `private`: the gateway never refuses a request for what is in it.
- Each rule names its `service`, so one file holds the rules of the office's other services too, in their own words: the MCP servers of the databases, 1C and systems with an HTTP API (`esmcp`) read who may only read there, who may change data and with what limits ([One file for the gateway and the databases](#one-file-for-the-gateway-and-the-databases)). The gateway reads the rules of its `service` and checks only the `service` and the `who` of the others. A rule's number is its place in the file, counted over the rules of all services.
- A refused request gets `403` with the error type `permission_error` and words saying why: «no rule lets petrova use /cloud: ask your administrator», or that she has used the requests a day the rule allows. It is not forwarded, but it is recorded: its request receipt holds what the person tried to send (its `upstream` is the host the route would have sent it to), and its response receipt has the error `refused`. The manager's page shows it as «Отказ», with the rule or the limit; it is not counted among the person's errors. The gateway logs `a request is refused by the rules` and counts it in `esgate_refused_total` with `why="rule"` or `why="limit"`.
- Under rules, every request receipt has `policy`: `version`, the SHA-256 of the rules file (so `sha256sum` finds the file of that version), `rule`, the number of the rule that decided, and under a limit `count`, which request of the day it was, and `limit`. A refused request has `refused`, `no-rule` or `limit`.
- The file is read again without a restart, at a request, at most every 10 seconds, and the log names each new version in full, with its rules. A version the gateway cannot take (broken JSON, an unknown word, a key twice in one object, a group or a route that does not exist, a limit that is not `N/day`, a group of a service with a comma or a % in its name) leaves the previous one in use, with the reason in the log as an error, once for each reason. A file that fails at start stops the gateway from starting. On Windows, a rules file that all users can change is refused, like the settings file.

```sh
esgate policy show -config gate.json                        # the version, the groups and every rule of the gateway
esgate policy show -config gate.json -file rules-next.json  # a new version, checked against the gateway's routes before it replaces the old one
esgate policy can  -config gate.json -name petrova          # what the rules let petrova do on each route
esgate policy can  -config gate.json -name ivanov@office.kz -group Сотрудники  # a person Open WebUI names without an entry, in that group
```

`-check` prints the rules as well. Not in this version: a limit for a group as a whole.

### One file for the gateway and the databases

The MCP servers `esmcp` of PostgreSQL, 1C and [systems with an HTTP API](http.md) take their rules from the same file (`policy` in their settings), each by its `service`, so one file says what a person may do with the models and in each database:

```json
{
  "groups": [
    {"name": "staff", "service_groups": ["Сотрудники"]},
    {"name": "devs", "departments": ["Разработка"]},
    {"name": "accounting", "departments": ["Бухгалтерия"]}
  ],
  "rules": [
    {"service": "llm", "who": "staff", "route": "/cloud", "limit": "50/day", "private": "local"},
    {"service": "llm", "who": "*", "route": "/local"},
    {"service": "pg-shop", "who": "devs", "access": "write", "row_limit": 100, "window_rows": 1000, "window": "1h", "actions_per_minute": 10, "undo": true},
    {"service": "pg-shop", "who": "*", "access": "read", "max_rows": 200},
    {"service": "1c-buh", "who": "accounting", "access": "write", "row_limit": 20, "window_rows": 200, "window": "1h"},
    {"service": "1c-buh", "who": "*", "access": "read", "max_rows": 100}
  ]
}
```

([`configs/rules.example.json`](../configs/rules.example.json).) The words of a database's rules — `access`, `max_rows`, `row_limit`, `approve_over`, `window_rows` and `window`, `actions_per_minute`, `undo` — are in [Who may do what](postgres.md#who-may-do-what-the-rules). The same as for the gateway: nothing is allowed by default, the first rule that matches decides, a rule's number is its place in the file, and every receipt names the rule and the version of the file. A rule to write without its limits is an error of the file.

- Each service takes a change of the file within 10 seconds, without a restart, and a version with an error in its own rules stays out of use for that service only: the gateway keeps its previous version if the rules of `llm` are wrong, an `esmcp` if its own are, and each says so in its log. `esgate policy show` prints the rules of every service of the file, as each of them reads them, and exits with 1 if those of any service have an error; `esmcp -config mcp.json -check` prints and checks the rules of that server. A file without rules of the gateway, as `install-mcp.sh` leaves it on a server without the chat, is shown all the same: the rules of the databases, and a line that the gateway does not start with this file. That is an error, with code 1, only when the gateway's settings name this file (`policy`); `esgate policy show -config gate.json -file /etc/evidencestore/rules.json` on a server without the chat exits with 0.
- `esgate policy can -name petrova` prints, after the routes, what petrova may do in each database of the file: the rule and its limits, or why she is refused (no rule; the server not in her `access`, which the server checks before the rules). For a service that names people, such as `webui`, the gateway's rules are about the people it names, but a database server reads no such header and lets the service's token in as the service itself: `can -name webui` prints what the service may do in each database (exit code 0 if one lets it in). Keep services out of the databases' `access` unless that is meant.
- `install-mcp.sh` and `install-mcp.ps1` add the rules of the server they install when the file has none of it, at the server's first install or with `--writers` (`-Writers`): read for everyone the server lets in, write with default limits for the people named by `--writers`. Rules already there are never changed, but for one thing asked for by name: `--approve-over` (`-ApproveOver`) adds `approve_over` to those of the server that let people change data and have none ([Approval by a person](postgres.md#setting-it-up)). Rules of a server taken out of the file stay out: a file without a database server's rules closes that database (every call refused), while a file without the gateway's rules is one the gateway does not start with. `install-chat.sh` writes the gateway's rules and keeps the rules of the other services. The installers refuse a rules file with a key twice in one object (in any case), as the gateway and the database servers do.
- The users list decides first, then the rules: a person needs the service in their `access` for the gateway and for each database server, and the rules only narrow what the list gives. The rights of the database role of each server stay the last lock.

## Task numbers

A company that keeps its work in Jira, YouTrack or another tracker with numbered tasks can see which task a request was for. Name the prefixes of the numbers in the gateway's settings:

```json
"tickets": ["PAY", "CRM"]
```

- **Where the number comes from.** From what the person typed: «почини возврат, PAY-142», a branch `fix/pay-142-login`, a link to the task. The person changes nothing in their client. Only the prefixes in the settings count: without them `UTF-8` and `GPT-4` would pass for tasks. A prefix is 1 to 32 letters, digits and `_` of any alphabet, a letter first; case does not matter, and the receipt has the number as the settings spell it. The number has to stand on its own: `XPAY-142`, `MY_PAY-142` (another project) and `CRM-2026-12-22` are not one.
- **How long it holds.** Until the end of the session, or until the person names another: a person names the task once, and the agent then sends the model dozens of requests, so its steps, its subagents and a compaction of the conversation have the number too. The session is the one the client names: Claude Code and Codex do, and in [Open WebUI](#open-webui) it is the conversation. For a client that names none, and for a text sent on [a website](#the-browser-what-is-sent-on-ai-sites), only the request with the number in it has one. The first number of a message counts, and in a request with several messages (a question sent after an interrupted one) the last message that has one.
- **What the receipt says.** `"ticket": {"id": "PAY-142", "by": "text"}` when the number is in the text of this request, and `{"id": "PAY-142", "by": "session", "req": "c64b5432cafbd705"}` when an earlier request of the session named it, with that request.
- **It is the person's word, not the tracker's.** The gateway does not ask Jira whether the task exists, and a person can mistype a number or take up another task without a word: the manager's page says «по тексту запроса» next to the number.
- **What does not count.** What the client puts around the person's words: its reminders with `CLAUDE.md`, `AGENTS.md`, the file open in the editor, the output of commands, the summary written after a compaction; and the results of tools and the model's own words.
- **What it gives.** The manager's page gets a tab of [tasks](#tasks): who worked on each, in which sessions, with how many tokens of which model, what was refused, and what the agents changed in the databases for it.
- After a restart the gateway reads the numbers of the sessions back from its receipts on the disk: the newest 128 MiB, at most 30 days. A session whose receipts are no longer there (the gateway deletes a rotated file once the collector has sent it) has no number until the person names it again.

## On the developers' machines

The machines must trust the gateway's certificate. Each person's client sends their token in `x-es-token`: a gateway on the network always has a users file. In a trial on a loopback address without one, the client sends the sender's name in `x-es-user`, 1 to 128 Latin letters, digits and `. _ @ -`. A request without it is refused with `403` and a message saying which header is missing.

One program, `essetup`, sets up a machine for Claude Code and Codex: on Windows with a double click on `essetup.exe`, on Linux with `sudo ./essetup` ([An employee's Linux machine](#an-employees-linux-machine)). On the office server, issue the person's token together with their file for the program:

```
esgate users add -file users.json -name ivanov -access llm -department Sales -setup ivanov.essetup -gateway https://gate.office.example:8443 -ca office-ca.crt
```

On a server that `install-server.sh --name` or `--letsencrypt` installed ([On Linux](#on-linux)) the command needs none of the three: `esgate users add -name ivanov -access llm -department Sales -setup ivanov.essetup` takes the users file, the gateway's address and the CA from the server file.

Put `ivanov.essetup` and `essetup.exe` (`essetup-windows-amd64.exe` of a release) into one folder on the person's machine, on its own disk and not on a network drive, and start the program. It asks Windows for administrator rights, puts the CA among the machine's trusted roots, writes the settings of Claude Code and Codex, checks that the gateway answers this machine over TLS, and says what it did; the window stays until Enter. There is no PowerShell window, no execution policy and nothing to type.

- The employee's file holds the gateway's address as the machines call it (`-gateway`), the person's token and the CA of the gateway's certificate (`-ca`; leave it out when the machines trust that CA already); `-mcp pg-shop:8444` and `-codex-route openai` go into it too. On Linux only its maker can read it; on Windows, whoever can read its folder. Delete it once the machine is set up: it holds the token. `esgate users renew -setup` writes a new file with a new token, and `esgate users issue -setup-dir people` one for each person of the CSV.
- With several files in the folder the program stops and names them: keep the one for this machine, or name it with `-file`. Without a file, the same goes as parameters: `essetup -gateway https://gate.office.example:8443 -token estk_… -ca-cert office-ca.crt -mcp pg-shop:8444`.
- A person who is not an administrator of the machine is asked by Windows for an administrator's password. Codex is then set up in the profile of the person who started the program, not the administrator's (`-user-home` names another). A profile that is not there is refused before anything on the machine changes. A link or a junction in place of `.codex` that leads out of the profile is refused, not followed; in `.codex` the program writes only real files, a link in their place is refused, and a previous `config.toml` that is not the person's own file is neither read nor copied. A refusal about `.codex` comes before anything on the machine changes too.
- Started from a window that has administrator rights already (a script, a remote session), the program asks nothing and does not wait for a key; `-no-pause` never waits.
- The program is not signed. For a file that came from the internet Windows may show «Windows protected your PC» (More info, Run anyway), and an antivirus may hold an unknown program: check the file as the other binaries ([On Windows](#on-windows)) before you let it through.
- It writes the same files as `setup-client.ps1` below, and either removes what the other did: `essetup -remove`, `setup-client.ps1 -Remove`. `-no-claude-code` and `-no-codex` leave one of the two alone.

### An employee's Linux machine

Put `essetup` (`essetup-linux-amd64` or `-arm64` of v0.9.0 or later, or the one in the office server's archive) and the person's file into one folder on their machine and run, as the person who works there:

```sh
sudo ./essetup
```

Started without `sudo`, the program starts itself again through it, and `sudo` asks for the password. It does what the Windows program does, in the places Linux has for it:

- The CA of the employee's file goes into the system's store of trusted CAs: `/usr/local/share/ca-certificates` with `update-ca-certificates` on Debian and Ubuntu, and the folders of `update-ca-trust` or `update-ca-certificates` on Fedora and RHEL, Arch and openSUSE. Claude Code (its native installer, or npm with Node 22.15 or later) and Codex read that store, and so do `curl` and Python. Browsers on Linux as a rule do not: Firefox keeps a store in its profile, Chrome and Chromium in `~/.pki/nssdb`. Whoever opens the manager's page or the chat from a browser on Linux, with a certificate the installer made, adds `office-ca.crt` in the browser's settings; with a certificate from Let's Encrypt there is nothing to add. The agents are not concerned.
- Claude Code gets the managed settings of [Claude Code](#claude-code) as `/etc/claude-code/managed-settings.d/evidencestore.json`, which belongs to root and can be read by root and by the person's group only: it holds the token, and a person cannot change it.
- Codex gets the provider of [Codex](#codex) in `~/.codex/config.toml` of the person who ran `sudo` (`-user-home` names another profile), with the token in the file itself, as `http_headers`: Linux has no variable of the whole machine that every program started from the desktop reads, as `ES_TOKEN` is on Windows. The file is the person's alone (mode `0600`, its folder `0700`); the previous one stays as `config.toml.bak`, as closed. The MCP servers of `-mcp` get the token the same way, and the time for a call that waits for a [person's approval](postgres.md#how-long-a-call-waits). A file is written next to its place with those rights and then put in place, so the token is never open to others even for a moment. The program writes as root into the person's profile, so `.codex` has to be the person's own folder — a link to their folder inside the profile, as dotfiles managers make, is fine — or one the program makes now and gives them; a folder of root or of another person, a link out of the profile, or a pipe is refused. In `.codex` it writes only real files: a symbolic link in their place (to a file of root, of another person, or out of the profile) is refused, not followed, and a previous `config.toml` that does not belong to the person, or is larger than 4 MiB, is neither read nor copied. A profile that is not there (`-user-home` mistyped) and a refusal about `.codex` come before anything on the machine changes. `-remove` takes off everything it can, names at its end what it could not, and makes no `.codex`. The folders of the managed settings it makes can be read by everyone (`0755`) whatever the umask: the file in them is closed, and a closed folder would make Claude Code pass by the gateway without a word.
- Started by root itself, without `sudo`, it sets up root's profile and says so.
- It checks that the gateway answers this machine over TLS with the system's store, and says what it did. `sudo ./essetup -remove` takes the settings away and the CA it put there.

The token belongs to the person's account here, not to the machine: another account of the machine reads neither file.

`setup-client.ps1` (next to [`install-server.ps1`](#in-one-run)) does the same from PowerShell, as the sections below describe for Claude Code and Codex on one machine. In PowerShell as administrator, with the person's token from `esgate users add`:

```powershell
.\setup-client.ps1 -Gateway https://gate.office.example:8443 -Token estk_… -CaCert office-ca.crt
```

- `-CaCert`: the CA that issued the gateway's certificate goes to the machine's trusted roots, which Claude Code (its native installer, or npm with Node 22.15 or later), Codex, PowerShell and browsers read. Leave it out when the machines trust that CA already. Claude Code on an older Node reads only a PEM file named by `NODE_EXTRA_CA_CERTS`.
- Claude Code gets the managed settings of [Claude Code](#claude-code) as `C:\Program Files\ClaudeCode\managed-settings.d\evidencestore.json`. Where the organization delivers Claude Code's policy from claude.ai or the HKLM registry, that file is not read: put the same keys there.
- Codex gets the provider of [Codex](#codex) in `config.toml` of the profile of whoever runs the script (`-UserHome` names another; the previous file stays as `config.toml.bak`), and the token in the machine's environment variable `ES_TOKEN`, which a Codex started afterwards reads. `-CodexRoute openai` is for Codex with an API key; `-NoClaudeCode` and `-NoCodex` leave one of them alone.
- `-Mcp pg-shop:8444,1c-trade:8445`: the MCP servers that `install-mcp.ps1` installed on the office server ([PostgreSQL: on Windows](postgres.md#on-windows)), each as its name and port; they are at the gateway's name, over TLS. Claude Code gets them in the same managed settings file, as `managedMcpServers` with the token in the `Authorization` header: servers the organization provides next to those the person adds, which `/mcp` lists under Managed MCPs (Claude Code 2.1.259 or later; an earlier one ignores the key). Codex gets a `[mcp_servers.<name>]` table for each, with the token from `ES_TOKEN` and with time for a call that waits for a person's approval (`tool_timeout_sec = 900` and the header `x-es-wait`: Codex drops a call after a minute by default). Named again, the list replaces the previous one; a run without `-Mcp` takes the servers out of Claude Code's file and leaves Codex's tables alone, and tables of `config.toml` that take their token from another variable are never touched. At the end the script asks each server's `/healthz` from this machine. Claude Code takes only `https` addresses in `managedMcpServers`, so a server installed with `-Loopback` is added by hand (`claude mcp add`).
- The token belongs to the machine: whoever works on it sends as that person, and every account on the machine can read it.
- The script checks that the gateway answers this machine over TLS; the token is checked at the first request. `-Remove` takes it all away, and the CA only if the script added it.

### Claude Code

Claude Code takes the gateway's address and the person's token from its settings. In the [managed settings](https://code.claude.com/docs/en/managed-settings) file, which a developer cannot override:

```json
{
  "allowedProviders": ["customEndpoint"],
  "env": {
    "ANTHROPIC_BASE_URL": "https://gate.office.example:8443/anthropic",
    "ANTHROPIC_CUSTOM_HEADERS": "x-es-token: estk_…",
    "CLAUDE_CODE_GATEWAY_HINT_HEADERS": "1"
  }
}
```

- `ANTHROPIC_BASE_URL` alone, with no gateway credential next to it, leaves the developer's own login in force: the request carries it and the gateway forwards it ([Subscriptions and gateways](https://code.claude.com/docs/en/llm-gateway#subscriptions-and-gateways)).
- `ANTHROPIC_CUSTOM_HEADERS` carries the person's token, one value per machine. The MCP servers take the same token: `claude mcp add … --header "Authorization: Bearer estk_…"` ([`esmcp` over the network](postgres.md#over-the-network)).
- `allowedProviders` makes the gateway the only destination that Claude Code on that machine accepts.
- `CLAUDE_CODE_GATEWAY_HINT_HEADERS` adds the class of each request and the id of the prompt it serves, which the receipts keep.

What Claude Code sends to a gateway, and what a gateway must forward, is in its [gateway compatibility guide](https://code.claude.com/docs/en/llm-gateway-protocol); the Claude Code versions these settings need are named on those pages.

### The Claude app

The Claude desktop app, signed in with an account, sends its chats and its Code tab to Anthropic itself: it takes no gateway address from the settings above. It does read `allowedProviders` there, and the Code tab then answers «Your organization doesn't allow this API key or provider». The requests do not leave past the gateway, but the person needs another way to work:

- **Claude Code in a terminal or in VS Code.** It reads the settings above, and the sign-in with a subscription works.
- **The app's mode for [third-party inference](https://claude.com/docs/third-party/claude-desktop/gateway)** (Developer → Configure Third-Party Inference, the provider Gateway). The base URL is `https://gate.office.example:8443/anthropic`, letter for letter as in `ANTHROPIC_BASE_URL`; the header `x-es-token` with the person's token goes among the custom headers. The chats and the Code tab both go through the gateway then. It needs an API key: a subscription does not work in this mode, and the app signs out of the account. Checked on 18 December 2026 with a stand-in API behind the gateway: the receipts named the person, and a question with an IIN went to the local model without the cloud's key. Not checked: a real API key, and the app on Windows.

In [observation](#observation-only) the settings have no `allowedProviders`, and the Code tab is not refused.

### Codex

Codex takes a model provider from `~/.codex/config.toml` (`%USERPROFILE%\.codex\config.toml` on Windows); the CLI and the IDE extension read the same file. Top-level keys go before the first table:

```toml
model_provider = "esgate"

[model_providers.esgate]
name = "esgate"
base_url = "https://gate.office.example:8443/chatgpt"
wire_api = "responses"
requires_openai_auth = true
env_http_headers = { "x-es-token" = "ES_TOKEN" }
```

- `requires_openai_auth = true` keeps the developer's own sign-in: Codex sends its ChatGPT token and `ChatGPT-Account-ID` with every request, and the gateway forwards both unchanged, which is what OpenAI asks of a gateway on this path ([Sign in with ChatGPT through a gateway](https://learn.chatgpt.com/docs/enterprise/sign-in-with-chatgpt-through-a-gateway)).
- `base_url` ends in `/chatgpt` for a ChatGPT sign-in and in `/openai` for an API key.
- `env_http_headers` takes the person's token from the environment variable `ES_TOKEN`; an MCP server of the database takes the same variable (`bearer_token_env_var = "ES_TOKEN"`), so one variable serves both. Without a users file, send the sender's name instead: `env_http_headers = { "x-es-user" = "USERNAME" }` (`USERNAME` on Windows is the Windows login; on Linux and macOS use `USER`), or the name itself with `http_headers = { "x-es-user" = "ivanov" }` for a login with other letters (Cyrillic, spaces), which is refused.
- To keep a developer from changing this, an administrator can deliver the same provider as a requirement: `%ProgramData%\OpenAI\Codex\requirements.toml` on Windows, `/etc/codex/requirements.toml` on Linux and macOS, or the cloud-managed requirements of a ChatGPT workspace ([Managed configuration](https://developers.openai.com/codex/enterprise/managed-configuration)). Check that your Codex version accepts a model provider there.
- Leave `supports_websockets` unset: a custom provider then speaks HTTP, which is all the gateway serves.
- On Windows, Codex runs shell commands only inside its sandbox: with `-s read-only` and no `windows.sandbox` it refuses every command ("blocked by policy"), so set `windows.sandbox = "unelevated"`. Checked on 4 December 2026 on Windows 10 22H2 in a desktop session; in an SSH session the sandbox did not start, and Codex answered as if the file it was asked to read were not there.
- Codex can compress its requests (zstd). The gateway forwards a compressed request as it is, but cannot read it: its receipt keeps `"encoding": "zstd"`, the size and the hash, and no text. If you see that, turn the compression off in Codex (`enable_request_compression` under `[features]`).

### Other clients of the OpenAI API

Give the client `https://gate.office.example:8443/openai` where it had `https://api.openai.com/v1`, and the person's token in `x-es-token` (without a users file, the sender's name in `x-es-user`). Most SDKs and Open WebUI connections can add a header; a client that cannot is refused with `403`. Open WebUI signs people in itself and names each one: see [Open WebUI](#open-webui).

## Observation only

The first step for an office need not put the gateway in the agents' way. In observation, Claude Code and Codex go to their models themselves, with the developer's own sign-in, and send the gateway their own log over OpenTelemetry: the gateway writes receipts from it and the manager's page shows them. Nothing is held up and nothing is refused: when the gateway is down or the network to it is, the agents keep working, and what they do then is not in the journal.

Issue the person's file with `-observe`, and `essetup` sets the machine up for observation instead of for the gateway:

```
esgate users add -file users.json -name ivanov -access llm -department Sales -setup ivanov.essetup -gateway https://gate.office.example:8443 -ca office-ca.crt -observe
```

`essetup -observe` does the same with a file issued without it, and `essetup -remove` takes either away. A machine set up for the gateway before is moved to observation by running the program again; the gateway's provider in Codex and the `ES_TOKEN` variable go.

- **Claude Code**: managed settings with no gateway address and no `allowedProviders`, so the Code tab of the Claude app is not refused either ([Limits](#limits)). Its log goes to the gateway with the person's token:

  ```json
  {
    "env": {
      "CLAUDE_CODE_ENABLE_TELEMETRY": "1",
      "OTEL_LOGS_EXPORTER": "otlp",
      "OTEL_METRICS_EXPORTER": "none",
      "OTEL_EXPORTER_OTLP_LOGS_PROTOCOL": "http/json",
      "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT": "https://gate.office.example:8443/otel/v1/logs",
      "OTEL_EXPORTER_OTLP_HEADERS": "x-es-token=estk_…",
      "OTEL_LOG_USER_PROMPTS": "1",
      "OTEL_LOG_TOOL_DETAILS": "1",
      "OTEL_LOG_ASSISTANT_RESPONSES": "1",
      "OTEL_LOG_RAW_API_BODIES": "1"
    }
  }
  ```

  Claude Code takes these from managed settings and from the user's own settings, not from a project's ([Monitoring](https://code.claude.com/docs/en/monitoring-usage)).
- **Codex**: the person's own provider stays; `config.toml` gets a table of the gateway's, with the token in the file itself (on Windows too):

  ```toml
  [otel]
  log_user_prompt = true
  log_agent_responses = true
  exporter = { otlp-http = { endpoint = "https://gate.office.example:8443/otel/v1/logs", protocol = "json", headers = { "x-es-token" = "estk_…" } } }
  ```

  Codex takes one `[otel]` table. If the person has one of their own, `essetup` stops before it changes anything and says so: take that table away, or set the machine up with `-no-codex`.
- **The MCP servers** of the office server are set up as for the gateway; in Codex their token is in the file too.

What a receipt holds. A question is a pair of receipts, as a request through the gateway is: the request receipt is written when the question's first event comes, the response receipt when the question is over — the model gave its last answer, without asking for a tool, and nothing came for 10 seconds after it; the next question of the same session came; the session was silent and that last answer was not seen (for 30 minutes in Claude Code, whose every question has its own id, so a long build or test run does not split a question in two; for 2 minutes in Codex); or the gateway stopped. Until then the manager's page says «ещё идёт» (still going) about it. While the model of Claude Code waits for a tool it asked for, the gateway waits up to 30 minutes: the program may be asking the person. What comes about a question after its response receipt goes into a new pair, whose `seen.continues` names the first one. Their route is `/otel`, and `seen` names the client and its version. The outcome of a question is that of its last request to the model: a failed attempt the client repeated with success is counted in `seen.errors`, and the question is not a failure.

| | Claude Code 2.1.354 | Codex 0.179.0 |
|---|---|---|
| the question | yes | yes |
| the answer | yes | yes, the final one (Codex 0.172 had none in its log) |
| tools called, with their arguments | yes | yes |
| who allowed each call, and whether it succeeded | yes | yes, except a refusal: the person's Esc ends the turn, and Codex's log says nothing of the command |
| how the program was set to ask | its permission mode, at each call | when it asks and what a command may do without asking, at the start of the conversation |
| the requests to the model, checked for private data | yes, their bodies (the first 60 KB of each) | the question only |
| the model, tokens, the number of requests per question, API errors | yes | the model and the requests; tokens when the API names them |
| what the question cost, as the program counts it | yes, by API prices, with a subscription too | when its log names it (not seen with an API key) |

- **Who allowed each action.** In the response receipt each call of `tool_calls` carries `verdict`: `decision` (`allowed` or `denied`), `by` (`person`: they answered the program's question; `settings`: its settings or its mode, and nobody was asked; `reviewer`: the program's own automatic check; `hook`: a script from its settings), `keep` when the person's answer holds for later calls too (`session` or `always`), `mode`, Claude Code's permission mode at that moment, and `said`, the client's own words. `ok` tells whether the call succeeded and `error` the kind of its error; a denied call has neither, since it did not run. For Codex, `seen.approval` and `seen.sandbox` are the policies the conversation started with. On the page each call of the card says it in words («разрешил человек», «без вопроса: режим auto», «запретил человек»); in the list a denied call is struck through, and «без ограничений» marks a question whose commands ran without questions and without a sandbox (`bypassPermissions` of Claude Code, `never` with `danger-full-access` of Codex). A call that an earlier «always» or «for this session» let through is `settings` in Claude Code's log. All of this is the client's word: the gateway was not there, and whoever controls the machine can make its log say anything.
- **Codex's background process.** Codex 0.179 keeps a process of its own running behind the terminal window, with the settings it started with: after `essetup`, its questions reach the gateway once that process has restarted (`codex app-server daemon stop`, or a restart of the computer; `codex exec` reads the settings each time). It also asks the model for the conversation's title in a conversation of its own, with the person's question inside: the gateway records it as a question of class `auxiliary`, and the page as «служебный запрос самой программы».

- **Private data is marked, not moved.** The [private check](#private-requests-to-a-local-model) reads what the log carries; what it finds is counted in `seen.found` and hidden in the receipt (`[iin]`), and the page shows it; a text with something hidden keeps no `sha256`, which would let the hidden be found by trying. The question has gone to the cloud already: in observation nothing goes to the local model, and nothing is refused. `notify` in the gateway's settings tells a person of it as the question goes on, not at its end ([What went to the cloud all the same](#what-went-to-the-cloud-all-the-same)).
- **The certificate.** The clients check the gateway's certificate as the machine does: `essetup` puts the CA of the employee's file among the machine's trusted roots. Claude Code's exporter does not take `OTEL_EXPORTER_OTLP_CERTIFICATE`; it takes the machine's roots or `NODE_EXTRA_CA_CERTS`. A certificate from a CA the machines trust already (the office's own, or Let's Encrypt for a name in the office's domain: [On Linux](#a-certificate-from-lets-encrypt)) needs no CA on the machines at all.
- **The gateway takes the log** at `POST /otel/v1/logs`, OTLP/HTTP in JSON (gzip too), with the person's token in `x-es-token`: a sender without a valid token is refused with `403`, protobuf with `415` and the setting to change. Metrics and traces sent to `/otel/v1/metrics` and `/otel/v1/traces` are taken and dropped. A route may not be named `/otel`. A batch holds at most 2048 events; the gateway reads 4 bodies of telemetry and of the [browser extension](#the-browser-what-is-sent-on-ai-sites) at once, 2 of one person, and answers more with `503` and `Retry-After`, which the exporters repeat; one batch opens at most 64 new questions, and one person keeps at most 256 open. A batch whose question receipt could not be written (a full disk) is answered `503` too, and comes again.
- **Tell the employees.** The log carries what they typed, the answers and what their agent read from files, as a request through the gateway does ([What the chat's people are told](#what-the-chats-people-are-told)).

## Many machines: a group policy

In a Windows domain the domain sets the employees' machines up: the certificate needs nothing on them, or a policy gives them the CA, and each person's settings are written by a logon script that runs as the person, with no administrator rights and no window.

### A certificate the machines trust already

The machines have to trust the gateway's certificate. Nothing goes onto them for it when the certificate comes from a CA they trust already:

- **The company's own CA** (Active Directory Certificate Services): the domain's machines trust it. Request from it a certificate for the gateway's DNS name (the Web Server template, with the name as a subject alternative name), export it with its key as `gate.pfx`, and give the installer PEM files:

  ```sh
  openssl pkcs12 -in gate.pfx -nodes -nocerts -out gate.key
  openssl pkcs12 -in gate.pfx -nokeys -out gate.crt
  sudo ./install-server.sh --tls-cert gate.crt --tls-key gate.key --manager director
  ```

  On Windows, `install-server.ps1 -TlsCert gate.crt -TlsKey gate.key`. Where the company's CA has more than one level, `gate.crt` holds the gateway's certificate first and then the CAs between it and the root.
- **Let's Encrypt**, for a name in a domain the company owns: every machine trusts it ([A certificate from Let's Encrypt](#a-certificate-from-lets-encrypt)).
- **The gateway's own CA** (`esgate cert`, or `install-server.sh --name`): a policy puts `office-ca.crt` among the trusted roots of the domain's machines, under Computer Configuration > Policies > Windows Settings > Security Settings > Public Key Policies > Trusted Root Certification Authorities > Import. That CA can vouch only for the names of the gateway (a critical name constraint), so a machine that trusts it trusts no other site through it. Name the gateway by a DNS name of the company's domain: for a server known only by its IP address the CA vouches for no name at all, and Claude Code refuses a CA constrained by IP addresses.

With the first two, issue the employees' files without `-ca`.

### The settings: a logon script

Each person gets their own file, named as they sign in to Windows (the `sAMAccountName`, `ivanov` of `CORP\ivanov`): the logon script takes `%USERNAME%.essetup`. On the office server, the users file's names are those sign-in names:

```
esgate users issue -file users.json -csv people.csv -setup-dir people -gateway https://gate.office.example:8443 -observe
```

Put the files of `people` into a folder on a file server, with `essetup.exe` and `essetup-logon.cmd` (both come with a release, and in the office server's archive), and run there, in PowerShell as administrator:

```powershell
.\gpo-share.ps1 -Folder C:\Shares\essetup -Domain CORP -Share 'essetup$'
```

It gives each `NAME.essetup` to the account `CORP\NAME` alone (and to the administrators and SYSTEM), lets everyone who signs in read the two programs and open the folder, and shares it with access-based enumeration, so a person sees only the files they may read. A file whose name is no account of the domain stays the administrators' alone, and the script names it. Run it again after new files are added.

Then, in a group policy linked to the employees' organizational unit: User Configuration > Policies > Windows Settings > Scripts (Logon/Logoff) > Logon > Add: `\\fileserver\essetup$\essetup-logon.cmd`, without parameters. At each sign-in it runs, as the person:

```
essetup.exe -user -file \\fileserver\essetup$\%USERNAME%.essetup -no-pause
```

and leaves what it said in `%LOCALAPPDATA%\evidencestore\essetup.log`. A person without a file is passed over.

`essetup -user` writes only into the person's own profile, which needs no administrator rights:

- Claude Code: the keys of [Claude Code](#claude-code) or of [Observation only](#observation-only) go into the `env` of `%USERPROFILE%\.claude\settings.json`, next to the person's own keys, which stay; the previous file stays as `settings.json.bak`. A file that is not a JSON object is refused before anything changes.
- Codex: `config.toml` as with the administrator's setup, with the token in the file itself.
- It adds no CA, writes no managed settings and no machine variable, and does not give Claude Code the MCP servers, which it takes from managed settings only. A CA in the person's file is passed over with a word.
- Run again it changes nothing that is as it should be, so a logon script can run it at every sign-in. `essetup -user -remove` takes out of the profile what it put there and leaves the rest.

The person can change these settings. That suits observation, which holds up nothing anyway; for settings a person cannot change, the machine is set up by `essetup` as an administrator. Windows runs logon scripts five minutes after the sign-in by default (Computer Configuration > Administrative Templates > System > Group Policy > Configure Logon Script Delay), so a Claude Code or Codex started earlier at the first sign-in works without them until it is started again.

## The browser: what is sent on AI sites

What people type into ChatGPT, Claude, Gemini, DeepSeek or Copilot in Chrome or Edge never passes the gateway. The gateway's browser extension sees it on the page at the moment it is sent, with the files attached to it, and passes it to the gateway with the person's token; the gateway writes a pair of receipts, as in [Observation only](#observation-only), and the manager's page marks the row «через браузер» (in the browser). Nothing is held up, nothing is refused, and nothing shows on the page.

The extension works on `chatgpt.com`, `chat.openai.com`, `claude.ai`, `gemini.google.com`, `chat.deepseek.com`, `copilot.microsoft.com` and `m365.cloud.microsoft`. A message counts as sent when the person presses Enter in the message box, or a button, and the site empties the box right after; files are those picked, dropped or pasted since the last message.

On the office server, make the extension's key once and put it in the gateway's config. Make it as the gateway's own user, so that the gateway can read it: a key made by root is root's alone, and the gateway, which reads it when it starts, does not start. On a server that `install-server.sh` installed, the gateway's keys are in `/var/lib/evidencestore/esgate/keys`:

```
sudo runuser -u esgate -- esgate browser -key /var/lib/evidencestore/esgate/keys/browser.pem -new -gateway https://gate.office.example:8443
```

and `"browser_key": "/var/lib/evidencestore/esgate/keys/browser.pem"` goes in `/etc/evidencestore/esgate/gate.json`. A key made otherwise is given to the gateway with `sudo chown esgate: FILE`, the file staying readable by its owner only. On Windows, make it in the gateway's `keys` folder, which only the gateway's service and the administrators can read ([By hand](#by-hand)).

```
extension ID: hgkmjjaimdkblcgiplfigdncbcmipfgl
version:      1.0.1
gateway config: "browser_key": "/var/lib/evidencestore/esgate/keys/browser.pem"
group policy for Chrome and Edge, ExtensionInstallForcelist:
  hgkmjjaimdkblcgiplfigdncbcmipfgl;https://gate.office.example:8443/browser/updates.xml
```

With `"browser_key"` in its config, the gateway signs the extension with that key and serves it at `/browser/updates.xml` and `/browser/extension.crx`, with no token: the extension holds no secret. The key is the extension's ID on every machine: keep it with the gateway's other keys, and a new key is a new extension. `esgate -check` names the ID and the line of the policy. `-unpacked DIR` writes the extension unpacked too, to load it by hand or to publish it in a store.

Then, in a group policy linked to the employees' machines or to the employees:

- **Chrome**: Administrative Templates > Google > Google Chrome > Extensions > Configure the list of force-installed apps and extensions: the line `ID;https://gate.office.example:8443/browser/updates.xml`. (the policy templates of Chrome, ADMX, come from Google).
- **Edge**: Administrative Templates > Microsoft Edge > Extensions > Control which extensions are installed silently: the same line.

The browsers install the extension, keep it up to date from the gateway, and do not let the person turn it off. On Windows they install an extension that is not from a store only on a machine joined to a domain (or managed otherwise), and they fetch it only if the machine trusts the gateway's certificate ([A certificate the machines trust already](#a-certificate-the-machines-trust-already)). Private windows run no extensions: turn them off by policy (Chrome: Incognito mode availability, "Incognito mode disabled"; Edge: Configure InPrivate mode availability, "InPrivate mode disabled").

The extension takes the gateway's address and the person's token from `essetup` on the machine, over the browsers' native messaging. The logon script sets that up with the rest ([The settings: a logon script](#the-settings-a-logon-script)): `essetup -user` asks the gateway for the extension's ID, copies itself to `%LOCALAPPDATA%\evidencestore\essetup.exe` (on Linux `~/.local/share/evidencestore`), keeps the address and the token in `browser.json` next to it, and names that copy to Chrome, Edge and Chromium in the person's registry (on Linux, in their profiles), for this extension only. A gateway without `"browser_key"` leaves the browser alone; `-no-browser` does too, and `essetup -user -remove` takes it away. Where AppLocker allows no programs in the profile, allow that copy of `essetup.exe`.

What a receipt holds: the route `/browser`; `seen` with `by: "browser"`, the site and the extension's version; the conversation's path on the site, without its query and with what the check finds in it hidden; the text, with what the [private check](#private-requests-to-a-local-model) finds counted in `seen.found` and hidden (`[iin]`), and the company's lists and templates among it when they are set; and each file's name (what is found in it hidden), type, size and SHA-256. The hash of the text itself is kept only when nothing in it was hidden: next to the text with `[iin]` in it, the hash of the original would let anyone with the receipt find the hidden IIN by trying them all; the same goes for the question and the answer seen by telemetry. The text of plain text files (`.txt`, `.csv`, `.md`, `.json` and the like) and of `.docx`, `.xlsx` and `.pptx`, up to 256 KB, is checked too and is not kept; a PDF or a picture goes by name, size and hash. The site's answer is not in the receipt.

Limits:

- Chrome and Edge on Windows and Linux; not Firefox, Safari, the sites' desktop or phone apps, or a site not on the list.
- A file attached and taken away again before sending is counted with the next message; a message the site refused to send after emptying the box is counted as sent.
- When the gateway does not answer, or reads 4 bodies at once already, what was sent waits in the browser's memory and is sent again every minute, until the browser closes.
- An event goes to the gateway in at most 8 MB. A message with many large files that would not fit goes without the texts of its largest files: they are recorded by name, size and hash, as not read.
- Text files are read as UTF-8, UTF-16 or Windows-1251, as Windows programs save them; of a `.xlsx`, the words and the numbers of its sheets; of a `.docx`, its headers, footers, notes and comments too.
- A person with another browser of their own is not seen: let the policy allow only the managed ones.
- The extension records what is sent; it does not stop a person who sets out to get around it: with the browser's developer tools on the site's page, a message can be sent past it. Where people do not need the developer tools, the policy `DeveloperToolsAvailability` set to 2 turns them off; by default (0) they are off only for the extensions a policy installed.

## Open WebUI

[Open WebUI](https://github.com/open-webui/open-webui) is a chat in the browser that runs on a server of the office: employees sign in to it, and it sends their requests to a model with a token of its own. On the users list it is a service that vouches for people: with each request it names, in a header, the employee it sends for, and the receipt is under that employee's name — the same login as for their personal token — with `"via": "webui"`. Nothing is installed on the employees' machines.

On Linux, `install-chat.sh` installs Open WebUI next to the gateway and does everything this section describes in one run ([The chat in one run](#the-chat-in-one-run)). The parts, for an installation by hand or on another machine:

On the users list, the service and each person it may name:

```json
{"name": "webui",   "token_sha256": "…", "access": ["llm"], "vouches": "X-OpenWebUI-User-Email", "from": ["10.0.0.5"]},
{"name": "petrova", "token_sha256": "…", "access": ["llm"], "email": "petrova@office.kz", "department": "Продажи"}
```

```sh
esgate users add -file users.json -name webui -access llm -vouches X-OpenWebUI-User-Email -from 10.0.0.5
esgate users add -file users.json -name petrova -access llm -email petrova@office.kz -department Продажи
```

- `vouches` names the header in which the service names the person, by email. `from` is the addresses or subnets of the server Open WebUI runs on (`10.0.0.5`, `10.0.0.0/24`, IPv6 too); a service without it is an error on the list. The service's token from any other address is refused, and the gateway logs it as a stranger: whoever holds a copy of the token is not the service. A service has no `department`, `sees` or `email`.
- `email` is the address the person signs in to Open WebUI with; letter case does not matter. A person without one is never named, and no two people share one. In `issue` the column is `email` (or «Почта»). For someone already on the list, add `"email"` to their line by hand: the services take the file within 10 seconds.
- Both must be let in: the service and the person need this gateway in `access`, and neither's term may have ended. Otherwise the request is refused with `403` and words saying why: the service named nobody (no header, an empty one, or not an email), nobody on the list has that email, the person or the service may not use the gateway or their term ended, the token came from another address. With `chat_language`, the person reads one short sentence instead, and the log keeps these words ([What the chat's people are told](#what-the-chats-people-are-told)). `esgate users revoke` of a person closes the chat to them within 10 seconds, while the service's token works for everyone else.
- The places of `max_requests_per_person` are each person's, not the service's.
- `esgate -check` names the services and their addresses; the log names them when the list is read and when they change.

On Open WebUI's side (the pages are named as in 0.14, where the administrator's are in Settings; in an earlier version look for them in the Admin Panel):

- Set `ENABLE_FORWARD_USER_INFO_HEADERS=true` in its environment: it then sends `X-OpenWebUI-User-Email`, the other `X-OpenWebUI-User-*` headers and the number of the conversation (`X-OpenWebUI-Chat-Id`) with every request. With `FORWARD_USER_INFO_HEADER_JWT_SECRET` it sends a signed token (`X-OpenWebUI-User-Jwt`) instead, which the gateway does not read yet: leave it unset.
- A connection of type OpenAI (Settings → Connections): the gateway's address with a route, such as `https://gate.office.example:8443/office`; as its key, what the model API behind the route expects (the key of LiteLLM, or none); and these headers: `{"x-es-token": "estk_…", "X-OpenWebUI-Task": "{{TASK}}"}`. The second names Open WebUI's own requests — the title of a conversation, its tags, the suggested follow-ups (`title_generation`, `tags_generation`, `follow_up_generation` …). They go to the receipt as `class`, and the [manager's page](#for-a-manager) puts them under the employee's question instead of showing them as questions; on a route with `private` they go to the local model and do not count against a limit ([The cloud for the chat](#the-cloud-for-the-chat)).
- A route of its own to the local model, such as `{"path": "/office", "api": "openai", "upstream": "http://127.0.0.1:4000/v1"}` in `routes` of `gate.json`. `routes` replaces the default routes: name `/anthropic`, `/openai` and `/chatgpt` too, or Claude Code and Codex stop passing.
- Open WebUI checks certificates against its own bundle (certifi), not the system's: for a certificate from `esgate cert`, set `AIOHTTP_CLIENT_SSL_CERT_FILE` to the path of `office-ca.crt`. A path it cannot read is ignored without a word, and the default check stays. A certificate of a public CA (Let's Encrypt) needs nothing.
- With a small local model, turn off Open WebUI's own tools and have it put documents into the question itself: `DEFAULT_MODEL_METADATA={"capabilities":{"builtin_tools":false,"file_context":true}}` and `DEFAULT_MODEL_PARAMS={"function_calling":"legacy"}`. In every question asked in a browser it describes the tools to the model, about 4,000 tokens: in a window of 4,096 they push the question itself out. The tools are also how a model reads documents, so `"builtin_tools":false` alone is not enough: the model then gets neither the documents attached to a question nor an assistant's knowledge bases, and nothing says so ([The chat in one run](#the-chat-in-one-run)).

The headers of Open WebUI (`X-OpenWebUI-*`) and a service's own headers do not go past the gateway, from any client; the key in `Authorization` does. The receipt names the employee by their login; only a person without an entry has their `email` in it.

**Whoever runs Open WebUI can speak for anyone.** Its token sits in Open WebUI's database, and its admin pages show it with the connection's headers. An admin of Open WebUI can also add a Function — Python that runs on its server — and send requests from there, which `from` lets through. `from` stops a copy of the token used from another machine (a backup of Open WebUI's database, a screenshot of its settings), not an admin of Open WebUI. Give admin rights in Open WebUI only to those who administer the gateway, and do not give its users the right to make Tools (`USER_PERMISSIONS_WORKSPACE_TOOLS_ACCESS`, off by default).

### People without an entry, and groups of Open WebUI

With `domain` on the service's line, it may also name people who are not on the users list, by an email of that domain: their name in the receipts is the email before @ in lowercase (`ivanov@office.kz` → `ivanov`), they have no department, and the service lets them in (its `access` and its term). Their rights then come from the groups they have in Open WebUI: its admin approves a person and puts them in a group there, and the rules file gives the group its routes. Without `domain`, the service names only the people on the list, as before.

```json
{"name": "webui", "token_sha256": "…", "access": ["llm"], "vouches": "X-OpenWebUI-User-Email", "from": ["10.0.0.5"],
 "domain": "office.kz", "groups": "X-OpenWebUI-User-Groups", "group_ids": "X-OpenWebUI-User-Group-Ids"}
```

```sh
esgate users add -file users.json -name webui -access llm -vouches X-OpenWebUI-User-Email -from 10.0.0.5 \
  -domain office.kz -groups X-OpenWebUI-User-Groups -group-ids X-OpenWebUI-User-Group-Ids
```

```json
{
  "groups": [{"name": "staff", "service_groups": ["Сотрудники"]}],
  "rules": [
    {"service": "llm", "who": "staff", "route": "/cloud", "limit": "50/day", "private": "local"},
    {"service": "llm", "who": "*", "route": "/local"}
  ]
}
```

With these rules, the people of the group «Сотрудники» in Open WebUI may send 50 requests a day each to the cloud, with what is private sent to the local model; everyone else the service names, on the list or not, the local model only.

- An email of another domain is refused with words saying so; so is one whose part before @ is not a name the list takes (1 to 128 Latin letters, digits and `. _ -`), and one whose name is on the list already — a person with another email or none, a service: a name in the receipts is one person's. A person on the list stays themselves, with their department, whatever the domain of their email.
- With a domain, taking a person's line off the list does not close the chat to them: their email is then of the domain and their name is free, so the service lets them in as a person without an entry. Close it in Open WebUI (make the account pending, or take them out of the group), or keep their line with an `access` without `llm`.
- `groups` and `group_ids` name the headers in which the service names the person's groups and the numbers of those groups; one goes only with the other. In Open WebUI's connection, add `"X-OpenWebUI-User-Groups": "{{USER_GROUPS}}"` and `"X-OpenWebUI-User-Group-Ids": "{{USER_GROUP_IDS}}"` to its headers: Open WebUI puts there the names of the person's groups, inherited ones too, and their numbers, in one order. It writes the names with commas between them and every letter outside ASCII as `%XX`, but leaves a comma or a `%` in a group's own name as it is.
- So the gateway takes the groups only when there are as many names as numbers (the numbers have no commas: one name more means a comma in a name), and when every `%` in the names encodes a letter outside ASCII. Otherwise the person is as one without groups, and the log says `the groups a service named are not taken`, with the reason, at most 20 lines a minute. Name the groups in Open WebUI without a comma or a `%`; in `service_groups` of a rules file they are an error.
- A person's groups count only for the requests the service sends: a client with a personal token that sends the same headers is still without groups. The headers go no further than the gateway.
- Each request receipt of the service names `groups` and `group_ids` as the service named them; a person without an entry has `email` too. The [manager's page](#for-a-manager) shows a person without an entry to a manager who sees all departments (`"sees": ["*"]`) only, since they have no department.
- In Open WebUI, let only the group see the cloud's model: with `BYPASS_MODEL_ACCESS_CONTROL` false (its default), a user sees only the models an admin has given them access to (the model's Access in Settings → Models), so open the local model to everyone and the cloud's model to the group. The gateway refuses the cloud to anyone outside the group anyway.

Not yet: calls of Open WebUI to the databases through `esmcp` are recorded under the service's name (`webui`), since `esmcp` does not read the service's header. `esmcp` and the manager's page take the service's token only from the addresses in its `from`, as the gateway does. Checked against a live Open WebUI v0.14.0 ([What was checked](testing.md)).

### The cloud for the chat

The office's own model for everyone, and the cloud for a group of Open WebUI with a limit a day: [`configs/esgate.chat.example.json`](../configs/esgate.chat.example.json) and [`configs/rules.chat.example.json`](../configs/rules.chat.example.json).

```json
"routes": [
  {"path": "/local", "api": "openai", "upstream": "http://127.0.0.1:4000/v1", "local": true},
  {"path": "/cloud", "api": "openai", "upstream": "https://api.openai.com/v1", "private": "http://127.0.0.1:4000/v1"}
],
"private": {"key": "litellm.key", "terms": ["Romashka LLP"]},
"users_file": "users.json",
"policy": "rules.json"
```

```json
{
  "groups": [{"name": "staff", "service_groups": ["Сотрудники"]}],
  "rules": [
    {"service": "llm", "who": "staff", "route": "/cloud", "limit": "50/day", "private": "local"},
    {"service": "llm", "who": "*", "route": "/local"}
  ]
}
```

- The people of the group «Сотрудники» in Open WebUI ask the cloud up to 50 questions a day each, and the office's model without a limit; everyone else the service names, the office's model only. In Open WebUI, `/local` and `/cloud` are two connections to the gateway, each with the headers of [Open WebUI](#open-webui) and of [its groups](#people-without-an-entry-and-groups-of-open-webui), and the service's line on the users list has `domain`, `groups` and `group_ids`. `routes` replaces the default routes: name `/anthropic`, `/openai` or `/chatgpt` too, with rules of their own, if Claude Code or Codex use the same gateway.
- Questions are what counts. With each question Open WebUI asks the same model for the title of the conversation, its tags and the follow-ups it suggests: four requests where the person asked one (P-789 in [`docs/dev/FINDINGS.md`](dev/FINDINGS.md), in Russian). These are its own requests, which it names in `X-OpenWebUI-Task`. On a route with `private` the gateway sends them to the local model, with the body unchanged and without the client's credentials, as a private request, and does not count them: their receipts have `"task": true`, and the local model's host as `upstream`. On a `local` route they go to its model and do not count either. On a route to the cloud without `private` there is nowhere else to send them: they go to the cloud and count like any request there, since a limit holds what reaches the cloud, and otherwise a question refused by the limit would still reach the cloud inside the request for its title, which Open WebUI sends with the question. Only the service's requests are its own: the same header with a personal token is the client's word.
- Open WebUI can also send its own requests to a model it is told to: its system model for external connections (`SYSTEM_MODEL_EXTERNAL`, formerly `TASK_MODEL_EXTERNAL`). Set to the local model, they come by `/local`, and the gateway has nothing to send elsewhere. This was not tried.
- What is private goes to the local model, not to a refusal, as on every route with `private`: a question in which the check finds something is answered by the local model and does not count, also once the person has asked the day's 50, and so is the rest of its conversation for `sticky_hours`. A question without anything private over the limit is refused with `403` and words saying why.
- In Open WebUI, let everyone see the local model and only the group the cloud's (P-793): with `BYPASS_MODEL_ACCESS_CONTROL` false, its default, a model of a connection is seen by nobody but the administrators until it is given to someone. Give every user read access to the local model (in Open WebUI's API, a grant to the user `*`) and the group «Сотрудники» read access to the cloud's model, then sign in as an account without groups and see which models it is offered. The gateway refuses the cloud to anyone outside the group anyway.
- A question with something private in it, or one in a conversation that went to the local model, is answered by the local model under the cloud model's name in the chat. With `chat_note`, its answer ends with a note saying so ([What the chat's people are told](#what-the-chats-people-are-told)).
- The [manager's page](#for-a-manager) marks the requests of the chat «через чат», shows a conversation as one row, with «ещё 2 вопроса · служебных запросов чата: 6» and the last answer under its first question, shows the service requests as «Локально» with the reason «служебный запрос чата», and at a click on «Отказано» above the list leaves in it the requests the rules refused.

### What the chat's people are told

Three settings of `gate.json` decide what an employee reads in the chat's window. They apply to the requests of a service that vouches for people (Open WebUI) only: Claude Code and Codex, with personal tokens, keep the long words written for the administrator.

```json
"chat_language": "ru",
"chat_contact": "IT, ext. 204",
"chat_note": true
```

`chat_language` (`en` or `ru`) makes a refusal one sentence in that language, and `chat_contact` stands after «обратитесь к администратору»:

| Why | What the employee reads (`ru`) |
|---|---|
| the day's limit of a route to the cloud, while the rules open a `local` route to the person | «Лимит облака на сегодня исчерпан: 50 вопросов в сутки. Задайте вопрос нашей модели — для неё этого лимита нет. Облако снова откроется завтра.» |
| the same, when they open none | «Лимит облака на сегодня исчерпан: 50 вопросов в сутки. Облако снова откроется завтра.» |
| the limit of a `local` route | «Лимит этой модели на сегодня исчерпан: 5 вопросов в сутки. Она снова откроется завтра.» |
| no rule lets the person use the route | «Эта модель вам недоступна. Выберите другую модель или обратитесь к администратору: IT, ext. 204.» |
| the service named a person it may not let in: nobody on the list has the email, another domain, a name taken, their access or term | «Для вашей учётной записи чата доступ к ИИ не открыт. Обратитесь к администратору: IT, ext. 204.» |
| the service itself is refused: its token from another address, nobody named, its own access or term | «Чат сейчас не может обратиться к ИИ. Сообщите администратору: IT, ext. 204.» |

The details stay where they were: the receipt of a request the rules refused names the rule and the limit, and the gateway's log says who was refused and why, in the same words as before. In English (`en`) the sentences say the same.

With `chat_note`, a question of the chat that the private check sent to the local model — it found something private in it, or its conversation went there before — ends with a paragraph in italics, in the language of `chat_language` (English without one):

> *— Ответила наша модель: в разговоре есть то, что не отправляется в облако (ИИН, номер карты). Чтобы спросить облако, начните новый разговор без этих данных.*
>
> *— Ответила наша модель: раньше в этом разговоре было то, что не отправляется в облако. Чтобы спросить облако, начните новый разговор.*

- The note names the kinds of what was found, never the values. It goes only to a question, not to the title, tags or follow-ups Open WebUI asks for, and only on Chat Completions, the format Open WebUI asks in.
- Only an answer with status `200` that is not compressed gets it: a whole one at the end of the text of each choice, a stream as a chunk of its own just before `data: [DONE]`. An answer in which the model calls a tool gets none, nor does a stream that ends without `[DONE]` or has a line over 1 MiB, nor a whole answer over 4 MiB or one the gateway cannot parse: they go as they came.
- The request's body is not changed. The response receipt keeps the model's answer as it came, its text, size and hash, with `"note": true`, and the card of the [manager's page](#for-a-manager) says that the employee saw it with the note.
- Open WebUI keeps the note in the conversation and sends it back with the next questions, which go to the local model for `sticky_hours`. It holds no values.
- `esgate -check` names the language, the contact and the note, and warns when `chat_note` is on and no route has `private`.

On Open WebUI's side ([`configs/open-webui.chat.env.example`](../configs/open-webui.chat.env.example)):

- **A banner** above the chat for everyone: `WEBUI_BANNERS`, or Settings → Interface → Banners. While `ENABLE_PERSISTENT_CONFIG` is on, its default, a banner saved there wins over the variable. Such as: «Вопросы с личными данными (ИИН, номера карт, счетов, телефонов, паспортов), паролями и грифом «конфиденциально» отвечает наша модель на сервере офиса — в облако они не уходят. Картинки и сканы не проверяются: не отправляйте их облаку. Вопросы и ответы записываются.» Promise pictures only when `finds` of `private` names `attachment`: otherwise the gateway does not look inside them, and a scan goes to the cloud.
- **The models' names and descriptions**, Settings → Models → the model: the description is shown on the screen of a new conversation with that model. Name the local model so that «нашей модели» of the refusals and the note is plain to see («Наша модель», with «Работает на сервере офиса: вопросы не уходят из офиса»), and describe the cloud's: «Облако. Вопросы с личными данными отвечает наша модель — под её ответом будет пометка.»
- **A memo for the employees**, such as:
  - The chat has two models. «Наша модель» runs on the office's server: what you ask it does not leave the office. «Облако» is a stronger model on the internet, with a limit of questions a day.
  - A question with personal data (an IIN, the number of a card, an account, a phone or a passport), a password or a key, the mark «конфиденциально» or a word from the company's list is answered by our model even when the cloud is chosen, with a note under the answer. Pictures and scans are not checked: do not send them to the cloud.
  - After such a question the conversation stays with our model: to ask the cloud, start a new conversation without that data.
  - When the cloud's limit for the day is used up, ask our model; the cloud opens again tomorrow.
  - Questions and answers are recorded, and your manager sees them: write in the chat what you would write in work email.
  - When the chat refuses and it is not clear why, ask the administrator (the contact of `chat_contact`).

Not checked: a live Open WebUI with these words — how a refusal, the note, the banner and a description look in its window. A live Open WebUI 0.14.0 showed the words of a refusal in the chat at step 3; by its code, it reads a stream to `[DONE]` and adds the text of every chunk, so a chunk after the one with `finish_reason` reaches the conversation. A client that stops at `finish_reason` misses the note.

## On Linux

Three scripts install the office server, one run each: `install-server.sh` the gateway and the manager's page as systemd services, `install-chat.sh` the employees' chat, `install-mcp.sh` an MCP server for a database, for 1C or for a system with an HTTP API, and the page where people approve large changes of agents. They are in [`deploy/linux/`](../deploy/linux) of the repository and come with the releases from v0.9.0, next to the binaries and in one archive for each processor, `evidencestore-office-linux-amd64.tar.gz` and `-arm64`: the folder `evidencestore-office` with the server's programs, the three scripts, `essetup` for the employees' machines (for Linux, and `essetup.exe` for Windows) and, from v0.10.0, the ready descriptions of [systems with an HTTP API](http.md#ready-descriptions) (`systems`). On the server:

```sh
tar xzf evidencestore-office-linux-amd64.tar.gz && cd evidencestore-office
sudo ./install-server.sh --name gate.office.example --manager director
```

The scripts take the programs from their own folder, under their names or as in a release (`esgate-linux-amd64`); `--bin` names another folder.

- `--name` is how the office's machines call the server: its DNS name or its address, alone, without a scheme or a port. Give it once for each name they use, because a client refuses a server it reached by a name its certificate does not have. The script makes the certificate for these names itself, as `esgate cert` does ([In one run](#in-one-run)): good for two years, from a CA made for it, whose key is not kept and whose certificate stays as `/etc/evidencestore/tls/office-ca.crt` and goes into every employee's file. On a later run the certificate stays; a name it does not have is refused before anything is touched, and `--new-cert` with every `--name` makes a new one. A new certificate has a new CA: the employees' machines need new files (`esgate users renew -setup`). The first name is the gateway's address in every employee's file: put first a name or an address every machine of the office reaches. The script warns when the first is this machine's own name (`localhost`, a loopback address, a name that resolves only to one), a name without a domain, which only the office's DNS or each machine's hosts file finds, or a name it cannot resolve; with a later `--name` that is an address it names that address, and its last lines then show `esgate users add` with `-gateway`, which puts another address into the file.
- `--letsencrypt gate.office.example` takes the certificate certbot keeps for that name instead ([A certificate from Let's Encrypt](#a-certificate-from-lets-encrypt)); `--tls-cert` and `--tls-key` take a certificate and its key from files, in PEM, for an office whose machines trust its own CA already.
- `--manager` is the first manager on the users file; the script prints their token once.
- `--local-model http://127.0.0.1:4000`, `--local-model-key litellm.key` and `--term "Romashka LLP"` (once for each word) write the routes and the private check ([Private requests to a local model](#private-requests-to-a-local-model)): the three routes of the gateway, or those the settings already have, each with the local model's address. Plain `http` is taken for a loopback address only. Given on a later run, they change the local model's part of the settings and leave the rest; the chat's routes (`/local`, `/cloud`) stay as `install-chat.sh` wrote them. The words of the company are one list in the gateway's settings, written by both installers: `--term` replaces the words this script was given before, `--no-term` takes them off, and the words of `install-chat.sh` and those written by hand stay; without either, the words given before stay, after `--force` too. A word has at least 3 letters, and a shorter one is refused before the services stop. The last lines name the words in force and whose each is. The script keeps its own words in `/etc/evidencestore/server-terms.json`, root's alone. On an installation older than that file (made with the scripts of 14 December or earlier), its first run keeps the words already in the check as its own and says so: the earlier installers wrote the whole list, and a word of the server could be on the chat's list too. `--term` then gives its own list. A word written by hand that is also an installer's word goes when that installer takes it off: one list cannot tell them apart. A run with `--local-model-key` that replaces the key the chat's installer gave says so: the gateway has one key for the local model.
- `--private-model qwen3:8b`, with `--local-model`, is the model that answers what is private, by its name at the local model: the gateway sends a private request there under this name instead of the cloud model's name the agent gave (`private_model` on each of those routes). A local model that answers only to its own names needs it, so with Ollama the two go together: `--local-model http://127.0.0.1:11434 --private-model qwen3:8b`. That is enough for Claude Code and not for Codex: Ollama 0.24.0 refuses the request of Codex 0.172.0 with `400` (an input item of the Responses API it does not know), so an office with Codex keeps LiteLLM in front of Ollama, as before. Give the model a context the agent's request fits in: the first request of Claude Code was 33,616 tokens, and Ollama with its default of 4,096 cut it without an error, so the model answered without having seen the question. What was left of the request was mostly the client's own instructions, and pieces of them, with the person's account in them, came back as the answer, and its receipt keeps them. The window is `num_ctx` of the model ([`configs/ollama.agent.Modelfile.example`](../configs/ollama.agent.Modelfile.example)) or `OLLAMA_CONTEXT_LENGTH`; its cache takes memory besides the model, and what does not fit on the GPU runs on the CPU, many times slower. The script asks the local model for its list (`/v1/models`) before it touches anything: a name that is not there is refused with the list; a list it cannot get leaves the name unchecked, and the script says so. A later run with `--local-model` and without `--private-model` takes the name off the routes, as for LiteLLM set to take every name; if the local model then lists only names of its own, the script notes what a private request will meet there.
- Without `--local-model` what is private in the agents' requests goes to the cloud marked, and the last lines of the script say so: `Private data: marked, NOT stopped`, with the routes and the parameters that keep it in the office. With it they name where what is private goes and under which name. The line is read from the settings as they are, on every run.
- `--gateway-port` (8443), `--view-port` (8096); `--force` writes the settings anew, as the run names them (the local model, its key and its model's name are given again), and keeps the words of the company of both installers and the servers `install-mcp.sh` put on the page; `--remove` deletes the services and the programs and keeps the data and the users.

The script records what it installed in `/etc/evidencestore/server.json`: the server's names, where the certificate comes from, the users file, the addresses of the gateway and of the page as the machines call them, and the CA of a certificate it made. `esgate users` on that machine reads it, so the commands name neither the users file nor, for an employee's file, the gateway's address and the CA:

```sh
sudo esgate users add -name ivanov -access llm -department Sales -setup ivanov.essetup
```

What a command names itself comes first: `-file`, `-gateway`, `-ca` (`-ca ""` for a file without a CA). The file `ivanov.essetup` then goes to the person's machine with `essetup` ([On the developers' machines](#on-the-developers-machines)).

The programs go to `/usr/local/bin`. The services run as the users `esgate` and `esview`, which the script makes. The settings are root's: `/etc/evidencestore/esgate/gate.json` and `/etc/evidencestore/esview/view.json`, each readable by its service's group; `users.json` and `tls/`, readable by the group `evidencestore`, which holds the users of the services and nobody else. The gateway's key, its receipts and the page's view log are in `/var/lib/evidencestore`: the key is the gateway's user's alone, and the receipts folder belongs to the page's group, so the page reads the receipts and no other user does. The units give each service a read-only system and one folder to write to. The logs go to the journal: `journalctl -u esgate`.

Before it starts the services, the script checks the gateway's settings as a start does (`esgate -check`), as the gateway's user, and prints the result; settings the gateway would not start with stop the script there, with the reason on the screen. Once they run, it asks the gateway for the certificate it serves and checks it against every name of the server. A name the certificate does not have, or a certificate past its term, ends the script with an error while the services run: every client would refuse such a server. A CA this machine does not know, as with a certificate of the office's own CA given as files, is a note. Run again without parameters, the script updates the programs and keeps the key, the users file, the settings and the certificate.

`install-mcp.sh` installs an MCP server for a database, for 1C or for [a system with an HTTP API](http.md) on the same machine, one run for each ([PostgreSQL: on Linux in one run](postgres.md#on-linux-in-one-run)), and puts it on the page's tab of [actions in the databases](#what-agents-did-in-the-databases). With `--approve-over 50 --approvers petrova` changes of more than 50 rows wait for a person, on a page the script sets up ([Approval by a person](postgres.md#setting-it-up)).

What the scripts do not do: they open no port in a firewall; they do not get a certificate from Let's Encrypt, which is certbot's work; they do not install the collector that sends the receipts to the store ([To the store](#to-the-store)), so rotated receipts files stay until one is set up. They need systemd, `useradd` and `python3`; the chat needs Docker.

### A certificate from Let's Encrypt

For a server with a public DNS name, a name under a domain the office owns, such as `gate.office.example`. Every system and browser trusts such a certificate, so the employees' machines are given no CA, and the employees' files carry none. The server does not have to be reachable from the internet: with the DNS challenge, the domain is proved by a TXT record. Inside the office the name has to lead to the server's address, by a record in the office's DNS or by an A record with the private address in the public zone. Let's Encrypt issues nothing for `localhost`, for an address of a private network or for a name such as `server.local`: those take `--name`.

certbot gets the certificate, on the server:

```sh
sudo apt install certbot
sudo certbot certonly --manual --preferred-challenges dns -d gate.office.example
sudo ./install-server.sh --letsencrypt gate.office.example --manager director
```

certbot names a TXT record, `_acme-challenge.gate.office.example`, to add at whoever keeps the domain's DNS, and waits. The installer then takes `fullchain.pem` and `privkey.pem` from `/etc/letsencrypt/live/gate.office.example`, copies them to `/etc/evidencestore/tls` for the services' group, and writes certbot's deploy hook, `/etc/letsencrypt/renewal-hooks/deploy/evidencestore`. After each renewal certbot runs the hook: it copies the new pair, the gateway, the page and the MCP servers take it within about 10 seconds without a restart, and the chat, which reads the certificate at a start only, is restarted. A certificate that is not certbot's any more (`--tls-cert`, `--new-cert`) deletes the hook.

The certificate is good for 90 days, and certbot's timer renews it after 60. **A certificate got with `--manual` is not renewed by itself**: certbot cannot put the TXT record there again. There are three ways:

- the DNS provider has an API and certbot a plugin for it (`certbot-dns-cloudflare`, `certbot-dns-route53` and others): get the certificate with `certbot certonly --dns-<provider> …` instead, and renewals need nobody;
- `_acme-challenge.gate.office.example` is delegated, by one CNAME record, to a zone that has such an API (acme-dns, or a zone at another provider), with the same result;
- someone repeats the manual command and the TXT record every two months. `install-server.sh`, run again, names the last day of the certificate the gateway serves.

This was checked without Let's Encrypt itself: the check lays out certbot's folder as certbot keeps it and calls the hook the way certbot does ([What was checked](#what-was-checked)).

### The chat in one run

`install-chat.sh` installs [Open WebUI](#open-webui) on the machine of the gateway, after `install-server.sh`, and connects it to the gateway. The machine needs Docker. The office's own model has to speak Chat Completions at an address this machine reaches: Ollama, LiteLLM, vLLM.

```sh
sudo ./install-chat.sh --admin admin@office.example --local-model http://127.0.0.1:11434
```

After it, the employees open `https://gate.office.example` in a browser, sign in, and ask the office's model; the manager's page shows their questions under their names. Nothing is installed on their machines. Their browsers have to trust the server's certificate: with [Let's Encrypt](#a-certificate-from-lets-encrypt) they do; with a certificate the installer made, a machine set up by `essetup` has its CA among the system's roots, which browsers on Windows read, and any other machine is given `office-ca.crt`. What the script does:

- Open WebUI runs as a container under systemd, the service `eschat`, from the image of the version the gateway was checked with (0.14.0; `--image` names another). It serves HTTPS itself, with the server's certificate, on port 443 (`--port`), under the server's first name (`--name` picks another name of the certificate). Its data is in `/var/lib/evidencestore/chat`; its log is in the journal, `journalctl -u eschat`.
- `--model`, once for each, names the office's models to show in the chat. Without it the chat shows every model the local model lists, and Ollama lists its embedding models too (`bge-m3`, `nomic-embed-text`), which cannot chat. The script checks each name against that list and names the list when it is not there. `--default-model` is the model a new conversation starts with, the first `--model` by default; it may be the cloud's. Open WebUI keeps no choice made on a new conversation's page: after a reload the page shows the default again, and a person who wants another model there picks it and presses "Set as default" under its name. An employee asks one model at a time: the chat's settings turn off Open WebUI's Compare (`USER_PERMISSIONS_CHAT_MULTIPLE_MODELS=False`), in which a click on a model adds it to the one chosen, and a question goes to both, to the cloud too. Administrators keep it. A group of the chat holds its own copy of the permissions, made when the group is: in a group made before this setting, turn off "Allow Multiple Models in Chat" in its Permissions. The chat's page also keeps the browser from translating it (`loader.js` in `/etc/evidencestore/chat`, in place of Open WebUI's empty one): Open WebUI gives the page as English, a browser that translates from English translates it, and the translated page stops showing what changes on it, such as the model chosen. Open WebUI has a Russian interface of its own, by the browser's language.
- `--admin` is the email of the chat's first administrator. The account is made at the first start, on empty data; the script prints its password once and takes it out of the settings. A first run that stops before the chat answers (a failure, Ctrl+C) prints the password on its way out if the chat has made its data by then, since the account may already be there and a later run does not make it again. Both installers reach the gateway, the chat and a local model on this machine past a proxy set in the environment (`http_proxy`, `https_proxy`), so its key does not go to the office's proxy; other addresses go as the environment says. An administrator of the chat can speak for any of its people ([Open WebUI](#open-webui)): give the role only to those who administer the gateway.
- On the users file, the chat becomes the service `webui`, which names people by email, from this machine only, with the `domain` of the administrator's email (`--domain` names another) and the headers of the groups ([People without an entry, and groups of Open WebUI](#people-without-an-entry-and-groups-of-open-webui)): every person of the chat with an email of that domain is let in without a line of their own. The addresses the chat comes from follow the gateway's address: when it changes (the first `--name` of the server), the next run of the script writes them on the service's line in place of the old ones, names the old ones, and the service keeps its token. A list widened by hand (a subnet, the address of Docker's bridge) that still lets these addresses in stays as it is.
- The gateway gets the route `/local` to the office's model, the rules file `/etc/evidencestore/rules.json` with the office's model for everyone the gateway lets in, and the words for the chat's people: `--language en|ru` and `--contact "IT, ext. 204"` ([What the chat's people are told](#what-the-chats-people-are-told)). The routes the gateway had stay, each open to everyone as before. The script checks the new settings with `esgate -check` and restarts the gateway only when they changed; settings the gateway would refuse are taken back, and nothing is restarted. Rules of the gateway changed by hand afterwards are kept on later runs, and `--force` writes them anew; the rules of other services in the file, such as those of the database servers, are kept in either case.
- Open WebUI's settings are written to `/etc/evidencestore/chat/open-webui.env` on every run: the connections to the gateway, by its name, with the service's token and the headers. Open WebUI reads them from there at every start and not from its database (`ENABLE_PERSISTENT_CONFIG=False`), so a connection changed on its own pages lasts until a restart. Accounts are made by an administrator; with `--signup` [people register themselves](#people-register-themselves) and wait for approval. Every user of the chat sees every model (`BYPASS_MODEL_ACCESS_CONTROL=True`): who may ask which is the gateway's rules, and a person they do not let through reads the gateway's sentence. `extra.env` next to it is for the administrator's own settings of Open WebUI; the script never touches it, and it wins.
- Open WebUI's own tools are off for every model (`DEFAULT_MODEL_METADATA`, `DEFAULT_MODEL_PARAMS`). With them on, Open WebUI 0.14.0 describes its tools (notes, past conversations, knowledge bases, a calendar, the time and others) to the model in every question asked in a browser: 24 tools for an employee, about 4,000 tokens with `qwen3:4b-instruct`. That is the whole window of a small model (4,096 tokens in Ollama on a small card, unless it is told otherwise): the question itself is pushed out, and the model answers something else or runs a tool nobody asked for. `--builtin-tools` offers them to the models, `--no-builtin-tools` turns them off again.
- Documents reach the model without these tools: Open WebUI searches the documents and knowledge bases attached to a question, and an assistant's own knowledge bases, and puts what it finds into the question as text. For the words to search by it asks the model first, one request more (`query_generation` as the `class` of its receipt). The exception is an assistant whose Function Calling is set to "Native": without Builtin Tools it does not get its own knowledge bases, and nothing says so.
- To give the tools to one model with a large window, such as the cloud's, leave the flag alone and change that model's settings (Settings → Models): Function Calling "Native" in Advanced Params, and Builtin Tools on. What is set there wins.
- A question with a document has to fit the window of the office's model, 4,096 tokens in Ollama by default; whatever does not fit is cut from its beginning, and the model answers without seeing it, without a word about it. So a document shorter than 8,000 characters goes into the question whole, and a longer one as the five pieces the search finds (`RAG_FULL_TEXT_THRESHOLD=8000`, `RAG_TOP_K=5`); Open WebUI's own defaults, 50,000 characters and ten pieces, overflow that window. The search looks for the question itself, without asking the model for words to search by first (`ENABLE_RETRIEVAL_QUERY_GENERATION=False`): on a small model that request was half the wait. For a model with a large window, raise the numbers in `extra.env`.
- Give the office's model a limit on the length of an answer in its own settings: a small model can loop, and without a limit it answers until the person closes the page, while everyone else waits. In Ollama, `PARAMETER num_predict 2048` in the model's Modelfile; in LiteLLM, `num_predict` of the model; for llama-server, `-n 2048`. A limit in the chat (`max_tokens` of `DEFAULT_MODEL_PARAMS`) would hold for the cloud's models too, and for those that reason before they answer it may leave nothing for the answer.
- The chat reads documents with a model of its own. The image comes with a small English one (`all-MiniLM-L6-v2`); `--embeddings bge-m3` takes an embedding model of Ollama instead (at `http://127.0.0.1:11434`, or `--embeddings-url`), which reads Russian and Kazakh too. Pull it into Ollama first (`ollama pull bge-m3`); on a server whose video card the chat's model fills, a copy that stays on the processor keeps it off the card: `printf 'FROM bge-m3\nPARAMETER num_gpu 0\n' > Modelfile && ollama create bge-m3-cpu -f Modelfile`, then `--embeddings bge-m3-cpu`. After a change of the model, the knowledge bases need indexing again (Settings → Documents, Reindex).
- The chat needs no internet. The script copies the image's own models (the one that reads documents among them) into the chat's data folder before the first start, and the chat looks for no new versions and downloads no models (`OFFLINE_MODE=True`). Before, on a server without the internet from the start, the chat answered questions but read no document ("No embedding model is loaded").

The cloud is added by a second run, or given at the first:

```sh
sudo ./install-chat.sh --cloud https://api.openai.com/v1 --cloud-key openai.key --cloud-model gpt-5.2 \
    --private-model qwen3:8b --cloud-group Staff --cloud-limit 50
```

- `--cloud` is a model API that speaks Chat Completions, with its path, and `--cloud-key` the file with its key; `--cloud-model`, once for each, names the models to show, and without it the chat shows all the API lists. The gateway gets the route `/cloud`, and the rules give it to the people of the chat's group `--cloud-group` (`cloud` by default), `--cloud-limit` questions a day each (50): [The cloud for the chat](#the-cloud-for-the-chat). In the chat, make a group of that name and put people into it.
- `--private-model` is the office's model that answers instead of the cloud: what is private in a question to the cloud, and the titles Open WebUI writes for the conversations there. It is the model's name as the local model lists it; the script checks it against that list and names the list when it is not there. The gateway sends such requests under that name (`private_model` of the route, [Private requests to a local model](#private-requests-to-a-local-model)), so Ollama needs no LiteLLM in front. `--term`, once for each, adds a word of the company that makes a question private: it takes the place of the words the chat's installer was given before, and the words of `install-server.sh` and those written by hand stay; `--no-term` takes this script's words off. Where `install-server.sh` has not recorded its own words yet (an installation older than its `server-terms.json`), this script takes no word off and says why: such a word may be the server's too.

Given again, a parameter replaces what the previous run recorded; left out, it stays (`/etc/evidencestore/chat/chat.json`). Every run restarts the chat, which takes it away from its people for a minute. At the end the script waits for the chat to answer, checks that its certificate names the chat's name, and at the first run signs in as the administrator and asks for the list of models: that list comes through the gateway, so the service's token, the gateway's name and the certificate are checked in one request. A chat that does not start, a name the certificate does not have or an empty list ends the script with an error that says which.

`--remove` deletes the service and the container. The chat's data and settings stay, and so do the gateway's routes, the rules and the service on the users file: `esgate users revoke -name webui` takes its token away. `install-server.sh --force` writes the gateway's settings anew, without the chat's routes and rules, and says so: run `install-chat.sh` again, without parameters, to put them back.

What it does not do: the chat and the gateway are on one machine, since the gateway takes the chat's token from that machine only; it installs neither Docker nor the local model; it makes no group and no account but the first administrator; it does not let the chat's people see the manager's page.

#### People register themselves

With `install-chat.sh --signup` the chat's sign-in page has a registration form: a name, an email, a password. The setting stays on later runs until `--no-signup`.

- A new account is *pending*: the person sees a page telling them to ask the administrator, and the chat refuses their questions. The administrator opens the list of users (Settings → Users), presses the role of the new one, picks "user" and saves. To let them ask the cloud, put them into the chat's group of the cloud. Making an account pending again closes the chat at once, for a session already open too.
- **Open WebUI does not check that the email is the person's own, and takes an email of any domain.** Anyone who can open the page can register the address of a colleague who has no account yet, and after the approval the receipts and the manager's page show their questions under that colleague's name. Approve only those who have told you in person, or by the company's mail, that they registered.
- The gateway stands behind a wrong approval in these cases: an email of another domain, and an email whose name belongs to someone else on the users list or to a service, are refused by the gateway even with the role "user". An email that already has an account cannot be registered again, whatever the case of its letters.

#### The databases in the chat

Open WebUI calls MCP servers, so a model of the chat can work with the databases and 1C through [`esmcp`](postgres.md#over-the-network), under its rules, limits and receipts. The installer does not set this up. What to know before doing it by hand:

- The connection is of the type `mcp`, with the address `https://NAME:8444/mcp` and a personal token as its bearer. With `ENABLE_PERSISTENT_CONFIG=False` a connection made on Open WebUI's pages is gone after a restart: write it into `extra.env` as `TOOL_SERVER_CONNECTIONS`, in JSON on one line. The file then holds the token: keep it `0600`.
- **A connection has one token, so every action made through it is recorded under that token's person.** Give the connection (`access_grants`) to that person only, one connection for each.
- Hide the assistants that use a connection from everyone else: set `BYPASS_MODEL_ACCESS_CONTROL=False` in `extra.env` and give each model to its people, the office's and the cloud's to everyone. Otherwise the others see the assistant too; Open WebUI gives them no tools, and a small model then invents the database's answer.
- In the assistant's settings, set Function Calling to "Native" (Advanced Params): the model then calls `esmcp`'s tools itself, and this is how the figures below were measured. Leave Builtin Tools off for a small model, as the installer does: the descriptions of `esmcp`'s tools need room in its window too.
- Such an assistant does not get its own knowledge bases. To act on a document ("add the order at the price in the rules"), let the chat search the documents and put what it finds into the question, by a filter function that adds the knowledge base to the question's `files`, instead of giving a small model the search as a tool. Checked on 16 December 2026 with Open WebUI 0.14.0 and `qwen3:4b-instruct` on a 4 GB card: with the search as a tool, the model found the rule and did not act, 0 actions of 18 in PostgreSQL; with the filter, 10 of 12, about 30 seconds each. Questions to the database alone, by an assistant without documents, were right 5 times of 5.

## In Docker

The image `ghcr.io/nikolay1994kaz/evidencestore` holds `esgate` and `esview` from v0.9.0; an image built from the repository's `Dockerfile` holds them too. The settings, the key, the certificate and the receipts stay on the host, in a folder only its root can read:

```sh
docker run -d --name esgate --restart unless-stopped -p 8443:8443 -v /srv/esgate:/srv/esgate \
  ghcr.io/nikolay1994kaz/evidencestore:TAG esgate -config /srv/esgate/gate.json
docker run -d --name esview --restart unless-stopped -p 8096:8096 \
  -v /srv/esgate/receipts:/srv/esgate/receipts:ro -v /srv/esgate/users.json:/srv/esgate/users.json:ro \
  -v /srv/esview:/srv/esview ghcr.io/nikolay1994kaz/evidencestore:TAG esview -config /srv/esview/view.json
```

Paths in the settings are the container's (`/srv/esgate/...`); `listen` takes `0.0.0.0` with `tls_cert` and `tls_key`, as anywhere outside a loopback address. The page reads the receipts and the users file read-only and writes only its own folder: its settings, view log and log. People are added through the gateway's container (`docker exec esgate esgate users add -file /srv/esgate/users.json …`); the command writes the file in place, so the page's mount of that one file sees the change. `docker stop` sends `SIGTERM`: the gateway gives the answers in flight half a minute to end and writes their receipts, so stop it with `docker stop -t 40`.

## On Windows

Take `esgate-windows-amd64.exe`, `esreceipt-windows-amd64.exe`, `esview-windows-amd64.exe` and, for the collector of the receipts, `escollect-windows-amd64.exe` from a release (from v0.8.0), and check each:

```powershell
gh attestation verify esgate-windows-amd64.exe --repo Nikolay1994Kaz/evidencestore   # likewise the others
```

Without `gh`, compare `(Get-FileHash FILE).Hash` with the file's line in `SHA256SUMS` of the release. Or build them on any machine with Go: `GOOS=windows GOARCH=amd64 go build -o dist/ ./cmd/esgate ./cmd/esreceipt ./cmd/esview ./cmd/escollect`.

### In one run

`install-server.ps1` installs the gateway, the manager's page and the collector of the receipts as services in one run. It comes with the releases from v0.9.0, next to the Windows binaries, and is in [`deploy/windows/`](../deploy/windows) of the repository. In PowerShell (Windows PowerShell 5.1 or PowerShell 7) as administrator, in the folder with the binaries:

```powershell
.\install-server.ps1 -TlsCert gate.crt -TlsKey gate.key -Manager director -Collector llm-gate.tgz
```

- `-TlsCert` and `-TlsKey`: the certificate of the server's name, issued by a CA the office's machines trust, and its key, in PEM. The gateway and the page both use them. An office without a CA of its own makes them with `esgate cert`, below.
- `-Manager`: the first manager on the users file, who sees every department. The script prints their token once.
- `-Collector`: the bundle the store made for the source of the receipts (`add-collector llm-gate > llm-gate.tgz`, [In Docker](install.md#in-docker)), the `.tgz` or the folder unpacked from it. The collector reads the receipts files by mask, and the gateway deletes a rotated file once the store has it ([To the store](#to-the-store)); without a collector, rotated files stay. The source has to be `receipt/v2` with the gateway's key at the store before the collector sends anything, and the key is made by the script: run it without `-Collector` first, which prints the key; at the store make the bundle and set the source's `content_type`, `gateway_key` and `subject_field`; then run the script again with `-Collector`.
- `-LocalModel`: the address of the office's local model without a path, such as `http://127.0.0.1:4000` ([Private requests to a local model](#private-requests-to-a-local-model)). The script writes `routes` — the three routes of the gateway, or those the settings already have — with the local model's address in each (`/v1` added for the `openai` format), so `gate.json` is not edited by hand. `-LocalModelKey` names a file with the local model's key in one line, which the script copies next to the gateway's key; `-Terms "Romashka LLP", "Project North"` are the company's words. Plain `http` is taken for a loopback address only. Given on a later run, the three change the local model's part of the settings and leave the rest.
- `-GatewayPort` (8443 by default), `-ViewPort` (8096) and `-Allow`: who may reach the two ports through the firewall, `LocalSubnet` by default (`New-NetFirewallRule -RemoteAddress`).

Before it starts the services, the script checks the gateway's settings as a start does (`esgate -check`) and prints the result: `ok`, the routes with their local models and what the gateway would warn about. Settings the gateway would not start with stop the script there, with the reason on the screen and the services not started.

An MCP server for a database or for 1C is installed on the same machine by `install-mcp.ps1`, one run for each server ([PostgreSQL: on Windows](postgres.md#on-windows)); it puts the server on the page's tab of [actions in the databases](#what-agents-did-in-the-databases). With `-ApproveOver 50 -Approvers petrova` changes of more than 50 rows wait for a person, on a page the script sets up ([Approval by a person](postgres.md#setting-it-up)).

Without a CA of its own, the office makes the certificate with the gateway's program, in the same folder, before the first run:

```powershell
.\esgate-windows-amd64.exe cert -name gate.office.example -name 10.0.0.5
```

`-name` is how the employees' machines call the server, its DNS name or its address; give every one they use, because a client refuses a server it reached by another name. The command writes `gate.crt` and `gate.key` for `-TlsCert` and `-TlsKey`, and `office-ca.crt`, the CA that issued them, for `setup-client.ps1 -CaCert` on every employee's machine. The certificate is good for two years. The CA's key is not kept: a machine that trusts `office-ca.crt` trusts whatever that CA issued, and without the key nothing more can be issued; a new certificate therefore comes with a new CA, to be given to the machines again. The command does not replace files that are there. Delete `gate.key` from the folder once the server is installed: the installer keeps its own copy. The certificate names no CRL or OCSP address, as there is no CA left to publish one: PowerShell, browsers and a client that reads the machine's trusted roots take it, and `curl.exe` of Windows refuses it without `--ssl-no-revoke`.

The programs go to `C:\Program Files\evidencestore`. Everything else goes to `C:\ProgramData\evidencestore`, closed to all but SYSTEM and the administrators: `esgate\` (settings, key, receipts, log), `esview\` (settings, log, view log), `tls\`, `users.json`, one for the gateway and the page, and `escollect\<source>\`. The Administrators group becomes the folder's owner. If the folder, or one the script uses in it, is already there and belongs to another account than SYSTEM, the administrators, a service or whoever runs the script, or is a link, the script stops before it writes anything: every user can make folders in `C:\ProgramData`, and the owner of one made in advance could change its access list after the installation. Check who made it; `takeown /F <folder> /A /R /D Y` gives it to the administrators. Each service runs under its own virtual account (`NT SERVICE\esgate`, `NT SERVICE\esview`, `NT SERVICE\escollect-<source>`) that reads its settings and writes only its own folders, as [By hand](#by-hand) explains; it starts at boot and again a minute after a stop on an error. The metrics are at `http://127.0.0.1:9466/metrics` and `http://127.0.0.1:9467/metrics` ([Monitoring](monitoring.md)). At the end the script prints the state of each service and, for one that does not run, the end of its log, and then exits with an error. A collector needs the store on its first start: if the store cannot be reached, the collector stops and tries again every minute.

Run again, the script updates the programs and keeps the key, the users file and the settings. `-Force` writes the settings anew, and keeps the servers `install-mcp.ps1` put on the page (`actions`); `-TlsCert` and `-TlsKey` replace the certificate, which the services take without a restart; `-Collector` adds a collector and names it in the gateway's `collector_spools`. `-Remove` deletes the services, the firewall rules and the programs, and keeps the data. Employees are added with `esgate users add` ([Who sent it](#who-sent-it-personal-tokens)), and their machines are set up with `setup-client.ps1` ([On the developers' machines](#on-the-developers-machines)).

What stops a first run on a Windows machine:

- Windows 10 and 11 do not run scripts by default («running scripts is disabled on this system»). In the administrator's PowerShell window, before the scripts: `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force`, and for scripts that came from the internet in a zip, `Unblock-File .\*.ps1`. Both hold for that window only.
- A settings file edited by hand has to stay UTF-8. A byte-order mark at its start (Windows PowerShell 5.1 with `Set-Content -Encoding UTF8`, an old Notepad) is skipped; UTF-16 (`>` and `Out-File` of Windows PowerShell) and Windows-1251 are refused with the line named. This holds for `gate.json`, `view.json`, the users file and the settings of `esmcp` and `escollect`.
- Check an edited file before restarting the service (the installer does it on every run): `esgate.exe -config C:\ProgramData\evidencestore\esgate\gate.json -check` runs the checks of a start without starting: it prints `ok`, the routes with their local models and what the gateway would warn about, or the error (`-pubkey` is not that check: it stops before the users file and the certificate are read). It does not see what only the service's own account can tell, its rights to the files, and a port already taken. A service that cannot read its settings does not get as far as its log: Windows shows only that the service did not start, and the reason is in the Application log of the Event Viewer.
- Stopping `esgate` waits up to 30 seconds for the answers in progress and takes no new requests meanwhile, so `Restart-Service esgate` in working hours can keep everyone out for half a minute. An answer still running after that is cut off.
- `routes` added to `gate.json` by hand replaces the three routes the gateway serves without it ([Routes](#routes)): name those you keep next to the new one. `install-server.ps1 -LocalModel` writes all three.

### By hand

The same by hand, in other folders: `C:\Program Files\esgate` and `C:\ProgramData\esgate`. Drop `-windows-amd64` from the names of the programs:

```powershell
Rename-Item esgate-windows-amd64.exe esgate.exe
Rename-Item esreceipt-windows-amd64.exe esreceipt.exe
Rename-Item esview-windows-amd64.exe esview.exe
```

Then install them as a service, in PowerShell as administrator. The service runs under its own virtual account `NT SERVICE\esgate`, which alone with the administrators reaches the key:

```powershell
$d = "C:\ProgramData\esgate"; $p = "C:\Program Files\esgate"
New-Item -ItemType Directory -Force $p, $d | Out-Null
icacls $d /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"
New-Item -ItemType Directory -Force "$d\keys", "$d\receipts", "$d\log" | Out-Null
Copy-Item esgate.exe, esreceipt.exe $p
New-Service esgate -BinaryPathName "`"$p\esgate.exe`" -config $d\gate.json" -StartupType Automatic | Out-Null
sc.exe config esgate obj= "NT SERVICE\esgate"
icacls "$d\keys" /grant "NT SERVICE\esgate:(OI)(CI)M"
icacls "$d\receipts" /grant "NT SERVICE\esgate:(OI)(CI)M"
icacls "$d\log" /grant "NT SERVICE\esgate:(OI)(CI)M"
& "$p\esreceipt.exe" keygen -key "$d\keys\gate.key"
icacls "$d\keys\gate.key" /grant "NT SERVICE\esgate:R"
# gate.json in $d, with "receipts": "receipts/gate.jsonl", "key": "keys/gate.key", "log": "log/esgate.log",
# tls_cert and tls_key in $d\keys, and "collector_spools" with the spool_dir of the receipts' collector (To the store)
icacls "$d\gate.json" /grant "NT SERVICE\esgate:R"
icacls $d /grant "NT SERVICE\esgate:RX"
New-NetFirewallRule -DisplayName esgate -Direction Inbound -Protocol TCP -LocalPort 8443 -RemoteAddress 10.0.0.0/8 -Action Allow
sc.exe start esgate
```

`*S-1-5-18` and `*S-1-5-32-544` are SYSTEM and the Administrators group by their ids, which do not depend on the language of Windows. The programs go to `C:\Program Files`, where the users of the machine cannot add files next to them, and the service's path is quoted. Everything in `C:\ProgramData` is readable by every user of the machine, and in its folders every user can add files, unless the access list says otherwise: so `$d` is closed first (if it is already there, check that you made it: the owner of a folder another user made in advance can change its access list later — `(Get-Acl $d).Owner`), and all in it — settings, keys, receipts with every employee's requests and the models' answers, logs — is SYSTEM's and the administrators', with the service granted what it needs by name, and `RX` on `$d` itself (without inheritance) to check who else can reach it. `esreceipt keygen` does not take the key's access from its folder: the file is open only to whoever ran it, SYSTEM and the administrators. `esgate` and `esreceipt` refuse a key that Everyone, Users, Authenticated Users, Guests, INTERACTIVE, NETWORK, Domain Users or Domain Guests can read or change, and `esgate` refuses the same of its settings and their folder, the receipts and log folders and `tls_key`; the message names the groups and the two `icacls` commands that close it. The gateway writes the head of its chain next to the key, so it needs to change files there. Narrow `-RemoteAddress` to the office's machines. On a stop the service gives answers in flight half a minute to end, as `SIGTERM` does on Linux. The collector that reads the receipts file needs read access to `$d\receipts`: grant it to the collector's own account by name ([To the store](#to-the-store) has the command), never to a group of all users.

## To the store

The receipts file is an ordinary [`receipt/v2`](receipts.md) source, with the employee as its subject. At the store:

```json
{"name": "llm-gate", "content_type": "receipt/v2", "gateway_key": "<esgate -config gate.json -pubkey>", "subject_field": "action", "retention_months": 24}
```

Point a collector at the receipts file with a mask, so that it reads the rotated files too ([Installing](install.md), [Configuration](configuration.md)), and name its `spool_dir` in the gateway's `collector_spools`:

```json
{"server": "https://logs.example.com:8443", "ca": "ca.crt", "cert": "llm-gate.crt", "key": "llm-gate.key", "store_key": "<the store's key>",
 "spool_dir": "spool", "log": "log/escollect.log", "glob": "C:/ProgramData/esgate/receipts/gate.jsonl*", "from_start": true}
```

- The gateway deletes a rotated file itself once the store has all of it. It reads, in the collector's `state.json` and `files.json`, that the collector read the file to its end and that the store acknowledged every record it had issued by then. That comes a minute or two after the rotation: the collector notes a finished file under its mask after a minute of quiet, and the gateway looks once a minute. With a [rules file](#rules), a file rotated today waits until the day ends: the counts of the limits are read back from it at a start. Files the gateway did not rotate (`gate.jsonl.1`, a `.gz`) it never deletes.
- While the store is unreachable or the collector is stopped, rotated files wait. A file waiting for a day is named in the gateway's log, once a day. A file that was there before the collector's first start without `from_start` is never deleted by the gateway: the store does not have its beginning.
- The collector, installed as in [A collector host on Windows](install.md#a-collector-host-on-windows) with `$src = "llm-gate"`, reads the receipts and the gateway reads its `spool_dir`. On Windows: `icacls "C:\ProgramData\esgate\receipts" /grant "NT SERVICE\escollect-llm-gate:(OI)(CI)R"` and `icacls "C:\ProgramData\escollect\llm-gate\spool" /grant "NT SERVICE\esgate:(OI)(CI)R"`, and `"collector_spools": ["C:/ProgramData/escollect/llm-gate/spool"]` in the gateway's settings; the gateway sees there its own receipts, not yet sent. On Linux the collector's files are its user's only: run the collector of the receipts under the gateway's user.
- A collector of one `file` forgets its rotated file once it has read it, and the gateway cannot tell that it was sent: use `glob`.

A bundle for one employee then opens that employee's receipts, from every route, and no others:

```sh
evidencestore proof -config store.json -source llm-gate -subject ivanov -from FROM -to TO -out ivanov.json
esverify -proof ivanov.json -store-key KEY -tsa-trust ROOT -gateway-key <64 hex> -bodies DIR
```

One session of that employee is the receipts with its `session` in the body.

## For a manager

`esview` shows who asked the models what and what came back: a web page and a JSON API over the gateway's receipts files. It needs neither the store nor its keys nor the gateway's private key. It reads the files the gateway writes, as the collector does, and checks the signature and the chain of every receipt with the gateway's public key.

```json
{
  "listen": "127.0.0.1:8096",
  "receipts": ["C:\\ProgramData\\esgate\\receipts\\gate.jsonl*"],
  "gateway_key": "<esgate -pubkey>",
  "users_file": "C:\\ProgramData\\evidencestore\\users.json",
  "view_log": "log/views.jsonl"
}
```

- Who opens the page. With `users_file`, the [users file](#who-sent-it-personal-tokens) of the gateway, each manager comes with their personal token, if `view` (or the page's own `service`) is in their `access`, and sees their own requests and those of the employees whose `department` is in their `sees`, or of everyone with `"*"`. With [`own_journal`](#everyones-own-journal) the page opens for the other employees too, each with their own requests alone. Requests of a name that is not on the list (an agent of `esmcp`, a person taken off it) and of people without a department are seen by `"*"` only. A request of an employee the manager does not see is not in their list, counts, employees or search, and opening it by its number answers `404`, as for one that does not exist. Without `users_file`, `esview -new-token` prints one shared token for whoever opens the page, and its SHA-256 for `token_sha256`, and that token sees everything; the config holds only the hash. Not both. The page asks for the token once and keeps it in that browser tab.
- Who looked at what. Each opened request is a line in the view log (`view_log`, appended to): the time, who looked (the person's name, or `token` for the shared one), the request and whose it was. A filter of the list, of the counts or of the employees is a line when it is new for that person, and again after 10 minutes: the page asks for it every 3 seconds while it is open. Without `view_log` the lines go to `esview`'s log. If the line cannot be written, the page shows nothing (`503`) until it can. Give the view log to the collector as one more source, and the store keeps who looked at what, as for any log.
- **Who is silent.** With `users_file` the page also names the people it hears nothing from: those with the gateway's service in their `access` (`gateway_service`, `llm` by default) who have sent no request at all since the journal began, or none for `silent_days` (7 by default, 1 to 365). They stand under «Молчат», each manager's own departments only, with how long it has been; a token past its term is named there too, since its owner has nothing to come in with. An [agent nobody sits behind](#who-sent-it-personal-tokens) is not among them: a script that has not run for a month is no machine without the setup. Silence is no fault: a person on holiday looks the same as a machine where the setup did not take or was taken off, and as a Codex that still runs with its old settings ([its background process](#observation-only)). `essetup` on that machine puts the settings in place again. `/metrics` has the two counts (`esview_people`, `esview_people_silent`).
- `max_requests`: how many API requests the page answers at once, 64 by default, 1 to 4096; one more gets `503` with `Retry-After: 2`, and the page asks again by itself in 3 seconds. `metrics_listen` (such as `127.0.0.1:9467`) opens a `/metrics` page for Prometheus ([Monitoring](monitoring.md#the-managers-page)).
- Outside a loopback address `esview` requires `tls_cert` and `tls_key`: the page shows what employees typed. Like the gateway, it takes a renewed certificate without a restart.
- It runs where it can read the gateway's files, by hand or as a Windows service next to `esgate`, under its own virtual account with read access to the receipts. Relative paths are from the config's folder. `receipts` takes masks, for the current file and the rotated ones: a renamed file is recognized and not read twice.

  ```powershell
  $d = "C:\ProgramData\esgate"; $p = "C:\Program Files\esgate"
  Copy-Item esview.exe $p
  # each manager: a line in users.json with "access": ["view"] and "sees"; the token from esgate -new-token goes to them
  # view.json in $d, with "receipts": ["receipts/gate.jsonl*"], "users_file": "users.json", "view_log": "log/views.jsonl", "log": "log/esview.log"
  New-Service esview -BinaryPathName "`"$p\esview.exe`" -config $d\view.json" -StartupType Automatic | Out-Null
  sc.exe config esview obj= "NT SERVICE\esview"
  icacls "$d\receipts" /grant "NT SERVICE\esview:(OI)(CI)R"
  icacls "$d\log" /grant "NT SERVICE\esview:(OI)(CI)M"
  icacls "$d\view.json" /grant "NT SERVICE\esview:R"
  icacls "$d\users.json" /grant "NT SERVICE\esview:R"
  icacls $d /grant "NT SERVICE\esview:RX"
  sc.exe start esview
  ```

  Like `esgate`, it refuses settings, their folder, a log folder and a `tls_key` open to all users of the machine, and as a service writes why it stopped to its log or, when it cannot open the log, to the Windows event log (Application, source `esview`).
- The page: the employees with their requests, tokens and last activity; the requests, newest first, filtered by employee, by dates and by words of the question, of the answer or of what the model asked the tools to do (a command such as `git push`, a file name, a tool's name; with the list in Postgres, the question and the answer only); for each one the question as the person typed it, the answer, the tools the model asked for with their arguments, tokens and time. A request that failed says why in words («модель перегружена», «превышен лимит запросов», «модель недоступна»), with the error as the API named it in the hint and in the card; an answer that broke off on the way (the client left, the gateway was stopped) says «ответ оборван». Under the answer, a row shows what the model asked the tools to do: the command of a shell call («→ Bash: git push --force») or the file, pattern or address of another call («→ Read: config/database.yml»), or the query of a call to [`esmcp`](postgres.md) («→ mcp__pg__execute: UPDATE orders SET …»); the card shows each call with its arguments, the hidden values marked as in the text. Codex (0.172 and 0.175 were seen) calls the tools of MCP servers from inside a tool of its own, `exec`, as JavaScript: its row shows that code («→ exec: const r = await tools.mcp__pg__execute({sql: …})»), and a search by the words of the SQL finds it. An agent sends the model a request for every step of a task (each tool call is answered by a new request whose "question" is the tool's result), so the list folds them: one row for the person's question, and under it «7 шагов агента» with the tools and commands of those steps, shell commands first, how many of them went elsewhere than the question (the agent read something private, and the steps after it went to the local model: «Локально: 1 · ИИН»), and how the task ended («Итог: …»). A click on «N шагов агента» opens the steps in place. A step is a request without the person's text (only tool results, or with them the line «Tool loaded.» that Claude Code 2.1.340 adds after loading a tool), one of a subagent, or one the client marks as not the main one (`X-Claude-Code-Request-Class`: a compaction, the title of the conversation), in the same session as the question; for a client without a session, within 15 minutes of the same person's previous request. A conversation in [Open WebUI](#open-webui) (requests of a service that vouches for people, with the number of the conversation) is one row however many questions it holds: its first question, and under it «ещё 2 вопроса», the steps with tools, «служебных запросов чата: 6» and «Последний ответ: …»; the row stays where the first question is, and a new question in the conversation highlights it. A request of the chat is marked «через чат» under the employee's name, and the card names the service. Under the name, too, is what the request was made with, «Claude Code · субагент»: the program from the request's `User-Agent` (from the client's own log in [observation](#observation-only)) and whether a subagent of Claude Code sent it. Both are the client's word, and the hint and the card say so; the token says whose the request is. An [agent nobody sits behind](#who-sent-it-personal-tokens) is marked «агент, отвечает …» with the person who answers for it. Above the question is the [task number](#task-numbers), with where it comes from: «по тексту запроса» or «раньше в сеансе». With a search or with a filter by where the request went, the list is not folded: every request that matches is shown. An answer the gateway could not read is marked so, with its size, not shown as an empty answer. The blocks Claude Code and Codex add to the person's text are hidden; the whole text the gateway recorded is one click away, and «показать весь сеанс» in the card leaves only that session in the list. A receipt that is not intact is marked.
- Where each request went. A row is marked «Облако» (blue) or «Локально» (green) with its reasons: «ИИН ×2», «карта», «тот же разговор»… Above the list, how many requests went each way under the current filter and why; a click on a reason («ИИН 9») leaves in the list the nine requests that went to the local model for it, a second click brings all back. The card of a request shows its path (employee → gateway → local model or cloud), what was found and how many times, and where the text had it, as «скрыто: ИИН» in place of `[iin]`. A request kept at the local model only because its conversation had gone there names and opens the request that sent it. «Облако» means the gateway did not send the request to the local model: nothing was found, the route has no `private`, or the receipt is from a gateway before 1 December, which did not check; the card says when the gateway checked the request and found nothing, and when it did not check it. What was private in a request that went to the cloud all the same is in orange next to «Облако» («ИИН», «телефон ×2»), counted above the list in «Личное ушло в облако» with its kinds, and a click there leaves only such requests ([What went to the cloud all the same](#what-went-to-the-cloud-all-the-same)); in a folded task a step of the agent that carried it is named under the question. A route marked `local` ([Routes](#routes)) is «Локально», with the reason «свой сервер». A request the [rules](#rules) refused is «Отказ» (red): it went nowhere, it is counted neither as cloud nor as local but under «Отказано» above the list, a click on which leaves only the refused requests in the list, and its card says which rule refused it or which limit it reached; a request the rules let through names its rule in the card. A service request of Open WebUI that the gateway sent to the local model is «Локально», with the reason «служебный запрос чата» ([The cloud for the chat](#the-cloud-for-the-chat)). When the employee saw the local model's answer with the gateway's note, the card's details say «Пометка в ответе», and the answer it shows is the model's, without the note ([What the chat's people are told](#what-the-chats-people-are-told)).
- The list is live: every 3 seconds new requests come on top, highlighted, and a row whose answer came later or that was changed in the database is redrawn in place. The counts above the list are asked for only when new receipts have been read.
- The API, with `Authorization: Bearer <token>`: `GET /api/status`, `/api/me` (who is looking, the departments they see, and `own` when they see only themselves), `/api/users`, `/api/requests?user=&department=&from=&to=&q=&route=&why=&session=&ticket=&before=&limit=`, `/api/routes?user=&department=&from=&to=&q=&session=&ticket=`, `/api/requests/{req}`, `/api/tickets?user=&department=&from=&to=&q=` (the latest 200 tasks; `q` is a part of the number) and `/api/tickets/{number}?user=&department=&from=&to=` (one task: its totals, `people`, `models`, `sessions`, `actions`); `POST /api/passes` for a one-time pass ([Everyone's own journal](#everyones-own-journal)); for the tab of actions, [below](#what-agents-did-in-the-databases). `department` narrows the list to one department of those the person sees. `/api/status` counts all receipts read, whoever's they are, and for a person who sees only themselves their own requests alone; `since` there is the time of the earliest request the list knows of. In `/api/users` a person who is silent has `silent`, and one whose token's term is over `token_expired`; people the list has never heard from come last, with `requests` 0. `route` is `local`, `cloud`, `refused` or `exposed` (went to the cloud with private data), `why` a reason (`iin`, `card`, `sticky`, `route`, `task`…), with `exposed` the kind of what went. A request carries `route` (`local`, `cloud`, or `refused` when the [rules](#rules) refused it), `via` (the service that named the employee: the request came through the chat), `upstream`, `local` (the reasons, comma-separated), `found` (kinds and counts), `sticky`, `tool_calls` (in the list, the first 1 KB of the arguments of all calls, cut ones marked `args_cut`; opened, as in the receipt; in observation with `verdict`, `ok` and `error`), `cost_usd_micros`, `approval`, `sandbox`, `tools_more` and `continues` in observation, and `answer_unparsed` with `answer_bytes`, `ticket`, `actions` (the numbers of the actions in databases whose results it brought), `tokens_cache` (input tokens read from the model's cache and written to it: for Anthropic they are not in `tokens_in`); an opened one has the actions themselves in `acts`, and one that went to the local model by its conversation, `cause`: the request of the same conversation before it where something was found. A request that went to the cloud with private data has `exposed`, its kinds comma-separated, with `found` (in the new text) and `seen_found` (in all that went) for the counts. `/api/routes` counts requests: `{"cloud": 3, "local": 7, "refused": 1, "why": [{"kind": "iin", "n": 2}, …], "exposed": 1, "exposed_why": [{"kind": "phone", "n": 1}]}`. The page's address with `#req=<req>` opens that request's card: alerts carry such links.

What it shows and what it does not. A receipt changed in the file, or taken out of the middle of the chain, is marked: its signature or its link fails against the gateway's key. A file cut at its end, or rewritten by someone who holds the gateway's private key, does not show here: that is what the store and its time-stamps are for. Key periods (`not_after`) are not checked here; the store checks them. In memory, the list keeps the latest 200,000 requests (`max_entries`) and the first 1 KB of each text; the whole text is read from the file when a request is opened, from a rotated file under its new name too. Once the gateway has deleted a rotated file the collector sent, a request from it opens with the beginning of its text and a note, and after a restart of `esview` it is no longer in the list: for history, keep the list in Postgres. Measured: 52,000 receipts read in 9 s, 74 MB of memory.

### Tasks

When requests carry a [task number](#task-numbers), the page has the tab «Задачи»: the tasks named in the requests, the latest first, each with who worked on it, its sessions, requests, tokens, refusals and failures. A click, there or on a number anywhere on the page, opens the page of the task:

- how many requests, sessions, tokens in and out, refusals of the gateway's rules, failed requests, and actions in the databases;
- the people, and the models with their tokens. Input tokens here are the whole input: Anthropic's API counts what it reads from its cache and writes to it apart from `input_tokens`, and with Claude Code that is nearly all of the input, so the page adds the two and says in the hint how many went through the cache. The errors of the client's own service requests (the title of the conversation, the check of the limit at a start) are not counted as failures;
- the sessions, with the first question of each; a click leaves only that session in the feed below;
- what the agents did in the databases for this task, if the page has the [servers' receipts](#what-agents-did-in-the-databases);
- the feed: the task's requests, folded into questions and steps as in the list, with the same search and filters.

The page of a task has an address, `…/#task=PAY-142`, which can be put into the task itself; whoever opens it still enters their token, and sees only the people of their departments: a task in which they see nobody is, for them, not there. «← назад» and the browser's own button return to where it was opened from, with the filters as they were.

An action in a database, in 1C or in a system with an HTTP API belongs to a request by its number, not by time. An `esmcp` server gives the agent the number of each action it runs (`action_id`), the client sends it to the model with the result of the tool, and the gateway writes it into the receipt of that request, `tool_results.actions` — the number, not the result. So the card of an action names the question it was done for («Запрос сотрудника, за которым шло действие») and opens it, a request opens the actions whose results it brought, and a row of the actions' tab has the task number. A client that talks to the model past the gateway, or only in [observation](#observation-only), leaves no such number, and the card says that the request is not among those the page sees.

The number is still what the person typed: the page says so, «по тексту запроса», and work on a new task that nobody named stays under the old number until the session ends.

### Everyone's own journal

What the gateway keeps about a person is of use to that person too: which conversation had the command that worked, what the agent did last Tuesday, what of a client's data went to the cloud. With `"own_journal": true` in `view.json` (and a `users_file`) the page opens for everyone who may use the gateway (`gateway_service` in their `access`), with the personal token they have already, and shows them their own requests and no one else's: the same search by words of the question, of the answer and of the commands, the same counts and cards, and of the server's state nothing but their own number of requests. The [tasks](#tasks) there are the ones named in their own requests, with their own part of each. An agent nobody sits behind gets no journal of its own. A person with `view` in their `access` sees their own requests without this setting.

- **The way in.** A person whose machine was set up by a program has usually never seen their token. This opens the page signed in:

  ```
  essetup -journal https://view.office.example:8096
  ```

  It takes the token from the settings it wrote on this machine, gets a one-time pass from the page for it (`POST /api/passes`) and opens the browser with the pass in the address; the page changes it for the token (`POST /api/passes/redeem`) and clears the address. The pass works once and for one minute, so neither the browser's history nor the machine's list of processes holds the token. It needs no administrator rights and changes nothing on the machine. For a shortcut on the employees' desktops, add `-no-pause`.
- **Back into a conversation.** The card of one's own request names the command that goes on with that conversation: `claude --resume …` or `codex resume …`, on the machine where it was held (checked with Claude Code 2.1.354 and Codex 0.179.0, through the gateway and in observation).
- **Why it is off by default.** The token lies in the settings of Claude Code and Codex on the person's machine, where whatever runs as that person can read it, an agent too. Without this setting a copy of it lets someone send requests in that person's name; with it, also read what the person has asked before.
- What a person looks at in their own journal is written to the view log like any other view. With many people on the page at once, mind `max_requests`: each open tab asks two or three times every 3 seconds.

### What agents did in the databases

With `actions` in its settings, the page gets the tab «Действия в базах»: what agents did in PostgreSQL, in 1C and in systems with an HTTP API through the MCP servers ([PostgreSQL](postgres.md), [1C](1c.md), [a system with an HTTP API](http.md)), from the servers' own receipts.

```json
"actions": [
  {"name": "Склад (PostgreSQL)", "receipts": ["C:\\ProgramData\\esmcp\\receipts\\receipts.jsonl"], "gateway_key": "<esmcp -pubkey>"},
  {"name": "1С Торговля", "receipts": ["C:\\ProgramData\\esmcp-1c\\receipts\\receipts.jsonl"], "gateway_key": "<esmcp -pubkey of that server>"},
  {"name": "Откаты (человек)", "receipts": ["/var/lib/esundo/receipts.jsonl"], "gateway_key": "<esreceipt pubkey -key esundo.key>"}
]
```

- A source is one server: `name` is how the page calls it (1 to 64 characters), `receipts` its receipts file or masks, `gateway_key` its public key (or `gateway_keys` with terms, as for the gateway). Each server has its own chain and its own key. The lock file a server keeps next to its receipts (`….lock`) is not read.
- A row is one action: when, who (the agent; with a server in the [network mode](postgres.md#over-the-network) and a users file, the person), where, the reason the agent gave, what ran (the SQL; for 1C the list of operations, such as `update Справочник.Номенклатура ×40`; for a system with an HTTP API the record and its fields, such as `id 410: price 1000 → 1500`), how many rows or objects, the rule of the [rules file](#one-file-for-the-gateway-and-the-databases) that let it run or refused it, and how it ended: «выполнено», «остановлено» with the limit that stopped it, «ошибка, отменено», «неизвестно» (the connection broke on the commit), «исхода нет» (an intent without an outcome receipt: the server stopped in the middle, or the action is still running). A call the rules did not let through is «остановлено» with the reason: no rule, only reading, no undo; the card names the rule and the version of the file.
- An action over `approve_over` of its rule is «остановлено · нужно одобрение человека»; once a person has allowed it and the agent has repeated the call, that is an action of its own, with «одобрение — petrova», and each of the two links to the other ([Approval by a person](postgres.md#approval-by-a-person)). The page shows approvals that were used; the requests and the decisions themselves are on the page of `esapprove`.
- An action that was undone says so: by the agent (`undo_apply`) or by a person with `esundo`, if the receipts of `esundo` are a source too. Of several undos of one action the page shows the one that was committed, then one that was started, then an attempt that was refused; an undo from another source names that source. `esundo` writes a receipt before the undo and none after it, so the row says «откат начат», not «отменено»: whether the undo was committed, the database and the store tell.
- A click opens the card: the whole SQL or the operations, the database's answer for each statement, what changed in 1C, what the server told the agent, and the undo with a link to it. For a system with an HTTP API it is a table: the field, what was there, what the agent asked for and, where the record shows something else, what turned out to be there; a change made with another value than the agent asked for says so in the list too («сейчас в записи стоит иное»).
- Filters: the source, the outcome, the employee and the department, dates, and words of the reason, of what ran, of the error, the tool, the action's or the transaction's number. A manager sees the actions of the employees of their departments, as with requests; an agent that is not on the users file (a server over stdio with its `agent` name) is seen by those who see everyone. An opened card and a new filter are lines in the view log (`what`: `action`, `actions`). An action whose result went to the model through the gateway has `from`: that request, its person, session and [task](#tasks); an opened one also the `question` it was done for.
- A receipt changed in a file, or signed with another key, marks its row «квитанция не цела» and counts in the header, as with the gateway's receipts. It changes nothing else in a row that has a receipt that checked: the employee, the outcome and the undo stay as the checked receipts say; the same holds for the requests of the gateway (with the list in memory). An action known only from such a receipt is shown by it, marked.
- Each source has its own actions: a server cannot change the row of another server's action, whatever number its receipt names.
- The API: `GET /api/actions?user=&department=&from=&to=&q=&source=&outcome=&before=&limit=` returns `{"status": …, "actions": […]}` (`outcome`: `committed`, `refused`, `failed`, `unknown`, `pending`), `GET /api/actions/{ref}` the action with its whole text (an error up to 64 KiB; a row of the list carries the first 2,000 bytes of the reason and of the error). An action has `id`, its number in the receipts, and `ref`, the number of its source in `actions` and the `id` (`0.3f2a…`): `ref` is what `{ref}` and `before` take, `undo.ref` and `undoes_ref` point at the undo and at the action it reverts, `ran.ref` and `approved_ref` at the action that went with an approval and at the one it was asked for; `ask` says what was put before a person, `approved` who allowed it. An action in a system with an HTTP API has `change` in its card (`system`, `record`, `fields` with `before` and `after`, and `now`), and `seen` and `settled_by`: what the record showed after it and how its outcome was found out. `from` and `to` are RFC 3339 times, which is what the page sends, the bounds of the viewer's own day, or `YYYY-MM-DD`, a day in UTC; `/api/me` says `"actions": true` when there are sources.

What it does not show. Reads: a `query` leaves a receipt only when the server refused it. A change made past the server: that is the collector's alert `not-via-gateway` ([PostgreSQL](postgres.md#what-it-promises)), not a row here. A server on another machine: `esview` reads files, so the receipts have to be on its machine or on a share it can read; on Windows its account needs read access to them (`icacls <folder> /grant "NT SERVICE\esview:(OI)(CI)R"`). The list of actions is kept in memory, the latest 50,000, also when the list of requests is in Postgres. `install-mcp.sh` on Linux and `install-mcp.ps1` on Windows write the server they install to `actions`, let the page read its receipts and restart `esview` ([PostgreSQL: on Linux in one run](postgres.md#on-linux-in-one-run), [on Windows](postgres.md#on-windows)); a server on another machine, or the receipts of `esundo`, are added to `view.json` by hand.

### The list in Postgres

Without `postgres` the list is in memory, and a restart builds it again from the receipts files on the disk: the requests of rotated files the gateway has already deleted, once the store had them (`collector_spools`), leave the page, though the store keeps them. With it, the list is in the database: months of history instead of the latest 200,000 requests, search by the words of the whole question and answer with Russian morphology («договор» finds «договора»; a phrase in quotes, `-word` to leave out), reports in SQL, and a restart goes on from where it stopped instead of reading every file again.

```json
"postgres": "host=db01 port=5432 user=esview dbname=esview sslmode=verify-full sslrootcert=ca.pem",
"keep_days": 365
```

- The password goes in the string (`password=`) or in `PGPASSWORD`. Outside a loopback address and a unix socket, only with `sslmode=verify-full` (or `require`): what employees asked goes to the database.
- On first start `esview` creates its tables in schema `esview`: its role needs CREATE on the database, or the schema made for it (`CREATE SCHEMA esview AUTHORIZATION esview`). Tables of an earlier `esview` (version 1) get the column `local` at start, filled from the request receipts in the database; the files are not read again. Tables of version 3 move to version 4 the same way: the service requests of the chat that an earlier `esview` read get their `local`. Version 5 adds `client`, `agent_id`, `ticket`, `actions` and `tokens_cache` and the indexes for one session, one task and one action, version 6 `exposed` and `exposed_after`: what private data went to the cloud, by the request receipt and by the response receipt, and `seen_model`: the model of a question sent past the gateway, which Claude Code names only at its end. The first start after the update fills them from the receipts in the database, about four minutes for a million requests, and new requests come to the page when it is done.
- `keep_days`: requests older than that leave the database, once an hour. It is required, from 1 to 36500 (a hundred years): the list in the database is one more copy of everything employees asked, and it needs a term. The totals per employee are for all time.
- The database is a copy for reading, not evidence. It holds the gateway's signed receipts themselves. What the page shows is rebuilt from them after checking the signature with the gateway's key, and the columns for search and reports are checked against them: a row or a receipt changed in the database is marked, and the page shows what the receipt says. A row deleted from the database does not show here; completeness is the store's.
- A piece of a file, the place in it, the totals and the chains' state go in one transaction: after a restart or a dropped connection nothing is lost and nothing is counted twice. While the database is down, the page answers 503 and the receipts wait in the gateway's files.
- A receipt the database cannot hold does not stop the reading. A number or a date that does not fit the columns, a text too long for the search, or any refusal of the database for what is in the row (SQLSTATE classes 22, 23 and 54) leaves that one receipt out of the list: it is counted in `not_intact` and named among the `problems` of `/api/status`, with the reason, and the receipts after it are read. Any other refusal (a full disk, lost rights, a dropped connection) stops the reading until it passes, as before, and nothing is left out.
- Reports: `esview.requests` has a row per request (`user_name`, `asked_at`, `model`, or `seen_model` for a question of Claude Code past the gateway, `question`, `answer`, `status`, `error`, `tokens_in`, `tokens_out`, `ms`, `tool_uses`, `ticket`, `session`, `client`, `actions`, `local`: why it went to the local model, empty for the cloud…), and `esview.users` and `esview.user_models` hold the totals per employee. The columns `request` and `response` are the signed receipts, which check against the gateway's key without `esview`; the arguments of tool calls have no column of their own and are read from `response` (`response::jsonb -> 'body' -> 'tool_calls'`). For a BI tool, a role that only reads:

  ```sql
  CREATE ROLE reports LOGIN PASSWORD '…';
  GRANT USAGE ON SCHEMA esview TO reports;
  GRANT SELECT ON esview.requests, esview.users, esview.user_models TO reports;
  ```
- This is one more copy of everything employees asked: a separate role, TLS and `keep_days` are a must, not an option.
- Measured on the same 52,000 receipts (PostgreSQL 16 on the same machine):
  - first read into the database: 16 s;
  - `esview` memory: 16 MB;
  - database size: 96 MB (the texts in that run are short);
  - a page of 100 requests: 40 ms, with the 200 signatures checked;
  - search: 50–110 ms;
  - totals per employee: 5 ms;
  - on 500,000 requests, made up for the measurement: the list of 1,250 tasks 0.8 s, the page of one task 60 ms, its feed of 100 requests 40 ms;
  - restart: 10 ms, nothing read again.

## The receipts

Two per request, both under the action that is the sender's name, tied by `req` in the body:

```json
{"v":2,"gateway":"esgate","seq":41,"prev":"…","time":"2026-11-30T11:02:23.4Z","action":"ivanov","step":"request",
 "body":{"req":"c64b5432cafbd705","api":"openai","upstream":"chatgpt.com","path":"/responses","model":"gpt-…","stream":true,
         "session":"019a0c2e-…","prompt":"fix the failing test","tool_results":{"n":1,"bytes":5120},"messages":57,"bytes":184220,"sha256":"ea3d3775…"},"jws":"…"}
{"v":2,"gateway":"esgate","seq":42,"prev":"…","time":"2026-11-30T11:02:31.0Z","action":"ivanov","step":"response",
 "body":{"req":"c64b5432cafbd705","status":200,"answer":"The test is fixed.","tool_uses":["shell"],
         "tool_calls":[{"name":"shell","args":"{\"command\":[\"git\",\"commit\",\"-am\",\"fix the test\"]}"}],"stop":"completed",
         "usage":{"in":5000,"out":200,"cache_read":4096},"bytes":4310,"sha256":"bb2a8a89…","ms":7607,"complete":true},"jws":"…"}
```

**`request`**: `token_id` (with a users file: the start of the `token_sha256` of the token that named the sender), `owner` (the sender is an [agent nobody sits behind](#who-sent-it-personal-tokens), and this person answers for it), `client` (the sender's program, `name` and `version` from the request's `User-Agent`, such as `claude-cli` `2.1.355`: the client's word, not a proof), `via` (a [service that vouches for people](#open-webui) named the sender: its name on the users list, and `token_id` is its token's), `route` (the gateway's route), `local` (the route's model is on the office's own server), `checked` (a route with a local model checked the request for private data and found nothing), `exposed` (private data in the new text of a request that [went to the cloud all the same](#what-went-to-the-cloud-all-the-same): kinds and counts), `task` (a service request of Open WebUI that the gateway sent to the route's local model instead of its model, uncounted: [The cloud for the chat](#the-cloud-for-the-chat)), `policy` (what the [rules](#rules) decided), `api` (the route's format), `upstream` (the host the request went to; for a request the rules refused, the host it would have gone to), `path` (at that API), `model`, `model_sent` (the name the request left with, when the gateway sent it to the route's local model under that model's own name: `private_model`), `stream`, `session` (Claude Code's `x-claude-code-session-id`, Codex's `Session-Id`, or `session_id` from versions before 0.172, Open WebUI's `X-OpenWebUI-Chat-Id`), Claude Code's `class`, `prompt_id` and `agent_id` (the subagent that sent the request; the main conversation has none) when it sends them (Open WebUI's `class` is its `X-OpenWebUI-Task`), `ticket` (the [task number](#task-numbers) the person named, `id`, and whether in this request's text or, with `req`, in an earlier one of the session, `by`), `prompt` (the sender's new text, cut to `max_text`, with `prompt_cut`), `tool_results` (how many tool results the new part carries and their size, never their content; `actions` in it are the numbers of the actions in databases that an [`esmcp`](postgres.md) server ran for the model's last answer), `messages` (how many messages or items the conversation holds), and `bytes` and `sha256` of the whole request body. `encoding` marks a compressed body and `unparsed` one the gateway could not read or would not: more than 100,000 items in the arrays it reads (messages or conversation items, and the content parts of the messages it takes text from), which no real conversation holds. Either was forwarded as it was.

What is new is, for Anthropic, the sender's last message; for OpenAI, everything after the model's last message, item or tool call: the text of the user's messages and the tool results (`tool` messages, `*_output` items). Instructions (`system`, `developer`) are the client's, not the sender's.

**`response`**: `status` of the model's answer, `answer` (the text of the answer, cut to `max_text`, with `answer_cut`), `tool_uses` (the tools the model asked the client to call), `tool_calls` (the same calls with their arguments: the command for a shell, the path and the start of the text for a file edit; in [observation](#observation-only) also `verdict`, `ok` and `error`: who allowed the call and how it ended), `stop` (Anthropic's `stop_reason`, Chat Completions' `finish_reason`, a Responses status or the reason it is incomplete), `usage` (tokens, as the API counts them: in OpenAI's count `in` includes `cache_read`, in Anthropic's it does not; in observation also `cost_usd_micros`, the client's own count of the cost in millionths of a dollar), `bytes` and `sha256` of the whole response body, `ms` from the request to the end of the answer, `exposed` (private data in the whole body of a request that went to the cloud as it was) or `checked` (that body was read, and nothing was found), and `complete`: the answer reached its end. `error` is the type of the model's error, or why there was no answer (`upstream-unreachable`, `client-gone`, or `not-forwarded`: the request receipt was written but its flush to disk failed, so the gateway refused the request with 503 and did not forward it; a head of the chain that cannot be written comes before the receipt, and then there is no receipt and the request is refused with 503). `unparsed` marks a response of which only the size and the hash are kept. A response that comes without a `Content-Type` (Codex's API under a ChatGPT sign-in sends none) is read as a stream when the request asked for one, and is kept as size and hash otherwise; a compressed request leaves that unknown, so turn off Codex's `enable_request_compression` behind the gateway.

The arguments of a tool call are what the model sent: JSON for a function (`{"command":"rm -rf build"}`), the text of a patch for Codex's `apply_patch`, the command list of a `local_shell_call`. Before they go into the receipt, what the [private check](#private-requests-to-a-local-model) finds in them is replaced by its kind in brackets, `[secret]`, `[iin]`, `[card]`, `[iban]`, `[phone]`, `[doc]`, `[marker]`, `[term]`, on every route and not only on one with `private`; then they are cut to 2 KB per call and 16 KB for all the calls of an answer, with `args_cut`. The replacement uses the same rules as the check, with its limits: a number glued to other digits (an IIN followed by a card number after a space) is not found as a card.

A receipt is not the conversation. Claude Code and Codex send the whole history with every request, megabytes of it, and a receipt is one record of the store: what is new goes in as text, the rest as a count and a hash. The model's thinking is not kept, nor what the tools gave back.

## Limits

- **A token names whoever holds it.** With a [users file](#who-sent-it-personal-tokens), the sender is the person whose token came with the request: a token given to a colleague or copied from the person's computer names its owner, not who used it. A dispute that turns on who sat at the keyboard needs a certificate whose key cannot leave the machine behind the name, and that is not built.
- **The program is the client's word.** `client` in a receipt is what the program said of itself in `User-Agent`, and `agent_id` what Claude Code said of its subagent: any program can name itself anything. No rule looks at them; the token alone says whose the request is.
- **A task number is what the person typed.** `ticket` in a receipt is a number from the text, not checked with the tracker, and it holds for the session until another is named: a person who takes up a new task without naming it leaves its requests under the old one ([Task numbers](#task-numbers)).
- **A service that vouches for people speaks for any of them.** With [Open WebUI](#open-webui), whoever holds the service's token on its server, an admin of Open WebUI included, can send a request under the name of anyone with an email on the list. `from` keeps a copy of the token from working elsewhere; nothing on the gateway's side tells an employee from an admin of Open WebUI acting in their name.
- **Without a users file, the sender's name is the client's word.** The gateway does not authenticate it: it comes from settings on the developer's machine, and anyone who can reach the gateway's port can send any name, and fill the journal with requests under it. That serves a demonstration; let only the office's machines reach the port.
- **Only what goes through the gateway, or what the client tells it.** A client that is not pointed at it, and not set up for [observation](#observation-only), is not seen. In observation the gateway knows what the client's own log says, when it says it: a client that is not set up, a log turned off on the machine or a gateway that was down leaves nothing, and nothing keeps a request from the cloud. Whether the Code tab of the Claude app sends its log has not been checked. The ChatGPT, Claude and Gemini websites and the ChatGPT desktop app take no gateway address: what is sent on the sites is seen by the [browser extension](#the-browser-what-is-sent-on-ai-sites), and the app would need a TLS-intercepting proxy on every machine, which is not built. The Claude desktop app takes one only in its mode for third-party inference ([The Claude app](#the-claude-app)). Claude Code and Codex make a few requests of their own past any gateway (sign-in, updates; [the compatibility guide](https://code.claude.com/docs/en/llm-gateway-protocol#optional-endpoints-and-startup-traffic) names Claude Code's).
- **Who allowed a tool call is known in observation only.** Through the gateway passes what the model asked for; whether the person allowed it, and whether it succeeded, the program on their machine knows, and tells in its log ([Observation only](#observation-only)).
- **Two formats.** Anthropic Messages and OpenAI (Chat Completions, Responses), on the paths in [Routes](#routes). Gemini's own API and other formats are not served, nor is Codex's WebSocket transport.
- **The note changes an answer in the chat.** With `chat_note`, the employee sees the local model's answer to a question of the chat with the gateway's note at its end, while the receipt keeps the answer as the model gave it ([What the chat's people are told](#what-the-chats-people-are-told)). No other answer is changed.
- **No rules.** Nothing is refused for its content. With [`private`](#private-requests-to-a-local-model), a request in which the private check finds something goes to the local model instead of the cloud; nothing else is decided by content. Without it, the request goes and is marked.
- **Model lists are not recorded.** They pass without receipts and without the sender's name.
- **Compressed requests are hashed, not read.** A request body with `Content-Encoding` goes as it is; its receipt has no text. A header the client names in `Connection` does not reach the model API, and the gateway does not read it either: the receipt describes the request that left.
- **File contents are counted, not kept.** What an agent reads from files reaches the model as tool results, and a receipt holds their number and size. Whether a given file left the office is not answered by a receipt: only the hash of the whole request stands for it.
- **The text is what the client put.** Claude Code and Codex add blocks of their own next to what the person typed (reminders, the environment, project instructions), and `prompt` holds them too: in the first request of a Codex conversation, all of them.
- **A refused request leaves no receipt.** A request without a valid token or sender name, to another path or over the size limit never leaves the office, and writing to disk on the word of anyone who reaches the port would let them fill the journal; such requests go to the gateway's own log: the first 20 a minute from senders the gateway does not know, and the rest of that minute as one line with their count, so the log is not a way to fill the disk either.
- **The request is held in memory** while it is forwarded: up to 40 MiB each. Reading it for the receipt takes up to about three times the body on top of that at the peak, whatever its text (text that is not UTF-8 included), measured on bodies of 40 MiB; the private check takes more, see [there](#private-requests-to-a-local-model) (on a route without a local model it runs beside the request, for as many bodies at once as the machine has cores): arrays are read one item at a time, strings are decoded only as far as the receipt needs them, and a body of more items than any conversation holds is not read. At most `max_requests` requests are held at once. The receipts are written one at a time, each with an fsync.
- **A bundle for one employee grows with the whole office.** Like every bundle over a window ([Gateway receipts](receipts.md)), it carries every record the gateway wrote in its window, the others' closed as encrypted evidence: about 3.5 KB a record. Measured: a window of 48,000 records (300 clients for three minutes) — a bundle of 167 MB, which `esverify` checked in 4 s with 600 MB of memory. At ten requests a second an hour is 72,000 records, about 250 MB: keep the windows short.
- **The response receipt can be missing.** If the gateway dies between the two receipts, the request receipt stands alone: what left and from whom is recorded, what came back is not. A response receipt the gateway could not write (a full or failing disk) is kept in memory and written before its next receipt, or when it stops; if it stops before the disk takes it, its log names the request by `req`, and that request receipt stands alone too — the request may have been refused (`not-forwarded`).
- **Windows.** `esgate`, `esreceipt` and `esview` build for Windows and run as services; their tests run on Windows in CI and passed on a live Windows Server 2025, not yet on an office server. The installer and the script for an employee's machine run from start to end on a clean Windows Server 2025 in CI (`scripts/windows-check.ps1`): the services under their virtual accounts, an employee's request through the gateway and on the manager's page, a second run that adds the collector of the receipts, the removal. That collector gets there as far as its first call to the store, which CI does not have: as a service sending to a store, on Windows, it has not been checked. Neither are Claude Code and Codex run there: the check reads the settings the script writes for them. The store itself runs on Linux only.
- **Rotated files wait for the collector.** The gateway deletes a rotated receipts file only when the collectors named in `collector_spools` have sent all of it; without them, or while the store is unreachable, rotated files pile up on the gateway's disk (a line in its log names each one after a day). On Windows, a reader that holds a file open without letting it be renamed (such as `esview` in the moment it reads) delays a rotation to the next receipt and a deletion to the next minute.

Everything in [Gateway receipts](receipts.md#what-a-bundle-proves) applies: a receipt proves who wrote it, not that it is true, and a request the gateway never saw leaves nothing to find.

## What was checked

Who allowed each action (22 December 2026), on Linux: real Claude Code 2.1.354 and Codex 0.179.0 against a stand-in for the models that asked for commands, driven through a terminal as a person would. In Claude Code a person allowed one command and refused the next; the same in its automatic mode, with `--dangerously-skip-permissions` and with `-p`, where the settings refused; in Codex a person allowed a command once and «always», a run without approvals and without a sandbox, and a refusal, of which Codex's log said nothing. The receipts and the page showed each of these as it happened. A conversation of Claude Code continued by a new process (`claude -c`) was found to lose its first questions, since the numbers of its events start again (fixed). Two batches of these runs are the samples of the tests.

Observation (21 December 2026), on Linux: real Claude Code 2.1.282 and Codex 0.172.0 with the settings `essetup` writes from an employee's file issued with `-observe`, against the gateway over TLS (a CA from `esgate cert`, among the trusted roots) and a stand-in for the cloud. Claude Code read a file with a client's IIN and phone number: the gateway wrote the question, the answer, the tool with its path, the tokens and two requests to the model, found the IIN and the phone number and kept neither in the receipts; Codex's question with an IIN was recorded with its model, the IIN found and hidden. With the gateway stopped, both answered as before, without delay. The gateway's tests take real batches of both clients.

On 30 November 2026, against a stand-in for the model APIs:

- the tests of `internal/llmgate`, `cmd/esgate` and `internal/gateway`, with the race detector: bytes unchanged in both directions, headers (a ChatGPT sign-in's included), streaming without buffering, the request receipt before forwarding, no forwarding without it, a request receipt whose chain head or flush to disk failed (`not-forwarded`), a response receipt kept until the disk takes it again, a shutdown waiting for a request still sending its body, the memory of reading bodies of millions of items, of one huge message and of strings that are not UTF-8, a broken stream, an unreachable upstream, parallel requests on one chain, each route reaching its API by the path from its table, model lists, compressed requests, the Anthropic, Chat Completions and Responses streams cut at every byte;
- on Windows, in CI (`esgate-windows`): the same tests and the receipts file's own (writers waiting for each other, a reader under the writers' lock, rotation of an open file, a link at the path, a sparse file's hole);
- by hand: the built `esgate`, three clients' requests through the three routes, `esreceipt verify`, then the receipts through a collector into a store, a bundle for one employee and `esverify` with the gateway key: `VERIFIED`, with that employee's Claude and Codex receipts open and another employee's closed.
- by hand again after three rounds of review (code of commit `128b4df`), on a new store: the same chain to `esverify` — `VERIFIED` for each of three employees, each bundle with that employee's receipts open and the others closed;
- load, against a stand-in API that streams each answer in about 100 ms, on one Linux machine (2 cores, ext4, an fsync for every receipt): 300 clients pausing 2–6 s between requests — 68 requests a second, a median of 111 ms against 104 ms straight to the API, 126 ms at the 99th percentile, no errors, 20 MB of memory; 300 clients without pauses — 233 requests a second at most, 75 MB at the peak; every one of the 41,426 receipts intact (`esreceipt verify`). An office server's disk will give other numbers: each receipt waits for its fsync, one at a time.
- the whole chain under load (1 December), on the same machine: 300 clients through the gateway, the collector and the store — 70 requests a second with pauses of 2–6 s and 284 at most without them. The store kept pace, never more than about a second behind, and had every record as soon as the load ended: 52,000 records, 76 MB of store data; memory at the peak 74 MB for the gateway, 18 MB for the collector, 24 MB for the store. A bundle for one employee over the window: `VERIFIED`, 161 of the 47,868 records open;
- real clients against the stand-in (1 December): Claude Code 2.1.333 with the managed settings above and an API key of its own, and Codex 0.172 with the `config.toml` above (`/openai`, an API key), on Linux. Both answered through the gateway; Claude Code ran a tool the stand-in asked for and sent its result; the receipts name the sender and hold the text, Claude Code's class and prompt id and, since this check, the session of Codex 0.172 (`Session-Id`). Sign-in with a subscription and the real APIs are not covered.
- the whole chain again with the manager's page (1 December, code of commit `3b539de`): 300 clients for two and a half minutes, 130 requests a second with pauses. Alongside ran `esview` twice, with the list in Postgres and in memory. Under load, three faults were injected: `esview` was restarted, the receipts file was rotated, and Postgres was stopped for 20 s. The results:
  - 19,865 requests answered, each with its receipts;
  - the store and both lists had all 91,722 receipts as soon as the load ended;
  - receipt and request counts, totals per employee (301 of them) and every row matched the files exactly, all intact;
  - while Postgres was down, the page answered 503, and reading went on from where it stopped;
  - a bundle for one employee over the window: `VERIFIED`, 128 of 39,730 records open, exactly that employee's receipts;
  - memory: `esview` with Postgres 20 MB, in memory 123 MB; the database 127 MB for 46,000 requests.

- real APIs (1 December), on Linux:
  - Codex CLI 0.172.0 signed in with a free ChatGPT account, through `/chatgpt`: four tasks, five requests through the gateway (one task ran a command and sent its output). Every answer came through, with no errors, and every receipt was intact. The run found that this API streams its answers with no `Content-Type`, so the gateway kept only their size and hash; after the fix, the receipt holds the answer, its end and the tokens, and the manager's page shows it.
  - Claude Code 2.1.333 signed in with a Claude subscription, with `ANTHROPIC_BASE_URL` and `ANTHROPIC_CUSTOM_HEADERS` for one process and the Haiku model, through `/anthropic`: two tasks, three requests (one task ran a command and sent its output). The gateway forwarded the subscription's sign-in as it came, every answer came through, and the receipts held the sender, the question, the answer, the tool asked for, how each answer ended and the tokens; every receipt was intact.
  - Gemini, with an AI Studio key, through a route of the `openai` format to Google's OpenAI-compatible endpoint (`"routes"` in the configuration: `{"path": "/gemini", "api": "openai", "upstream": "https://generativelanguage.googleapis.com/v1beta/openai"}`): a plain request answered, with full receipts. Antigravity CLI 1.5.21 in its gateway mode (`AGY_LLM_GATEWAY_URL`, `AGY_LLM_GATEWAY_API_KEY`, `AGY_LLM_GATEWAY_WIRE_PROTOCOL=openai`, `AGY_LLM_GATEWAY_HEADERS="x-es-user: …"`) sends `/v1/chat/completions`, which a route of the `openai` format now takes as `/chat/completions`. A question answered, with full receipts. A task that ran a command did not: the model asked for the tool, and Antigravity did not take the call from Google's OpenAI-compatible endpoint and asked again until it gave up. The gateway passed every answer unchanged. Antigravity's own `genai` protocol is not read by the gateway.

- a route with a [local model](#private-requests-to-a-local-model) on one machine (1 and 2 December), on Linux: LiteLLM 1.106.2 in front of Ollama with `qwen3:4b-instruct` on a GPU with 4 GB of memory, with Codex 0.172.0 and Claude Code 2.1.333. A plain question went to the cloud. With Codex, a question with an IIN in it sent the rest of the session to the local model; it answered in 139 s, and the answer of a model this small was wrong. Asked to read a file with a client's IIN, card number and phone number, each client sent its first request to the cloud, which asked for the file; the request that carried the file went to the local model, which answered correctly: in 12 s for Codex and in 236 s for Claude Code (15,257 tokens in, about 65 tokens a second). Continuing the same Claude Code conversation without anything private went to the local model too, since the history held the client's data. The receipts held no IIN, card or phone number, the local model's answers had them replaced by `[iin]` and `[phone]`, and every receipt was intact. The receipts went through a collector into a store, and the employee's bundle checked out with `esverify` and the gateway key: `VERIFIED` on 1 December, 57 of 57 records, 7 of them requests that went to the local model; `VERIFIED` again on 2 December over both days, 106 of 106, 19 of them to the local model. LiteLLM needed two settings for Claude Code: to drop `thinking`, which this model does not have and answered with `400`, and to drop the answer limit Claude Code asks for (32,000 tokens), with the model given a limit of its own, 2,048 tokens; before that, a turn ran on for 27 minutes and was cut off. Both are in [`configs/litellm.local.example.yaml`](../configs/litellm.local.example.yaml) and [`configs/ollama.agent.Modelfile.example`](../configs/ollama.agent.Modelfile.example). The receipt of Codex's answer streamed by LiteLLM holds the answer but is marked `unparsed`: the gateway did not read one of LiteLLM's events. In these runs every turn of the local model was an answer; none asked for a tool.
- personal tokens (6 December), against a stand-in for the model APIs that asked for tool calls, on Linux: Claude Code 2.1.282 with the token in `ANTHROPIC_CUSTOM_HEADERS` and Codex 0.172.0 with `env_http_headers` sent their requests through the gateway, and called `query` and `execute` of [`esmcp` over the network](postgres.md#over-the-network) with the same token. The gateway's receipts and `esmcp`'s name the same person, every request receipt carries the token's `token_id` and none the token, and both chains are intact. A request without a token, with a token not on the list or from a person without `llm` in `access` got `403` with its reason. Taking the database off the person's `access` closed `esmcp` to them 10.2 seconds later while the gateway still let them in; a broken users file left both services on the previous list, with one error line each. The private check found nothing in the system prompts of either client, in an empty directory and in this repository.
- rotation and cleanup (8 December), on Linux, with the built `esgate` (`rotate_mb` 1), a store and a collector over `gate.jsonl*` from `evidencestore dev-setup`, and `esview` in memory: 80 requests with texts of 60 KB from three employees. The gateway rotated the file five times (two in one second, `-2`); with the collector running, the store acknowledged everything and the gateway deleted each rotated file within a minute and a half of its rotation; with the collector stopped, the files stayed past a cleanup pass, and went once it had come back and sent them. The store had all 160 receipts, the collector logged no gap, the page counted 160 receipts with none broken, and opened a request from a deleted file with the beginning of its text and a note;
- a route with a [local model](#private-requests-to-a-local-model) (6 December), with two stand-ins for the model APIs, one in place of the cloud and one in place of the local model, both asking for tool calls, on Linux: Claude Code 2.1.282 and Codex 0.172.0. With an IIN in the question, every request of the task went to the local model: it asked for a file to be read and a command to be run (`Read` and `Bash`; for Codex, `exec_command` twice), the client ran them and sent the results back to it, and it gave the answer. With the IIN only in a file, the first request, which asked to read the file, went to the cloud; every later one carried the file and went to the local model, which asked for two more tools and then answered. The receipts named the local model as the upstream and `iin` as the reason, held the tools it asked for and no IIN, and were intact. LiteLLM and Ollama between the gateway and the model, and a real model asking for tools, were not part of this run.
- the rules of the private check (9 December): over the 9,959 files of Go's own source tree (Go 1.24.7), each checked as the text of a request, the check found something in 113 files before the change of the card, marking and YAML rules and in 22 after it (16 by the card rule, 6 by the rules for keys and passwords, none by a marking); `TestFalsePositivesOnGoSource` keeps the share under a limit for each kind. On a stand with a stand-in for the cloud and one for the local model: a question with a card number and an IIN, a `DATABASE_URL` with a password and a word from `terms` each went to the local model, the next question of the same conversation went there too, plain questions went to the cloud; the local model got none of the client's credentials; a time stamp of 14 digits was not taken for a card, and a 16-digit order number that happens to pass the card rule was;
- the manager's page in a browser (9 December), Chrome driven by a script, on a stand with six people, a stand-in for the model APIs that asks for tool calls, and the receipts of `esmcp` and `esundo` from a run on PostgreSQL 16: a task of an agent folded into one row and opened in place, a new task coming in as one row while the page is open, the search by a command (`git push`) and by a file name, «Показать ещё», an error in words; the tab of actions with its filters, the card, the link from an action to its undo, a receipt changed in the file («refused» to «committed») marked as not intact, a manager of one department seeing none of another's actions. The receipts of a 1C server on that stand were signed by hand in the server's format. There is no browser test in the repository;
- `esgate cert` (9 December): on Linux, a gateway with the certificate it made answered `curl` and Node 22 (`NODE_EXTRA_CA_CERTS`) that were given `office-ca.crt` and refused them without it; on Windows Server 2025 in CI, `install-server.ps1` installs the server with that certificate and `setup-client.ps1 -CaCert office-ca.crt` reaches the gateway through the machine's trusted roots. Claude Code and Codex on a Windows machine with it were not run;
- `esgate users issue` (9 December): the same people as a CSV with commas in UTF-8, with `;` in UTF-8 and in Windows-1251, with tabs in UTF-16, and with Russian column names — files written by a script the way Excel writes them, not saved from Excel.
- a live run on a Windows PC and on Linux (9–10 December, master `a7ac2d5`, the programs built with Go 1.26.11). On a Windows 10 laptop, the user signed in to Claude Code 2.1.340 and Codex 0.175.0, which ran as three employees through `esgate.exe` on a loopback address. The routes went to `api.anthropic.com` and `chatgpt.com/backend-api/codex`, with `private` to LiteLLM and `qwen3:4b-instruct` on a Linux machine. `esmcp.exe` in the network mode, with the personal tokens of the same users file, served PostgreSQL 17 on the laptop, and `esmcp.exe` over stdio served a training 1C base. On Linux, `esgate`, `esmcp` and `esview` ran with a certificate from `esgate cert`, and Claude Code 2.1.282 and Codex 0.172.0 used it through `NODE_EXTRA_CA_CERTS` and `CODEX_CA_CERTIFICATE`. In all, 27 requests went to the cloud and 4 to the local model:
  - Claude Code and Codex read and changed the database, and Claude Code created an item in 1C, each action committed with its receipts. A question with an IIN, a card number and the company's name went to the local model from both clients, on both systems; it took 2.5 to 5 minutes on that GPU.
  - In the receipts, the question and the local answer had `[iin]`, `[card]` and `[term]` in place of the values, though the model's answer repeated them.
  - The managers' pages (`esview.exe`, and `esview` on Linux with TLS) showed each manager the departments they see, with `404` for an action of someone they do not see and `401` for a person without `view`. An undo of a Claude Code action with `esundo` showed next to it.
  - From the store, bundles of each employee's requests, of each action, of an action with its transaction (`-linked`) and of the undo with its transaction were `VERIFIED` by `esverify` on Linux and by `esverify.exe` on Windows, with no private value in their bodies.
  - The run found that a task of Claude Code 2.1.340 showed as two rows on the page and that the local model's answer kept a password it repeated without its connection string (P-706, P-704); both are fixed, see below.
- the fixes of that run (10 December), on Linux. The gateway's tests, with the race detector: the password of a connection string, a password on a YAML line of a file the agent read and an IIN, each repeated in the question's text, in the local model's answer, in an answer cut off in the middle of the value and in the arguments of a tool the local model asks for, were replaced by their kind; a password of four characters was left to the rules; a request with nothing private kept no values, and the limits held against more values than they allow. A stand-in for the local model answered with the question's password, whole and cut off, and asked for a tool with it in the arguments: the receipts held `[secret]` in each place and nothing of the password. Of the bugs injected into this code, all 22 made a test fail: the 11 new ones (`private.json` A86–A96) and the 11 older ones rewritten for it (A3, A6–A10, A18, A19, `toolargs.json` T12, T14, T15). The page's folding, run in Node over the receipts of the live run, showed each task of Claude Code 2.1.340 as one row: 6 rows in place of 9.
- the office on Linux in one run (14 December; DECISIONS items 113–116 and FINDINGS P-813–P-824, in Russian), on a clean Ubuntu 24.04 with systemd and Docker. `scripts/linux-check.py`, as root, 123 checks: `install-server.sh` with `--name`, a name the certificate does not have, `--new-cert`, and certbot's folder laid out as certbot keeps it, with the renewal hook called as certbot calls it; `esgate users` without `-file`, `-gateway` and `-ca`; `essetup` started by an ordinary user through `sudo`; `install-chat.sh` with the office's model and then with the cloud, with people's questions through the chat, the refusals and the day's limit. CI runs it on every push with a stand-in for Open WebUI; the same run passed with the image of Open WebUI 0.14.0. By hand on that machine, with Open WebUI 0.14.0, Ollama with `qwen3:4b-instruct` and a stand-in for the cloud: `install-chat.sh` finished in 47 seconds, with the chat answering over HTTPS; a question with an IIN to a cloud model, and the title of its conversation, were answered by the office's model once the route named it (`private_model`; before that, Ollama answered `404` to the cloud model's name); Claude Code 2.1.282 and Codex 0.172.0, set up by `essetup` and given stand-in keys, reached the gateway under the person's name, and `essetup -remove` took everything away. The same day, the chat's models and its page (FINDINGS P-825–P-828): `linux-check.py` grew to 132 checks, with `--model` and `--default-model`, their refusals, and the two settings of the page; in Chrome with translation from English turned on, against Open WebUI 0.14.0, the button kept the name of the model chosen before until the page was told not to be translated, and then showed the new one, on Linux without a window and on Windows on the stand. Then `--private-model` of `install-server.sh` and its last line about private data (FINDINGS P-830, DECISIONS item 117): `linux-check.py` grew to 146 checks, with the refusals, the name on the routes of the agents, a private request reaching the stand-in for the local model under the name given, and the chat's routes left alone. By hand, a gateway with `private_model` on `/anthropic` and `/chatgpt` in front of Ollama 0.24.0 with `qwen3:4b-instruct`, without LiteLLM: a Messages request and a Responses request with an IIN, each naming a cloud model, were answered by Ollama under its own model's name, and the same requests without the IIN went to the stand-in for the cloud; Claude Code 2.1.282 run through that gateway with an IIN in the question got both of its requests answered by Ollama (the session's title and the question itself, `200` in 40 seconds with the model on the graphics card), but Ollama, at its default context of 4,096 tokens, had cut the 33,616 tokens of the request, and the answer was not to the question. Codex 0.172.0 through the same gateway got `400` from Ollama: `unknown input item type: "additional_tools"` (FINDINGS P-850, P-851). The details are in [How it was tested](testing.md).

Not checked: the real APIs with an API key, for Claude Code or Codex; either client with a subscription beyond a few dozen requests, and their VS Code extensions; Claude Code with the managed settings above against the real API; long sessions and compaction; the load of an office; a Windows server and the service under the service manager; a people file saved by Excel itself; a certificate from Let's Encrypt itself, its issue and its renewal; the chat of `install-chat.sh` with a real cloud, and in browsers other than Chrome (the translation of Edge and of Yandex Browser among them); Claude Code answered by Ollama without LiteLLM in front (`--private-model`) with a context its request fits in, an answer that calls the agent's tools, and a request to count tokens, which Ollama answers with `404`; `essetup` on Fedora, RHEL, Arch and openSUSE.
