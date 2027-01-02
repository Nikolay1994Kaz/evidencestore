# Settings of the gateway

[← README](../README.md) · [All pages](README.md)

This page lists every setting of `esgate`, the [gateway](llm-gateway.md) in front of the models' APIs, and every command of the program. It is a reference for the administrator who runs it. The installers write the first settings file for you: [on Linux](install-linux.md), [on Windows](install-windows.md), [in Docker](install-docker.md).

**On this page**

- [Change a setting](#change-a-setting)
- [Examples](#examples): [the smallest file](#the-smallest-file), [an office](#an-office)
- The settings by subject: [listening and TLS](#listening-and-tls), [people and rules](#people-and-rules), [routes](#routes), [private data](#private-data), [alerts](#alerts), [the chat](#the-chat), [task numbers](#task-numbers), [receipts](#receipts), [limits on requests](#limits-on-requests), [metrics, log and health](#metrics-log-and-health), [observation and the browser](#observation-and-the-browser)
- [When a change takes effect](#when-a-change-takes-effect)
- [Commands of esgate](#commands-of-esgate)
- [What the gateway answers itself](#what-the-gateway-answers-itself)
- [If something goes wrong](#if-something-goes-wrong)
- [Limits](#limits)

## Change a setting

The gateway reads one JSON file, named with `-config`. Without `-config` it takes `gate.json` in the current folder. The service is called `esgate` on both systems.

| Installed by | Settings file | Program |
|---|---|---|
| `install-server.sh` on Linux | `/etc/evidencestore/esgate/gate.json` | `/usr/local/bin/esgate` |
| `install-server.ps1` on Windows | `C:\ProgramData\evidencestore\esgate\gate.json` | `C:\Program Files\evidencestore\esgate.exe` |

1. Edit the file as an administrator. Keep it in UTF-8.

2. Check it. On Linux, run the check as the user of the service, so that it reads the files with the rights of the service:

   ```sh
   sudo -u esgate /usr/local/bin/esgate -config /etc/evidencestore/esgate/gate.json -check
   ```

   On Windows, in PowerShell as administrator:

   ```powershell
   & "C:\Program Files\evidencestore\esgate.exe" -config C:\ProgramData\evidencestore\esgate\gate.json -check
   ```

   If the gateway can start with the file, the check prints `ok`, the routes, what is switched on, and the warnings that the gateway would write into its log. For [the office example](#an-office) below:

   ```text
   ok: the gateway starts with these settings
   route /anthropic -> https://api.anthropic.com, private requests -> http://127.0.0.1:4000
   route /openai -> https://api.openai.com/v1, private requests -> http://127.0.0.1:4000/v1
   route /chatgpt -> https://chatgpt.com/backend-api/codex, private requests -> http://127.0.0.1:4000/v1
   route /local -> http://127.0.0.1:4000/v1 (a model on the office's own server)
   rules /etc/evidencestore/rules.json, version …: 1 rule of llm
   rule 1: everyone the gateway lets in -> every route
   a request no rule lets through is refused
   tickets: a task number in the person's text, such as PAY-142, goes into the receipts of the requests of the session, until the person names another; prefixes PAY, CRM
   the chat's people get short refusals in en, with the contact "IT, ext. 204"
   a question of the chat the local model answered instead of the cloud ends with a note, in en
   private: fingerprints /etc/evidencestore/esgate/fingerprints.json: 1240 values of the company's lists, 1 template
   alerts about private data in the cloud (iin, card, secret, listed) -> slack, at most one in 60 minutes about a person and a kind; try them with -notify-test
   alerts about a model API that has not answered for a minute, and when it answers again -> slack
   the office's own model gets 2 requests at once; those who get a turn within 60 seconds wait for it: private ones first, then questions, then the titles and tags of the chat
   ```

   If it cannot, the check prints `error:` with everything it found wrong at once, and exits with 1.

3. Restart the service:

   ```sh
   sudo systemctl restart esgate
   ```

   ```powershell
   Restart-Service esgate
   ```

   While it stops, the gateway takes no new requests and gives the answers in flight 30 seconds to end. An answer that still runs after that is cut off. The new process opens its port at once and then reads the receipts of the day: about a second after 20,000 requests. A request that comes meanwhile waits for its answer and is not refused. The log says `esgate is listening` when the reading is done. Restart outside working hours if you can.

The check does everything that a start does, but it opens no port and creates nothing. It cannot see two things: a port that another program has taken, and, when another account runs it, what the account of the service may read. `-pubkey` is not a check: it stops before the users file and the certificate are read.

### Rules for the file

- A key that the gateway does not know stops the start, so a typing error shows at once.
- A relative path counts from the folder of the settings file.
- On Windows, write paths with forward slashes (`C:/ProgramData/evidencestore/esgate/keys/gate.key`) or with doubled backslashes.
- The file is UTF-8. A byte order mark at its start is skipped. UTF-16 and Windows-1251 are refused, and the message says how to save the file.
- Zero, or a setting that is absent, means the default.
- On Windows the gateway refuses a file that all users of the machine can read or change. This holds for the settings file and its folder, the gateway key, `tls_key`, `browser_key`, the users file and the rules file with their folders, and the folders of the receipts, of the log and of the alerts. The message names the groups and the two `icacls` commands that close the file.

## Examples

### The smallest file

```json
{"listen": "127.0.0.1:8787", "receipts": "receipts/gate.jsonl", "key": "keys/gate.key"}
```

This is enough for a [trial on one machine](llm-gateway.md#try-it-on-one-machine). The gateway serves its three default routes on a loopback address and takes the sender's name from the client.

### An office

A Linux server with the paths of the installer. Claude Code and Codex go to the cloud, private requests go to the office's own model, and the chat may use that model too.

```json
{
  "listen": "0.0.0.0:8443",
  "tls_cert": "/etc/evidencestore/tls/tls.crt",
  "tls_key": "/etc/evidencestore/tls/tls.key",

  "users_file": "/etc/evidencestore/users.json",
  "policy": "/etc/evidencestore/rules.json",

  "routes": [
    {"path": "/anthropic", "api": "anthropic", "upstream": "https://api.anthropic.com", "private": "http://127.0.0.1:4000"},
    {"path": "/openai", "api": "openai", "upstream": "https://api.openai.com/v1", "private": "http://127.0.0.1:4000/v1"},
    {"path": "/chatgpt", "api": "openai", "upstream": "https://chatgpt.com/backend-api/codex", "private": "http://127.0.0.1:4000/v1"},
    {"path": "/local", "api": "openai", "upstream": "http://127.0.0.1:4000/v1", "local": true}
  ],
  "private": {
    "key": "/etc/evidencestore/esgate/local-model.key",
    "terms": ["Romashka LLP"],
    "fingerprints": "/etc/evidencestore/esgate/fingerprints.json",
    "sticky_hours": 24
  },
  "notify": {
    "to": [{"type": "slack", "url": "https://hooks.slack.example/services/T000/B000/XXXX"}],
    "kinds": ["iin", "card", "secret", "listed"],
    "every_minutes": 60,
    "language": "en",
    "page": "https://gate.office.example:8096/"
  },

  "chat_language": "en",
  "chat_contact": "IT, ext. 204",
  "chat_note": true,
  "chat_agents": [{"model": "office-agent", "servers": ["pg-shop"]}],
  "chat_steps": 30,
  "tickets": ["PAY", "CRM"],

  "max_requests": 256,
  "max_requests_per_person": 16,
  "max_local_requests": 2,

  "receipts": "/var/lib/evidencestore/esgate/receipts/gate.jsonl",
  "key": "/var/lib/evidencestore/esgate/keys/gate.key",
  "gateway": "esgate",
  "rotate_mb": 64,
  "collector_spools": ["/var/lib/escollect/llm-gate"],

  "metrics_listen": "127.0.0.1:9466"
}
```

The files that it names have to exist before the start: the certificate and its key, the users file, the rules, the key of the local model, the fingerprints and the gateway key. The gateway makes the folder of the receipts itself.

With `policy`, every route needs a [rule](rules.md), and a request that no rule lets through is refused. The smallest rules file lets everyone on the users list use every route:

```json
{"rules": [{"service": "llm", "who": "*", "route": "*"}]}
```

More examples are in the repository: [`configs/esgate.example.json`](../configs/esgate.example.json) and, for the [chat](chat.md), [`configs/esgate.chat.example.json`](../configs/esgate.chat.example.json).

## Listening and TLS

| Setting | Type | Default | What it does |
|---|---|---|---|
| `listen` | `host:port` | required | The address that clients connect to. `0.0.0.0:8443` means every address of the machine |
| `tls_cert`, `tls_key` | paths | none | The certificate of the gateway and its key, in PEM. The two go together. Without them the gateway listens on a loopback address only |

Every request carries the client's API key or login token. That is why the gateway serves plain HTTP on a loopback address only. With a certificate it speaks TLS 1.2 or later.

**Which certificate.** The employees' machines have to trust it, and its name has to be the one they call. Use a certificate from Let's Encrypt, one from the company's own CA, or one that `esgate cert` makes: [Install on Linux](install-linux.md), [Install on Windows](install-windows.md). A CA that is limited by name constraints should constrain DNS names only. Claude Code refuses every certificate under a CA that is constrained by IP addresses, with `UNSUPPORTED_CONSTRAINT_TYPE`.

**A renewed certificate needs no restart.** At a new connection, at most every 10 seconds, the gateway reads both files again and takes a changed pair on the same terms as at a start. If it cannot take the new pair, the previous one stays in use and the log says why. That happens when the key does not match the certificate, when a file is still being written, or on Windows when all users can reach `tls_key`.

**`curl.exe` on Windows** refuses a certificate that names no CRL or OCSP address. The message is `CRYPT_E_NO_REVOCATION_CHECK`, or `CERT_TRUST_REVOCATION_STATUS_UNKNOWN` when you give the CA with `--cacert`. A certificate from `esgate cert` names no such address. Try it with `curl.exe --ssl-no-revoke` or from PowerShell. If you issue the certificate from your own CA, take one that publishes such an address. Codex accepts a certificate when Windows trusts its CA.

## People and rules

| Setting | Type | Default | What it does |
|---|---|---|---|
| `users_file` | path | none | The [users file](people-and-tokens.md). The person's token names the sender, and only people with this gateway in their `access` get in. Without it the sender's name is the client's word, and the gateway listens on a loopback address only |
| `service` | string | `llm` | The name of this gateway in the `access` lists and in the rules file: 1 to 64 Latin letters, digits and `. _ -` |
| `policy` | path | none | The [rules file](rules.md): which routes a person may use, and how many requests a day. It needs `users_file`. Without it, everyone with this gateway in `access` may use every route |
| `token_header` | string | `x-es-token` | The header that carries the personal token. The gateway removes it before it forwards a request, with a users file or without one |
| `user_header` | string | `x-es-user` | The header with the sender's name, for a trial without a users file. With a users file the gateway does not read it |

Without `users_file`, anyone who reaches the port could sign requests with any name. The gateway therefore refuses to start on another address than a loopback one.

## Routes

A route is the first segment of a path on the gateway. The rest of the path is the path at that route's API. So `https://gate.office.example:8443/openai/chat/completions` reaches `https://api.openai.com/v1/chat/completions`. A client gets the gateway's address with the route as its base URL, in place of the API's own address, and needs nothing else.

| Setting | Type | Default | What it does |
|---|---|---|---|
| `routes` | list | the three routes below | The routes that the gateway serves. A list here replaces the default one |

Without `routes` the gateway serves these three:

| Route | `api` | `upstream` | For |
|---|---|---|---|
| `/anthropic` | `anthropic` | `https://api.anthropic.com` | Claude Code |
| `/openai` | `openai` | `https://api.openai.com/v1` | Clients with an OpenAI API key, Codex among them |
| `/chatgpt` | `openai` | `https://chatgpt.com/backend-api/codex` | Codex signed in with ChatGPT |

`/openai` and `/chatgpt` speak one format at two addresses. The API takes API keys, and the ChatGPT backend takes the token of a ChatGPT sign-in. Neither takes the other's.

`routes` replaces the whole list, so name the default routes that you keep next to a new one. An empty list is an error.

| Key of a route | Type | Default | What it does |
|---|---|---|---|
| `path` | string | required | `/` and 1 to 64 lowercase Latin letters, digits and `. _ -`. Each route has its own. The gateway keeps `/healthz`, `/otel` and `/browser` for itself |
| `api` | string | required | The format of the route: `anthropic` or `openai` |
| `upstream` | URL | required | The base address of the model API: `https`, or plain `http` to a loopback address. No credentials, query or fragment in it |
| `private` | URL | none | The base address of the office's own model for [private requests](private-requests.md), on the same terms as `upstream`. With it the gateway checks every request of the route before it leaves |
| `private_model` | string | the name the client asked for | The model's name at `private`: 1 to 200 printable characters. For a local model that answers only to its own names. It needs `private` |
| `when_down` | `local` | none: the client gets the error | While the API at `upstream` does not answer, every request of the route goes to the model at `private`: [When the cloud does not answer](llm-gateway.md#when-the-cloud-does-not-answer). It needs `private` |
| `labels` | true or false | `false` | The cloud gets [labels](private-requests.md#labels-in-place-of-private-data) such as `[IIN-1]` in place of what is private, and the client gets the real values in the answer. Only with `api` `openai`, and only for Chat Completions. What no label can stand for goes to the model at `private`, and without one it is refused |
| `local` | true or false | `false` | The model at `upstream` stands on the office's own server. The receipts and the [manager's page](manager-page.md) then say «Локально» (local) and not «Облако» (cloud). Not together with `private` or `labels` |

The address in `private` ends without `/v1` on an `anthropic` route (`http://127.0.0.1:4000`) and with `/v1` on an `openai` route (`http://127.0.0.1:4000/v1`).

### What passes on a route

| `api` | Requests that pass |
|---|---|
| `anthropic` | `POST /v1/messages`, `POST /v1/messages/count_tokens`, `GET /v1/models` |
| `openai` | `POST /chat/completions` (also as `/v1/chat/completions`), `POST /responses`, `POST /responses/compact`, `GET /models` |

Codex on `/chatgpt` uses the last three. Any other path gets `404`.

A list of models (`GET …/models`) passes without receipts and without the sender's name. Nothing of the sender's is in it, and Codex and clients like Open WebUI ask for it when they start.

### Add a route

A model on the office's own server, with an API like OpenAI's:

```json
{"path": "/local", "api": "openai", "upstream": "http://127.0.0.1:8000/v1", "local": true}
```

Another provider with an API like OpenAI's:

```json
{"path": "/gemini", "api": "openai", "upstream": "https://generativelanguage.googleapis.com/v1beta/openai"}
```

If the machine reaches the internet through a proxy, set `HTTPS_PROXY` in the environment of the service. The gateway never uses the proxy for addresses of its own machine.

## Private data

The section `private` tunes the check for private data. Every key is optional, and without the section the gateway looks for the usual kinds. The check itself is explained in [Private requests](private-requests.md).

| Key of `private` | Type | Default | What it does |
|---|---|---|---|
| `key` | path | none | A file with the key of the local model, in one line. The gateway sends it to the local model as `Authorization: Bearer …`, in place of the client's credentials |
| `finds` | list | every kind except `email` and `attachment`; on a route with `labels`, `attachment` too | The kinds to look for. A list here replaces the default one, on every route |
| `terms` | list | none | The company's own words: 3 characters or more each |
| `markers` | list | none | More document markings besides the usual ones: 3 characters or more each |
| `fingerprints` | path | none | The file that `esgate fingerprint` makes from the company's [lists and templates](private-requests.md#the-companys-lists-and-templates) |
| `sticky_hours` | number | `24` | For how many hours a conversation that went to the local model keeps going there |
| `mark` | true or false | `true` | `false` leaves the routes without a local model unchecked: private data then goes to the cloud unnoticed and lies in the receipts as it was typed. A route with `labels` is checked in any case |

The kinds are `secret`, `iin`, `card`, `iban`, `phone`, `doc`, `marker`, `term`, `listed`, `template`, `email` and `attachment`. [What counts as private](private-requests.md#what-counts-as-private) says what each one finds.

## Alerts

The section `notify` tells a person two things:

- private data went to a cloud model. When that happens and what the alert says is in [Private requests](private-requests.md#get-an-alert);
- the model API of a route, or one model of it, has not answered for a minute, and later that it answers again. `kinds` and `every_minutes` do not concern these messages: there is one of each for every outage. If the office has no internet at all, a messenger gets both when the network is back.

| Key of `notify` | Type | Default | What it does |
|---|---|---|---|
| `to` | list | required | Where alerts go: one target or more, see below |
| `kinds` | list | every kind the check looks for | Which kinds of private data raise an alert |
| `every_minutes` | number | `60` | An alert about one person and one kind comes at most this often, up to 10080 (a week). The next one says how many conversations passed in between |
| `language` | string | `en` | `en` or `ru` |
| `page` | URL | none | The address of the [manager's page](manager-page.md), without a query. The alert then ends with a link that opens the request there. The page shows it only to those who may see that person |
| `file` | path | `alerts.jsonl` next to the receipts file | The queue of the alerts. The gateway keeps the place of each target next to it, in `notify-NAME.json` |

| Key of a target | Type | For | What it does |
|---|---|---|---|
| `type` | string | all | `telegram`, `slack` (Mattermost and Rocket.Chat take the same) or `json` (an address of your own) |
| `name` | string | all | 1 to 32 lowercase letters, digits, `-` and `_`. By default it is the type, so several targets of one type need names |
| `url` | URL | `slack`, `json` | The address of the incoming webhook, `https`, or `http` to a loopback address. With `telegram`, only the address of a Bot API server of your own |
| `token`, `chat` | strings | `telegram` | The bot's token from @BotFather, and the id of the chat or `@channel`. The bot has to be a member of the chat |

A target of the type `json` gets an object with `text`, `title` and `events`. In an event about private data, `request.broke_off` is `true` when the connection broke off before an answer: the data may have gone, and it may not.

**How an alert travels.** The gateway writes the alert into its file first and sends it then. A messenger that is down gets it later: the gateway tries again after 2 seconds, then less and less often, up to every 5 minutes. When more than 20 alerts wait for a target, the older ones come as one summary and the last 10 one by one. A target that you add later does not get the alerts from before its first start. The gateway uses the proxy of its environment.

**Try the targets** before you need them:

```sh
sudo -u esgate /usr/local/bin/esgate -config /etc/evidencestore/esgate/gate.json -notify-test
```

```text
slack: the target took the message; see that it is where the people who must know read it
```

A target that did not take the message is named with the reason, and the exit code is 1.

## The chat

These settings are for a company chat such as [Open WebUI](chat.md). The first three change only what the gateway says to its people.

| Setting | Type | Default | What it does |
|---|---|---|---|
| `chat_language` | string | none | `en` or `ru`: the people of the chat get a short sentence in this language when the gateway refuses them. Without it they get the long English text that is written for the administrator |
| `chat_contact` | string | none | Whom to ask, such as `IT, ext. 204`: one line of at most 200 characters. It needs `chat_language` |
| `chat_note` | true or false | `false` | An answer that the local model gave in the chat in place of the cloud ends with a note that says why: something private, or a cloud that does not answer. So does an answer of the cloud where [labels](private-requests.md#labels-in-place-of-private-data) stood for what is private |
| `chat_agents` | list | none | The assistants of the chat that work with [databases](chat.md#the-databases-in-the-chat): `[{"model": "office-agent", "servers": ["pg-shop"]}]`. `model` is the id of the assistant in the chat, `servers` the ids of its connections. A question to such an assistant that comes without a tool of any of them is refused, because the model would make the answer up. If some of them are missing, a line under the answer says so. It needs `policy`, and the header `X-OpenWebUI-Model-Id` in the chat's connections |
| `chat_steps` | number | 30 | How many requests with the results of tools, for each question of a person in the chat, do not count toward the `limit` of a [rule](rules.md). `0`: each of them counts. Set the same number in the chat (`CHAT_RESPONSE_MAX_TOOL_CALL_ITERATIONS`) |

The texts are in [The chat](chat.md). `install-chat.sh` writes all of these.

## Task numbers

| Setting | Type | Default | What it does |
|---|---|---|---|
| `tickets` | list | none | The prefixes of the company's [task numbers](task-numbers.md), such as `["PAY", "CRM"]`, at most 200. A number that a person types goes into the receipts of the session. Without the list the gateway looks for no numbers |

## Receipts

| Setting | Type | Default | What it does |
|---|---|---|---|
| `receipts` | path | required | The file of the [receipts](gateway-receipts.md). The collector and the manager's page read it |
| `key` | path | required | The gateway key that signs the receipts (`esreceipt keygen -key FILE` makes one). Only the gateway's user may read it |
| `gateway` | string | `esgate` | The name of the chain of receipts: 1 to 128 Latin letters, digits and `. _ : -`. It stays readable in the store |
| `head` | path | next to the key | Where the gateway keeps the head of its chain. Never in the folder of the receipts: whoever writes there could rewrite it. [More about the head](receipts.md#writing-receipts-esreceipt) |
| `max_text` | bytes | `65536` | How much of the person's text and of the answer goes into a receipt, at most 131072 |
| `rotate_mb` | MiB | `64` | The size at which the gateway starts a new receipts file, 1 to 4096: [Rotation](gateway-receipts.md#rotation) |
| `collector_spools` | list of paths | none | The `spool_dir` of every collector that reads the receipts. The gateway deletes an old file once each of them has sent all of it to the store. Without the list old files stay until you delete them |

The gateway has to be able to read the folders in `collector_spools`. How to set that up is in [Send the receipts to the store](gateway-receipts.md#send-the-receipts-to-the-store).

### The file of conversations

Some conversations stay with the office's own model: one that holds [something private](private-requests.md), and one of an agent that this model answered [while the cloud was down](llm-gateway.md#when-the-cloud-does-not-answer). The gateway keeps the list of them next to the head of its chain, in a file with the name of `head` and `.talks` at the end. So a restart does not send such a conversation to the cloud.

- **It names nobody.** A line holds the time, the reason and a fingerprint (SHA-256) of the conversation.
- **A line is on the disk in time**: for a private conversation before the request goes to the model, for one of an agent before the first word of the answer goes to the agent.
- **It stays small.** The gateway drops what is over by itself: after `sticky_hours` for private conversations, after 30 days for those of an agent.
- **If it cannot be written**, the gateway remembers such a conversation until the next restart, and the log says so. If it is deleted, the gateway knows no conversation of before its next start.
- **The [backup of the server](backup.md) takes it** with the folder of the keys.

## Limits on requests

| Setting | Type | Default | What it does |
|---|---|---|---|
| `max_requests` | number | `256` | How many requests to the models the gateway handles at once, 1 to 65536. A request counts from its body in memory to the end of its answer. One more gets `503` at once |
| `max_requests_per_person` | number | `16`, or `max_requests` if that is lower | How many of them one person may have at once, 1 to `max_requests`. One more gets `429` at once |
| `max_local_requests` | number | none: as many as come | How many requests the office's own model gets at once, 1 to `max_requests`. The rest wait for their turn: [The queue to your own model](#the-queue-to-your-own-model) |
| `max_local_queue` | number | none: all who get a turn in time | How many requests may wait for it, 1 to 65536. Without it the gateway works out by itself [who will not get a turn](#the-queue-to-your-own-model) |
| `local_wait_seconds` | number | `60` | How long a request waits for its turn, 1 to 3600 |

A refusal over the first two limits carries `Retry-After: 5`, leaves no receipt and is counted in one line of the log a minute. Claude Code and Codex repeat a request that got `503` by themselves.

The limit for one person keeps the gateway open for the others. Without it, one person could take every place by opening connections and not reading the answers. Claude Code with subagents runs several requests at once: raise the limit if people get `429` in normal work.

### The queue to your own model

A model on your own server answers few requests at once. Ollama takes one at a time until you raise `OLLAMA_NUM_PARALLEL`. It queues the rest by itself, in the order they came and without knowing who asks. One agent with ten subagents then holds the model, and the question of a person whose data may not go to the cloud waits behind them.

`max_local_requests` moves this queue into the gateway. Set it to the number of requests that the model server answers at once:

| Model server | Where its number is | By default |
|---|---|---|
| Ollama | `OLLAMA_NUM_PARALLEL` | 1 |
| vLLM | `--max-num-seqs` | depends on the version and the card. Take the number at which an answer is still fast enough |
| llama-server | `--parallel` | depends on the version |

The turn goes to:

1. **private requests**, because they have nowhere else to go, and the conversations that hold something private. They go first one for each person: the second private request of the same person waits with the questions;
2. **questions**: on a route to your own model, and those that a cloud on a route with `when_down` did not answer;
3. **what the chat asks for itself** and nobody waits for: the title of a conversation, its tags, the follow-up questions. It gives way to the question it came with, and waits up to ten minutes.

Within each of them people take turns. The second request of a person waits until everybody else has had one, whoever came first.

| What happens | What the client gets |
|---|---|
| A place is free, or the turn comes within `local_wait_seconds` | The answer. `waited_ms` in the [receipt](gateway-receipts.md) says how long the request waited |
| The turn does not come in time | `503` with `Retry-After: 15`. Claude Code and Codex repeat the request by themselves, and a person in the chat reads that the model is busy |
| The turn will not come in time | The same, at once. The gateway knows how long the model has taken for an answer lately and how many requests are ahead |
| The queue has a length, `max_local_queue`, and is full | The same, at once. Whoever is last in order gets it, even when they are waiting already: a private question pushes out the title of somebody's conversation |

Such a refusal leaves no receipt, because the request went nowhere, and it does not count toward the `limit` of a [rule](rules.md). Only when a cloud was asked first and did not answer, that attempt stays in the journal and in the count. The log has a line about it, and [`esgate_refused_total{why="local-busy"}`](monitoring.md#the-gateway-for-ai-models) counts it.

- **The queue is as long as a minute allows.** With one answer at a time and 15 seconds for each, four people wait, and the next one reads at once that the model is busy. With four at a time sixteen wait. A person who would wait longer has closed the page. After a start the gateway takes 15 seconds for an answer, until it has seen some.
- **The queue belongs to the address of the model**, not to a route. `localhost` and `127.0.0.1` are one address. Two models behind one LiteLLM share a queue.
- **A waiting request counts** toward `max_requests` and `max_requests_per_person`.
- **A client that takes nothing for a minute loses its place**: the gateway cuts the connection. This shows once the buffers of the network are full, after some megabytes. A shorter answer to a laptop that has been closed is written to its end first. A model that is silent cuts nobody off.
- **Counting tokens** (`count_tokens`) does not wait.

### Fixed limits

These have no setting.

| What | Limit |
|---|---|
| The body of a request | 40 MiB |
| Time for a client to send the body | 2 minutes |
| Time for a client to send the headers | 10 seconds |
| An idle connection | closed after 2 minutes |
| A connection to a model API over which nothing comes | tried after 15 seconds, and closed if it is silent for 15 more. This holds for HTTP/2, which the cloud APIs speak |
| How long a request of Claude Code or Codex waits for a cloud that does not answer, on a route with `when_down` | 20 seconds, then the local model answers |
| How long the gateway remembers that such a conversation belongs to the local model | 30 days after its last answer there, [also after a restart](#the-file-of-conversations) |
| How long a client may take nothing of an answer of the office's own model, with `max_local_requests` | 1 minute |
| Time for the answers in flight at a stop | 30 seconds, then up to 5 seconds for their receipts |
| Batches of [observation](observation.md) and events of the [browser extension](browser.md) | 4 at once, 2 of them from one person. A batch holds up to 32 MiB and 2,048 events, an event of the browser up to 8 MiB |
| Requests without a valid token or access in the log | the first 20 a minute of senders that the gateway does not know, and as many of those it knows; then one line with the count |

There is no time limit on an answer: a model may stream for minutes.

### Memory

The gateway holds the body of each request in memory while it forwards it, up to 40 MiB each. At the peak it needs more:

| What the gateway does with the body | Memory at the peak |
|---|---|
| Reads it for the receipt | up to about 3 times the body, on top of it |
| Checks it for private data, plain text | about 9 times the body |
| Checks it for private data, text made of digits | up to 40 times the body |

A route with `labels` checks a request with something private twice and builds a second body: up to twice the numbers of the check.

On a small server lower `max_requests`, and count on these numbers when you choose `max_requests_per_person`. On a route without a local model the check runs beside the request: as many bodies at once as the machine has cores, and those over 4 MiB one at a time. The measurements are in [Benchmarks](benchmarks.md#memory).

## Metrics, log and health

| Setting | Type | Default | What it does |
|---|---|---|---|
| `metrics_listen` | `host:port` | none | The address of the `/metrics` page for Prometheus, such as `127.0.0.1:9466`. Without it there is no page |
| `log` | path | standard error | The log file of the gateway. New lines go to its end |

The metrics and the alerts worth setting on them are in [Monitoring](monitoring.md#the-gateway-for-ai-models).

Without `log`, a systemd service writes to the journal (`journalctl -u esgate`), and a Windows service writes `esgate.log` next to the settings file. The Windows installer sets `log/esgate.log` in that folder. A service that stops writes the reason to its log, as a line that you can copy. When a Windows service cannot open its log, the reason is in the Windows event log (Application, source `esgate`).

`GET /healthz` on the gateway's main address answers `ok` for a check that the gateway is alive. It needs no token.

## Observation and the browser

| Setting | Type | Default | What it does |
|---|---|---|---|
| `browser_key` | path | none | The key of the [browser extension](browser.md), made by `esgate browser -key FILE -new`. With it the gateway serves the extension to the office's browsers at `/browser/updates.xml` and `/browser/extension.crx`, without a token |

Two addresses are always there and need no setting:

| Address | Who sends to it |
|---|---|
| `POST /otel/v1/logs` | Claude Code and Codex in [observation](observation.md): their own log of what was asked and answered |
| `POST /browser/v1/sent` | The browser extension: what a person sent on an AI site. The gateway takes it without `browser_key` too |

## When a change takes effect

| What changed | When the gateway takes it |
|---|---|
| The settings file | at the next start |
| The key of the local model, the fingerprints, the gateway key, the key of the extension | at the next start |
| The [users file](people-and-tokens.md#how-fast-a-change-takes-effect) and the [rules file](rules.md) | within 10 seconds, at a request |
| `tls_cert`, `tls_key` | at a new connection, at most every 10 seconds |

## Commands of esgate

Without a command `esgate` runs the gateway. With one of these options it does one thing and exits:

| Option | What it does | Exit code |
|---|---|---|
| `-config FILE` | Names the settings file, for a start and for every option below. The default is `gate.json` | |
| `-check` | Checks the settings the way a start does and prints what is switched on | 0, or 1 if the gateway would not start |
| `-scan FILE` | Prints what the private check finds in a request body, a JSON file: [Check that it works](private-requests.md#check-that-it-works) | 0 if nothing was found, 1 if something was found or the file is not JSON |
| `-notify-test` | Sends a test message to every target of `notify` | 0, or 1 if one did not take it |
| `-pubkey` | Prints the public key of the gateway, 64 hex characters, for `gateway_key` of the store and of the manager's page | 0, or 1 on an error |
| `-new-token` | Prints a new token and its SHA-256, for a [users file](people-and-tokens.md#fields-of-the-users-file) kept by hand | 0 |
| `-version` | Prints the version and the commit | 0 |

| Command | What it does | Page |
|---|---|---|
| `esgate users …` | Adds, changes and removes people on the users list | [People and tokens](people-and-tokens.md) |
| `esgate policy show`, `esgate policy can` | Shows the rules, and what they let one person do | [Rules](rules.md) |
| `esgate fingerprint …` | Turns the company's lists and templates into a file of hashes | [Private requests](private-requests.md#the-companys-lists-and-templates) |
| `esgate cert …` | Makes a certificate for an office without a CA of its own | [Install on Windows](install-windows.md), [Install on Linux](install-linux.md) |
| `esgate browser …` | Makes the key of the browser extension and prints its id and the line of the group policy | [The browser](browser.md) |

These commands exit with 0 when the work is done, with 1 on a refusal or an error, and with 2 when the command line is wrong. Every program of the project is in [Commands](cli.md).

## What the gateway answers itself

Most answers come from the model API and pass as they are, errors too. When the gateway refuses a request or cannot reach the model, it answers itself. The body has the same form on every route:

```json
{"type": "error", "error": {"type": "permission_error", "message": "ivanov may not use this gateway: ask your administrator"}}
```

| Status | Error type | When | What to do |
|---|---|---|---|
| 400 | `invalid_request_error` | The body did not arrive in 2 minutes or broke off, or a request for the list of models carries a body | Look at the network between the client and the gateway |
| 403 | `permission_error` | The sender is not let in, or no rule lets them use the route, or their requests of the day are used up | The message says which. See [People and tokens](people-and-tokens.md#if-something-goes-wrong) and [Rules](rules.md) |
| 403 | `permission_error` | On a route with `labels` and without a local model: the request holds something that [no label can stand for](private-requests.md#what-no-label-can-stand-for) | The message names the kinds. Start a conversation without it |
| 404 | `not_found_error` | The path is not on a route. The message names the routes, or what the route serves | Correct the base URL of the client |
| 405 | `invalid_request_error` | A wrong method: `use POST` | Correct the client |
| 413 | `request_too_large` | The body is over 40 MiB | Start a new conversation or attach less |
| 429 | `rate_limit_error` | The person has `max_requests_per_person` requests in flight | Wait for one to end, or raise the limit |
| 502 | `api_error` | The gateway could not reach the model API, or the local model of a private request. On a route with `when_down` it says when neither of the two answers | Look at the address, the network and the log of the gateway |
| 503 | `overloaded_error` | `max_requests` requests are in flight | The client repeats it. Raise the limit if it happens often |
| 503 | `overloaded_error` | The office's own model is busy: the request did not get [its turn](#the-queue-to-your-own-model) | The client repeats it. If it happens often, the model is too slow for the office, or `max_local_requests` is lower than what it can answer at once |
| 503 | `api_error` | The gateway could not write the receipt, so it did not forward the request | Look at the disk and at the log of the gateway |

The gateway uses 403 and not 401 for its own refusals, because a client takes 401 for a refusal of its own sign-in. All of these answers but 502 and 503 carry `X-Should-Retry: false`, so that a client does not repeat them. The people of a chat get [other words](chat.md) when `chat_language` is set.

## If something goes wrong

If the service does not start, read the end of its log: `journalctl -u esgate -n 50` on Linux, `esgate.log` or the event log on Windows. Then run `-check`.

| What you see | Why | What to do |
|---|---|---|
| `json: unknown field "…"` | A key is spelled wrong or stands in the wrong place | Compare it with the tables above |
| `the file is not UTF-8: …` | An editor saved the file in another encoding | Save it as UTF-8, as the message says |
| `listen "…" without tls_cert and tls_key: …` | The gateway listens on the network without a certificate | Name the certificate and its key, or listen on `127.0.0.1` |
| `listen "…" without users_file: …` | The gateway listens on the network without a users list | Name the users file |
| `policy without users_file: …` | The rules speak of people that the gateway does not know | Name the users file |
| `no rules for the service llm: nobody could use it …` | The rules file has no rule with `"service": "llm"` | Add the rules of the gateway: [Rules](rules.md) |
| `open to other users of this machine: …` | On Windows all users of the machine can read or change the file or the folder | Run the two `icacls` commands from the message |
| `-check` says `ok`, and the service does not start | Another program has the port, or the service may not read a file | Read the log. On Linux run the check as the user `esgate` |
| `collector_spools names no collector: …` in the log | The gateway does not know who sends its receipts | Name the spool of the collector, or delete old files by hand |
| A client gets `404`, `this gateway has no route "…"` | The base URL lacks the route or has another one | Use a route that the message names |
| `CRYPT_E_NO_REVOCATION_CHECK` from `curl.exe` | The certificate names no CRL or OCSP address | `curl.exe --ssl-no-revoke`. The clients are not affected |
| `UNSUPPORTED_CONSTRAINT_TYPE` from Claude Code | The CA is constrained by IP addresses | Use a CA that constrains DNS names only |

## Limits

- The gateway reads its settings at a start only. A restart cuts the answers that run longer than half a minute.
- It serves two formats, on the paths in [What passes on a route](#what-passes-on-a-route). Gemini's own API and the WebSocket transport of Codex are not served.
- The size of a request and the times in [Fixed limits](#fixed-limits) cannot be changed.

## See also

- [The gateway](llm-gateway.md): what it is and what it promises
- [People and tokens](people-and-tokens.md) and [Rules](rules.md): who may use it
- [Private requests](private-requests.md): what stays in the office
- [Receipts of the gateway](gateway-receipts.md): what is recorded
- [Monitoring](monitoring.md): metrics worth an alert
