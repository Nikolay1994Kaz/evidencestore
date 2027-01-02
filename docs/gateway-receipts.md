# Receipts of the gateway

[← README](../README.md) · [All pages](README.md)

For every request to a model the [gateway](llm-gateway.md) writes two signed lines, called receipts: one before the request leaves the office, and one when its answer has ended. It writes one more when somebody [changes the rules or the list of people](#a-change-of-the-rules-or-of-the-people). This page says what a receipt holds, how to send the receipts to the store, and what they prove. It is for the administrator who sets that up, and for the auditor or developer who reads them.

The form of a line, its signature and the chain are the same for all programs of the project: [Gateway receipts](receipts.md). To look at the requests in a browser, use the [manager's page](manager-page.md).

**On this page**

- [Two receipts for each request](#two-receipts-for-each-request)
- Fields: [the request receipt](#fields-of-the-request-receipt), [the response receipt](#fields-of-the-response-receipt)
- [A change of the rules or of the people](#a-change-of-the-rules-or-of-the-people)
- [What is kept and what is not](#what-is-kept-and-what-is-not)
- [Send the receipts to the store](#send-the-receipts-to-the-store)
- [Rotation](#rotation)
- [A bundle for one employee](#a-bundle-for-one-employee)
- [Check that the receipts are intact](#check-that-the-receipts-are-intact)
- [What the receipts prove, and what they do not](#what-the-receipts-prove-and-what-they-do-not)
- [If something goes wrong](#if-something-goes-wrong)
- [Limits](#limits)

## Two receipts for each request

In the file each receipt is one line. Here the two receipts of one request are broken up for reading:

```json
{
  "v": 2, "gateway": "esgate", "seq": 41, "prev": "…", "time": "2026-11-30T11:02:23.4Z",
  "action": "ivanov", "step": "request",
  "body": {
    "req": "c64b5432cafbd705",
    "token_id": "3f9a1c07be52",
    "client": {"name": "codex_cli_rs", "version": "0.175.0"},
    "route": "/chatgpt", "api": "openai", "upstream": "chatgpt.com", "path": "/responses",
    "model": "gpt-…", "stream": true, "session": "019a0c2e-…",
    "prompt": "fix the failing test",
    "tool_results": {"n": 1, "bytes": 5120},
    "messages": 57, "bytes": 184220, "sha256": "ea3d3775…"
  },
  "jws": "…"
}
```

```json
{
  "v": 2, "gateway": "esgate", "seq": 42, "prev": "…", "time": "2026-11-30T11:02:31.0Z",
  "action": "ivanov", "step": "response",
  "body": {
    "req": "c64b5432cafbd705",
    "status": 200,
    "answer": "The test is fixed.",
    "tool_uses": ["shell"],
    "tool_calls": [{"name": "shell", "args": "{\"command\":[\"git\",\"commit\",\"-am\",\"fix the test\"]}"}],
    "stop": "completed",
    "usage": {"in": 5000, "out": 200, "cache_read": 4096},
    "bytes": 4310, "sha256": "bb2a8a89…", "ms": 7607, "complete": true, "checked": true
  },
  "jws": "…"
}
```

- `action` is the name of the sender. Everything one employee asked is under one name, on every route.
- `step` is `request` or `response`. The two receipts of a request have the same `req`.
- `gateway`, `seq` and `prev` make the chain, and `jws` is the signature.

**The request receipt comes first.** It is on the disk before the request leaves. If the gateway cannot write it, the request does not leave, and the client gets `503`.

**The response receipt** is written when the answer has ended, has broken off, or did not come. If the disk does not take it, the gateway keeps it in memory, up to 64 MiB of them, and writes it before its next receipt or when it stops.

A field that has nothing to say is left out.

## Fields of the request receipt

**Who sent it**

| Field | What it holds |
|---|---|
| `token_id` | The first 12 characters of the token's SHA-256 in the [users file](people-and-tokens.md): the token that named the sender. A receipt without it has a name that the client gave itself |
| `owner` | The person who answers for the sender, when the sender is an agent with a token of its own: [the agent of a manager](people-and-tokens.md#a-manager-and-their-agent) or a [script that nobody sits behind](people-and-tokens.md#a-script-that-runs-at-night) |
| `via` | The [service that signs people in itself](people-and-tokens.md#a-service-that-signs-people-in-itself), such as Open WebUI, that named the sender. `token_id` is then that of the service's token |
| `email` | The email of a person whom such a service named and who has no entry of their own |
| `groups`, `group_ids` | The person's groups, as such a service named them, and their ids |
| `client` | The program, `name` and `version`, from the `User-Agent` of the request, such as `claude-cli` `2.1.355`. It is the word of the program |

**Where it went**

| Field | What it holds |
|---|---|
| `route` | The [route](gateway-settings.md#routes), such as `/anthropic` |
| `api`, `path` | The format of the route, and the path at the API |
| `upstream` | The host that got the request. For a request that the rules refused, the host it would have gone to |
| `local` | `true`: the model of the route is on the office's own server |
| `model` | The model that the client asked for, up to 256 bytes of its name |
| `model_sent` | The name that the request left with, when the gateway sent it to the [local model](private-requests.md#ollama-without-litellm) under that model's own name |
| `waited_ms` | How many milliseconds the request waited for [its turn](gateway-settings.md#the-queue-to-your-own-model) at the office's own model before it left. The time of the receipt is when the request came |
| `stream` | `true`: the client asked for the answer as a stream |
| `policy` | What the [rules](rules.md) decided: `version` (the SHA-256 of the rules file), `rule` (the number of the rule), `count` and `limit` (which request of the day it was, and how many are allowed), `uncounted` (in place of `count`: a [step of a task](chat.md#the-limits-of-a-task) in the chat, which does not count toward the limit; the number says which step of the day it was), `tokens` and `tokens_limit` (how many tokens the person had used today on the route before this request, and how many are allowed: [a limit in tokens](rules.md#a-limit-in-tokens)), `refused` (`no-rule`, `limit`, `tokens`, or `no-tools` for an assistant of the chat without its systems) |

**What was asked**

| Field | What it holds |
|---|---|
| `prompt`, `prompt_cut` | The [new text](#new-text-only) of the sender, cut to `max_text`. `prompt_cut` says that it was cut |
| `tool_results` | The new results of tools: how many (`n`), their size (`bytes`), and in `actions` the numbers of the [actions in databases](task-numbers.md#actions-in-the-databases) among them. Never the results themselves |
| `messages` | How many messages or items the conversation holds |
| `session` | The session, as the client names it |
| `class`, `prompt_id`, `agent_id` | From Claude Code, when it sends them: the kind of the request, the number of the person's question, and the subagent that sent it. The main conversation has no `agent_id`. From Open WebUI, `class` is the kind of its own request (`X-OpenWebUI-Task`) |
| `ticket` | The [task number](task-numbers.md#what-the-receipt-says) that the person named |
| `task` | `true`: a request that Open WebUI made for itself, such as a title. The gateway sent it to the local model, uncounted: [The chat](chat.md) |
| `down` | The request went to the local model because the cloud did not answer: [see below](#an-answer-in-place-of-the-cloud) |

`session` comes from the headers `X-Claude-Code-Session-Id` (Claude Code), `Session-Id` (Codex, `session_id` in versions before 0.172) and `X-OpenWebUI-Chat-Id` (Open WebUI), in this order. The gateway leaves out a value of these client headers that is longer than 128 characters or has unusual characters in it.

**Private data**, explained in [Private requests](private-requests.md)

| Field | What it holds |
|---|---|
| `private` | The request went to the local model: `found` has the kinds and the counts, `sticky` says that only its conversation was private. With `"refused": true` it went nowhere: the route has [labels](private-requests.md#what-no-label-can-stand-for) and no local model, and no label can stand for what was found |
| `labelled` | The request went to the cloud with [labels](private-requests.md#labels-in-place-of-private-data) in place of what is private: the kinds, and in how many places. `prompt` has the same labels |
| `checked` | `true`: the route has a local model or labels, and the check found nothing in the request |
| `exposed` | The route has no local model: the kinds and the counts of private data in the new text that went to the cloud |

**The body as a whole**

| Field | What it holds |
|---|---|
| `bytes`, `sha256` | The size and the SHA-256 of the whole body, as the client sent it. With `labelled`: of the body with the labels, the one that left. The hash of the other one would let somebody guess a hidden number and check the guess |
| `encoding` | The body came compressed, in this encoding. The gateway did not read it |
| `unparsed` | `true`: the gateway could not read the body, or did not, because it holds more than 100,000 items. No real conversation does |

A body that is compressed or `unparsed` was forwarded as it was.

**A question that did not pass the gateway**

| Field | What it holds |
|---|---|
| `seen` | The gateway knows of the question from the client's log or from the browser extension: who said so, and what the check found. The fields are explained in [Observation](observation.md#reference-the-receipts-of-observation) and [The browser](browser.md#what-a-receipt-holds) |
| `files` | From the browser: the name, the type, the size and the SHA-256 of each file that the person attached |

### An answer in place of the cloud

On a route with [`when_down`](llm-gateway.md#when-the-cloud-does-not-answer) the office's own model answers while the cloud does not. A request that the cloud did not take is then in the journal twice, with two receipts each: the attempt at the cloud, which ends with an error, and the request to the local model. The attempt is one, however many times the gateway asked: `tries` in its response receipt says how many. The request to the local model has `down`:

```json
"req": "9b1f0c77d2e4a816", "route": "/anthropic", "upstream": "127.0.0.1:4000",
"down": {"why": "unreachable", "of": "c64b5432cafbd705"}
```

| Field of `down` | What it holds |
|---|---|
| `why` | `unreachable`: there was no connection to the API, or it broke before the answer. `status 529` and the like: the API refused. `overloaded`: it said so in a stream that had begun |
| `of` | The `req` of the attempt at the cloud that this request took the place of. Without it there was no attempt: the gateway knew already that the cloud was down |
| `sticky` | `true`: the local model has answered in this conversation of an agent before, and it stays there. Then there is no `why` |

To count what people asked, leave out the requests that another one names in `down.of`.

## Fields of the response receipt

| Field | What it holds |
|---|---|
| `req` | The number of the request |
| `status` | The HTTP status of the model's answer, 0 if there was none |
| `error` | The type of the model's error, or why there was no answer: [see below](#why-there-was-no-answer) |
| `answer`, `answer_cut` | The text of the answer, cut to `max_text` |
| `tool_uses` | The names of the tools that the model asked the client to call |
| `tool_calls` | The same calls with their arguments: `name`, `args`, `args_cut` ([Tool calls](#tool-calls)). In observation also `verdict`, `ok` and `error`: who allowed the call, and how it ended |
| `stop` | Why the model stopped: Anthropic's `stop_reason`, `finish_reason` of Chat Completions, or the status of a Responses answer or the reason why it is incomplete |
| `usage` | The tokens, as the API counts them: `in`, `out`, `cache_read`, `cache_write`. With OpenAI `in` includes `cache_read`, with Anthropic it does not. `"estimated": true`: the API gave no count, or the answer broke off before it, and the gateway [estimates](rules.md#a-limit-in-tokens) the tokens from the length of the text. A question to Anthropic how many tokens a text has costs nothing: 0. In observation also `cost_usd_micros`, the client's own count of the cost in millionths of a dollar |
| `spent` | How many tokens the person has used today on the `route`, this answer included. After a restart the gateway takes the count of the day from here. Only with a [rules file](rules.md), and for what counts towards its limit |
| `ms` | Milliseconds from the request to the end of the answer |
| `first_ms` | Milliseconds from the request to the first piece of the answer: a word, a thought or a call of a tool. It tells a slow model from a long answer. Not there when the answer came whole, or when it was not read |
| `tries` | How many times the gateway sent the request to the model, when it was more than once: it [asks a cloud that does not answer](llm-gateway.md#what-people-see) by itself, and sends a request once more when an open connection breaks under it. `status`, `error` and the answer are those of the last time |
| `complete` | `true`: the answer reached its end |
| `exposed` or `checked` | On a route without a local model: the kinds and counts of private data in the whole body of the request, or that the whole body was read and nothing was found |
| `note` | `true`: the gateway added its [note](chat.md#what-the-chats-people-are-told) to the answer in the chat. `answer`, `bytes` and `sha256` are of the model's answer, without the note |
| `restored` | How many [labels](private-requests.md#what-comes-back) of the answer gave way to the real values on the way to the client. `answer` and the arguments of the tools have the labels, as the model wrote them |
| `bytes`, `sha256` | The size and the SHA-256 of the whole answer |
| `unparsed` | `true`: the gateway could not read the answer, or a part of it: [see below](#answers-that-the-gateway-cannot-read) |
| `seen` | In [observation](observation.md#reference-the-receipts-of-observation): what the client's log says about the answer |

### Why there was no answer

| `error` | What happened |
|---|---|
| `upstream-unreachable` | There was no connection to the model API: the name, the port, TLS. The request did not leave. A gateway of v0.11.0 or earlier wrote the same for a connection that broke off in the middle of a request, so with an older receipt the API may have got the request |
| `upstream-broke-off` | The gateway had begun to send the request, and the connection broke off before the answer began. The API may have got the request |
| `upstream-redirected` | The model API answered with the address of another server (HTTP 3xx) instead of an answer. The gateway does not go there and does not tell the client the address: the token of the client would go along. The log of the gateway names it. `status` is what the API sent; the client got `502` |
| `client-gone` | The gateway had begun to send the request, and the client left before the answer began |
| `refused` | The [rules](rules.md) refused the request. It did not leave the office |
| `not-forwarded` | The request did not leave. Either the client left before the gateway had a connection to the model API, or the request receipt was written and its flush to the disk failed: then the gateway refused the request with `503`. When the head of the chain cannot be written, there is no receipt at all, and the request is refused in the same way |
| `no-response` | The exchange ended without an answer and without a known reason |

Any other value is the type of the error that the model API answered with.

## A change of the rules or of the people

Two files decide who may do what: the [users file](people-and-tokens.md) and the [rules file](rules.md). The gateway looks at both every 10 seconds, whether requests come or not. When one of them is different, it writes a receipt into the same chain as the requests:

```json
{
  "v": 2, "gateway": "esgate", "seq": 97, "prev": "…", "time": "2027-01-04T09:12:30.1Z",
  "action": "settings:rules", "step": "settings",
  "body": {
    "what": "rules", "file": "/etc/evidencestore/rules.json",
    "was": "8a42ec93…", "now": "f3070717…", "since": "2026-12-28T10:00:02Z",
    "by": [{"name": "petrova", "with": "install-mcp.sh --name pg-shop", "time": "2027-01-04T09:12:21Z"}],
    "count": 3,
    "changes": [
      {"rule": 2, "was": {"service": "pg-shop", "who": "*", "access": "write", "row_limit": 100},
                  "now": {"service": "pg-shop", "who": "*", "access": "write", "row_limit": 50}}
    ]
  },
  "jws": "…"
}
```

| Field | What it holds |
|---|---|
| `action` | `settings:people` or `settings:rules`. A person cannot have such a name |
| `what`, `file` | `people` or `rules`, and the path of the file |
| `was`, `now` | The SHA-256 of the file before and after. For the rules it is the `version` that the receipts of requests and of [actions](mcp-server.md#receipts-the-key-and-the-chain-head) name. Without `now`, the settings of the gateway name no such file any more |
| `since` | When the gateway first saw the file as it was before |
| `changes` | What is different: a `person`, a `group` or a `rule` by its number, with `was` and `now`. Without `was` it is new, without `now` it is gone. `"token": true` says that the person has another token |
| `more` | How many changes did not fit: a receipt takes 512 KiB of them |
| `count` | How many people or rules there are now |
| `first` | `true`: the gateway records this file for the first time, and `changes` holds all of it |
| `stopped` | `true`: the file was changed while the gateway was stopped. It sees that when it starts, and does not know the time of the change |
| `by` | Who changed it and with which command, as the command says itself |
| `hand` | `true`: somebody changed the file by hand, or there is a change that no command has told of. Who it was is not known |

Tokens are not in these receipts, and neither are their hashes.

**How the gateway knows who it was.** A file does not say who wrote it. So `esgate users` and the installers leave a line in a file next to it, `users.json.by` or `rules.json.by`: the name of the user of the system, through `sudo` the one who called it, the command and the hash of the file. The gateway looks there for the way from the old hash to the new one. A script of your own can leave the same line: [`esgate changed`](cli.md#esgate-changed). An editor leaves none, and the receipt then says `hand`.

The name is the word of whoever ran the command, and an administrator of the server can write anything there. What changed and when is what the gateway saw itself.

**A file that the services do not take** is not recorded until it is corrected. They go on with the version before it, so nothing has changed for anybody. The log of the gateway says so.

Whoever sees everyone reads these receipts on the [manager's page](manager-page.md#rules-and-people), under «Правила и люди». In the store their subject is `settings:people` or `settings:rules`, so a [bundle](#a-bundle-for-one-employee) can open all changes of the rules, and no request of anybody.

## What is kept and what is not

A receipt is not the conversation. Claude Code and Codex send the whole history with every request, and that is megabytes. A receipt is one record of the store. So what is new goes in as text, and the rest as a count and a hash.

| Kept as text | Kept as a count, a size or a hash | Not kept |
|---|---|---|
| The new text of the sender | The whole body of the request and of the answer | The model's thinking |
| The answer | The results of tools, so also the contents of files | Lists of models: they pass without a receipt |
| The tool calls that the model asked for | The number of messages in the conversation | A request that the gateway turned away at the door: [see Limits](#limits) |

### New text only

- **Anthropic**: the last message of the sender.
- **OpenAI**: everything after the last message, item or tool call of the model. That is the text of the user's messages and the results of tools.

Instructions (`system`, `developer`) belong to the client and are not taken. But Claude Code and Codex put blocks of their own next to the words of the person: reminders, the environment, the instructions of the project. `prompt` holds these too, and in the first request of a Codex conversation it holds all of them. The manager's page hides them.

### Tool calls

- A call has the arguments that the model sent: JSON for a function (`{"command":"rm -rf build"}`), the text of a patch for `apply_patch` of Codex, the list of a command for `local_shell_call`.
- The arguments are cut to 2 KB for one call and 16 KB for all calls of an answer, with `args_cut`. A receipt holds up to 64 calls.
- Of an answer with several choices, the receipt has the first one.

### Private data in the texts

What the [private check](private-requests.md#what-counts-as-private) finds in a text is replaced by its kind in brackets, before the text is cut: `[secret]`, `[iin]`, `[card]`, `[iban]`, `[phone]`, `[doc]`, `[marker]`, `[term]`, `[listed]`, `[template]`, and `[email]` when it is switched on. In the arguments of the tools this happens on every route. For the question and the answer it depends on where the request went:

| Where the request went | The question and the answer in the receipts |
|---|---|
| To the local model, because the request or its conversation was private | Hidden |
| To the cloud, on a route without a local model | Hidden. Not with `"mark": false`, and not in the answer to a compressed request |
| To the cloud, on a route with a local model: the check found nothing in the request | The answer stays as the cloud model wrote it |
| To the cloud, with [labels](private-requests.md#labels-in-place-of-private-data) in place of what is private | As the cloud saw them: `[IIN-1]`, `[PHONE-2]`. What the answer repeats beyond that is hidden |
| To the office's own model, on a `local` route | **Both stay as they are**, private data too |
| Nowhere: the [rules](rules.md) of a route to the cloud refused it | The question is hidden, but not with `"mark": false` |

The texts that come from [observation](observation.md) and from the [browser extension](browser.md) are always hidden.

### Answers that the gateway cannot read

The receipt then says `unparsed`. The client gets the answer as it came.

| The answer | What the receipt keeps |
|---|---|
| It is compressed, or it is neither JSON nor a stream of events | The size and the hash |
| It is one JSON document over 8 MiB | The size and the hash |
| It is a stream with an event over 4 MiB | Everything but that event |
| It has no `Content-Type`, and the gateway does not know that the client asked for a stream | The size and the hash |

The last case concerns Codex. Its API sends no `Content-Type` under a ChatGPT sign-in. The gateway reads such an answer as a stream when the request asked for one, and it cannot see that in a compressed request. So turn off `enable_request_compression` of Codex behind the gateway.

## Send the receipts to the store

On the gateway's disk the receipts are a file that somebody with enough rights can delete. In the [store](how-it-works.md) they get time-stamps and stay provable for years. The receipts are an ordinary source of the type [`receipt/v2`](receipts.md). The installers of the server can set this up: [Install on Linux](install-linux.md), [Install on Windows](install-windows.md). By hand, with the folders of a gateway that these installers set up:

1. Print the public key of the gateway:

   ```sh
   esgate -config gate.json -pubkey
   ```

2. Add the source to the [settings of the store](configuration.md#sources). `subject_field` makes the sender's name the subject, so that you can later open the receipts of one person:

   ```json
   {
     "name": "llm-gate",
     "content_type": "receipt/v2",
     "gateway_key": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
     "subject_field": "action",
     "retention_months": 24
   }
   ```

3. Set up a collector next to the gateway, as a service for this source: [on Linux](install.md#a-collector-host), or [on Windows](install.md#a-collector-host-on-windows) with `$src = "llm-gate"`. In its [settings](configuration.md#collector) give it a mask, `glob`, so that it reads the [rotated](#rotation) files too, and `from_start`, so that it begins with the first receipt. On Linux:

   ```json
   {
     "server": "https://store.office.example:8443",
     "ca": "server-ca.crt",
     "cert": "llm-gate.crt",
     "key": "llm-gate.key",
     "store_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
     "spool_dir": "/var/lib/escollect/llm-gate",
     "glob": "/var/lib/evidencestore/esgate/receipts/gate.jsonl*",
     "from_start": true
   }
   ```

   Put the key that `evidencestore init` printed in place of the letters `A`. On Windows write these values:

   ```json
   "spool_dir": "spool",
   "log": "log/escollect.log",
   "glob": "C:/ProgramData/evidencestore/esgate/receipts/gate.jsonl*"
   ```

4. Let the two programs read each other's folders. The collector reads the receipts, and the gateway reads the `spool_dir` of the collector to see what the store already has. In that folder the gateway sees only its own receipts that are not sent yet.

   - **On Linux** the files of a collector belong to its user only. Run the collector of the receipts as the user of the gateway (`User=` in its service unit).
   - **On Windows** the two services have accounts of their own. In PowerShell as administrator:

     ```powershell
     icacls "C:\ProgramData\evidencestore\esgate\receipts" /grant "NT SERVICE\escollect-llm-gate:(OI)(CI)R"
     icacls "C:\ProgramData\escollect\llm-gate\spool" /grant "NT SERVICE\esgate:(OI)(CI)R"
     ```

5. Name the `spool_dir` in the [settings of the gateway](gateway-settings.md#receipts), and restart it. On Linux:

   ```json
   "collector_spools": ["/var/lib/escollect/llm-gate"]
   ```

   On Windows:

   ```json
   "collector_spools": ["C:/ProgramData/escollect/llm-gate/spool"]
   ```

To see that the receipts arrive, ask a model one question, wait a few seconds, and look at the source in `evidencestore status`: [Check that it works](configuration.md#check-that-it-works).

## Rotation

When the receipts file reaches `rotate_mb` (64 MiB by default), the gateway renames it right after that receipt and goes on in a new file at the same path. The chain goes on too.

- The old file gets the time in UTC: `gate.jsonl.20261208-090000`, and `-2`, `-3` and so on within the same second.
- The gateway deletes an old file itself, once every collector in `collector_spools` has read it to its end and the store has acknowledged all of it. That is a minute or two after the rotation. It looks once a minute, in the files `state.json` and `files.json` of the collector.
- With a [rules file](rules.md), a file rotated today stays until the day ends. After a restart the gateway counts the requests of the day from it.
- While the store is down or the collector is stopped, old files wait. The log names a file that has waited for a day, once a day.
- Without `collector_spools` old files stay until you delete them.

The gateway never deletes:

- a file that it did not rotate itself, such as `gate.jsonl.1` or a `.gz`;
- a file that was there before the first start of a collector without `from_start`, because the store does not have its beginning;
- a file read by a collector with `file` in place of `glob`. Such a collector forgets a rotated file when it has read it, and the gateway cannot tell that it was sent.

On Windows, a program that holds the file open and does not let it be renamed delays the rotation to the next receipt, and a deletion to the next minute.

## A bundle for one employee

A [bundle](bundles.md) is a file that an auditor can check without the store. This one opens the receipts of one employee, from every route, and nobody else's:

```sh
evidencestore proof -config evidencestore.json -source llm-gate -subject ivanov \
  -from 2026-11-30T00:00:00Z -to 2026-11-30T12:00:00Z -out ivanov.json
```

The auditor checks it with the public keys of the store and of the gateway, and writes the receipts into a folder:

```sh
esverify -proof ivanov.json -store-key store.pub -tsa-trust tsa-root.crt -gateway-key gate.pub -bodies ivanov-receipts
```

One session of that employee is the receipts with its `session` in the body.

**Keep the window short.** The bundle carries every record that the gateway wrote in the window, those of the other people too, closed as encrypted evidence: about 3.5 KB for each record. A window of 48,000 records gave a bundle of 167 MB, and `esverify` checked it in 4 seconds with 600 MB of memory. At ten requests a second an hour is 72,000 records, about 250 MB. More numbers are in [Benchmarks](benchmarks.md#proof-bundles).

## Check that the receipts are intact

On the gateway's machine, `esreceipt` checks the signatures and the chain of a file:

```sh
esreceipt verify -gateway-key "$(esgate -config gate.json -pubkey)" -file receipts/gate.jsonl
```

It names every line that is not intact. The last line is the result:

```text
42 receipts of 1 gateway, 0 not intact
```

The exit code is 0 when all receipts are intact, 1 when one is not, and 2 when the command line is wrong. After a rotation check each file by itself. The check begins with the first line of the file, so it does not see whether an earlier file is missing.

The manager's page checks the signatures and the chain too, when it reads the files.

## What the receipts prove, and what they do not

A receipt proves who wrote it, not that it is true.

| They show | They do not show |
|---|---|
| That the gateway with this key wrote these lines, and nobody changed them since | That what the client said of itself is true: the program, the session, the subagent |
| That no line is missing between the first and the last one | That the end of the file was not cut off. For that the receipts go to the store |
| What the gateway saw: which text went to which model under whose token, and what came back | Who sat at the keyboard. A token names its owner, also when somebody else uses it |
| Whether a body that somebody presents is the one that was sent: its SHA-256 has to fit | Whether a certain file left the office. Only the hash of the whole request stands for it |

A request that never came to the gateway leaves nothing to find. What a bundle adds to this is in [What is proven](what-is-proven.md).

## If something goes wrong

| What you see | Why | What to do |
|---|---|---|
| Clients get `503`: `the gateway could not record the request and did not forward it; …` | The disk is full or fails, or the service may not write into the folder of the receipts or of the head | Read the log at `the request receipt was not written`. Free the disk |
| `the response receipt was not written: the gateway keeps it and writes it before its next receipt` in the log | The same, at the end of an answer | Free the disk before you restart the gateway |
| A request has no response receipt | The gateway died before the answer ended, or it stopped while the disk was full. Its log then names the request by `req` | Nothing brings the answer back. What left, and from whom, is recorded |
| `a rotated receipts file has waited for the collector for a day …` in the log | The store cannot be reached, the collector is stopped, or the file is older than the collector | Look at the collector. Delete such an old file by hand when you no longer need it |
| `what the collector has sent cannot be read from its spool_dir …` in the log | A wrong path in `collector_spools`, or the gateway may not read the folder | Correct the path or the rights: [step 4](#send-the-receipts-to-the-store) |
| `the receipts file could not be rotated …` in the log | On Windows, a reader holds the file | The gateway tries again after the next receipt. If it comes back all the time, find the reader |
| `a change of a settings file is not recorded yet …` in the log | The users file or the rules file has an error, and the services go on with the version before it | Correct the file. `esgate -check` names the error |
| `who changed a settings file cannot be read …` in the log | The service may not read `users.json.by` or `rules.json.by` | Give it the same rights as the file next to it. On Windows, run the installer of the server again |
| The log says that lines `claim this gateway, and none is signed with its key` | The gateway has a new or a wrong key, or somebody wrote into the file | Compare `-pubkey` with the key that the store knows |
| `esreceipt verify` names a line | Somebody changed the file, or a write was cut short | Compare the line with the store |

## Limits

- **A refused request leaves no receipt.** A request without a valid token, to a wrong path, or over the size limit never leaves the office. If it left a receipt, anyone who reaches the port could fill the journal. The log of the gateway names those without a valid token or access: the first 20 a minute, and the rest as one line with the count. Senders that the gateway does not know have one count, those it knows and turns away have another. A request that the rules refused does leave its receipts, because the gateway knows the person.
- **The gateway records the changes of its own two files.** An MCP server on another machine, with a rules file of its own, leaves no such receipts. Two changes within 10 seconds are one receipt, and a change that is taken back within that time is not seen.
- **Who allowed a tool call is known in [observation](observation.md) only.** Through the gateway passes what the model asked for. Whether the person allowed it and whether it succeeded, only the program on their machine knows.
- **A compressed request is not read.** Its receipt has a hash and no text.
- **Headers are not recorded.** A header that the client names in `Connection` does not reach the model API, and the gateway does not read it either. The receipt describes the request that left.
- **The receipts hold what people wrote.** Whoever can read the file reads the questions and the answers of everybody. Only the gateway, its collector and the manager's page need it.
- **The gateway writes receipts one at a time**, each flushed to the disk before the next.

## See also

- [Gateway receipts](receipts.md): the form of a line, the signature, the chain and the head
- [Settings of the gateway](gateway-settings.md#receipts): `max_text`, `rotate_mb`, `collector_spools`
- [The manager's page](manager-page.md): the same receipts in a browser
- [Configuration](configuration.md): the store and the collector
- [Proof bundles](bundles.md): how to make and check a bundle
