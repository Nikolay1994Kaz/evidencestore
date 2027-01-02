# A gateway in front of the model API: esgate

[← README](../README.md) · [All pages](README.md)

`esgate` stands between the AI clients of your employees and the APIs of the models. It lets the requests through and writes down who asked what, where it went and what came back. This page is for the administrator who wants to set it up, and for the manager who wants to know what it promises.

| Client | Format |
|---|---|
| **Claude Code** | Anthropic Messages |
| **Codex**, the CLI and the IDE extension, with an API key or signed in with ChatGPT | OpenAI Responses |
| **Other clients of the OpenAI API**: Open WebUI, IDE extensions, scripts | OpenAI Chat Completions or Responses |

A developer keeps their own login, API key or subscription, and the gateway forwards it. The gateway runs as a service on Linux and on Windows.

**On this page**

- [The way of a request](#the-way-of-a-request), [what the gateway promises](#what-it-promises), [routes](#routes)
- [Try it on one machine](#try-it-on-one-machine)
- [What do you want to do](#what-do-you-want-to-do): your task, and the page for it
- The parts in short: [installing](#install-the-gateway), [people and rights](#people-and-rights), [the employees' programs](#the-employees-programs), [without the gateway in between](#without-the-gateway-in-between), [private data](#private-data), [when the cloud does not answer](#when-the-cloud-does-not-answer), [the company's chat](#the-companys-chat), [what is recorded](#what-is-recorded)
- [Limits](#limits), [what was checked](#what-was-checked)

## The way of a request

```mermaid
flowchart LR
  C["Claude Code, Codex, the chat"] -->|request and token| G["esgate"]
  G -->|two receipts| R[("Receipts")]
  R --> V["Manager's page"]
  R --> S["Evidence store"]
  G --> A["Model API in the cloud"]
  G -->|private| L["The office's own model"]
```

The gateway looks at the token first, then at the [rules](rules.md), then for something [private](private-requests.md) in the request. It writes the first receipt before the request leaves, and the second one when the answer has ended. A private request goes to the office's own model only on a route that names one. A route of the chat can put [labels](private-requests.md#labels-in-place-of-private-data) in place of what is private. On any other route the request goes to the cloud as it is, and the receipts say so. The office's own model can also answer for the cloud [while the cloud does not](#when-the-cloud-does-not-answer).

## What it promises

- **A request is recorded before it leaves.** Its receipt is on the disk before the gateway forwards it. If the gateway cannot write the receipt, it answers `503` and sends nothing.
- **The client and the model see each other's bytes.** The body of a request, the sign-in (`Authorization`, `X-Api-Key`, `ChatGPT-Account-Id`), the headers `anthropic-*` and `openai-*`, the stream of the answer, its headers and the errors pass as they are. The gateway changes the body of a request to the cloud on one kind of route only: [with labels](#what-the-gateway-changes-in-a-request).
- **The answer is streamed, not held.** Each event reaches the client as it arrives.
- **Every answer has an outcome on record.** The second receipt is written when the answer ends, breaks off or never comes, and it says which.
- **One employee, one bundle.** The receipts carry the name of the sender. A [bundle](gateway-receipts.md#a-bundle-for-one-employee) for one person opens everything that this person asked, on every route, and nothing of anyone else's.

What it does not promise is in [Limits](#limits).

### What the gateway changes in a request

It takes out some headers:

- its own ones, with the token or the name of the sender;
- `Accept-Encoding`: the gateway reads the answer as it passes, so it asks for it uncompressed;
- those in which a service such as Open WebUI names a person: `X-OpenWebUI-*`, and the ones that the [users file](people-and-tokens.md#a-service-that-signs-people-in-itself) names for the service;
- `Forwarded`, `X-Forwarded-For`, `X-Forwarded-Host` and `X-Forwarded-Proto`, and any header that the client names in `Connection`.

A proxy in front of the gateway may add others, such as `X-Forwarded-Port`, `X-Real-IP` or `Via`. These pass. The path that leaves is the one from the table of the route, not the one that the client sent.

On a route of the chat with [`labels`](private-requests.md#labels-in-place-of-private-data), and only when something private is found, the body itself changes: labels stand in the place of the values, and a line for the model says what they are. In the answer the values are back. Every other byte stays as it was.

At the office's own model three more things can differ:

- A request that goes there in place of the cloud goes without the client's keys and tokens. The gateway sends the key of the local model instead.
- With [`private_model`](private-requests.md#ollama-without-litellm), the request names the local model. Its receipt keeps the name that the client asked for.
- With [`chat_note`](chat.md#what-the-chats-people-are-told), an answer in the chat that this model gave in place of the cloud ends with a note of the gateway. The receipt keeps the answer as the model gave it.

## Routes

The first part of a path on the gateway names the route. The client gets the address of the gateway with the route as its base URL, in place of the API's own address, and needs nothing else.

| Route | Where it leads | For |
|---|---|---|
| `/anthropic` | `https://api.anthropic.com` | Claude Code |
| `/openai` | `https://api.openai.com/v1` | Clients with an OpenAI API key, Codex among them |
| `/chatgpt` | `https://chatgpt.com/backend-api/codex` | Codex signed in with ChatGPT |

So `https://gate.office.example:8443/openai/chat/completions` reaches `https://api.openai.com/v1/chat/completions`. Only the paths that the gateway knows pass. Any other path gets `404`.

You can add routes, such as one to a model on the office's own server. Full page: [Settings of the gateway](gateway-settings.md#routes).

## Try it on one machine

You need `esgate` and `esreceipt` on your `PATH` ([Install](install.md)), and Claude Code. The trial needs no certificate and no list of people.

1. Make a folder, a key and the settings.

   On Linux:

   ```sh
   mkdir -p ~/gate-try/keys ~/gate-try/receipts && cd ~/gate-try
   esreceipt keygen -key keys/gate.key
   cat > gate.json <<'EOF'
   {"listen": "127.0.0.1:8787", "receipts": "receipts/gate.jsonl", "key": "keys/gate.key"}
   EOF
   ```

   On Windows, in PowerShell:

   ```powershell
   mkdir $HOME\gate-try\keys, $HOME\gate-try\receipts; cd $HOME\gate-try
   esreceipt keygen -key keys\gate.key
   '{"listen": "127.0.0.1:8787", "receipts": "receipts/gate.jsonl", "key": "keys/gate.key"}' | Set-Content -Encoding ascii gate.json
   ```

   `keygen` prints the public key of the gateway, 64 hex characters.

2. Start the gateway:

   ```sh
   esgate -config gate.json
   ```

   When its log says `esgate is listening`, it is ready. Two warnings before that line are right for a trial: the sender's name is the client's word, and no collector reads the receipts. Leave this window open.

3. In another window, start Claude Code through the gateway, and ask it something.

   On Linux:

   ```sh
   ANTHROPIC_BASE_URL=http://127.0.0.1:8787/anthropic ANTHROPIC_CUSTOM_HEADERS="x-es-user: $USER" claude
   ```

   On Windows:

   ```powershell
   $env:ANTHROPIC_BASE_URL = "http://127.0.0.1:8787/anthropic"; $env:ANTHROPIC_CUSTOM_HEADERS = "x-es-user: $env:USERNAME"; claude
   ```

   For Codex, take the settings of [Codex](employees-machines.md#codex) without a users file, with `http://127.0.0.1:8787/chatgpt` as `base_url`.

4. Check the receipts. Every request has added two lines to `receipts/gate.jsonl`, and one question can take several requests.

   On Linux:

   ```sh
   cd ~/gate-try
   esreceipt verify -gateway-key "$(esgate -config gate.json -pubkey)" -file receipts/gate.jsonl
   ```

   On Windows:

   ```powershell
   cd $HOME\gate-try
   esreceipt verify -gateway-key (esgate -config gate.json -pubkey) -file receipts\gate.jsonl
   ```

   The last line of the check says that all of them are intact:

   ```text
   8 receipts of 1 gateway, 0 not intact
   ```

To see these requests in a browser, start the [manager's page](manager-page.md#set-it-up) on the same file.

In this trial the sender's name is what the client says of itself in `x-es-user`. That is why it works on a loopback address only: on any other address the gateway refuses to start without a users file. In an office each person has a [personal token](people-and-tokens.md).

## What do you want to do

| You want to | Page |
|---|---|
| **Set it up** | |
| Try it alone, on one machine | [Try it on one machine](#try-it-on-one-machine) |
| Install it for an office | [Linux](install-linux.md), [Windows](install-windows.md), [Docker](install-docker.md) |
| Begin with a journal only, with nothing in the way of the agents | [Observation](observation.md) |
| Change a setting, add a route, check the settings file | [Settings of the gateway](gateway-settings.md) |
| **People** | |
| Add an employee, renew a token, close the access of somebody who leaves | [People and tokens](people-and-tokens.md) |
| Say who may use which route, and how many requests or tokens a day | [Rules](rules.md) |
| Set up an employee's machine for Claude Code and Codex | [Employees' machines](employees-machines.md) |
| Set up all machines of a Windows domain | [Group policy](group-policy.md) |
| Give everyone a chat in the browser | [The company's chat](chat.md) |
| **Data** | |
| Keep passwords, personal numbers and customers' names out of the cloud | [Private requests](private-requests.md) |
| Get a message when something private went to the cloud | [Get an alert](private-requests.md#get-an-alert) |
| Keep people working while the cloud does not answer | [When the cloud does not answer](#when-the-cloud-does-not-answer) |
| See what people send on the sites of ChatGPT, Claude and others | [The browser](browser.md) |
| **Look and prove** | |
| See who asked what, and where it went | [The manager's page](manager-page.md) |
| See what the agents did for one task of your tracker | [Task numbers](task-numbers.md) |
| Keep the receipts for years and show them to an auditor | [Receipts of the gateway](gateway-receipts.md) |
| Watch the gateway itself | [Monitoring](monitoring.md) |
| Know how many requests one gateway carries | [Benchmarks](benchmarks.md#the-gateway-under-load) |

The rest of this page says in short what each part is.

## Install the gateway

### On Linux

Scripts install the office server, one run each. `install-server.sh` installs the gateway and the manager's page as systemd services, `install-chat.sh` the employees' chat, `install-mcp.sh` a server for a database, for 1C or for a system with an HTTP API, and `install-store.sh` the evidence store. Full page: [Install on Linux](install-linux.md).

### On Windows

The gateway and the manager's page run as Windows services, each under an account of its own. The programs come with the releases. Check each one by its attestation or its SHA-256 before you run it. Full page: [Install on Windows](install-windows.md).

### In one run

On Windows, `install-server.ps1` installs the gateway and the manager's page in one run, in PowerShell as administrator. With a bundle from the store it installs the collector of the receipts too. It closes the folders to other users of the machine and opens the ports in the firewall. Full page: [Install on Windows](install-windows.md).

### By hand

You can do the same on Windows without the script, command by command: the folders, their access lists, the services. Full page: [Install on Windows](install-windows.md).

### In Docker

The image `ghcr.io/nikolay1994kaz/evidencestore` holds the gateway and the manager's page. The settings, the key and the receipts stay in a folder on the host. Stop the gateway with `docker stop -t 40`, so that the answers in flight can end and get their receipts. Full page: [Install in Docker](install-docker.md).

### A certificate from Let's Encrypt

If the server has a public DNS name, certbot gets a certificate that every system and browser trusts, and the employees' machines need no CA. The server does not have to be reachable from the internet, because a DNS record proves the domain. Full page: [Install on Linux](install-linux.md).

### Settings

The gateway reads one JSON file. The smallest one has three keys: `listen`, `receipts` and `key`. `esgate -config gate.json -check` says whether the gateway can start with the file, and what is switched on. Full page: [Settings of the gateway](gateway-settings.md).

## People and rights

### Who sent it: personal tokens

Each person has a token, and the users file says whose it is. The token names the sender on every receipt, and only people with this gateway in their `access` get in. Without a users file the sender's name is the client's word, and the gateway listens on a loopback address only. Full page: [People and tokens](people-and-tokens.md).

### Rules

A rules file narrows what the users file allows: which routes a person, a department or a group may use, and how many requests or tokens a day. The first rule that fits decides, and the gateway refuses a request that no rule lets through. Without a rules file, everyone on the list with this gateway in their `access` may use every route. Full page: [Rules](rules.md).

### One file for the gateway and the databases

The servers that let agents into PostgreSQL, 1C and other systems take their rules from the same file. So one file says what a person may do with the models and in each system. Full page: [Rules](rules.md).

### Task numbers

When a person names a task, such as `PAY-142`, the gateway writes its number into the receipts of the session. You then see which requests and which actions in the databases a task took. Full page: [Task numbers](task-numbers.md).

## The employees' programs

### On the developers' machines

One program, `essetup`, sets up a machine for Claude Code and Codex. It takes the address of the gateway and the person's token from a small file that `esgate users add` makes. On Windows a double click is enough. Full page: [Employees' machines](employees-machines.md).

### An employee's Linux machine

The person who works there runs `sudo ./essetup`. The program makes the system trust the gateway's certificate, and writes the settings of Claude Code and Codex. Full page: [On Linux](employees-machines.md#on-linux).

### Claude Code

Claude Code takes the address of the gateway and the token from its managed settings, which a developer cannot override: `ANTHROPIC_BASE_URL` and `ANTHROPIC_CUSTOM_HEADERS`. Full page: [Claude Code](employees-machines.md#claude-code).

### The Claude app

The Claude desktop app, signed in with an account, sends its chats to Anthropic itself and takes no gateway address. People with a subscription use Claude Code in a terminal or in VS Code instead. With an API key, the app has a mode that goes through a gateway. Full page: [The Claude app](employees-machines.md#the-claude-app).

### Codex

The CLI and the IDE extension read one file, `config.toml`. A model provider in it leads to `/chatgpt` for a ChatGPT sign-in, or to `/openai` for an API key. Full page: [Codex](employees-machines.md#codex).

### Other clients of the OpenAI API

Give the client `https://gate.office.example:8443/openai` where it had `https://api.openai.com/v1`, and the person's token in the header `x-es-token`. The gateway refuses a client that cannot send the header. Full page: [Other clients of the OpenAI API](employees-machines.md#other-clients-of-the-openai-api).

### Many machines: a group policy

In a Windows domain, a policy sets up the employees' machines. The person sees no window, and nobody has to visit the machine. Full page: [Group policy](group-policy.md).

### A certificate the machines trust already

With a certificate from the company's own CA or from Let's Encrypt, the machines need nothing. Otherwise a policy gives them the CA that made the gateway's certificate. Full page: [A certificate the machines trust already](group-policy.md#a-certificate-the-machines-trust-already).

### The settings: a logon script

At each sign-in to Windows a script runs `essetup` as the person, without administrator rights. It takes the file that has the person's sign-in name. Full page: [The settings: a logon script](group-policy.md#the-settings-a-logon-script).

## Without the gateway in between

### Observation only

Claude Code and Codex go to their models themselves and send the gateway their own log, and the gateway writes receipts from it. It holds nothing up and refuses nothing. When the gateway is down, the agents go on, and what they do then is not recorded. Full page: [Observation](observation.md).

### The browser: what is sent on AI sites

What people type into ChatGPT, Claude, Gemini, DeepSeek or Copilot in a browser does not pass the gateway. An extension for Chrome and Edge tells the gateway what was sent there. It records, and stops nothing. Full page: [The browser](browser.md).

## Private data

### Private requests to a local model

On a route with a local model, the gateway looks in every request for something private: a password, an IIN, a card number, a customer's name. Such a request goes to the office's own model, and the cloud never gets it. The person gets an answer all the same. Full page: [Private requests](private-requests.md).

### Labels for an office without a local model

The chat of an office without a video card asks a model in the cloud alone. There the gateway puts labels such as `[IIN-1]` in place of what is private, and the real values back into the answer. Full page: [Labels in place of private data](private-requests.md#labels-in-place-of-private-data).

### The company's lists and templates

`esgate fingerprint` turns the lists of customers and contracts and the texts of templates into a file of salted hashes. By this file the gateway finds the names, the numbers and the templates in a request, and it does not keep them as text. Full page: [The company's lists and templates](private-requests.md#the-companys-lists-and-templates).

### What went to the cloud all the same

Without a local model and without labels, in observation and on AI sites, something private does reach the cloud. The receipts and the manager's page say what it was, and an alert can come to a messenger. Full page: [What went to the cloud all the same](private-requests.md#what-went-to-the-cloud-all-the-same).

## When the cloud does not answer

The API of a model can be out of reach, or it can refuse everybody because it is overloaded. A route with `"when_down": "local"` then sends its requests to the office's own model, the one that gets the [private requests](private-requests.md). Without this setting the client gets the error.

### Turn it on

The route needs a local model first (`private`): [Set up a local model](private-requests.md#set-up-a-local-model). Then add one key in the [settings](gateway-settings.md#routes), or let the installer do it:

```json
{"path": "/anthropic", "api": "anthropic", "upstream": "https://api.anthropic.com", "private": "http://127.0.0.1:4000", "when_down": "local"}
```

| Where | How |
|---|---|
| The routes of Claude Code and Codex, on Linux | `sudo ./install-server.sh --local-when-down`. `--no-local-when-down` turns it off |
| The same on Windows | `install-server.ps1 -LocalWhenDown on`, or `off` |
| The [chat](chat.md#the-cloud-for-the-chat) | It is on when `install-chat.sh` adds the cloud to a chat. `--no-local-when-down` turns it off. A chat whose cloud was there before this setting keeps it off until you give `--local-when-down` |
| `install.sh`, `install.cmd` | The installer asks when you give it a model of the office. In the answers file it is `when_down` in `[model]` |

`esgate -check` then says it on the route:

```text
route /anthropic -> https://api.anthropic.com, private requests -> http://127.0.0.1:4000, and every request while api.anthropic.com does not answer
```

### What counts as no answer

| What happens | What the gateway does |
|---|---|
| **There is no connection to the API**: no such name, nobody at the address, no TLS, a proxy that refuses | The whole route is down at once. If the network gives no sign at all, the first request finds that out in 10 seconds, or in 40 over a connection that was open. The gateway then tries to connect by itself: at once, every 3 seconds, and after 20 seconds every 15. It sends no data and no key that way. The cloud is back as soon as a connection opens |
| **The API refuses to work now**: `502`, `503`, `504`, `520` to `526`, `529`, `530`, or an overload that it reports in a stream before the answer begins. A connection that breaks before the answer counts too | The gateway does not show the refusal and asks again by itself. The third refusal in a row, with no answer in between and at most 5 minutes from one to the next, means that **this model** is down for everybody. Connections that break at the same moment count as one refusal. The other models of the route work on |
| **Any other answer**: `400`, `401`, `403`, `404`, `413`, `429`, `500` | It passes as it came. A wrong key or a used-up quota is for the person to see, and a `500` may come from one request alone. It neither starts nor ends an outage |

A model that is down is still asked, to see whether it is back: with one question of the chat in 30 seconds, and with the first request of every new conversation of an agent. It has 15 seconds to begin the answer when it comes as a stream. Its first answer ends the outage.

### What people see

| Who asks | While the cloud does not answer | When it is back |
|---|---|---|
| The [chat](chat.md), and other clients of Chat Completions | A question that the API refuses is asked once more, a second later. Then the office's own model answers. When the refusal took more than 5 seconds, the connection breaks, or the model or the route is already down, it answers at once. In the chat a note under the answer says so | The next question goes to the cloud |
| Claude Code and Codex | The gateway holds the request for up to 20 seconds and asks the cloud again: after a second, after two more, then every 3 seconds. The person sees no error, only a slower answer. If the cloud does not come back, the office's own model answers. An outage that has already lasted 20 seconds is not waited for | A conversation that the office's own model has answered stays with it to its end. A new one goes to the cloud. Each subagent of Claude Code is a conversation of its own |

**Why an agent waits and then stays.** From then on the conversation carries the answers of the office's own model, and the cloud may refuse such a history. A break of a few seconds should not cost a person the cloud for the rest of the day. To go back to the cloud, the person starts a new conversation.

**What does not change:**

- **A private request never goes to the cloud**, also when the office's own model does not answer.
- **The [rules](rules.md) hold.** Whoever may not use the route is refused then too. An answer of the office's own model does not count against the limit of the day. Whoever has used up the limit gets it too, and at once, when the gateway has noticed that the cloud is down.
- **The model gets what it gets with a private request**: its own key and its own name, and no credentials of the client.

**What is recorded.** However many times the gateway asked the cloud, it is one request in the journal, and its receipt says how many: `tries`. The answer in its place is a second request with receipts of its own. It says why the office's own model answered, and names the first: [`down`](gateway-receipts.md#an-answer-in-place-of-the-cloud). The [manager's page](manager-page.md#where-a-request-went) shows «облако не отвечало» (the cloud did not answer).

**Who is told.** With [`notify`](gateway-settings.md#alerts) in the settings, a message comes when the cloud, or one model of it, has been down for a minute, and another one when it answers again. Prometheus has [`esgate_cloud_down`](monitoring.md#the-gateway-for-ai-models). Both work without `when_down` too.

### Before you rely on it

- **Ask the office's own model yourself**, from the chat and from Claude Code or Codex: a small model may not finish the work of an agent ([Choose the model](private-requests.md#choose-the-model)).
- **It gets the questions of everybody at once.** A model that answers one request at a time makes the others wait. With `max_local_requests` the gateway keeps [the queue](gateway-settings.md#the-queue-to-your-own-model): private requests go first, and nobody waits longer than a minute without being told that the model is busy.
- **Name the cloud's models in the chat** (`--cloud-model`). Open WebUI asks for the list of the models when somebody opens the page, and a model that is not in the list cannot be asked. The gateway remembers the last list and gives it while the cloud is down, but not after a restart.
- **Try it.** Give the gateway one more route with an address that nobody answers, restart it, and ask that route a question. The answer comes from the office's own model. With a [rules file](rules.md) the route needs a rule too.

  ```json
  {"path": "/try", "api": "openai", "upstream": "http://127.0.0.1:9/v1", "private": "http://127.0.0.1:4000/v1", "when_down": "local"}
  ```

What it does not do is in [Known limitations](limitations.md#the-gateway-of-models).

## The company's chat

### Open WebUI

Open WebUI is a chat in the browser that runs on a server of the office. It signs the employees in and names each one to the gateway by email, so their questions are recorded under their names. Nothing is installed on their machines. Full page: [The company's chat](chat.md).

### The chat in one run

`install-chat.sh` installs Open WebUI on the machine of the gateway and connects the two. The machine needs Docker, and the office needs a model of its own. Full page: [The chat in one run](chat.md#the-chat-in-one-run).

### People register themselves

With `--signup` the chat has a registration form, and the administrator approves each new account. The chat does not check that an email belongs to the person who typed it. So approve only people who told you themselves that they registered. Full page: [People register themselves](chat.md#people-register-themselves).

### People without an entry, and groups of Open WebUI

With `domain` in its entry of the users file, the chat may also name people who have no entry there, by an email of that domain. Their rights come from their groups in Open WebUI. Full page: [People without an entry, and groups of Open WebUI](chat.md#people-without-an-entry-and-groups-of-open-webui).

### The cloud for the chat

Everyone may ask the office's own model, and one group of Open WebUI also the cloud, up to a number of questions a day. A private question goes to the office's own model and is not counted. Full page: [The cloud for the chat](chat.md#the-cloud-for-the-chat).

### What the chat's people are told

Three settings decide what an employee reads in the chat: a short sentence when the gateway refuses a question, whom to ask then, and a note under an answer that the office's own model gave in place of the cloud. Full page: [What the chat's people are told](chat.md#what-the-chats-people-are-told).

### The databases in the chat

A model in the chat can work with the databases and 1C through the server `esmcp`. The chat names the person behind each call, and the server acts by that person's rules and limits and records the call under their name. Full page: [The databases in the chat](chat.md#the-databases-in-the-chat).

## What is recorded

### The receipts

A receipt is a signed line. The gateway writes two for each request, and they hold the new text of the person, the answer and the tool calls. The rest of the conversation and the files that the agent read are there as sizes and hashes only. Full page: [Receipts of the gateway](gateway-receipts.md).

### To the store

On the gateway's disk somebody with enough rights can delete the receipts. A collector sends them to the evidence store, where they get time-stamps and stay provable for years. Full page: [Send the receipts to the store](gateway-receipts.md#send-the-receipts-to-the-store).

### For a manager

`esview` is a web page over the receipts: who asked what, where it went, what came back. It checks the signature and the chain of every receipt. Each manager sees the departments that the users file gives them. Full page: [The manager's page](manager-page.md).

### Tasks

The tab «Задачи» (tasks) shows each task number with its people, sessions, tokens and refusals, and a page for each task with its requests and actions. Full page: [Task numbers](task-numbers.md#what-the-managers-page-shows).

### Everyone's own journal

With `own_journal`, every employee can open the page with the token they have, and see their own requests, those of their agents, and nobody else's. Full page: [Everyone's own journal](manager-page.md#everyones-own-journal).

### What agents did in the databases

The tab «Действия в базах» (actions in the databases) shows what agents did in PostgreSQL, in 1C and in systems with an HTTP API, from the receipts of the servers between them. Full page: [What agents did in the databases](manager-page.md#what-agents-did-in-the-databases).

### The list in Postgres

Without a database the page keeps the latest 200,000 requests in memory. With `postgres` it keeps months of them and finds words in the whole question and answer. Full page: [The list in Postgres](manager-page.md#the-list-in-postgres).

## Limits

- **A token names its owner, not the person at the keyboard.** A request with a token that somebody copied or borrowed is recorded under the owner's name.
- **The gateway knows only what passes it, and what a client in observation or the browser extension tells it.** A client that is not set up leaves nothing. Claude Code and Codex also make a few requests of their own past any gateway, such as sign-in and updates.
- **Nothing is refused for its content.** Something private goes to the office's own model, or it goes to the cloud and is marked.
- **It speaks two formats**, Anthropic Messages and OpenAI (Chat Completions and Responses). Gemini's own API and the WebSocket transport of Codex are not served.
- **A receipt is not the conversation.** It does not say which file left the office. If the gateway dies in the middle of an answer, the second receipt is missing.

The full list is in [Known limitations](limitations.md#the-gateway-of-models).

## What was checked

The gateway ran against stand-ins of the model APIs and, for short sessions, against real ones: Codex signed in with ChatGPT, Claude Code with a Claude subscription, and Gemini with an API key. Claude Code and Codex with an API key, long sessions, and a whole office on the real APIs were not checked. Before a pilot, read [How it was tested](testing.md#what-is-not-tested). The single checks by date are in the [testing log](testing-log.md).

## See also

- [How it works](how-it-works.md): the gateway, the store and the proof together
- [The manager's page](manager-page.md): the receipts in a browser
- [PostgreSQL and an MCP server](postgres.md): what agents do in the databases, under rules
- [What is proven](what-is-proven.md): what a bundle shows and what it does not
- [Known limitations](limitations.md)
