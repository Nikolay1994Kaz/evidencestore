# The company's chat (Open WebUI)

[← README](../README.md) · [All pages](README.md)

[Open WebUI](https://github.com/open-webui/open-webui) is a chat in the browser that runs on a server of the office. Employees sign in to it, and it sends their questions to a model through the [gateway](llm-gateway.md). Each question is in the journal under the employee's name, and nothing is installed on their machines. This page is for the administrator who installs the chat and decides who may ask which model.

**On this page**

- [How it works](#how-it-works)
- [Before you start](#before-you-start)
- [The chat in one run](#the-chat-in-one-run)
- [The cloud for the chat](#the-cloud-for-the-chat)
- People: [accounts](#people-and-groups), [people without an entry](#people-without-an-entry-and-groups-of-open-webui), [people who register themselves](#people-register-themselves)
- [Documents and knowledge bases](#documents-and-knowledge-bases)
- [What the chat's people are told](#what-the-chats-people-are-told)
- [The databases in the chat](#the-databases-in-the-chat)
- [Change, update and remove](#change-update-and-remove)
- [Reference: install-chat.sh](#reference-install-chatsh)
- [Open WebUI by hand](#open-webui-by-hand)
- [If something goes wrong](#if-something-goes-wrong)
- [Limits](#limits)

## How it works

```mermaid
flowchart LR
  B["Browser"] --> W["Open WebUI"] --> G["Gateway"]
  G -->|"/local"| L["The office's own model"]
  G -.->|private| L
  G -->|"/cloud"| C["Model in the cloud"]
  %% The empty node at the end keeps GitHub's buttons off the last box.
  L & C ~~~ Z[" "]
  style Z fill:none,stroke:none
```

- **Everyone** in the chat may ask the office's own model.
- **One group** of the chat may ask the cloud, up to a number of questions a day for each person.
- **A private question** to the cloud goes to the office's own model instead ([Private requests](private-requests.md)).
- **While the cloud does not answer**, the office's own model answers the questions to it ([While the cloud does not answer](#while-the-cloud-does-not-answer)).
- **The journal.** In the gateway's [users file](people-and-tokens.md) the chat is a *service* named `webui`. With each request it names the employee by email, and the receipt is under that employee's name, with `"via": "webui"`. The [manager's page](manager-page.md) marks these rows «через чат» (through the chat).

## Before you start

You need, on one Linux machine:

- the gateway, installed with a name: `install-server.sh --name` or `--letsencrypt` ([Install on Linux](install-linux.md)). The chat calls the gateway by the name in its certificate;
- Docker (Debian, Ubuntu: `apt install docker.io`);
- the office's own model, which speaks Chat Completions: Ollama, LiteLLM, vLLM. Without TLS it has to be on this same machine.

**The certificate.** The employees' browsers have to trust the server's certificate. With Let's Encrypt they do. If the installer made the certificate, a Windows machine that `essetup` [set up](employees-machines.md) trusts it. Give `office-ca.crt` to any other machine.

**A limit on the answer.** A small model can loop. Without a limit it answers until the person closes the page, while everyone else waits. Set the limit in the model's own settings:

| Model server | Setting |
|---|---|
| Ollama | `PARAMETER num_predict 2048` in the model's Modelfile |
| LiteLLM | `num_predict` of the model |
| llama-server | `-n 2048` |

Do not set it in the chat (`max_tokens` of `DEFAULT_MODEL_PARAMS`). There it holds for the cloud's models too, and a model that reasons before it answers may have nothing left for the answer.

## The chat in one run

1. Run the installer as root. `--model` names a model to show in the chat; give it once for each model:

   ```sh
   sudo ./install-chat.sh --admin admin@office.example --local-model http://127.0.0.1:11434 --model qwen3:8b
   ```

   Without `--model` the chat shows every model the local model lists. Ollama lists its embedding models too (`bge-m3`, `nomic-embed-text`), and those cannot chat.

2. Read the last lines. The password is shown this one time:

   ```text
   The chat:          https://gate.office.example   log: journalctl -u eschat
   Its administrator: admin@office.example, password (shown only now; change it after the first sign-in): …
   The models:        the office's own at http://127.0.0.1:11434 (the chat shows qwen3:8b); a new conversation starts with qwen3:8b
   In the chat:       Settings > Users: add the people (their emails end with @office.example)
   ```

3. Open the port 443 to the office's machines in the server's firewall. The installer opens no port.
4. Sign in as the administrator and change the password.
5. Add the people in Settings > Users.

### Check that it works

1. Sign in as one of the people and ask a question. The office's model answers.
2. Open the [manager's page](manager-page.md). The question stands there under that person's name, with the mark «через чат».

At its end the installer checks the same path itself. It waits for the chat, checks that the certificate names the chat, and on the first run signs in as the administrator and asks for the list of models. That list comes through the gateway. An empty list, a wrong name or a chat that does not start ends the installer with an error that says which.

### What the installer sets up

| Part | What it does |
|---|---|
| Open WebUI | A container under systemd, the service `eschat`, from the version the gateway was checked with. It serves HTTPS itself, with the server's certificate, on port 443. The log: `journalctl -u eschat` |
| The users file | The service `webui`, with a token that works from this machine only. It may name every person with an email of the administrator's domain |
| The gateway | The route `/local` to the office's model, and the sentences for the chat's people. The routes that were there stay, each open to everyone as before |
| The rules | `/etc/evidencestore/rules.json`: the office's model for everyone the gateway lets in. See [Rules](rules.md) |
| The chat's settings | See [Files](#files) |

The gateway is restarted only when its settings changed. If the gateway would refuse the new settings, the installer takes them back and restarts nothing.

Open WebUI needs no internet. The installer copies the models of the image into the chat's data, and the chat looks for no new versions (`OFFLINE_MODE=True`).

Some of Open WebUI's own behaviour is changed on purpose:

- **Everyone sees every model.** The gateway's rules decide who may ask which, and a person they do not let through reads the gateway's sentence.
- **One model at a time.** Employees cannot use Compare, which sends a question to two models at once, to the cloud too. Administrators keep it. A group has its own copy of the permissions: in a group that was made before the installer set this, turn off "Allow Multiple Models in Chat".
- **The model of a new conversation** is the first `--model`, or `--default-model`. Open WebUI forgets another choice when the page is loaded again. A person keeps their choice with "Set as default" under the model's name.
- **No translation by the browser.** The page tells the browser not to translate it. A translated page stops showing what changes on it, such as the model that is chosen. Open WebUI has a Russian interface of its own and takes the language of the browser.
- **Open WebUI's own tools are off** (notes, past conversations, a calendar and others). Open WebUI describes them to the model in every question, about 4,000 tokens. That is the whole window of a small model, and the question itself falls out of it. `--builtin-tools` turns them on for models with a large window.

To give the tools to one model with a large window, such as the cloud's, leave the option alone. In Settings > Models > the model, set Function Calling to "Native" in Advanced Params and turn Builtin Tools on. What is set for a model there wins over the installer's setting.

## The cloud for the chat

1. Run the installer again with the cloud's options, or give them at the first run:

   ```sh
   sudo ./install-chat.sh --cloud https://api.openai.com/v1 --cloud-key openai.key --cloud-model gpt-5.2 \
       --private-model qwen3:8b --cloud-group Staff --cloud-limit 50
   ```

2. In the chat, open Settings > Groups, make a group with exactly this name, `Staff`, and put into it the people who may ask the cloud.

3. Ask the gateway what a person may do:

   ```sh
   sudo esgate policy can -config /etc/evidencestore/esgate/gate.json -name ivanov@office.example -group Staff
   ```

   ```text
   ivanov (ivanov@office.example, not on the users list: webui names them by the domain office.example; no department; groups of the service Staff), rules version 1a2b3c4d5e6f:
     …
     /local: rule 2, the model on the office's own server
     /cloud: rule 1, 50 requests a day, what is found private goes to the local model
   ```

   For a person outside the group, the last line reads `/cloud: refused: no rule lets ivanov use it`.

`--private-model` is the office's model that answers instead of the cloud: for what is private in a question, for the titles of the conversations there, and for everything while the cloud does not answer.

### What counts as a question

- **A question of a person counts once.** With each question Open WebUI asks the model for a title, for tags and for follow-up questions: four requests where the person asked one. The gateway sends those three to the office's model and does not count them. Their receipts have `"task": true`, and their `class` is Open WebUI's name for them, such as `title_generation`.
- **A question with something private does not count.** The office's model answers it, also when the day's limit is used up. The rest of that conversation stays with the office's model for `sticky_hours`, 24 by default.
- **A question over the limit is refused** with `403` and a sentence for the employee. The count starts again at midnight by the gateway's clock.

In the chat, a private question is answered under the name of the cloud's model. A note under the answer says that the office's model answered ([What the chat's people are told](#what-the-chats-people-are-told)).

### While the cloud does not answer

The API of the cloud can be out of reach or overloaded. The office's own model then answers in its place, with a note under the answer, and the next question after the cloud is back goes to the cloud again. Such an answer does not count against the limit, and it comes when the limit is used up too. A person outside the group is refused as before.

An overloaded cloud is asked once more, a second later, before the office's own model answers. What counts as no answer is in [When the cloud does not answer](llm-gateway.md#when-the-cloud-does-not-answer).

This is on from the run that adds the cloud. A chat whose cloud was there before this setting keeps it off until you ask for it:

```sh
sudo ./install-chat.sh --local-when-down
```

`--no-local-when-down` turns it off. Name the cloud's models with `--cloud-model`: they then stay in the chat's list also when the gateway was restarted while the cloud was down.

## People and groups

| Who | What they need | Where their rights come from |
|---|---|---|
| A person on the users file, with `email` | The same email in the chat, and `llm` in `access` | The rules: their name, department and groups. Their receipts are under the login they also have for Claude Code and Codex |
| A person who is not on the users file | An email of the service's `domain` | The rules: the groups they have in the chat |

Both the service and a person on the users file must be let in. Taking `llm` from a person's `access` closes the chat to them within 10 seconds, while it works for everyone else. The gateway's `max_requests_per_person` counts for each person, not for the whole chat.

**Whoever runs Open WebUI can speak for anyone.** The service's token lies in Open WebUI's settings, and its administrators see it. An administrator can also add a Function, which is Python that runs on the server, and send requests from there. Give the administrator's role only to those who administer the gateway. Do not give the users the right to make Tools (`USER_PERMISSIONS_WORKSPACE_TOOLS_ACCESS`, off by default).

### People without an entry, and groups of Open WebUI

With `domain` on its line, the service may name people who are not on the users file, by an email of that domain. The installer sets this up with the domain of the administrator's email (`--domain` names another).

- **The name** in the receipts is the email before the @, in lower case: `ivanov@office.example` is `ivanov`. The person's email is in the receipt too. The person has no department, so only a manager who sees all departments (`"sees": ["*"]`) sees them on the manager's page.
- **Who is refused:** an email of another domain; a name with other characters than Latin letters, digits and `. _ -`; a name that belongs to somebody else on the users file or to a service.
- **To close the chat to such a person,** make their account pending in the chat, or take them out of the group. Taking their line off the users file does not close it: their email is of the domain, so the service lets them in as a person without an entry. You can also keep their line, with an `access` without `llm`.

**The groups.** Open WebUI names a person's groups with each request, inherited ones too, and the rules give a group its routes (`service_groups`, see [Rules](rules.md)). Give a group a name without a comma and without a `%`: the gateway cannot read others for sure, and then takes the person as one without groups. In `service_groups` such a name is an error. The groups count only in requests that the service sends: a client with a personal token cannot claim them. The receipts keep `groups` and `group_ids` as the service named them.

### People register themselves

With `--signup` the sign-in page has a registration form: a name, an email, a password. The setting stays until `--no-signup`.

1. The person registers. The account is *pending*, and the chat refuses their questions.
2. The administrator opens Settings > Users, presses the role of the new account, chooses "user" and saves.
3. To let the person ask the cloud, the administrator puts them into the group.

Making an account pending again closes the chat at once, for an open session too.

**Open WebUI does not check that the email is the person's own.** Anyone who can open the page can register the address of a colleague who has no account yet. After the approval, the journal shows their questions under that colleague's name. Approve only those who told you in person, or by the company's mail, that they registered.

The gateway stops a wrong approval only in two cases: the email is of another domain, or its name belongs to somebody else on the users file. An email that already has an account cannot be registered again, whatever the case of its letters.

## Documents and knowledge bases

A person can attach a document to a question, and an assistant can have knowledge bases. Open WebUI searches them and puts what it finds into the question as text. The model needs no tools for that.

| Document | What goes into the question |
|---|---|
| Shorter than 8,000 characters | The whole text |
| Longer | The five pieces that the search finds |

A question with a document has to fit the window of the model, 4,096 tokens in Ollama by default. What does not fit is cut from the beginning, and the model answers without it and does not say so. For a model with a large window, raise `RAG_FULL_TEXT_THRESHOLD` (8000 here) and `RAG_TOP_K` (5) in `extra.env`. Open WebUI's own defaults are 50,000 and 10.

**A model that reads Russian and Kazakh.** The image comes with a small English model for reading documents (`all-MiniLM-L6-v2`). To use one of Ollama instead:

1. Pull it: `ollama pull bge-m3`.
2. Run the installer: `sudo ./install-chat.sh --embeddings bge-m3`.
3. Index the knowledge bases again: Settings > Documents > Reindex.

If the chat's model fills the video card, keep the reading model on the processor:

```sh
printf 'FROM bge-m3\nPARAMETER num_gpu 0\n' > Modelfile && ollama create bge-m3-cpu -f Modelfile
sudo ./install-chat.sh --embeddings bge-m3-cpu
```

**An assistant set to "Native"** (Function Calling, in Advanced Params) does not get its own knowledge bases while Builtin Tools are off, and nothing says so.

## What the chat's people are told

An employee in the chat reads one short sentence when the gateway refuses a question. The details stay in the receipt and in the gateway's log. Claude Code and Codex, with personal tokens, keep the longer messages for the administrator.

| Why | What the employee reads |
|---|---|
| The day's limit of the cloud is used up | "The cloud's limit for today is used up: 50 questions a day. Ask our own model: this limit is not for it. The cloud opens again tomorrow." |
| The same, when no route to the office's own model is open to the person | "The cloud's limit for today is used up: 50 questions a day. It opens again tomorrow." |
| The day's limit of the office's own model is used up | "This model's limit for today is used up: 5 questions a day. It opens again tomorrow." |
| No rule lets the person use this model | "This model is not open to you. Choose another model or ask your administrator: IT, ext. 204." |
| The gateway does not know the person's email, or their access or term has ended | "Your chat account has no access to the AI. Ask your administrator: IT, ext. 204." |
| The service itself is refused: its token came from another address, it named nobody, or its own access or term has ended | "The chat cannot reach the AI right now. Tell your administrator: IT, ext. 204." |

When a question to the cloud was answered by the office's own model, a note ends the answer:

> *— Answered by our own model: the conversation has what is not sent to the cloud (an IIN, a card number). To ask the cloud, start a new conversation without it.*

Later in the same conversation the note says that there was something private earlier. The note names kinds, never values.

While the cloud does not answer, the note is another one:

> *— Answered by our own model: the cloud does not answer right now. Your next questions go to the cloud again as soon as it does.*

Three settings of `gate.json` control this. The installer writes them from `--language` and `--contact`, and turns the note on when there is a cloud:

| Setting | Values | What it does |
|---|---|---|
| `chat_language` | `en`, `ru` | The language of the sentences and of the note. Without it, the chat's people read the long messages, and the note is in English |
| `chat_contact` | Text, up to 200 characters, one line | Whom to ask. Needs `chat_language` |
| `chat_note` | `true`, `false` | The note under an answer of the office's own model. Needs a route with `private` |

`esgate -check` prints all three, and warns when the note is on and no route has `private`.

**When there is no note.** The gateway adds the note to an answer with status `200` that is not compressed. A stream gets it as a piece of its own before `data: [DONE]`. There is no note:

- under an answer in which the model calls a tool;
- in a stream that ends without `[DONE]` or has a line over 1 MiB;
- in a whole answer that is over 4 MiB, or that the gateway cannot read;
- in an answer of another format than Chat Completions;
- in the titles, tags and follow-ups.

The response receipt keeps the model's answer without the note, with `"note": true`. Open WebUI keeps the note in the conversation and sends it back with the next questions.

### Tell people in the chat itself

- **The models' names and descriptions** (Settings > Models). Name the office's model so that "our own model" in the sentences is plain: "Our model. Runs on the office's server: your questions do not leave the office." Describe the cloud's: "The cloud. Questions with personal data are answered by our own model, with a note under the answer."
- **A banner** above the chat (`WEBUI_BANNERS`, in `extra.env`). The [example file](../configs/open-webui.chat.env.example) has one. In a chat installed by hand, a banner saved in Settings > Interface > Banners wins over the variable while `ENABLE_PERSISTENT_CONFIG` is on, its default. Do not promise that pictures are checked: the gateway looks inside them only when `finds` of `private` names `attachment`, and otherwise a scan goes to the cloud.
- **A memo**, for example:
  - The chat has two models. Our model runs on the office's server: what you ask it does not leave the office. The cloud is a stronger model on the internet, with a limit of questions a day.
  - A question with personal data (an IIN, the number of a card, an account, a phone or a passport), a password, a mark "confidential" or a word from the company's list is answered by our model, even when you chose the cloud. A note under the answer says so. Pictures and scans are not checked: do not send them to the cloud.
  - After such a question the conversation stays with our model. To ask the cloud, start a new conversation without that data.
  - When the cloud's limit for the day is used up, ask our model. The cloud opens again tomorrow.
  - When the cloud does not answer, our model answers in its place and says so under the answer. Your next question goes to the cloud as soon as it works again.
  - Questions and answers are recorded, and your manager sees them. Write in the chat what you would write in work email.
  - If the chat refuses and you do not see why, ask the administrator.

## The databases in the chat

Open WebUI calls MCP servers, so a model of the chat can work with a database, 1C or a system with an HTTP API through [`esmcp`](mcp-server.md). One connection serves everybody. It has the chat's own token, the chat names the person with every call, and the server acts for that person:

- **The rules** are those of the person's own name and department ([Rules](rules.md)). A group of the chat gives nothing here.
- **The limits** are the person's own. A change made from the chat and one made from their Claude Code with the same token count together.
- **The receipts** are under the person's name, with `"via": "webui"`. The [manager's page](manager-page.md) marks them «через чат».
- **An approval** has to come from somebody else. Whoever asked in the chat cannot allow it on the [page of approvals](approvals.md).

**Only people on the users file come in.** A person whom the chat names by the `domain` alone may ask the models and gets no database: they have no department, and nobody answers for what they change.

The installer does not set this up. By hand:

1. **Let the chat in.** Add the server to the `access` of the chat: `sudo esgate users access -name webui -access llm,pg-shop`. Name everything the chat may use, because the option replaces the whole list.
2. **Let the person in.** Their line in the users file needs `pg-shop` in `access`, a `department` for the rules, and the `email` they sign in to the chat with. `esmcp -config FILE -check` names those who have no email.
3. **Write the connection into `extra.env`** as `TOOL_SERVER_CONNECTIONS`, on one line. `key` is the chat's token, the same as in `open-webui.env`, so keep the file `0600`:

   ```json
   [{"type": "mcp", "url": "https://gate.office.example:8444/mcp", "auth_type": "bearer", "key": "estk_…", "info": {"id": "pg-shop", "name": "pg-shop"}, "config": {"enable": true, "access_grants": [{"principal_type": "user", "principal_id": "*", "permission": "read"}]}}]
   ```

   `access_grants` shows the connection to everybody in the chat. Without it only the administrators see it. Who may do what is for `esmcp` to decide. A connection that you make on Open WebUI's pages is gone after a restart.
4. **Set Function Calling to "Native"** in the Advanced Params of an assistant with this connection: the model then calls the tools of `esmcp` itself. Leave Builtin Tools off for a small model: the descriptions of `esmcp`'s tools need room in its window too.

A person without access to the server gets no tools in that assistant, and a small model may then invent the database's answer. The journal shows what was really done.

Such an assistant does not get its own knowledge bases. If it has to act on a document ("add the order at the price in the rules"), let the chat search the documents, by a filter function that adds the knowledge base to the question's `files`. Do not give a small model the search as a tool: it finds the rule and does not act. The figures are in [Testing](testing.md).

## Change, update and remove

- **Change a setting:** run `install-chat.sh` again with the option. An option you give replaces what the previous run recorded; one you leave out stays. Every run restarts the chat, which is away for a minute.
- **Your own settings of Open WebUI:** write them into `/etc/evidencestore/chat/extra.env` and run `sudo systemctl restart eschat`. This file wins, and the installer never touches it. Connections that you change on Open WebUI's pages last until the next restart.
- **Rules changed by hand** stay on later runs. `--force` writes the gateway's rules anew and makes a new token for the service. Rules of other services in the file, such as those of the MCP servers, stay in both cases.
- **Update Open WebUI:** a later run keeps the image that the first run recorded, with a newer installer too. Name the new one: `sudo ./install-chat.sh --image ghcr.io/open-webui/open-webui:VERSION`.
- **After `install-server.sh --force`,** which writes the gateway's settings without the chat's routes and rules, run `install-chat.sh` again without options.
- **The gateway's address changed** (a new first `--name` of the server): run `install-chat.sh` again. It writes the new addresses on the service's line, and the token stays. A list of addresses that you widened by hand stays as it is, if it lets the new ones in.

**A copy.** The accounts, the conversations and the documents are in the [nightly copy of the server](backup.md). The chat stands still for a moment while its database is copied, and nobody is signed out. A folder copied by hand from under a running chat may hold a database that does not open.

To remove the chat:

```sh
sudo ./install-chat.sh --remove
sudo esgate users revoke -name webui
```

The first command deletes the service and the container. The chat's data and settings stay, and so do the gateway's routes and rules. The second command takes the service's token away.

## Reference: install-chat.sh

| Option | Default | What it does |
|---|---|---|
| `--admin EMAIL` | needed at the first run | The chat's first administrator. The installer makes the account and prints its password once |
| `--local-model URL` | needed at the first run | The office's own model, without a path: `http://127.0.0.1:11434` (Ollama), `http://127.0.0.1:4000` (LiteLLM). Plain HTTP only to this machine |
| `--local-model-key FILE` | none | A file with the local model's key, one line |
| `--model ID` | all that the local model lists | A model of the office to show in the chat. Give it once for each |
| `--default-model ID` | the first `--model` | The model a new conversation starts with. It may be the cloud's |
| `--cloud URL` | no cloud | A model API that speaks Chat Completions, with its path: `https://api.openai.com/v1` |
| `--cloud-key FILE` | needed with `--cloud` | A file with the cloud's key, one line |
| `--cloud-model ID` | all that the API lists | A model of the cloud to show in the chat. Give it once for each |
| `--private-model ID` | needed with `--cloud` | The office's model that answers instead of the cloud, by the name the local model lists |
| `--local-when-down`, `--no-local-when-down` | on for a cloud that this run adds | That model also answers [while the cloud does not](#while-the-cloud-does-not-answer) |
| `--cloud-group NAME` | `cloud` | The group of the chat whose people may ask the cloud |
| `--cloud-limit N` | 50 | Questions a day to the cloud for each of them, 1 to 1,000,000 |
| `--term WORD` | none | A word of the company that makes a question private, at least 3 letters. Give it once for each. These words take the place of the ones this installer was given before |
| `--no-term` | | Takes this installer's words off. Words of `install-server.sh` and words written by hand stay. If the server's installer is older and has not recorded its own words, nothing is taken off, and the output says why |
| `--domain DOMAIN` | the domain of `--admin` | The domain of the people's emails |
| `--name NAME` | the server's first name | How the browsers call the chat: a name of the server's certificate |
| `--port N` | 443 | The chat's HTTPS port |
| `--language en\|ru` | `en` | The language of the sentences a refused employee reads |
| `--contact TEXT` | none | Whom those sentences tell the employee to ask: `"IT, ext. 204"` |
| `--signup`, `--no-signup` | off | [People register themselves](#people-register-themselves) |
| `--builtin-tools`, `--no-builtin-tools` | off | Open WebUI offers the models its own tools |
| `--embeddings MODEL`, `--no-embeddings` | the model of the image | The model that reads documents, one of Ollama |
| `--embeddings-url URL` | `http://127.0.0.1:11434` | The address of that Ollama |
| `--image IMAGE` | the version the gateway was checked with, 0.14.0 | The Open WebUI image |
| `--force` | | A new token for the service, and the gateway's rules written anew |
| `--remove` | | Deletes the service and the container |

The installer checks `--model`, `--default-model` and `--private-model` against the list of the local model, and prints that list when a name is not there. It reaches the gateway, the chat and a model on this machine past a proxy of the environment (`http_proxy`), so the model's key does not go to the office's proxy.

### Files

| Path | What it is |
|---|---|
| `/etc/evidencestore/chat/chat.json` | What the runs recorded |
| `/etc/evidencestore/chat/open-webui.env` | Settings of Open WebUI, with the service's token. Written anew by each run |
| `/etc/evidencestore/chat/extra.env` | Your own settings of Open WebUI. Never touched |
| Other files in `/etc/evidencestore/chat` | The keys, the service's token, the script that starts the container and `loader.js`, which switches the browser's translation off |
| `/etc/evidencestore/rules.json` | The [rules](rules.md) |
| `/var/lib/evidencestore/chat` | The chat's data: accounts, conversations, documents |

## Open WebUI by hand

Do this when Open WebUI runs on another machine, or is there already. The example files hold the whole setup: [`open-webui.chat.env.example`](../configs/open-webui.chat.env.example), [`esgate.chat.example.json`](../configs/esgate.chat.example.json) and [`rules.chat.example.json`](../configs/rules.chat.example.json).

1. **Add the service to the users file.** `-from` is the address of the server Open WebUI runs on:

   ```sh
   esgate users add -file users.json -name webui -access llm -vouches X-OpenWebUI-User-Email -from 10.0.0.5 \
     -domain office.example -groups X-OpenWebUI-User-Groups -group-ids X-OpenWebUI-User-Group-Ids
   ```

   | Field | What it does |
   |---|---|
   | `vouches` | The header in which the service names the person, by email |
   | `from` | The addresses or subnets the service's token works from (`10.0.0.5`, `10.0.0.0/24`, IPv6 too). Required. From anywhere else the token is refused, by the MCP servers and the manager's page too, and the gateway logs a stranger |
   | `domain` | The service may name people who are not on the users file, by an email of this domain. Without it, only people on the file |
   | `groups`, `group_ids` | The headers with the person's groups and their numbers. One goes only with the other |

   A service has no `department`, `sees` or `email`.

2. **Give the people their emails,** if they are on the users file: `esgate users add … -email petrova@office.example`. For a person who is on the file already, add `"email"` to their line by hand. The case of letters does not matter, and no two people share an email.

3. **Add the routes to `gate.json`.** `routes` replaces the default routes, so name `/anthropic`, `/openai` and `/chatgpt` too if Claude Code and Codex use this gateway:

   ```json
   {
     "routes": [
       {"path": "/local", "api": "openai", "upstream": "http://127.0.0.1:4000/v1", "local": true},
       {"path": "/cloud", "api": "openai", "upstream": "https://api.openai.com/v1", "private": "http://127.0.0.1:4000/v1", "when_down": "local"}
     ]
   }
   ```

   With Ollama behind `private`, name its model too, `"private_model": "qwen3:8b"`: Ollama answers only to its own names ([Private requests](private-requests.md)). `when_down` lets the same model answer [while the cloud does not](#while-the-cloud-does-not-answer).

4. **Write the rules** into the file that `policy` of `gate.json` names:

   ```json
   {
     "groups": [{"name": "staff", "service_groups": ["Staff"]}],
     "rules": [
       {"service": "llm", "who": "staff", "route": "/cloud", "limit": "50/day", "private": "local"},
       {"service": "llm", "who": "*", "route": "/local"}
     ]
   }
   ```

5. **Set up Open WebUI.** The settings are in its environment, or on its pages (Settings; before 0.14, the Admin Panel):

   | Setting | Value |
   |---|---|
   | `ENABLE_FORWARD_USER_INFO_HEADERS` | `true`: Open WebUI names the person and the conversation with every request |
   | `FORWARD_USER_INFO_HEADER_JWT_SECRET` | Leave it unset: the gateway does not read the signed token it makes |
   | A connection of type OpenAI for each route (Settings > Connections) | The address `https://gate.office.example:8443/local` or `/cloud`; as its key, what the model behind the route expects; and the headers below |
   | `AIOHTTP_CLIENT_SSL_CERT_FILE` | The path of `office-ca.crt`. Open WebUI has its own list of CAs, not the system's. It ignores a path it cannot read, without a word. A certificate of a public CA needs nothing |
   | `DEFAULT_MODEL_METADATA`, `DEFAULT_MODEL_PARAMS` | Turn the built-in tools off for a small model, and keep its documents: see the example file. `"builtin_tools":false` alone takes the documents away too, and nothing says so |
   | `BYPASS_MODEL_ACCESS_CONTROL` | `false`, the default: a user sees only the models you gave them access to. Give the office's model to everyone (in Open WebUI's API, a grant to the user `*`) and the cloud's to the group, and look at the list as a person without groups |

   The headers of each connection:

   ```json
   {
     "x-es-token": "estk_…",
     "X-OpenWebUI-Task": "{{TASK}}",
     "X-OpenWebUI-User-Groups": "{{USER_GROUPS}}",
     "X-OpenWebUI-User-Group-Ids": "{{USER_GROUP_IDS}}"
   }
   ```

   `X-OpenWebUI-Task` names Open WebUI's own requests, for titles, tags and follow-ups. Without it they count as questions. The gateway believes this header from the service only, not from a client with a personal token.

6. **Check:** `esgate -check` names the service, its addresses, its domain and its groups.

**Without `private` on the cloud's route,** the requests for titles and tags have nowhere else to go. They go to the cloud and count against the limit.

**What goes past the gateway.** The headers of Open WebUI (`X-OpenWebUI-*`) and the service's token do not. The key in `Authorization` does. A request that goes to the office's model instead of the cloud has none of the client's credentials.

## If something goes wrong

| What you see | Why | What to do |
|---|---|---|
| `no docker on this machine`, `docker does not answer` | Docker is not installed or not started | Install it, `systemctl start docker`, run the installer again |
| `the port 443 is taken on this machine` | Another program uses it | `--port N` |
| `the office's model at … has no model of this name` | The name is not in the local model's list | Take a name from the list in the message |
| `eschat does not run` | The container did not start | The message shows the last lines of the log. Correct what it names and run the installer again. If the administrator's account was made already, its password is printed before the end |
| `the gateway does not start with the chat's routes` | The gateway would refuse the new settings | Nothing was changed. The reason stands above the message |
| The chat shows no models | The chat does not reach the gateway, or the gateway does not trust the service | `journalctl -u esgate`: the log names who was refused and why |
| "Your chat account has no access to the AI" | The email is of another domain, or its name belongs to somebody else on the users file | Correct the email in the chat, or add `email` to the person's line |
| "This model is not open to you" for a person of the group | The group's name in the chat is not the one in the rules, or it has a comma or a `%` | Compare the names. The gateway's log says `the groups a service named are not taken`, with the reason, when it could not read them (at most 20 such lines a minute) |
| `the gateway could not reach the model API` | The cloud does not answer, and nothing answers in its place | `--local-when-down`, or wait. The gateway's log names the address and the reason |
| `the model API does not answer, and the gateway could not reach the office's own model either` | Neither of the two answers | Start the office's own model. The gateway's log names its address |
| The model answers something else, or forgets the document | The question did not fit the model's window | Turn Builtin Tools off, give the model a larger window, or attach a shorter document |
| The page shows another model than the one chosen | The browser translated the page | Run the installer again: it switches the translation off |
| A person who registered sees only a page that sends them to the administrator | The account is pending | Settings > Users: give it the role "user" |

## Limits

- The installer puts the chat and the gateway on one machine, because the service's token works from that machine only. There is no installer of the chat for Windows.
- The installer does not install Docker or the local model. It makes no group and no account but the first administrator's.
- The chat's people cannot open the manager's page from the chat.
- An administrator of Open WebUI can speak for anyone on the users file, at the databases too. Large changes are safe behind [approvals](approvals.md), and the chat reaches no database that is not in the `access` of `webui`.
- Answers of the office's own model stand under the cloud model's name in the chat. The note tells the difference.
- `from` stops a copy of the service's token on another machine. It does not stop an administrator of Open WebUI.

## See also

- [Private requests](private-requests.md): what does not go to the cloud
- [When the cloud does not answer](llm-gateway.md#when-the-cloud-does-not-answer): what counts as no answer, and what agents get
- [Rules](rules.md): who may use which model, and how much
- [The manager's page](manager-page.md): how the chat's questions look there
- [People and tokens](people-and-tokens.md): the users file
- [Install on Linux](install-linux.md): the server the chat needs
