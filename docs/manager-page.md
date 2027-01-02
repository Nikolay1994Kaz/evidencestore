# The manager's page

[← README](../README.md) · [All pages](README.md)

The manager's page (`esview`) shows who asked the models what, what came back, and what the agents did in the company's databases. It reads the [receipts](gateway-receipts.md) that the [gateway](llm-gateway.md) writes, and checks the signature and the chain of each one. The first half of this page is for the person who reads it: a manager, a security officer or an employee. The second half is for the administrator.

The page is in Russian. The link «English» in its header opens the same page in English, at `/en/`. The words of the Russian page are given here in «…», with their meaning.

To look at the page before you install anything, open the [demo](demo.md): the same page over the journal of a made-up office, in your browser.

**On this page**

- For the reader: [Open the page](#open-the-page), [Who sees what](#who-sees-what), [The list of requests](#the-list-of-requests), [Who is silent](#who-is-silent), [Tasks](#tasks), [Everyone's own journal](#everyones-own-journal), [What agents did in the databases](#what-agents-did-in-the-databases), [Rules and people](#rules-and-people), [The report of a month](#the-report-of-a-month)
- [What the page proves and what it does not](#what-the-page-proves-and-what-it-does-not)
- For the administrator: [Set it up](#set-it-up), [Settings](#reference-settings), [Who looked at what](#who-looked-at-what), [The list in Postgres](#the-list-in-postgres), [The API](#reference-the-api)
- [If something goes wrong](#if-something-goes-wrong)
- [Limits](#limits)

## Open the page

1. Open the address that the installer of the server printed, for example `https://gate.office.example:8096`.
2. Enter your personal token at «Токен доступа» (access token) and press «Войти» (sign in).

The page keeps the token in this browser tab only. Do not put it into the settings of a program: an agent can read it there. If you have never seen your token, `essetup -journal` [opens the page for you](#everyones-own-journal).

The page asks for news every 3 seconds: new requests come on top, highlighted. In the header, «в эфире» means that the page gets news, and «нет связи» that it does not.

## Who sees what

A person's line in the [users file](people-and-tokens.md) decides:

| In the users file | What the person sees |
|---|---|
| `"access": ["view"]`, no `sees` | Their own requests, and those of their agents |
| `"access": ["view"]`, `"sees": ["Sales"]` | Their own requests, those of their agents, and those of the department Sales |
| `"access": ["view"]`, `"sees": ["*"]` | Everyone's requests, also those of people without a department and of names that are not on the list |
| No `view` | Nothing. With [`own_journal`](#everyones-own-journal), their own requests and those of their agents |

A request of a person you do not see is not in the list, not in the counts and not in the search. Its address answers as if it did not exist.

**Your agents** are the entries of the users file that name you as their `owner`: [the agent of a manager](people-and-tokens.md#a-manager-and-their-agent), or a script that runs at night. You always see what they asked and did, whatever your `sees` says. For everybody else such an agent belongs to the department of the person who answers for it, unless it has a department itself.

## The list of requests

The tab «Запросы к моделям» (requests to the models) has the employees on the left, with their department, number of requests, last activity and errors, and the requests on the right, newest first. Click an employee to see only their requests. If you see only yourself, there is no list of employees; if you have an agent with a token of its own too, the list has the two of you.

![The requests of one employee. The counts say: 3 to the cloud, 0 private to the cloud, 1 to the office's own model, 0 refused. A question with an IIN went to the own model, and the IIN is hidden. A question about an order went to the cloud, with two steps of the agent folded under it](assets/requests.png)

*The question with a client's IIN stayed in the office. The one about an order went to the cloud, and the agent read the database twice for it.*

### Where a request went

| On the page | Meaning |
|---|---|
| «Облако», blue | It went to the model in the cloud |
| «Локально», green | It went to the office's own model, with the reason next to it |
| «Отказ», red | The gateway refused it, and it went nowhere: by the [rules](rules.md), or because it held something that [no label can stand for](private-requests.md#what-no-label-can-stand-for). The card names the rule, the limit or what was found |
| Orange next to «Облако» | Something private [went to the cloud all the same](private-requests.md#what-went-to-the-cloud-all-the-same), or may have gone: the connection broke off before an answer. The card says which |
| Violet next to «Облако» | There was something private, and the cloud got [labels](private-requests.md#labels-in-place-of-private-data) in its place. In the texts the labels are violet too: «[ИИН-1]» is what the cloud saw |
| «мимо шлюза» | The question went past the gateway, and the gateway knows of it from the program's log: [Observation](observation.md) |
| «через браузер» | It was sent on an AI site: [The browser](browser.md) |
| «через чат» | It came through [the company's chat](chat.md) |

Above the list are the counts under the current filter: «В облако» (to the cloud), «Личное ушло в облако» (private data that went to the cloud), «К локальной модели» (to the office's own model), «Отказано» (refused). On a gateway that puts labels there is one more: «Личное закрыто метками» (private data behind labels). Click a count or a reason, and only those requests stay in the list. A second click brings all back.

The reasons say what the check found, or why a request went to the office's own model without a finding:

| Reason | Meaning |
|---|---|
| «ключ», «ИИН», «карта», «IBAN», «телефон», «паспорт», «почта» | A password or key, an IIN, a card, an account, a phone, a passport number, an email address |
| «гриф», «слово компании», «из списка компании», «шаблон компании» | A confidentiality mark, a word of the company, a name or number from its lists, text of its template |
| «вложение», «сжатый запрос», «нечитаемый запрос» | An attachment, a compressed request, a request the gateway could not read |
| «тот же разговор» | Something private was earlier in the same conversation. The card opens the request where it was |
| «свой сервер» | The route leads to the office's own model anyway |
| «служебный запрос чата» | Open WebUI's own request, for a title or tags |
| «облако не отвечало» | The cloud [did not answer](llm-gateway.md#when-the-cloud-does-not-answer), and the office's own model answered in its place. The card says why, and opens the request that the cloud did not take |

«Облако» without a mark means that the gateway did not send the request elsewhere: it found nothing, or it did not check. The card says which.

### How a request ended

| On the page | Meaning |
|---|---|
| «✓» | The answer came |
| «ещё идёт» | The answer is not there yet |
| «ответ оборван» | The answer broke off: the client left, or the gateway stopped |
| «нет ответа» | No answer |
| «ответ не разобран» | The answer came, and the gateway could not read it. Its size is shown |
| «⚠ не цела» | The receipt [is not intact](#what-the-page-proves-and-what-it-does-not) |

A failed request says why in words: «модель перегружена» (the model is overloaded), «превышен лимит запросов» (too many requests), «закончилась квота» (the quota is used up), «вход в модель не принят» (the sign-in was not accepted), «модель недоступна» (no way to the model), «обрыв связи до ответа» (the connection broke off before an answer, and the model may have got the request), «клиент не дождался ответа» (the client did not wait). The card has the error as the API named it.

### One question, many requests

An agent sends the model a new request for every step of its work. The page folds these steps under the question of the person:

- «7 шагов агента» (7 steps of the agent): click to open them. The steps are the requests that carry results of tools, the requests of subagents, and the program's own requests, such as the title of the conversation.
- Under it stand the commands of the steps («→ Bash: git push --force», «→ Read: config/database.yml»), shell commands first. Codex calls the tools of MCP servers from inside a tool of its own, `exec`, as JavaScript: its row shows that code, and a search for words of the SQL finds it.
- «Итог: …» is how the work ended.
- «Локально: 1 · ИИН» means that one step went to the office's own model, because the agent had read something private. «личное в облако: телефон» means that a step carried something private to the cloud, and «закрыто метками: телефон» that the cloud got a label in its place.
- An assistant of the chat that [works with the databases](chat.md#how-the-agent-works) looks the same: «шагов с инструментами: 3», «действий в базах: 1». Under a rule with a limit the card of a step says «шаг задания: в счёт 50 за сутки не идёт» (a step of a task: it does not count toward the 50 a day).
- A conversation in the chat is one row: its first question, «ещё 2 вопроса» (2 more questions), the chat's own requests, and the last answer. The row stays at the place of the first question, and a new question highlights it.

With a search, or with a filter by where a request went, the list is not folded. A program that names no session is folded by time: a step within 15 minutes of the same person's last request belongs to it.

Under the person's name is the program: «Claude Code · субагент» (a subagent). This is the program's own word. The token says whose the request is. «агент, отвечает …» marks an agent with a token of its own, and names the person who answers for it.

### Search and filters

Filter by employee, department and dates, and search by words. The search looks in the questions, in the answers and in what the model asked the tools to do: a command such as `git push`, a file name, a tool. It sees the first 1 KB of each text. With [the list in Postgres](#the-list-in-postgres) it looks in the questions and answers only, but in the first 262,144 characters of each, and knows the forms of Russian words.

### The card of a request

Click a row to open it. The card has the way of the request, what the check found and how many times, the rule that let the request through, the question, the answer, each tool call with its arguments and the tokens. The times are in milliseconds from the moment the request came: «Ответ начался через» (the answer began after), «Время ответа» (the whole answer) and, when the request [had to wait](gateway-settings.md#the-queue-to-your-own-model), «Ждал очереди к локальной модели» (waited for the local model). What the check hid is shown as «скрыто: ИИН» (hidden: IIN). Claude Code and Codex add blocks of their own to the person's text: the page hides them, and the whole text is one click away. «показать весь сеанс» leaves only that session in the list. «Пометка в ответе: да» means that the gateway added a note for the employee, that the office's own model answered. The answer on the page is without the note.

In [observation](observation.md) each tool call also says who allowed it: «разрешил человек» (a person allowed it), «запретил человек» (a person refused it), «без вопроса: …» (nobody was asked, and why).

## Who is silent

Under «Молчат» (silent) stand the people who may use the gateway and are not heard from: they have sent nothing at all, or nothing for `silent_days` (7 by default). The line says for how many days, and «срок токена вышел» if the person's token is past its term. Each manager sees their own departments. Agents with a token of their own are not listed: neither a script that runs at night, nor [the agent of a manager](people-and-tokens.md#a-manager-and-their-agent).

Silence is no fault in itself. A person on holiday looks the same as a machine where the setup did not take or was taken off, and as a Codex that still runs with its old settings. If the person does work with an agent, [run `essetup`](employees-machines.md) on that machine again.

## Tasks

When requests carry a task number, the tab «Задачи» shows each task with its people, sessions, tokens and actions: see [Task numbers](task-numbers.md).

## Everyone's own journal

What the gateway keeps about a person is of use to that person too: which conversation had the command that worked, or what the agent did last Tuesday. With `"own_journal": true` in the [settings](#reference-settings), everyone who may use the gateway can open the page with the token they have already. They see their own requests, those of [their agents](#who-sees-what), and nobody else's, with the same search, counts and cards. The tab of tasks has the tasks named in these requests, with their own part of each. Of the server's state they see only the number of their requests.

**The way in.** An employee usually never saw their token. This command opens the page, signed in:

```sh
essetup -journal https://gate.office.example:8096
```

It takes the token from the settings on this machine, gets a one-time pass for it and opens the browser. The pass works once, for one minute, so neither the browser's history nor the list of processes holds the token. The command needs no administrator rights and changes nothing. For a shortcut on the desktop, add `-no-pause`.

**Back into a conversation.** The card of a request of yours or of your agent names the command that goes on with it on the machine where it was held: `claude --resume …` or `codex resume …`.

**Why it is off by default.** The token lies in the settings of Claude Code and Codex, where every program of that person can read it, an agent too. With a copy of it, somebody can send requests in that person's name. With `own_journal`, they can also read what the person and their agents asked before.

An agent with a token of its own opens no journal: what it did is in the journal of the person who answers for it. `essetup -journal` on the machine of [a manager](people-and-tokens.md#a-manager-and-their-agent) finds the agent's token, and the page does not take it: a manager types their own token. A person with `view` sees their own requests without this setting.

## What agents did in the databases

The tab «Действия в базах» (actions in the databases) shows what agents did in PostgreSQL, in 1C and in systems with an HTTP API through the office's [MCP servers](mcp-server.md). It is there when the administrator has named the [servers' receipts](#add-the-servers-receipts).

![The tab of actions with the search «OPS-7»: time, person, system, the reason with the old and the new value, the number of records, the outcome. One change of a price is stopped, and the row says that it was allowed ten seconds later](assets/actions.png)

*One task in several systems. The change of the price on Ozon was stopped, a manager allowed it, and the agent made it.*

A row is one action: when, who, in which system, the reason the agent gave, what ran, and how many rows or objects it touched.

- Who: the name that came with the token. An agent does everything that comes through a server, so the line under the name says whose agent it was:

  | Under the name | Meaning |
  |---|---|
  | «действовал агент этого человека» | An agent with the personal token of this person. The person did not do it by hand |
  | «через чат», «действовала модель чата» | The person asked in [the company's chat](chat.md), and the model that answers them there did it |
  | «агент, отвечает petrova» | An agent with a token of its own, and the person who answers for it |
  | «действовал агент» | An agent whose name is not on the users file: one from the settings of a server, or of a person who has left |
  | «действовал сам человек, программой esundo» | A person undid the action with [`esundo`](undo.md) |

- What ran: the SQL in PostgreSQL, the list of operations in 1C, the record and its fields in a system with an HTTP API (`id 410: price 1000 → 1500`).

| How it ended | Meaning |
|---|---|
| «выполнено» | Committed |
| «остановлено» | The server refused it: a limit, no rule, only reading allowed, no undo allowed. The card names the rule and the version of the rules file |
| «остановлено · нужно одобрение человека» | It waits for a [person's approval](approvals.md). When it ran later, that is an action of its own, with «одобрение — petrova», and the two are linked. The decisions themselves are on the page of `esapprove` |
| «ошибка, отменено» | It failed, and nothing stayed in the database. For an HTTP API: «не сделано» |
| «неизвестно» | The connection broke at the commit, or the system gave no clear answer. The change may have happened |
| «исхода нет» | No receipt of the outcome: the server stopped in the middle, or the action still runs |
| «вышло из-под контроля» | PostgreSQL only: the agent's SQL closed the server's own transaction, and a part of it may be committed past the limits. The server's way of sending SQL keeps this from happening; the mark is a safeguard |

**Undone actions.** The row says when an action was undone by the agent (`undo_apply`) or by a person with [`esundo`](undo.md), if the receipts of `esundo` are on the page too. `esundo` writes its receipt before the undo and none after it, so the row then says «откат начат» (the undo was started). Whether it was committed, the database and the store tell. If there were several attempts, the row shows the committed one first, then a started one, then a refused one.

**The card** has the whole SQL or the operations, the database's answer for each statement, what changed, and what the server told the agent. For a system with an HTTP API it is a table: the field, what was there, what the agent asked for, and what turned out to be there. «сейчас в записи стоит иное» in the list means that the record holds another value than the agent asked for.

**Filters.** Choose the system, the outcome, the employee, the department and the dates. The search looks in the reason, in what ran, in the error, in the name of the tool, in what changed in 1C, and in the numbers of the action and of the transaction.

**The question behind an action.** «Запрос сотрудника, за которым шло действие» names the question the action was done for, and opens it. The two are tied by the number of the action, not by time. In observation there is no such number. In the chat a person can press "stop" in the middle of an action: its result then never reaches the model, and the page ties the action to the question by the conversation. Only a question that the chat itself has named counts there: a program with a personal token can write any number of a conversation. The card of the request shows it under «Действия в базах, о результате которых модель не узнала».

**What agents read.** For the servers whose rules ask for [receipts of reads](reads.md), a summary stands above the list, «Чтения за 7 дней» (reads in 7 days): who read where, how many times, how many rows and bytes, and the busiest hour. Use it to set a limit. It follows the filters of the system, the employee and the department. A read that a limit stopped is a row of its own. The single reads are in the receipts and in the store.

**Who sees an action.** The same rules as for requests. An agent that is not on the users file is seen by those who see everyone.

## Rules and people

The tab «Правила и люди» shows who was let in and shut out, and which [rule](rules.md) became another one, newest first. Each card is one change of the [users file](people-and-tokens.md) («Люди») or of the rules file («Правила»), as the gateway recorded it.

![The tab of changes: akhmetov added two rules and lowered a limit from 100 records to 50, with the words «new limits, OPS-12»; somebody gave sidorov access to pg-shop by hand; akhmetov took the manager's page from petrova with esgate users access](assets/settings.png)

*Every change has a time, and the command or the words it was made with. The one in the middle was made with an editor, so there is no name.*

| On the page | Meaning |
|---|---|
| «akhmetov · esgate users access» | Who changed the file, and with which command, as the command itself says. Words in place of a command come from [`esgate changed`](cli.md#esgate-changed) |
| «правка файла руками: чья — неизвестно» | The file was changed with an editor, or by a script that left no name |
| «доступ: + pg-shop, − llm» | The person may use `pg-shop` now, and the models no longer |
| «новый токен» | The person has another token. The one before no longer works |
| «правило 2 … изменили: + меняет до 50 записей за раз, − меняет до 100 записей за раз» | Rule 2 lets an agent change 50 records at once now, and not 100 |
| «поменяли, пока шлюз стоял» | The gateway was stopped. It saw the change when it started, and the time is that of the start |
| «Записано впервые» | How the file was when the gateway began to watch it |

Only a person who sees everyone (`"sees": ["*"]`) has this tab: the records hold the names and the rights of all. It is there when the gateway has recorded something. The latest 500 changes are shown; the rest are in the [receipts](gateway-receipts.md#a-change-of-the-rules-or-of-the-people) and in the store.

## The report of a month

The tab «Отчёт за месяц» is a page for a director: how much the office asked the models, what private data went to the cloud, what the agents changed and who allowed it. The button prints it or saves it as a PDF. A usual month takes one A4 sheet.

![The report of a month on one sheet: in December ten employees and agents sent 416 requests, the phone number of a customer went to the cloud as it was in two of them, agents changed 2,431 records in three systems, a person allowed 12 changes and denied one, and all agents were stopped once](assets/report.png)

*The report of a made-up office. In red is what a director should ask about.*

It opens on the last month that is over. Choose another month, or a department, above it.

| On the page | Meaning |
|---|---|
| «Личное ушло в облако как есть» | Requests whose private data the cloud saw: [what went to the cloud all the same](private-requests.md#what-went-to-the-cloud-all-the-same). Below stand the ten people with the most of them, and what it was |
| «Вместо личного облако получило метки» | Requests where [labels](private-requests.md#labels-in-place-of-private-data) stood for it |
| «Ушло в облако без проверки на личное» | Requests that nobody looked into: the [check](private-requests.md) is off for the route, or the body could not be read. The line is there when there are such requests, and then the report does not say that nothing private went |
| «Не отправлено: правила или гриф» | Requests that the gateway refused |
| «Токенов прочли и написали модели в облаке», «…своя модель» | All the text that the models have read and written, in tokens: what a cloud charges for. A long conversation is read anew with every question, so it takes more than its length. The same stands beside each department |
| «Кто сколько израсходовал» | The ten people and agents with the most tokens in the cloud. «Облако за самый большой день» helps to choose [the limit of a day](rules.md#a-limit-in-tokens). When a model gave no count, the number is an estimate by the length of the text, and a line says for how many answers. Answers that the gateway of v0.12.0 or earlier left without a count are named too: they are not in the sum. The list is on the screen only: on paper stay the sums and the departments |
| «Изменений», «Записей» | The actions that were committed, and the records in them by the word of the system. «+ ?» means that for some of them the system did not say. An undo is not one more change: it is counted in «Отменено» |
| «Остановлено» | Calls that a rule, a limit or a person stopped before they changed anything. A question to a person is not among them: how many there were stands under «Кто разрешал» |
| «Крупнейшие» | The five changes with the most records, and who allowed each |
| «Кто разрешал» | Who decided on the [page of approvals](approvals.md), how many records they let change, and how often they said no. A "no" is counted when the agent came back for the answer |
| «остановка всех агентов» | When a person [stopped the agents](approvals.md#stop-all-agents), from the first refused call to the last, and how many were refused. A stop during which no agent called is not seen here |
| «Правила и люди» | The [changes of the rules and of the people](#rules-and-people), the latest twenty. Only for a person who sees everyone |
| «Журнал цел» | Every receipt that the page has read fits its signature and its place in the chain. If not, this line is red and says how many do not |

**Who has it:** a person who sees everyone, and the head of a department for the departments they see. In one's own journal there is no such tab.

**What it does not know.** The report counts the receipts that the page has, and the month goes by the clock of the computer where the page is open. The list [in memory](#the-list-in-postgres) begins with the oldest file that is still there, and of the actions the page keeps the latest 50,000. If that is later than the beginning of the month, the report says from which day it counts. The month before stands beside only when the page knows all of it. What did not pass through the gateway and the servers is in no receipt, and so not in the report.

## What the page proves and what it does not

- **A changed receipt is marked.** If a receipt was changed in the file, taken out of the middle of the chain or signed with another key, its signature or its link does not fit the public key. The row says «не цела» (not intact), and the header counts such receipts, except in your own journal. For the rest, the row goes by the receipts that did check. An action known only from such a receipt is shown by it, with the mark.
- **A cut end is not seen here,** and neither is a file that somebody rewrote who holds the gateway's private key. That is what the [store](how-it-works.md) with its time-stamps is for. The page also does not check the terms of keys (`not_after`); the store does.
- **A restore from a copy is named at the top:** «Сервер поднят … из копии от …». The page then has what was before the copy and what came after the restore. What the lost server did in between is not in these files. The store has it, if it was sent there in time ([How the journal shows it](backup.md#how-the-journal-shows-it)).
- **The receipts say what the gateway saw.** The page does not know of a client that does not go through the gateway, or of a change that was made past the server. Such a change in PostgreSQL raises the collector's alert [`not-via-gateway`](postgres-collector.md#changes-past-the-gateway-and-the-receipts).

## Set it up

The installers of the office server set the page up, next to the gateway: [Linux](install-linux.md), [Windows](install-windows.md), [Docker](install-docker.md). The services are called `esview`. The page needs the gateway's public key and read access to its receipts. It needs neither the store nor the gateway's private key.

By hand, a small `view.json` is enough. Relative paths start at its folder:

```json
{
  "listen": "127.0.0.1:8096",
  "receipts": ["receipts/gate.jsonl*"],
  "gateway_key": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "users_file": "users.json",
  "view_log": "views.jsonl"
}
```

1. Put the gateway's own public key into `gateway_key`: `esgate -config gate.json -pubkey` prints it.
2. Give each manager `view` and their departments: `esgate users add -name petrova -access view -sees Sales`. For a person who is on the list already: `esgate users access -name petrova -access view -sees Sales`. If they work with an agent too, the agent gets [an entry of its own](people-and-tokens.md#a-manager-and-their-agent).
3. Check the settings: `esview -config view.json -check`. It prints whose receipts the page reads and who sees what:

   ```text
   requests to the models: files of receipts: 1, the last receipt is of 2026-12-24T09:36:56Z
   petrova sees Sales
   director sees every department
   ok: the page starts with these settings
   ```

   With exit code 1 something is wrong: receipts that cannot be read, a last receipt signed with another key than the one you named, an error in the users file or in the certificate.
4. Start the page: `esview -config view.json`.

Without a users file, `esview -new-token` prints one shared token and its SHA-256 for `token_sha256`. Whoever has that token sees everything.

**As a Windows service, by hand.** In PowerShell as administrator, next to a gateway in `C:\ProgramData\esgate`:

```powershell
$d = "C:\ProgramData\esgate"; $p = "C:\Program Files\esgate"
Copy-Item esview.exe $p
New-Service esview -BinaryPathName "`"$p\esview.exe`" -config $d\view.json" -StartupType Automatic | Out-Null
sc.exe config esview obj= "NT SERVICE\esview"
icacls "$d\receipts" /grant "NT SERVICE\esview:(OI)(CI)R"
icacls "$d\log" /grant "NT SERVICE\esview:(OI)(CI)M"
icacls "$d\view.json" /grant "NT SERVICE\esview:R"
icacls "$d\users.json" /grant "NT SERVICE\esview:R"
icacls $d /grant "NT SERVICE\esview:RX"
sc.exe start esview
```

In `view.json`, put the logs into the `log` folder: `"view_log": "log/views.jsonl"`, `"log": "log/esview.log"`. The page refuses settings, their folder, a log folder and a `tls_key` that are open to all users of the machine. If it stops, the reason is in its log or in the Windows event log (Application, source `esview`).

### Check that it works

1. Open the address of the page and sign in with a manager's token.
2. Ask a model one question through the gateway. The question comes on top of the list within a few seconds.
3. Look at the header: «при чтении файлов все целы» (all intact when the files were read).

### Add the servers' receipts

For the tab of actions, name the receipts of each [MCP server](mcp-server.md) in `actions`:

```json
{
  "actions": [
    {
      "name": "Shop (PostgreSQL)",
      "receipts": ["/var/lib/evidencestore/esmcp/pg-shop/receipts/receipts.jsonl*"],
      "gateway_key": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    }
  ]
}
```

| Setting of a source | What it does |
|---|---|
| `name` | How the page calls the server, 1 to 64 characters |
| `receipts` | Its receipts file, or masks |
| `gateway_key` or `gateway_keys` | Its public key: `esmcp -pubkey` prints it. Each server has its own |

`install-mcp.sh` and `install-mcp.ps1` write the server they install here themselves. Add by hand a server on another machine, whose receipts the page has to reach over a share, and the receipts of `esundo` (its key: `esreceipt pubkey -key esundo.key`). On Windows, let the page's account read them: `icacls <folder> /grant "NT SERVICE\esview:(OI)(CI)R"`.

A server cannot change the row of another server's action, whatever its receipts say. The lock files next to the receipts (`….lock`) are not read, also when a mask fits them.

## Reference: settings

`esview -config view.json`. An unknown setting is an error.

| Setting | Type | Default | What it does |
|---|---|---|---|
| `listen` | text | required | The address of the page. Outside a loopback address it needs `tls_cert` and `tls_key` |
| `receipts` | list | required | The gateway's receipts files, as paths or masks (`gate.jsonl*`): the current file and the rotated ones. A renamed file is not read twice |
| `gateway_key` | text | | The gateway's public key, 64 hex digits |
| `gateway_keys` | list | | Instead of `gateway_key`: several keys, each as text or as `{"key", "not_before", "not_after"}` |
| `users_file` | path | | The [users file](people-and-tokens.md): who may open the page and whom they see |
| `token_sha256` | text | | Instead of `users_file`: one shared token for the whole page |
| `service` | text | `view` | The word in a person's `access` that opens the page |
| `gateway_service` | text | `llm` | The gateway's word in `access`: who can be silent, and who has an own journal |
| `silent_days` | number | 7 | After how many days without a request a person is silent, 1 to 365 |
| `own_journal` | yes/no | `false` | [Everyone's own journal](#everyones-own-journal) |
| `view_log` | path | `esview`'s log | [Who looked at what](#who-looked-at-what) |
| `tls_cert`, `tls_key` | paths | | The certificate and its key, PEM. A renewed certificate is taken without a restart |
| `actions` | list | none | [The servers' receipts](#add-the-servers-receipts) |
| `postgres` | text | | [The list in Postgres](#the-list-in-postgres): a connection string |
| `keep_days` | number | required with `postgres` | How long requests stay in the database, 1 to 36500 days |
| `max_entries` | number | 200000 | How many of the latest requests the list in memory keeps. Not together with `postgres` |
| `max_requests` | number | 64 | How many API requests are answered at once, 1 to 4096. One more gets `503`, and the page asks again in 3 seconds |
| `metrics_listen` | text | off | A `/metrics` page for Prometheus, such as `127.0.0.1:9467`: [Monitoring](monitoring.md#the-managers-page) |
| `log` | path | standard error | The log of `esview`. As a Windows service: `esview.log` next to the settings |

One of `gateway_key` and `gateway_keys`, and one of `users_file` and `token_sha256`, is required, not both. `service`, `gateway_service`, `silent_days` and `own_journal` need `users_file`.

With `own_journal` and many people on the page, raise `max_requests`: each open tab asks two or three times every 3 seconds.

## Who looked at what

Each request or action that somebody opens is a line in the view log: the time, who looked (`token` for the shared token), what they opened, and whose it was. A new filter of the list, of the counts or of the employees is a line too, and again after 10 minutes. So is a report of a month. What people look at in their own journal is written in the same way.

A line is JSON:

| Field | What it holds |
|---|---|
| `time`, `viewer` | When, and who looked |
| `what` | `request`, `requests`, `routes`, `users`, `ticket`, `tickets`, `action`, `actions`, `report` or `settings`, the tab [«Правила и люди»](#rules-and-people) |
| `req`, `user` | The number of the opened request or action, and whose it is |
| `query` | The filter: `user`, `department`, `from`, `to`, `q`, `route`, `why`, `session`, `ticket`, `source`, `outcome` |

If the line cannot be written, the page shows nothing (`503`) until it can.

To keep the view log as evidence, give it to the [collector](configuration.md) as one more source.

## The list in Postgres

Without `postgres` the list is in memory. A restart builds it again from the files on the disk, so requests of rotated files that the gateway has deleted leave the page. The store still has them. With `postgres` you get:

- months of history instead of the latest 200,000 requests;
- a search in the first 262,144 characters of the question and of the answer. It knows the forms of Russian words, takes a phrase in quotes, and leaves out a word with `-word`;
- reports in SQL;
- a restart that goes on where it stopped.

1. Make a role and a database for the page:

   ```sql
   CREATE ROLE esview LOGIN PASSWORD '…';
   CREATE DATABASE esview OWNER esview;
   ```

   In a database that belongs to another role, make the schema for the page as well: `CREATE SCHEMA esview AUTHORIZATION esview`.

2. Add the connection to `view.json`:

   ```json
   {
     "postgres": "host=db01 port=5432 user=esview dbname=esview sslmode=verify-full sslrootcert=ca.pem",
     "keep_days": 365
   }
   ```

3. Put the password into the string (`password=`) or into the variable `PGPASSWORD`.
4. Restart `esview`. It makes its tables and reads the files that are there.

Outside the machine itself, `esview` accepts only a connection with TLS: `sslmode=verify-full`, or `require`. Only `verify-full` checks which server answers.

**`keep_days`.** The database is one more copy of everything the employees asked, so it needs a term. Requests older than that leave it, once an hour. The totals per employee are for all time.

**The database is for reading, not evidence.** It holds the gateway's signed receipts. The page checks them again and compares them with the columns: a row that was changed in the database is marked, and the page shows what the receipt says. A row that was deleted from the database is not seen here; completeness is the store's.

**When something fails.** While the database is down, the page answers `503`, and the receipts wait in the gateway's files. Nothing is lost or counted twice after a restart. If the database cannot hold a single receipt, because a number or a text does not fit, that receipt is left out: it is counted as not intact and named among the `problems` of `/api/status`. Any other refusal, such as a full disk or lost rights, stops the reading until it passes, and nothing is left out.

**After a restore of the server from a copy** the database is newer than the files. It still has the requests from between the copy and the failure, which the files have not. The page reads the restored files from the beginning, because they are other files on the new disk, and counts the receipts it already has as not intact. To have a clean count, stop `esview`, drop its schema and start it: the list is then made from the files alone, without those requests.

**After an update,** the first start may add columns and fill them from the receipts in the database: about four minutes for a million requests. New requests come to the page when that is done.

**Reports.** `esview.requests` has a row for each request, and `esview.users` and `esview.user_models` hold the totals per employee:

| Columns of `esview.requests` | What they hold |
|---|---|
| `user_name`, `asked_at`, `client`, `session`, `ticket` | Who, when, with which program, in which session, for which task |
| `model`, `seen_model` | The model. `seen_model` for a question of Claude Code that went past the gateway |
| `question`, `answer`, `tool_uses`, `actions` | The texts, the tools, the numbers of the actions in databases |
| `status`, `error`, `ms` | How it ended and how long it took |
| `tokens_in`, `tokens_out`, `tokens_cache` | The tokens |
| `local`, `refused`, `exposed`, `exposed_after`, `labelled` | Why it went to the office's own model; why it was refused; what private data went to the cloud; what the cloud got labels for |
| `request`, `response` | The signed receipts. The arguments of tool calls are in `response::jsonb -> 'body' -> 'tool_calls'` |

For a BI tool, make a role that only reads:

```sql
CREATE ROLE reports LOGIN PASSWORD '…';
GRANT USAGE ON SCHEMA esview TO reports;
GRANT SELECT ON esview.requests, esview.users, esview.user_models TO reports;
```

The actions in databases are always kept in memory, the latest 50,000.

## Reference: the API

Every call needs `Authorization: Bearer <token>` and shows what that person may see.

| Call | What it returns |
|---|---|
| `GET /api/status` | How many receipts were read, whoever's they are, how many are not intact, `problems`, `since`, the time of the earliest request, `settings`, when there are changes of the rules or of the people to show, and `restored`, when the server came back from a copy (`at`) and when that copy was made (`copied`). For a person who sees only themselves and their agents: these requests |
| `GET /api/me` | Who is looking, `agents`, the agents they answer for, which departments they see, `own` when they see no department, only themselves and their agents, `actions` when the page has servers' receipts |
| `GET /api/users` | The employees with their totals. `silent` marks the silent ones, and `token_expired` a token past its term. People who never sent a request come last, with `requests` 0 |
| `GET /api/requests?user=&department=&from=&to=&q=&route=&why=&session=&ticket=&before=&limit=` | The list. `route`: `local`, `cloud`, `refused`, `exposed`, `labelled`. `why`: a reason, such as `iin`, `card`, `sticky`, `route`, `task`, `down` |
| `GET /api/requests/{req}` | One request with its whole text, its actions (`acts`) and, for one that followed its conversation to the office's own model, the request that sent it there (`cause`). While the cloud did not answer, `cause` is the attempt at the cloud, and that attempt has `instead`: the request that the office's own model answered |
| `GET /api/routes?user=&department=&from=&to=&q=&session=&ticket=` | The counts: `{"cloud": 3, "local": 7, "refused": 1, "why": [{"kind": "iin", "n": 2}], "exposed": 1, "exposed_why": [{"kind": "phone", "n": 1}], "labelled": 2, "labelled_why": [{"kind": "iin", "n": 2}]}` |
| `GET /api/tickets?user=&department=&from=&to=&q=` | The latest 200 tasks. `q` is a part of the number |
| `GET /api/tickets/{number}?user=&department=&from=&to=` | One task: totals, `people`, `models`, `sessions`, `actions` |
| `GET /api/actions?user=&department=&from=&to=&q=&source=&outcome=&before=&limit=` | `{"status": …, "actions": […], "reads": […]}`. `outcome`: `committed`, `refused`, `failed`, `unknown`, `pending` |
| `GET /api/actions/{ref}` | One action with its whole text |
| `GET /api/settings` | The latest 500 changes of the rules and of the people, newest first: the [body of each receipt](gateway-receipts.md#a-change-of-the-rules-or-of-the-people) with its `time` and `seq`, `intact` and `problem`. `403` for a person who does not see everyone |
| `GET /api/report?from=&to=&department=` | [The report](#the-report-of-a-month) of a time: `requests`, `people`, `routes` as above, `teams` (departments), `unchecked` (requests to the cloud that were not checked for private data), `tokens` (`cloud`, `local`, and for how many answers they are `estimated` or `uncounted`), `spenders` (the people with the most tokens: `tokens_cloud`, `tokens_local`, and `tokens_day`, the cloud on their biggest day; `spenders_more` beyond the first ten), `leaks` (the people whose private data went, `leaks_more` beyond the first ten), `actions` with `systems`, `deciders`, `largest` and `stops`, `settings`, `receipts`, `not_intact`, and `since`, from when the page knows requests (`actions.since`, actions). `403` for a person who sees only themselves |
| `POST /api/passes`, `POST /api/passes/redeem` | A one-time pass, and the token for it |

`from` and `to` are RFC 3339 times, or `YYYY-MM-DD` for a day in UTC. `limit` is the number of rows: 100 by default, 500 at most. For the next page, put the number of the last row (`req` of a request, `ref` of an action) into `before`. A call over `max_requests` gets `503` with `Retry-After: 2`.

The address of the page with `#req=<req>` opens a request, and with `#task=PAY-142` a task: alerts and trackers can carry such links.

**A request** in the list has these fields besides the obvious ones:

| Field | What it holds |
|---|---|
| `route`, `upstream`, `via` | `local`, `cloud` or `refused`; the host it went to; the service that named the person (the chat) |
| `local`, `found`, `sticky` | The reasons, comma-separated; the kinds found, with counts; it followed its conversation |
| `exposed`, `seen_found` | The kinds of private data that went to the cloud; the counts in all that went |
| `labelled`, `restored`, `withheld` | The kinds that the cloud got labels for, with `found` for the counts; how many labels of the answer gave way to the values; the request went nowhere, because no label can stand for what is in it |
| `tool_calls` | The calls with their arguments. In the list the first 1 KB of them all, cut ones with `args_cut`. In observation also `verdict`, `ok`, `error` |
| `ticket`, `actions` | The task number; the numbers of the actions whose results the request brought |
| `tokens_cache` | Input tokens read from the model's cache and written to it. For Anthropic they are not in `tokens_in` |
| `answer_unparsed`, `answer_bytes` | The answer could not be read; its size |
| `cost_usd_micros`, `approval`, `sandbox`, `tools_more`, `continues` | In [observation](observation.md#reference-the-receipts-of-observation) |

**An action** has `id`, its number in the receipts, and `ref`, the number of its source and the `id` (`0.3f2a…`). Calls take the `ref`.

| Field | What it holds |
|---|---|
| `agent`, `owner`, `via`, `client` | Under whose name; who answers for an agent that is not a person; the service that named the person (the chat); the program that sent the call |
| `from`, `question` | The request that carried its result to the model; the question it was done for. `from.asked` is `true` when no request carried it, and the page found the request that asked for the action, by the conversation in the chat |
| `session` | In a call from the chat, the conversation |
| `undo.ref`, `undoes_ref` | The undo of this action; the action that this one undoes |
| `ran.ref`, `approved_ref`, `ask`, `approved` | The action that ran with the approval; the one it was asked for; what was put before the person; who allowed it |
| `change`, `seen`, `settled_by` | For an HTTP API: the record and its fields (`before`, `after`, `now`); what the record showed after the action; how the outcome was found out |

In the list a row carries the first 2,000 bytes of the reason and of the error. The card has the error up to 64 KiB.

## If something goes wrong

| What you see | Why | What to do |
|---|---|---|
| «Токен не подошёл.» | The token is wrong, was renewed or is past its term, or its owner has no `view` | `esgate users list` on the server shows who has what |
| `essetup -journal`: `the page does not let this person in` | `own_journal` is off, or the token was replaced or is past its term | Turn [`own_journal`](#everyones-own-journal) on, or give the machine the new token |
| `essetup -journal`: `no token of the gateway in this person's settings` | The machine is not set up for this person | [Employees' machines](employees-machines.md) |
| «Ссылка для входа уже сработала или устарела» | The pass works once, for one minute | Run `essetup -journal` again |
| `listen … is not a loopback address` | The page is on the network without a certificate | Set `tls_cert` and `tls_key` |
| Every row says «не цела» (not intact) | `gateway_key` names another key than the one the receipts are signed with | `esview -config view.json -check` names the key; put the output of `esgate -pubkey` into `gateway_key` |
| The page shows nothing: `the view log cannot be written` | The disk is full, or `esview` may not write there | Read `esview`'s log, and correct the path or the rights |
| The page shows nothing: `the database is not available` | Postgres is down | The page comes back with it. Nothing is lost |
| Requests of the last days are not there after a restart | The list is in memory, and the gateway has deleted the rotated files | [The list in Postgres](#the-list-in-postgres) |
| A request opens with the beginning of its text only | The file with the whole text was deleted. The list in memory keeps the first 1 KB | The store has the whole receipt |
| «Сервер поднят … из копии от …» at the top | The server was restored from a copy, and its journal says so | Nothing. If nobody restored it, ask the administrator: somebody has the key of the gateway |
| «не целы: N» in the header | Receipts do not fit the gateway's public key, or the chain has a gap | Check `gateway_key` first. Then compare with the store: [Bundles](bundles.md) |
| A person works, but stands under «Молчат» | Their machine is not set up, or runs with old settings | [Employees' machines](employees-machines.md#if-something-goes-wrong) |

## Limits

- The page is in Russian and in English. What the gateway and the servers wrote themselves, such as the reason of a refusal in the card of an action, is in English on both.
- A person is shown by their login name, `ivanov`. There is no field for the full name.
- Reads are not listed one by one, and without [receipts of reads](reads.md) there is no summary.
- `esundo` writes no outcome, so an undo by a person stays «откат начат».
- In memory the list keeps the latest 200,000 requests and the first 1 KB of each text. The search sees only that part.
- The page reads files. A server on another machine is shown only if its receipts are on a share that the page can read.

How fast the page is with many receipts, and what was checked, is in [Testing](testing.md).

## See also

- [Gateway receipts](gateway-receipts.md): what is in each receipt
- [People and tokens](people-and-tokens.md): who may open the page
- [Task numbers](task-numbers.md): the work for one task in one place
- [Monitoring](monitoring.md): counts and alerts
- [What is proven](what-is-proven.md): from a receipt to evidence
