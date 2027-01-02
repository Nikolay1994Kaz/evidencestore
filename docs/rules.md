# Rules

[← README](../README.md) · [All pages](README.md)

The rules file (`rules.json`) says who may use which model and how often, who may only read a database, and who may change it and by how much. One file serves the [gateway in front of the models](llm-gateway.md) (`esgate`) and every [server of a database or a system](mcp-server.md) (`esmcp`).

This page is the reference of that file, for the administrator who writes it.

On this page:

- [What the rules decide](#what-the-rules-decide)
- [A whole file](#a-whole-file)
- [Groups](#groups)
- [Fields of a rule](#fields-of-a-rule)
- [How the limits are counted](#how-the-limits-are-counted)
- [Examples by task](#examples-by-task)
- [Change the file safely](#change-the-file-safely)
- [When a change takes effect](#when-a-change-takes-effect)
- [A file with an error](#a-file-with-an-error)
- [What a receipt records](#what-a-receipt-records)
- [Causes of refusals](#causes-of-refusals)
- [If something goes wrong](#if-something-goes-wrong)
- [Limits](#limits)

## What the rules decide

A call passes three locks, one after the other:

1. **The users file.** A person needs the service in their `access` ([People and tokens](people-and-tokens.md)). Without it the service refuses them before it looks at the rules.
2. **The rules.** They only narrow what the users file gives.
3. **The rights of the server's own account**: its role in PostgreSQL, its user in 1C, its key in a system with an HTTP API. They decide which tables and records can be touched at all.

How a service reads the rules:

- **Nothing is allowed by default.** A person whom no rule fits is refused.
- **Each rule names its `service`.** A service follows its own rules only.
- **The first rule that fits decides.** The rules below it are not looked at, and rules are never added up. So write the rules for groups first and the rule for everyone (`"*"`) last.
- **What "fits" means.** At the gateway a rule fits when it is for this person and this route. At a server it fits when it is for this person.
- **A rule is known by its number**: its place in the file, counted from 1 over the rules of all services. Receipts, logs and commands name it so.

Where each program finds the file:

| Program | Settings | Without a rules file |
|---|---|---|
| `esgate` | `policy` is the path of the file. It needs `users_file`, because the rules speak of the people in that file | Everyone with the gateway in their `access` may use every route, without a limit |
| `esmcp` | `policy` is the path. `service` is the name of this server in the file | The server does not start |

The gateway looks for its rules under the name `llm`, unless `service` in its settings gives another one.

## A whole file

```json
{
  "groups": [
    {"name": "staff", "service_groups": ["Staff"]},
    {"name": "devs", "departments": ["Development"]},
    {"name": "accounting", "departments": ["Accounting"]}
  ],
  "rules": [
    {"service": "llm", "who": "staff", "route": "/cloud", "limit": "50/day", "private": "local"},
    {"service": "llm", "who": "*", "route": "/local"},
    {"service": "pg-shop", "who": "devs", "access": "write", "row_limit": 100, "window_rows": 1000, "window": "1h", "actions_per_minute": 10, "undo": true},
    {"service": "pg-shop", "who": "*", "access": "read", "max_rows": 200, "window_read_rows": 2000, "window_read_kb": 500, "window": "1h"},
    {"service": "1c-buh", "who": "accounting", "access": "write", "row_limit": 20, "window_rows": 200, "window": "1h"},
    {"service": "1c-buh", "who": "*", "access": "read", "max_rows": 100}
  ]
}
```

| Rule | Who | What it allows |
|---|---|---|
| 1 | People in the group Staff of the office's chat | The cloud model, 50 requests a day each. What is private goes to the office's own model |
| 2 | Everyone the gateway lets in | The office's own model, without a limit |
| 3 | The department Development | To change `pg-shop`: 100 rows an action, 1,000 rows an hour, 10 actions a minute. They may undo their own actions |
| 4 | Everyone else that server lets in | To read `pg-shop`: 200 rows a read, 2,000 rows and 500 KB an hour for all reads together |
| 5 | The department Accounting | To change 1C: 20 rows an action, 200 rows an hour |
| 6 | Everyone else that server lets in | To read 1C: 100 rows a read |

The repository has the same file with Russian names of the groups and departments: [`configs/rules.example.json`](../configs/rules.example.json).

**The format.** JSON in UTF-8, 1 MiB at most, with two lists: `groups` and `rules`. `rules` is required. `groups` may be left out if every `who` is `"*"`. A word that this page does not name is an error. So is a key written twice in one object, also when the two differ only in case (`who` and `WHO`).

## Groups

| Field | Type | What it holds | Read by |
|---|---|---|---|
| `name` | 1–64 Latin letters, digits and `.` `_` `-`; not `*` | The name that rules use in `who` | the gateway and the servers |
| `people` | list of names, each 1–128 Latin letters, digits and `.` `_` `@` `-` | Names as in the users file. Names of agents too | the gateway and the servers |
| `departments` | list of names, each 1–64 letters of any language, digits, spaces and `.` `_` `-` `(` `)` | Departments as in the users file | the gateway and the servers |
| `service_groups` | list of names, each 1–128 characters, without a comma or `%` | Groups in which the office's [chat](chat.md) puts the person, by their name there | the gateway only |

- At least one of the three lists has to name somebody. A person may be in several groups.
- **`"*"` in `who`** is everyone the service lets in. At the gateway this includes [people without an entry](chat.md#people-without-an-entry-and-groups-of-open-webui) in the users file whom the chat names.
- **An agent in the users file** is known by its own name. It is known by a department only if its own entry has one. So a person's script, or [the agent of a manager](people-and-tokens.md#a-manager-and-their-agent), does not get the rights of that person or of their department: put its name into `people`.
- **An agent from the settings of a server** (`agents`, or `agent` over stdio) is known by its name only. Put that name into `people`.

These are errors of the file: a group named twice, a group with nobody in it, the same name twice in one list.

## Fields of a rule

### Every rule

| Field | Type | Default | What it does |
|---|---|---|---|
| `service` | 1–64 Latin letters, digits and `.` `_` `-` | required | Whose rule it is: `llm` for the gateway, or the name of a server |
| `who` | the name of a group in this file, or `"*"` | required | Whom the rule is for |

### Rules of the gateway

| Field | Type | Default | What it does |
|---|---|---|---|
| `route` | a route of the gateway, such as `"/cloud"`, or `"*"` | required | The route the rule opens. `"*"` is every route |
| `limit` | `"N/day"`, N from 1 to 1,000,000 | no limit | How many requests a day each person may send on the route |
| `tokens` | `"N/day"`, N from 1,000 to 10,000,000,000 | no limit | How many [tokens a day](#a-limit-in-tokens) the model may read and write for each person on the route |
| `private` | `"local"` or `"labels"` | not set | Requires that the route checks for private data and keeps it out of the cloud: what it finds goes to the office's own model, or [a label](private-requests.md#labels-in-place-of-private-data) stands for it in the cloud |

The gateway does not start with a route it does not have, with another form of `limit` or `tokens`, or with another value of `private`.

**What `private` does.** The check for private data is a setting of the route ([Private requests](private-requests.md)), and it works for everyone on that route. The word in the rule makes sure that the check is there: a rule with `"private": "local"` is refused if its route has no `private` in the settings of the gateway and does not lead to the office's own model, and one with `"private": "labels"` if its route has no `labels`. There is no value that lets private data into the cloud: a route that does no more than record it has no such word in its rule.

### Rules of a database or a system

| Field | Range | Default | In a rule to | What it does |
|---|---|---|---|---|
| `access` | `"read"` or `"write"` | required | – | To read only, or to read and change |
| `max_rows` | 1–100,000 | 200 | read, write | Rows one read may give |
| `row_limit` | 1–1,000,000 | required | write | Rows one action may change |
| `window_rows` | 1–100,000,000, not less than `row_limit` | required | write | Rows all actions of the agent may change within `window` |
| `window` | `"1m"`–`"24h"`, such as `"30m"` or `"1h30m"` | required to write, and with a limit of reads | read, write | The time over which `window_rows` and the limits of reads count |
| `actions_per_minute` | 1–1,000 | 10 | write | Actions a minute |
| `approve_over` | 0 or more, less than `row_limit` | no approvals | write | Rows an action may change without a person. More, up to `row_limit`, needs [an approval](approvals.md). 0: every change waits for a person |
| `undo` | true or false | false | write | The agent may undo its own actions with `undo_apply`. PostgreSQL only, and the server needs its [section `undo`](undo.md) |
| `log_reads` | true or false | false | read, write | A receipt for every read: who, when, which query, how many rows and bytes. Without the data ([Reads](reads.md)) |
| `window_read_rows` | 1–100,000,000, not less than `max_rows` | no limit | read, write | Rows all reads of the agent may give within `window` |
| `window_read_kb` | 1–100,000,000 | no limit | read, write | The same in kilobytes of 1,024 bytes |

- **A rule to write without its limits is an error**: `row_limit`, `window_rows` and `window` have to be there.
- **A rule to read takes no word about changes.** Even `"undo": false` in it is an error.
- **A limit of reads turns the receipts of reads on**, because the limit is counted by them. So `"log_reads": false` next to such a limit is an error.
- **The answers to changes count toward `window_read_kb` too**, for a server before PostgreSQL: the numbers of rows and the words of your triggers. For an agent that may change rows, set `actions_per_minute` next to a limit of reads ([What the answer to a change tells](reads.md#what-the-answer-to-a-change-tells)).
- **One `window` serves both** the changes and the reads of a rule.
- **`approve_over` needs the section `approvals`** in the settings of the server ([Approvals](approvals.md)).
- **In a system with an HTTP API one call changes one record.** Write `"row_limit": 1`. Only `"approve_over": 0` has a meaning there: every change waits for a person.

### What `access` gives

The agent sees only the tools of its rule, and their descriptions carry its limits.

| System | `read` | `write` adds |
|---|---|---|
| PostgreSQL | `query`, `actions` | `execute`, `undo_preview`; with `"undo": true` also `undo_apply` |
| [1C](1c.md#tools) | `schema`, `query`, `actions` | `execute` |
| [HTTP system](http.md) | the tools of the description that read, and `actions` | the tools of the description that change |

### What counts as a row

| System | In a change | In a read |
|---|---|---|
| PostgreSQL | A changed row, those of triggers and cascades too | A row of the answer |
| 1C | An object (an item of a catalog, a document), and each register record that posting writes or removes | A row of the answer. Rows of nested tables are not counted, so set `window_read_kb` too |
| HTTP system | A record | A record |

## How the limits are counted

**At a server** the limits are counted for one agent over all its sessions. A restart does not reset them. The window moves with the time: a row leaves it when `window` has passed, never earlier. It may leave a little later, by 1/64 of the window for changes and 1/32 for reads, and by a minute at least.

| How the action ended | Rows counted in the window | Counted in `actions_per_minute` |
|---|---|---|
| Committed | its rows | yes |
| The outcome is unknown | the rows it may have changed | yes |
| Cut off, no outcome yet; or committed, but the server was stopped before it knew how many rows | `row_limit` rows | yes |
| Failed; refused by `row_limit` or `window_rows`; waits for a person or was denied | none | yes |
| Refused for `actions_per_minute`, or by the rules | none | no |

A refused read is not counted. The text of an error that the agent gets back is.

**At the gateway** `limit` counts the requests of one person on one route in one day, by the clock of the gateway. With `"route": "*"` each route has a count of its own. A request counts when it goes to the model of the route. Four kinds do not count:

- a request that the private check sends to the office's own model, so it goes through also when the limit is used up;
- a request with something private that [no label can stand for](private-requests.md#what-no-label-can-stand-for), which goes nowhere;
- a request that the office's own model answers [because the cloud does not](llm-gateway.md#when-the-cloud-does-not-answer), also when the limit is used up;
- a [service request of the chat](chat.md#what-counts-as-a-question), such as the title of a conversation, that goes to the office's own model.

The gateway keeps the counts in memory and reads them back from the receipts of the day when it starts. So it keeps the receipts files rotated that day until the day ends, also after the collectors have sent them.

## Examples by task

Each example is a whole file for one service. In your file, put the groups and the rules next to those you have.

### Accounting may change up to 20 rows, the rest reads

```json
{
  "groups": [
    {"name": "accounting", "departments": ["Accounting"]}
  ],
  "rules": [
    {"service": "1c-buh", "who": "accounting", "access": "write", "row_limit": 20, "window_rows": 200, "window": "1h"},
    {"service": "1c-buh", "who": "*", "access": "read", "max_rows": 100}
  ]
}
```

`esmcp -check` prints these rules as

```text
rule 1: group accounting -> write: 20 rows an action, 200 rows in 1h, 10 actions a minute, reads of up to 200 rows
rule 2: everyone the server lets in -> read: reads of up to 100 rows
```

### Ask a person above 50 rows

```json
{
  "groups": [
    {"name": "devs", "departments": ["Development"]}
  ],
  "rules": [
    {"service": "pg-shop", "who": "devs", "access": "write", "row_limit": 1000, "approve_over": 50, "window_rows": 5000, "window": "1h"},
    {"service": "pg-shop", "who": "*", "access": "read"}
  ]
}
```

| Rows the action changes | What happens |
|---|---|
| up to 50 | The agent does it alone |
| 51 to 1,000 | Rolled back, and a person is asked. After the approval it runs again |
| more than 1,000 | Refused. No approval helps |

The server needs the section `approvals`, and somebody has to be allowed to decide: [Approvals](approvals.md). Nobody decides about their own agent. If one person decides about everything, read [A small company](approvals.md#a-small-company).

### Fifty questions a day to the cloud

```json
{
  "groups": [
    {"name": "pilots", "people": ["ivanov", "petrova"]},
    {"name": "sales", "departments": ["Sales"]}
  ],
  "rules": [
    {"service": "llm", "who": "pilots", "route": "/cloud", "limit": "50/day", "private": "local"},
    {"service": "llm", "who": "sales", "route": "/cloud", "limit": "10/day", "private": "local"},
    {"service": "llm", "who": "*", "route": "/local"}
  ]
}
```

`ivanov` and `petrova` have 50 requests a day to the cloud each, and each person of Sales has 10. If `petrova` works in Sales, she still has 50: rule 1 comes first. Everyone may use the office's own model without a limit. Nobody else reaches the cloud.

### A limit in tokens

Fifty short questions and fifty questions about a long contract are the same number of requests, and the second costs a hundred times more. `tokens` limits what a cloud charges for:

```json
{"service": "llm", "who": "staff", "route": "/cloud", "limit": "50/day", "tokens": "300000/day", "private": "local"}
```

A rule may have both limits, one of them, or none. The one that is used up first closes the route until midnight by the gateway's clock.

**What counts.** All that the model has read and written for the person on that route today: the questions, the documents, the whole conversation that the chat sends again with every question, and the answers. What the model took from its cache counts too. It is the number the [manager's page](manager-page.md#the-report-of-a-month) shows, so choose the limit by it: the report of the month has the biggest day of each person.

- The steps of an assistant's task count, although they [are not requests of the limit](#at-the-gateway): they cost real tokens. So a task can stop in the middle when the tokens of the day end. What it has already changed stays changed, and the journal shows it.
- What goes to the office's own model instead of the cloud, such as a question with private data, does not count towards the cloud's limit.
- The count starts at midnight, whether the rule was there then or not. A limit that you add at noon counts the morning too.

**The last answer may go over.** The gateway looks at the count before it sends a request, and never cuts an answer that has begun: nobody knows beforehand how long it will be. While an answer is on its way, the gateway counts the length of the request itself, so a program that sends thirty requests at once does not get past the limit with all of them.

**When the model gives no count.** A model names the tokens at the end of an answer, when the program has asked it to. The office's chat asks ([The chat](chat.md)). If the program did not ask, or the person stopped the answer, the gateway estimates: four bytes of text are a token, and a picture or a file without text is a thousand. The receipt of the answer then says `"estimated": true`.

A limit in tokens is not a limit in money. Prices differ between models, and what is read from a cache costs less than what is read anew.

### Close a database to everyone

Take every rule of that server out of the file. The server goes on running and refuses each call with the cause `no-rule`. `esmcp -check` says so, with exit code 0:

```text
no rule is for pg-shop: the server refuses every call until one is added
```

The gateway cannot be closed this way: a file without rules of the gateway is an error for it. Take `llm` out of `access` in the users file instead.

### Count reads before limiting them

1. Write `"log_reads": true` into the rules of that server. Each read then leaves a receipt with its size, and nobody is stopped.
2. After a week look at [the manager's page](manager-page.md): it shows the busiest hour of each agent.
3. Set the limits above that hour. They turn the receipts of reads on by themselves:

   ```json
   {
     "groups": [
       {"name": "managers", "departments": ["Sales"]}
     ],
     "rules": [
       {"service": "pg-shop", "who": "managers", "access": "read", "max_rows": 200, "window_read_rows": 2000, "window_read_kb": 500, "window": "1h"}
     ]
   }
   ```

Full page: [What agents read](reads.md).

### A night report reads more rows at once

```json
{
  "groups": [
    {"name": "bots", "people": ["nightly-report"]}
  ],
  "rules": [
    {"service": "pg-shop", "who": "bots", "access": "read", "max_rows": 1000},
    {"service": "pg-shop", "who": "*", "access": "read"}
  ]
}
```

### Every change in the CRM waits for a person

```json
{
  "groups": [
    {"name": "sales", "departments": ["Sales"]}
  ],
  "rules": [
    {"service": "crm", "who": "sales", "access": "write", "row_limit": 1, "window_rows": 50, "window": "1h", "approve_over": 0},
    {"service": "crm", "who": "*", "access": "read", "log_reads": true}
  ]
}
```

## Change the file safely

Whoever can write this file gives out the rights. Let only the administrator write it. On Windows the programs refuse a rules file that all users can change. On Linux they do not check that.

1. Copy the file and edit the copy:

   ```sh
   cp /etc/evidencestore/rules.json rules-next.json
   ```

2. Check the copy. The first command reads it as the database server does, the second as the gateway and every other service do. With `approve_over` the first also warns of [agents whose changes nobody could allow](approvals.md#a-small-company):

   ```sh
   esmcp -config mcp.json -check -rules rules-next.json
   esgate policy show -config gate.json -file rules-next.json
   ```

   For [the whole file above](#a-whole-file) the second command prints:

   ```text
   rules rules-next.json, version <SHA-256 of the file>: 2 rules of llm (and 4 of other services, which the gateway skips)
   group staff: groups of the service Staff
   group devs: departments Development
   group accounting: departments Accounting
   rule 1: group staff -> /cloud, 50 requests a day each, private -> the local model
   rule 2: everyone the gateway lets in -> /local
   a request no rule lets through is refused
   rules of pg-shop (an MCP server, esmcp):
   rule 3: group devs -> write: 100 rows an action, 1000 rows in 1h, 10 actions a minute, reads of up to 200 rows, undo of their actions
   rule 4: everyone the server lets in -> read: reads of up to 200 rows, all reads up to 2000 rows and 500 KB in 1h, a receipt for each read
   a call no rule lets through is refused
   rules of 1c-buh (an MCP server, esmcp):
   rule 5: group accounting -> write: 20 rows an action, 200 rows in 1h, 10 actions a minute, reads of up to 200 rows
   rule 6: everyone the server lets in -> read: reads of up to 100 rows
   a call no rule lets through is refused
   ```

3. Ask what one person may do by the new file:

   ```sh
   esgate policy can -config gate.json -file rules-next.json -name petrova -group Staff
   ```

   If `petrova` works in Development, and her `access` has `llm` and `pg-shop`, it prints:

   ```text
   petrova (department Development; groups of the service Staff), rules version <first 12 characters>:
     /cloud: rule 1, 50 requests a day, what is found private goes to the local model
     /local: rule 2, the model on the office's own server
     pg-shop: rule 3, write: 100 rows an action, 1000 rows in 1h, 10 actions a minute, reads of up to 200 rows, undo of their actions
     1c-buh: refused before the rules: 1c-buh is not in the access of petrova on the users list
   ```

4. Put the copy in place. Copying onto the existing file keeps its owner and its rights. The second command puts your name into [the record of the change](#what-a-receipt-records):

   ```sh
   sudo cp rules-next.json /etc/evidencestore/rules.json
   sudo esgate changed -file /etc/evidencestore/rules.json -with "50 rows at most, asked by petrova"
   ```

5. After the next request or call, look into the log of each service. `rules changed` names the new version and its rules. `rules not reloaded: the previous version stays in use` says what is wrong with the file.

**The commands**

| Command | What it does | Exit code |
|---|---|---|
| `esgate policy show -config FILE` | Prints the version, the groups and the rules of every service, as each of them reads them | 0; 1 if the rules of any service have an error |
| `esgate policy can -config FILE -name NAME` | Prints what this person or agent may do on each route and in each database, and who may allow the changes that wait for a person | 0; 1 if they may do nothing |
| both with `-file RULES` | Read this file instead of the one in the settings | the same |
| `esmcp -config FILE -check` | Prints the rules of this server, checks the rest of what it reads at start, and warns when nobody can decide on the changes of some agent | 0, with a warning too; 1 if something is wrong |
| `esmcp -config FILE -check -rules RULES` | The same for another rules file, without the key. Of the users file it takes only who can decide | the same |
| `esgate -config FILE -check` | Checks the settings of the gateway and prints its rules | 0; 1 if something is wrong |

- **`-name`** is the name or the email in the users file, or the email by which the chat names a person without an entry. **`-group`** is a group of the chat. Give it once for each group. It counts only for the requests the chat sends to the gateway.
- **`esgate policy` needs the settings of a gateway with `users_file`.** An office with MCP servers only uses `esmcp -check` on each of them.
- **A file with rules of databases only** is shown too, with a line that the gateway does not start with it. This is an error (exit code 1) only if the settings of the gateway name this very file in `policy`.
- **`can` for a service that names people**, such as `webui`. The rules are about the people it names, at the gateway and at the databases, and the service itself may do nothing anywhere. `can` says which databases are open to those people: the ones in the `access` of the service. Such a person still needs the database in their own `access`, and `can` for them says whether the chat can bring them there. The exit code is 0 when at least one database is open.

## When a change takes effect

- No restart is needed. A service looks at the file when a request or a call comes, at most every 10 seconds.
- Each service takes the new version by itself.
- A call that already runs goes on by the old version. The next one follows the new version.
- An open session may still show the old list of tools. A call that the new rule does not allow is refused.

## A file with an error

**When a service starts** with such a file, it stops and names every error it found, each with the number of the rule:

```text
rule 4: route /nowhere: the gateway has no such route (it has /cloud, /local)
```

**While a service runs**, it keeps the previous version and writes the reason to its log as an error, once for each reason.

**Whose error it is.** An error in the words of one service stops only that service from taking the file: if the rules of `llm` are wrong, the gateway keeps its previous version, and the MCP servers take the new one. An error in the JSON itself, in the groups, or in a `service` or `who` stops all of them.

Three cases have their own answer:

| Case | What happens |
|---|---|
| The file has no rule of this database server | It is a good file. The server refuses every call |
| The file has no rule of the gateway | An error for the gateway: it does not start, or keeps the previous version |
| A rule has `approve_over`, and the settings of the server have no `approvals` | The server does not start. A running server takes the file and refuses every change over `approve_over`; its log names the error |

Common messages:

| Message | What to do |
|---|---|
| `invalid character …` | A comma is missing or too many, or the file has a comment. JSON has no comments |
| `the JSON is cut short: a bracket, a quote or a value is missing at its end` | Look at the end of the file. Perhaps it was not copied to the end |
| `the file is not UTF-8: it is UTF-16 …` or `… line 3 has bytes of another encoding …` | Save the file as UTF-8. Windows PowerShell writes UTF-16 with `>` and `Out-File` |
| `json: unknown field "row_limits"` | The word is misspelled, or it belongs to rules of another kind |
| `cannot unmarshal string into … of type int` | A number stands in quotes. Write `"row_limit": 20` |
| `the keys "who" and "WHO" differ only in case, and a reader takes them for one key: keep one of them` | Keep one |
| `who "acounting": no such group` | The name of the group is misspelled, or the group is missing |
| `groups[0]: the group devs has nobody: name people, departments or groups of the service` | Fill one of the lists, or take the group out |
| `no "service": whose rule it is …` | Name the service in each rule |
| `rule 1: private "local", but the route /cloud has no private upstream (the local model) to send what is found to` | Give the route its `private` in the settings of the gateway, or take the word out of the rule |
| `rule 1: private "labels", but the route /cloud puts no labels in place of what is found: "labels": true at the route` | Give the route `"labels": true` in the settings of the gateway, or take the word out of the rule |
| `limit "50": requests a day, from 1 to 1000000: "50/day"` | Write `"50/day"` |
| `tokens "300/day": tokens a day, from 1000 to 10000000000: "200000/day"` | Fewer than a thousand tokens end with the first question. Is it a number of requests? That is `limit` |
| `"access": "write" needs row_limit: how many rows one action may change` | Add the limit. A rule to write has to have it |
| `row_limit, window_rows: for "access": "write" only: a rule to read changes nothing` | Take these words out, or write `"access": "write"` |
| `window_rows 20 is less than row_limit 50: one action could never change as many rows as row_limit lets it` | Raise `window_rows` or lower `row_limit` |
| `approve_over 5 is not less than row_limit 5: …` | `row_limit` is the most an action may change even with an approval. Make it larger than `approve_over` |
| `window "1d": from 1m to 24h, such as "1h" or "30m"` | Write `"24h"` |
| `window_read_rows and window_read_kb need window: …` | Add `window` |
| `rule 3: approve_over needs the section approvals in the config of pg-shop: …` | Set up [approvals](approvals.md) at that server, or take the word out |
| `no rules for the service llm: nobody could use it (to close it, take llm out of access on the users list)` | Add the rules of the gateway, or check the name in `service` |

## What a receipt records

Every receipt of a request or a call has the section `policy`:

| Field | Who writes it | What it holds |
|---|---|---|
| `version` | all | The SHA-256 of the rules file. `sha256sum` finds the file of that version |
| `rule` | all | The number of the rule that decided. Absent when no rule fitted |
| `count`, `limit` | the gateway | Which request of the day it was, and the limit of the rule |
| `tokens`, `tokens_limit` | the gateway | How many tokens the person had used today before this request, and the limit of the rule. Only under a rule with `tokens` |
| `refused` | the gateway | `no-rule`, `limit` or `tokens` when the rules refused the request |

The manager's page shows the rule and the version next to the action. The log names each new version with its rules. The receipt of a request or a call names the version, not its text.

**What was different in each version** is in the receipts of the gateway, when its settings name this file in `policy`: it writes one for every change of the file, with the rules as they were and as they are now, the time, and who changed them with which command ([A change of the rules or of the people](gateway-receipts.md#a-change-of-the-rules-or-of-the-people)). The manager's page shows them under [«Правила и люди»](manager-page.md#rules-and-people). A change with an editor is there too, without a name: to have your name in it, run [`esgate changed`](cli.md#esgate-changed) right after you have put the file in place. For the rules of a server whose gateway does not read the same file, keep the old files yourself.

## Causes of refusals

### At the gateway

The person gets the answer `403` with the type `permission_error` and a text that says why.

| Cause in the receipt | What the person reads |
|---|---|
| `no-rule` | `no rule lets petrova use /cloud: ask your administrator` |
| `limit` | `petrova has used the 50 requests a day that rule 1 allows on /cloud; they open again tomorrow …` |
| `tokens` | `petrova has used the 300000 tokens a day that rule 1 allows on /cloud (301240 so far today, all that the model has read and written); they open again tomorrow …` |
| `no-tools` | Only for an [assistant of the chat](chat.md#when-a-system-is-missing) that has none of its systems: the person reads a sentence of the chat |

**What counts toward `limit`.** Every request counts, with one exception. In the company's chat the assistant with the databases sends the model many requests for one question: those that only bring back the results of tools do not count, up to `chat_steps` for each question ([The limits of a task](chat.md#the-limits-of-a-task)). The gateway believes this of a service with `vouches` at its own address only. With a personal token every request counts, as before.

A refused request is not sent anywhere, but it is recorded. Its first receipt holds what the person tried to send and the host it would have gone to. Its second receipt has the error `refused`. [The manager's page](manager-page.md) shows it as «Отказ» with the rule or the limit, and does not count it among the errors of the person. The log says `a request is refused by the rules`, and the metric `esgate_refused_total` counts it with `why="rule"`, `why="limit"`, `why="tokens"` or `why="no-tools"`.

### At a server of a database or a system

A call that the rule does not allow is refused before it reaches the database or the system. The agent reads that nothing was done, why, and that it must not retry or split the change. The receipt holds the cause and what the agent tried, and [the manager's page](manager-page.md) shows them.

| Cause in the receipt | When | Alert to people |
|---|---|---|
| `no-rule` | No rule fits the agent | no |
| `read-only` | The rule lets the agent only read | no |
| `no-undo` | The rule has no `"undo": true` | no |
| `row-limit` | The action would change more rows than `row_limit` | yes |
| `window-rows` | The rows of the window are used up | yes |
| `rate` | Too many actions in the last minute | yes, at the first refusal, then once a minute at most |
| `read-limit` | The reads of the window are used up. The agent gets nothing of this read | yes, once a window at most |
| `needs-approval` | More rows than `approve_over`: a person is asked | yes, once for each request |
| `not-approved`, `denied` | The approval does not fit the action, or a person said no | no |
| `repeated` | HTTP systems only: the same change came again ([why](http.md#the-same-change-again)) | no |
| `stopped` | A person has [stopped all agents](approvals.md#stop-all-agents) on the page of approvals. Reads too | no |
| `asked-again` | In the chat, the person or a colleague in the same conversation had an answer made anew ("Try again", or a corrected question), and the answer before it had changed data already ([why](chat.md#if-the-person-stops-or-asks-again)) | no |

Where alerts go: for PostgreSQL the [collector](postgres-collector.md) sends them, for 1C and HTTP systems [the server itself](http.md#alerts).

## If something goes wrong

| What you see | Cause | What to do |
|---|---|---|
| A person has a rule and still gets no access | The service is not in their `access` in the users file | Add it there. `esgate policy can -name NAME` says `refused before the rules` |
| A person has other rights than you expect | An earlier rule fits them first | `esgate policy can -name NAME` prints the number of the rule. Move the narrow rule up |
| A group of the chat works at the gateway but not at a database | Servers of databases do not read `service_groups` | Name the same people by `departments` or `people` |
| A person has a rule at a database, and in the chat gets nothing from it | The chat cannot name them: no `email` on their line, or the database is not in the `access` of `webui` | `esgate policy can -name NAME` says `through webui too` or why not |
| An agent does not get the rights of its owner | An agent has rights of its own | Put the name of the agent into `people` of a group |
| The change of the file does nothing | The file has an error, or no request has come yet | Look into the log of the service, or run `esgate policy show` |
| `the limits are in the rules file now (policy)` at the start of `esmcp` | The settings come from a version before v0.9.0. They still have `action_row_limit`, `window_rows`, `window`, `actions_per_minute` or `max_rows` | Move the limits into a rule of this server, as the message shows. `action_row_limit` is called `row_limit` there |
| `needs-approval`, and nobody is asked | The settings of the server have no `approvals` | Set up [Approvals](approvals.md) |
| `warning: nobody can decide on changes of … by …` in `esmcp -check` | Those who decide do not see this agent, it is their own, or their token has ended: the line says which | [A small company](approvals.md#a-small-company) |

## Limits

- **The rules bound how much, not what.** 200 rows are 200 customers. What an agent must never see is closed by the rights of the server's account ([What agents read](reads.md)).
- **Every limit is for one person or one agent.** There is no limit for a group as a whole.
- **No rule forbids.** To keep one person out, take the service out of their `access`, or write rules for groups and none for `"*"`.
- **A token is the person.** Whoever holds the token of a person has the rights of that person.

## See also

- [People and tokens](people-and-tokens.md): the users file, and what `access` gives
- [Approvals](approvals.md): a person decides about large changes
- [What agents read](reads.md): how to bound reads
- [The MCP server](mcp-server.md): the settings and the limits of a server
- [The manager's page](manager-page.md): what people and agents did, rule by rule
