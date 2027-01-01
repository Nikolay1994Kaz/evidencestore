# People and tokens

[← README](../README.md) · [All pages](README.md)

The users file says who may use the [gateway](llm-gateway.md) and the other services of the office. Each person has a personal token, and the token puts the person's name into every receipt. A person who approves or looks at other people's work has a second one, for their agent. This page is for the administrator: how to add people, change what they may use, and take them off the list.

**On this page**

- [How it works](#how-it-works)
- [Where the file is](#where-the-file-is)
- Tasks: [add an employee](#add-an-employee), [give access to one more system](#give-access-to-one-more-system), [let a manager see their department](#let-a-manager-see-their-department), [a manager and their agent](#a-manager-and-their-agent), [give a new token](#give-a-new-token), [an employee leaves](#an-employee-leaves), [a script that runs at night](#a-script-that-runs-at-night), [many people at once from Excel](#many-people-at-once-from-excel), [a service that signs people in itself](#a-service-that-signs-people-in-itself), [see who is on the list](#see-who-is-on-the-list)
- Reference: [commands and options](#commands-and-options), [fields of the users file](#fields-of-the-users-file)
- [How fast a change takes effect](#how-fast-a-change-takes-effect)
- [Keep the file safe](#keep-the-file-safe)
- [If something goes wrong](#if-something-goes-wrong)
- [Limits](#limits)

## How it works

An employee gets one token for all the services that they may use. The gateway, the [MCP servers](mcp-server.md), the [manager's page](manager-page.md) and the [approval page](approvals.md) read the same users file. So a person has the same name in the receipts of every service, and what they asked a model can be put next to [what their agent then did in a database](task-numbers.md#actions-in-the-databases).

A token starts with `estk_`. The command that makes it prints it once. The file keeps only its SHA-256.

`access` in the file names the services that a person may use. Each service knows its own name and lets in only the people who have it in their `access`:

| Name in `access` | Service | Who goes there with the token |
|---|---|---|
| `llm` | The gateway | Programs: Claude Code, Codex |
| a name such as `pg-shop` | An MCP server, by the `service` in its settings | Programs |
| `view` | The manager's page | A person, in the browser |
| `approve` | The page where a person approves a large change | A person, in the browser |

What a person may do inside a service is a matter of the [rules](rules.md) and of that service's own settings.

**A token for programs lies on the person's machine**, in the settings of Claude Code and Codex, and an agent can read it there. A token that opens `view` or `approve` must therefore not lie there: with it the agent could read other people's requests and approve the changes of other people's agents. A person with one of these pages has a token for the browser, and their agent has a token of its own: [A manager and their agent](#a-manager-and-their-agent). An employee without these pages needs one token only.

An entry on the list is one of three kinds:

| Kind | What marks it | Whose name the receipts have |
|---|---|---|
| A person | Neither `owner` nor `vouches` | The person's |
| An agent with a token of its own: the agent of a manager, or a script that nobody sits behind | `owner`: the person who answers for it | Its own name, with `owner` next to it |
| A service that signs people in itself, such as Open WebUI | `vouches` and `from` | The name of the person that the service named, with the service in `via` |

## Where the file is

You change the file with the command `esgate users`. The examples on this page are for the first line of this table. On a server of the installers the command finds the rest itself: the users file, the gateway's address, its CA and the ports of the servers before your databases are in `server.json`. In Docker and by hand, add `-file` to each command, and `-gateway` with `-ca` where the command makes a file for an employee's machine.

| Installed with | Users file | How to run the command |
|---|---|---|
| `install-server.sh` on Linux | `/etc/evidencestore/users.json` | `sudo esgate users …`. What you name yourself comes before `/etc/evidencestore/server.json` |
| `install-server.ps1` on Windows | `C:\ProgramData\evidencestore\users.json` | `& "C:\Program Files\evidencestore\esgate.exe" users …`, as administrator. What you name yourself comes before `C:\ProgramData\evidencestore\server.json` |
| [Docker](install-docker.md) | In the folder that you mounted | `docker exec esgate esgate users … -file /srv/esgate/users.json` |
| By hand | `users_file` in the [settings of the gateway](gateway-settings.md#people-and-rules) | `esgate users … -file users.json` |

## Add an employee

1. Put the person on the list. `-name` is their login (`ivanov`, `a.kim`) and not their full name:

   ```sh
   sudo esgate users add -name ivanov -access llm,pg-shop -department Sales -setup ivanov.essetup
   ```

   ```text
   the token of ivanov (no term) is shown only now: give it to the person
   estk_…
   the employee's file ivanov.essetup holds the token of ivanov: on their machine, put it next to the program and start it (Windows: a double click on essetup.exe; Linux: sudo ./essetup), which sets up Claude Code and Codex; then delete it
   ```

2. Take `ivanov.essetup` to the person's machine and start `essetup` there: [Employees' machines](employees-machines.md). The token is in the file, so treat it as a password.

3. Let the person ask one short question. It stands on the [manager's page](manager-page.md) under their name.

Useful options:

- `-expires 90d` gives the token a term of 90 days. `-expires 2027-06-30` lets it work to the end of that day. Without `-expires` the token has no term.
- `-email ivanov@office.example` is needed when the person uses the company's [chat](chat.md).
- Without `-setup` the command only prints the token, and you give it to the person yourself.

If you use a rules file, check that its rules let the new person in: `sudo -u esgate esgate policy can -config /etc/evidencestore/esgate/gate.json -name ivanov` ([Rules](rules.md)).

## Give access to one more system

```sh
sudo esgate users access -name ivanov -access llm,pg-shop,1c-trade
```

```text
ivanov may use llm,pg-shop,1c-trade now (it was llm,pg-shop); the token is the same
```

`-access` is the whole list, not an addition: a service that you leave out is taken away. The same command therefore closes one service to a person. The token stays, so nothing has to be done for the gateway on the person's machine.

For a new MCP server, the person's agents also need its address: [The office's MCP servers](employees-machines.md#the-offices-mcp-servers). A [rule](rules.md) of that server has to let the person in too.

## Let a manager see their department

`-sees` names the departments whose requests a person sees on the manager's page. On the approval page it decides whose agents' changes they may approve. A person's own requests, and those of the agents that they answer for, need no department here: they always see them.

```sh
sudo esgate users access -name petrova -access approve,view -sees "Sales,Sales North"
```

```text
petrova may use approve,view now (it was approve) and sees Sales,Sales North (it was Sales); the token is the same
```

- Departments are separated by `,` or `;`. A space is part of a name.
- `-sees "*"` is every department, with the people who have none.
- You may name only `-access` or only `-sees`. What you do not name stays.
- For a new person, `add` takes the same options.
- If the person also works with an agent, read on.

## A manager and their agent

The manager's page and the page of approvals are for people: a person opens them in the browser and types their token there. The token in an employee's file lies in the settings of Claude Code and Codex, where an agent can read it. So the two are kept apart. One command puts a person and their agent on the list:

```sh
sudo esgate users add -name petrova -access view,approve -sees Sales -department Sales -agent-access llm,pg-shop -setup petrova.essetup
```

```text
the token of petrova (no term) is shown only now: give it to the person, to type in the browser. It must not go into the settings of any program: an agent can read it there
estk_…
note: an agent does not get the rights of its owner or of the owner's department: put petrova-agent into people of a group in rules.json, or the rules of that group do not apply to it. What the rules let it do: esgate policy can -config gate.json -name petrova-agent
the employee's file petrova.essetup holds the token of the agent petrova-agent (not of petrova) and the servers for their agents (pg-shop:8444): on their machine, put it next to the program and start it (Windows: a double click on essetup.exe; Linux: sudo ./essetup), which sets up Claude Code and Codex; then delete it
```

- **Two entries**, `petrova` and `petrova-agent`, or neither when something is wrong. `-agent-access` says what the agent may use. It takes no pages for people.
- **The token on the screen is petrova's.** She types it in the browser, on the two pages, and nowhere else.
- **The file holds the agent's token**, and the screen does not show it. Take the file to her machine, as for [any employee](#add-an-employee). Without `-setup` the command prints both tokens, petrova's first.
- **petrova answers for the agent.** Its requests and actions are in the receipts and on the pages under `petrova-agent`, with `owner`. She always sees them. For others it counts in her department, unless you give it one of its own. She cannot approve its changes: somebody else has to be able to ([A small company](approvals.md#a-small-company)).
- **The rules do not take the agent for petrova**, nor for her department. Put `petrova-agent` into `people` of a group in `rules.json`, and check: `sudo -u esgate esgate policy can -config /etc/evidencestore/esgate/gate.json -name petrova-agent`.

`-setup` and `-setup-dir` refuse a person with `view` or `approve`, change nothing and say what to do instead.

**A person who is on the list already.** The right can come later. The command gives it, and warns when the token may be on a machine:

```sh
sudo esgate users access -name ivanov -access llm,pg-shop,approve -sees Sales
```

```text
ivanov may use llm,pg-shop,approve now (it was llm,pg-shop) and sees Sales (it was nobody); the token is the same
warning: the token of ivanov is also for llm, pg-shop, so it may be on their machine already, in the settings of Claude Code and Codex. An agent can read it there and, as ivanov, decide on the changes of other people's agents. Give the agent a token of its own and set the machine up with the new file; then give ivanov a new token, for the browser only:
  esgate users add -name ivanov-agent -access "llm,pg-shop" -owner ivanov -setup ivanov.essetup
  esgate users renew -name ivanov
```

1. Put `ivanov-agent` into the groups of `rules.json` where `ivanov` is.
2. Run the first command, and `essetup` with the new file on ivanov's machine.
3. Take what programs use out of ivanov's own access: `sudo esgate users access -name ivanov -access approve`.
4. Run the second command. The token that was on the machine stops working, and ivanov types the new one in the browser.

`install-mcp.sh --approvers` and `install-mcp.ps1 -Approvers` give the right the same way, and print the same warning.

**A person who uses the company's [chat](chat.md)** keeps `llm` on their own entry, and the databases that the chat works with, with their email: the chat names people by email. The token of that entry still belongs in the browser only. What the person changes from the chat counts under their own name, apart from what their agent changes with its own token.

`esgate -config gate.json -check` names the people whose token opens a page and also what programs use. It is a warning and not an error, because of the chat.

## Give a new token

Do this when a token is lost, was seen by someone else, or its term is over:

```sh
sudo esgate users renew -name ivanov -expires 90d -setup ivanov.essetup
```

The old token stops working within 10 seconds. Run `essetup` on the person's machine again, with the new file. When a term ends, the person stays on the list, but no service lets them in until you renew the token.

A person with `view` or `approve` gets a new token without `-setup`, and types it in the browser. For their machine, renew their agent: `sudo esgate users renew -name petrova-agent -setup petrova.essetup`.

Without `-expires` the token keeps the term that it had. If that term is over, the command refuses and asks for a new one:

```text
error: renew: the term of ivanov ended (2026-12-01): name a new one with -expires
```

## An employee leaves

```sh
sudo esgate users revoke -name ivanov
```

```text
ivanov is off the list: their token stops working within 10s in every service that reads /etc/evidencestore/users.json
note: webui names people by any email of office.example, on the list or not: if ivanov has an account there, they still ask the models from it. Close the account too: in Open WebUI, Settings > Users, the role pending
nobody answers for nightly-report now: no service lets it in until another owner is named (esgate users owner -name nightly-report -owner NAME) or it is revoked too
```

Then check three things:

1. **Their agent and their scripts.** The last line names the agents that this person answered for. They have stopped. Name another owner, or revoke them too. An agent that stays on the list works again, with its old token, as soon as somebody with the same name is added. The command then warns and names the agent.
2. **The chat.** If the chat's entry has a `domain`, it may name people who are not on the list. The person then comes back as someone without an entry, and the note above says so. Make their account in the chat pending, or keep their line on the list with an `access` that lacks `llm`. If people [sign in with the company's account](chat.md#when-a-person-leaves), closing that account is not enough for the same day.
3. **Other machines.** A service on another machine reads its own copy of the file. Copy the file there.

## A script that runs at night

A program that nobody sits behind gets an entry and a token of its own. `-owner` names the person on the list who answers for it:

```sh
sudo esgate users add -name nightly-report -access llm,pg-shop -owner ivanov
```

```text
the token of the agent nightly-report (no term) is shown only now: put it in the agent's settings and nowhere else; ivanov answers for what is done with it
estk_…
note: an agent does not get the rights of its owner or of the owner's department: put nightly-report into people of a group in rules.json, or the rules of that group do not apply to it. What the rules let it do: esgate policy can -config gate.json -name nightly-report
```

Do not give a script the token of a person. It would sign as that person, who was asleep.

- The receipts are under the script's own name, with `owner`.
- The rules see the script by its name. They see a department only if the script has one of its own: the rights of a person's department are not their script's.
- On the manager's page its owner sees it, and so does whoever sees its department. A script without one is of its owner's department. It is never listed among the [silent people](manager-page.md).
- When the owner is taken off the list, no service lets the script in until another owner is named. The services name such scripts in their logs.
- The owner has to be a person: not a service and not another script. A script has no `email`, no `sees` and no `vouches`, and the commands give it no `view` and no `approve`.

To name another person, without a new token:

```sh
sudo esgate users owner -name nightly-report -owner petrova
```

```text
petrova answers for nightly-report now (it was ivanov); its token is the same
```

## Many people at once from Excel

1. Make a sheet. Its first line names the columns. `name` and `access` are required, and the order is free:

   | name | access | department | sees | expires | email | owner |
   |---|---|---|---|---|---|---|
   | ivanov | llm;pg-shop | Sales | | 2027-06-30 | ivanov@office.example | |
   | a.kim | llm | Law | | | a.kim@office.example | |
   | nightly-report | llm;pg-shop | | | | | ivanov |

   Leave out the people with `view` or `approve`: their agents need tokens of their own, and a sheet does not make them. Add each with [one command](#a-manager-and-their-agent).

2. Save it as CSV. The command reads what Excel writes: columns separated by `,`, `;` or a tab, in UTF-8, UTF-16 or Windows-1251. If the sheet has letters outside Windows-1251, such as Kazakh ones, save it as «CSV UTF-8».

3. Put everyone on the list:

   ```sh
   sudo esgate users issue -csv people.csv -expires 2027-06-30 -setup-dir people > tokens.csv
   ```

   ```text
   3 people are on the list; their tokens are on stdout, shown only now: give each person theirs and delete the file
   the employees' files are in people, one for each person (NAME.essetup). A person's file: on their machine, put it next to the program and start it (Windows: a double click on essetup.exe; Linux: sudo ./essetup), which sets up Claude Code and Codex; then delete it
   ```

   The command puts everyone on the list or no one. An error names the line of the file. With `-setup-dir`, a person with `view` or `approve` is such an error, and the message has the command that adds them.

   **When the sheet grows**, run the same command with `-new`: who is on the list already stays as they are, with their token, and only the new people get tokens and files.

4. Give each person their file. Then delete `tokens.csv` and the folder `people`: both hold tokens.

Details:

- Several services or departments in one cell are separated by `;`. In a file whose columns are separated by `;`, use `,`.
- `expires` in a line comes before `-expires` of the command, and takes the same values.
- The owner of a script may stand below the script.
- Empty lines are skipped. `-csv -` reads the sheet from standard input. The file may have up to 16 MiB.
- `tokens.csv` has the columns `name`, `token` and `expires`, with the same separator as your file.

The columns may have Russian names:

| Column | Also called |
|---|---|
| `name` | «Логин», «Имя» |
| `access` | «Доступ» |
| `department` | «Отдел» |
| `sees` | «Видит» |
| `expires` | «Срок» |
| `email` | «Почта», «Эл. почта», «Электронная почта», «E-mail» |
| `owner` | «Ответственный», «Отвечает» |

## A service that signs people in itself

A program such as Open WebUI signs people in and sends their requests with one token of its own. It names the person behind each request in a header, by email, and the receipt gets that person's name. On Linux `install-chat.sh` does all of this for you: [The chat](chat.md). By hand:

1. Put the service on the list. `-vouches` is the header in which it names the person. `-from` is the address of its server:

   ```sh
   sudo esgate users add -name webui -access llm -vouches X-OpenWebUI-User-Email -from 10.0.0.5
   ```

   ```text
   the token of the service webui (no term) is shown only now: put it in that service's settings and nowhere else — whoever holds it can speak for anyone with an email on the list, naming them in X-OpenWebUI-User-Email
   estk_…
   ```

2. Give each person the email that they sign in with:

   ```sh
   sudo esgate users add -name petrova -access llm -email petrova@office.example -department Sales
   ```

   For somebody who is on the list already:

   ```sh
   sudo esgate users set -name petrova -email petrova@office.example
   ```

   It changes the `-department` too. The token stays the same, and an empty value (`-email ""`) takes the field away.

3. Put the token into the settings of the service.

What the gateway and the MCP servers ask for:

- Both the service and the person need this very service in `access` (`llm`, or a server such as `pg-shop`), and neither term may have ended.
- `-from` is required: addresses or subnets, comma-separated, IPv6 too (`10.0.0.5,10.0.1.0/24`). The token from any other address is refused, because whoever holds a copy of it is not the service.
- A person without an `email` is never named. No two people share an email, and letter case does not matter.
- With `-domain office.example` the service may also name people who are not on the list, by an email of that domain. Their name in the receipts is the email before `@`, in lowercase. This holds at the gateway only: an MCP server takes nobody who is not on the list. The domain has to be one where only the company gives out mailboxes. `add` refuses a public mail service such as gmail.com, mail.ru or outlook.com, because anybody in the world could come in. A list that has one already is read as before, and `esgate -check` warns of it. `esgate users domain -domain office.example` asks about a domain and changes nothing: exit code 3 means a public mail service.
- `-groups` and `-group-ids` name the headers in which the service names the person's groups. The two go together, and a [rules file](rules.md) can use the groups.

**At the databases** a server acts for the person whom the service named: under their name, by the rules of their department, within their limits. The service itself may do nothing there. A call in which it names nobody is refused. So add a database to the `access` of a service only when its people should work there, and remember that whoever runs the service can name anyone on the list ([Limitations](limitations.md#the-chat-and-the-browser)).

## See who is on the list

```sh
sudo esgate users list
```

```text
NAME            ACCESS        DEPARTMENT  SEES   EXPIRES     EMAIL                   VOUCHES                 FROM      DOMAIN  GROUPS  OWNER
ivanov          llm,pg-shop   Sales              2027-06-30  ivanov@office.example
petrova         view,approve  Sales       Sales              petrova@office.example
petrova-agent   llm,pg-shop                                                                                                            petrova
nightly-report  llm,pg-shop                                                                                                            ivanov
webui           llm                                                                  X-OpenWebUI-User-Email  10.0.0.5
```

`(ended)` after a term says that the token no longer works. `(not a person on the list: nobody lets it in)` after an owner says that the agent has stopped.

## Commands and options

| Command | What it does |
|---|---|
| `esgate users add` | Puts a person, an agent or a service on the list and prints a token. With `-agent-access`, a person together with their agent |
| `esgate users access` | Changes the services (`-access`), the departments seen (`-sees`) or both |
| `esgate users set` | Changes the email (`-email`), the department (`-department`) or both |
| `esgate users owner` | Names another person who answers for an agent |
| `esgate users renew` | Prints a new token. The old one stops working |
| `esgate users revoke` | Takes an entry off the list |
| `esgate users issue` | Puts everyone of a CSV on the list and prints their tokens as a CSV |
| `esgate users list` | Prints the list |
| `esgate users domain` | Says whether a domain is a public mail service. Changes nothing |

| Option | For | What it does |
|---|---|---|
| `-file FILE` | all | The users file. On a server of the installers it is known |
| `-name NAME` | all but `issue` and `list` | The entry |
| `-access LIST` | `add`, `access` | The services, comma-separated |
| `-agent-access LIST` | `add` | Puts the person's agent on the list as well, as `NAME-agent` with a token of its own, and says what it may use. `-setup` then writes the agent's token. For another name of the agent, add it on its own with `-owner` |
| `-department NAME` | `add` | The department |
| `-sees LIST` | `add`, `access` | The departments that the person sees, comma-separated, or `*` |
| `-email ADDRESS` | `add` | The email by which a service names the person |
| `-expires TERM` | `add`, `renew`, `issue` | A date (`2027-06-30`), a time (`2027-06-30T18:00:00+05:00`) or a number of days from 1 to 36500 (`90d`) |
| `-owner NAME` | `add`, `owner` | The entry is an agent with a token of its own, and this person answers for it |
| `-vouches HEADER`, `-from LIST` | `add` | The entry is a service that signs people in itself, and its addresses |
| `-domain DOMAIN`, `-groups HEADER`, `-group-ids HEADER` | `add` with `-vouches` | People who are not on the list, and the groups of people |
| `-csv FILE` | `issue` | The sheet, `-` for standard input |
| `-new` | `issue` | People who are on the list already stay as they are: for a sheet that grows |
| `-setup FILE` | `add`, `renew` | Writes the employee's file for `essetup`. Refused for an entry with `view` or `approve` |
| `-setup-dir DIR` | `issue` | Writes an employee's file for each person into this folder. Refused when one of them has `view` or `approve` |
| `-gateway`, `-ca`, `-mcp`, `-codex-route`, `-observe` | with `-setup`, `-setup-dir` | What goes into the employee's file: [Employees' machines](employees-machines.md#step-1-make-the-employees-file) |

The commands exit with 0 when the change is written, with 1 when it is refused, and with 2 when the command line is wrong. The token goes to standard output and every other word to standard error, so `… > token.txt` keeps the token alone. `-agent-access` without `-setup` prints two, the person's on the first line and the agent's on the second.

A command checks the new list the way a service does, and writes nothing if the list would be wrong. The previous file stays next to it as `users.json.bak`. The command writes into the file itself and does not replace it, so the rights of the file stay as they are.

Commands that run at the same time wait for each other. While a command works, it holds the empty file `users.json.lock` next to the list. A command does not write over a list that somebody has changed by hand in the meantime. If the disk is full, the command says so and the list stays as it was.

## Fields of the users file

You can also keep the file by hand. `esgate -new-token` prints a token and its `token_sha256`. `esmcp -new-token` makes the same kind of token.

```json
{"users": [
  {"name": "ivanov", "token_sha256": "e6b712fb5c5998c38c0da264c686fe0292d2e1b1d50df60f912d634b79c77fd0", "access": ["llm", "pg-shop"], "email": "ivanov@office.example", "department": "Sales", "expires": "2027-06-30"},
  {"name": "petrova", "token_sha256": "a4bdccf3448658d2e28c06c2a5d9b8f2b8aeb563663cbff74161ec3594244e42", "access": ["view", "approve"], "department": "Sales", "sees": ["Sales"]},
  {"name": "petrova-agent", "token_sha256": "15984d7879deee09afe3bc7a8e1e02e2088962cda084c7dda40728cbafe4b29a", "access": ["llm", "pg-shop"], "owner": "petrova"},
  {"name": "nightly-report", "token_sha256": "eb9b86c3783e8d69c7caaef47cbb047b982840e66adc260271d7be4d90918452", "access": ["llm", "pg-shop"], "owner": "ivanov"},
  {"name": "webui", "token_sha256": "d775c7e42b1344bf27d2d5359919c6c6f6e02e64907ee0bd6318e72317668c41", "access": ["llm"], "vouches": "X-OpenWebUI-User-Email", "from": ["10.0.0.5"]}
]}
```

| Field | For | What it is |
|---|---|---|
| `name` | all | Required. 1 to 128 Latin letters, digits and `. _ @ -`. It goes into receipts, logs and the names of database connections |
| `token_sha256` | all | Required. The SHA-256 of the token, 64 hex characters. No two entries share one |
| `access` | all | The names of the services: 1 to 64 Latin letters, digits and `. _ -` each |
| `department` | a person, an agent | The department: 1 to 64 letters of any alphabet, digits, spaces and `. _ - ( )`, without spaces at the ends. The manager's page, the approval page and the groups of the [rules](rules.md) use it |
| `sees` | a person | The departments that the person sees on the manager's page and decides for on the approval page. `"*"` is all of them. Themselves and the agents they answer for they see without it |
| `expires` | all | The term of the token: a date, to the end of that day by the clock of the service's machine, or a time |
| `email` | a person | The email by which a service names the person |
| `owner` | an agent | The person on the list who answers for it |
| `vouches` | a service | The header in which it names the person: 1 to 64 Latin letters, digits, `-` and `_` |
| `from` | a service | Required for it. The addresses or subnets of its server |
| `domain` | a service | The domain of people who may be named without an entry |
| `groups`, `group_ids` | a service | The headers with the names and the numbers of the person's groups. The two go together |

An unknown field is an error, so a typing error does not close or open a service in silence. The file is UTF-8 and may have up to 4 MiB.

## How fast a change takes effect

Every service reads the file again by itself, at a request, at most every 10 seconds. No restart is needed. The log of the service then has a line `users list reloaded` with who may enter now and who no longer may. It also names the people whose term is over and the agents that nobody answers for. A service that nobody on the list may use warns about it: no one else checks the names in `access`.

If a service cannot take a new version of the file, the log says why, as an error. What stays in use depends on the error:

| What is wrong | What the service does |
|---|---|
| The file cannot be read as a list: broken JSON, an unknown field, a name, a token or an email twice | It keeps the whole previous list. **A person who was taken off still gets in**, until the file is corrected |
| The list is correct, but it fails a check of this service: on Windows all users of the machine can read or change the file or its folder, or a name or a token is also that of an agent in the settings of an MCP server | People whom the new list takes off or changes do not get in from that moment. People whom it adds wait. The rest works |
| Either of these when the service starts | The service does not start |

`esgate users` never writes a list of the first kind. If you edit by hand, look at the log after the change.

## Who changed the list

The gateway keeps a record of every change of this file: who was put on it or taken off, whose access, department or term is different, who has a new token, when, and who did it with which command. It is a signed receipt in the same chain as the requests, so nobody takes it out unnoticed ([A change of the rules or of the people](gateway-receipts.md#a-change-of-the-rules-or-of-the-people)). Whoever sees everyone reads it on the [manager's page](manager-page.md#rules-and-people), under «Правила и люди».

The name in it is that of the user of the system who ran the command, through `sudo` the one who called it. Commands of `esgate users` leave it in `users.json.by`, next to the list. After a change with an editor the record says that it was made by hand, and not by whom. For a script of your own there is [`esgate changed`](cli.md#esgate-changed).

## Keep the file safe

- **Who may change it.** Whoever can change the file can let anyone in. Only root, or the administrators on Windows, may write to it.
- **Who may read it.** The file holds hashes and no tokens, so the accounts of the services may read it. The installers set these rights. When `esgate users add` creates a new file by hand, only the account that ran the command can read it: let the services read it too.
- **On another machine**, a service reads its own copy. Copy the file there after each change.
- **`tokens.csv` and the `.essetup` files** hold tokens. Delete them after use.
- **A token of a page for people** (`view`, `approve`) is typed in the browser. It does not go into the settings of a program, or into a file on the person's machine: [A manager and their agent](#a-manager-and-their-agent).
- **A token in a text.** An agent may read its own token aloud, for example with the command `env`. The [private check](private-requests.md) knows the tokens of evidencestore. The receipts hide such a token, and on a route with a local model the request does not go to the cloud.

A request receipt keeps `token_id`, the first 12 characters of `token_sha256`. It says which token named the sender, also after a new one was given out.

## If something goes wrong

The gateway refuses with `403` and leaves no receipt. The message is for the person. What you do:

| The person sees | Why | What to do |
|---|---|---|
| `this gateway needs your personal token in the x-es-token header …` | The client sends no token. Right after the setup, an open program does not see it yet | Restart the computer. If that does not help, set the [machine](employees-machines.md) up again |
| `the token in the x-es-token header is not on the users list …` | The token was renewed or revoked, or it belongs to another office | `esgate users renew -setup`, and run `essetup` with the new file |
| `the personal token of ivanov ended at 2027-07-01 00:00 …` | Its term is over | `esgate users renew -name ivanov -expires 90d -setup ivanov.essetup` |
| `ivanov may not use this gateway …` | There is no `llm` in their `access` | `esgate users access -name ivanov -access …`, with the whole list |
| `nobody answers for the agent nightly-report: …` | Its owner is not a person on the list | `esgate users owner` |
| `no rule lets ivanov use /openai …` | The [rules](rules.md) do not let them in | Change the rules. This refusal does leave a receipt |

| The command says | Why | What to do |
|---|---|---|
| `esgate users: -file names the users file` | This machine has no `server.json` of the installers | Add `-file` |
| `add: ivanov is already on the list: …` | The name is taken | `renew` for a new token, `access` for other services |
| `… -setup: petrova may use view, a page for people, …` | The file would put a token that opens this page where an agent can read it | Give the agent a token of its own, as the message says: [A manager and their agent](#a-manager-and-their-agent) |
| `petrova-agent is an agent, and approve is for people: …` | Only a person opens the pages for people | Give the page to the person |
| `-owner petrova is not on the list: …`, `… is not a person: …` | A script needs a person on the list | Add the person first |
| `the list would be wrong, so … is not written: …` | The change breaks a rule of the file | Read the end of the message. Nothing was changed |
| `warning: from now on smirnova answers for smirnova-agent: …` | An agent of a former smirnova stayed on the list, and its old token works again | `renew` gives the agent a new token, `revoke` takes it off the list |
| `another command has been changing … for more than 10s, …` | Another `esgate users` still works on the list, for example `issue -csv -` that waits for its table | Let it end, and run your command again |
| `… was changed while this command ran, …` | Somebody saved the file by hand in the meantime | Run the command again |
| `… is on the list, but the token could not be printed: …` | The token went into a file, and the disk is full | Free the disk, and make a new token with the command in the message |
| `issue: people.csv line 4: name "…": …` | The cell holds a full name or Cyrillic letters | Write the login |
| `issue: … the file is read as Windows-1251 …` | The sheet has letters that this encoding lacks | Save it as «CSV UTF-8» |

## Limits

- **A token names whoever holds it.** A token that was given to a colleague or copied from a computer names its owner, not the person who used it. A dispute about who sat at the keyboard needs a certificate whose key cannot leave the machine, and that is not built.
- **A person can still put the wrong token into a program.** The commands keep a token that opens `view` or `approve` out of the employee's file, and `esgate -check` names the people whose token fits both. What a person pastes into the settings of a program by hand, nothing sees.
- **The commands know the two pages by the names `view` and `approve`.** If you gave a page another name (`service` in its settings), they do not know that it is for people.
- **A service that signs people in speaks for any of them.** Whoever holds its token on its server, its administrators too, can send a request under the name of anyone with an email on the list. `from` stops a copy of the token on another machine, and nothing more.
- **Without a users file the sender's name is the client's word.** That is for a trial on one machine, and the gateway then listens on a loopback address only.

## See also

- [Employees' machines](employees-machines.md): what to do with the token
- [Rules](rules.md): what a person may do inside each service
- [The manager's page](manager-page.md): who sees whose requests
- [The chat](chat.md): people who sign in to Open WebUI
- [Settings of the gateway](gateway-settings.md)
