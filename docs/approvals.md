# Approval by a person

[← README](../README.md) · [All pages](README.md)

An agent makes small changes by itself. A larger change waits until a person has read it on a web page and allowed it. This works for every system behind [the MCP server](mcp-server.md): PostgreSQL, 1C and a system with an HTTP API. The page is a separate service, `esapprove`.

The same page has a button that [stops all agents at once](#stop-all-agents).

This text is for the administrator who sets approvals up, and for the people who decide.

On this page:

- [When a change waits](#when-a-change-waits)
- [What happens, step by step](#what-happens-step-by-step)
- [What the person sees](#what-the-person-sees)
- [What an approval is good for](#what-an-approval-is-good-for): [after a restore from a copy](#after-a-restore-from-a-copy)
- [Who may decide](#who-may-decide)
- [A small company](#a-small-company)
- [How long a call waits](#how-long-a-call-waits)
- [Stop all agents](#stop-all-agents)
- [Set it up with the installer](#set-it-up-with-the-installer)
- [Set it up by hand](#set-it-up-by-hand)
- [Settings of esapprove](#settings-of-esapprove)
- [Settings of esmcp: the section approvals](#settings-of-esmcp-the-section-approvals)
- [Refusals and their causes](#refusals-and-their-causes)
- [Decisions as evidence](#decisions-as-evidence)
- [Limits](#limits)

## When a change waits

The word `approve_over` in a [rule](rules.md) to write turns approvals on:

```json
{"service": "pg-shop", "who": "devs", "access": "write", "row_limit": 1000, "approve_over": 50, "window_rows": 5000, "window": "1h"}
```

| Rows the change makes | What happens |
|---|---|
| Up to `approve_over` (50 here) | The agent makes the change alone |
| More, up to `row_limit` (1000 here) | The change waits for a person |
| More than `row_limit`, or more than the window has left | The change is refused. No person is asked, because an approval could not let it through |

`"approve_over": 0` puts every change before a person. The number must be less than `row_limit`: otherwise nothing would ever be put for approval, and the server refuses such a file.

What a row is, and what the server does before it asks, depends on the system:

| System | What the server does before it asks | What the person decides on |
|---|---|---|
| PostgreSQL | Runs the action, counts its rows with those of triggers and cascades, and rolls it back. No transaction stays open, so nobody waits for its locks | The exact SQL and the number of rows |
| [1C](1c.md) | 1C counts the rows itself, stops at the first one over the limit and rolls back | The exact operations and «не меньше 21 строки» (at least 21 rows). An approved action may change up to `row_limit` |
| [A system with an HTTP API](http.md#approval-by-a-person) | Reads the record and sends nothing. One action changes one record, so only `"approve_over": 0` makes sense | Each field with its present value and the new one |

In 1C an action with more operations than `row_limit`, or than the window has left, does not go to 1C at all. The number the person sees is never less than the number of operations, because each changes a row at least.

An undo by the agent (`undo_apply`) needs an approval by the same rule as `execute`.

## What happens, step by step

```mermaid
sequenceDiagram
  participant A as Agent
  participant S as esmcp
  participant E as esapprove page
  participant P as Person
  A->>S: change
  S-->>A: refused, number X, link
  A->>S: the same change, approval X
  P->>E: reads the request, allows it
  E->>S: signed decision
  S->>S: checks, runs, commits
  S-->>A: result
```

1. The agent asks for a change. The server stops it: the outcome is `refused`, the cause `needs-approval`. Nothing has changed in the system.
2. The agent gets a number and a link, such as `https://gate.office.example:8097/#20261222T144523Z-7c3472e981e2`. It is told to pass both on to the person, and to call again at once with the same arguments and `"approval": "20261222T144523Z-7c3472e981e2"`.
3. People get the same link in the alert `needs-approval`, once for each request. For PostgreSQL [the collector](postgres-collector.md#alerts) sends it. For 1C and an HTTP system `esmcp` sends it itself ([Alerts](http.md#alerts)). Where it goes you name once for the whole office: [Tell people](monitoring.md#tell-people).
4. The second call of the agent waits for the decision ([how long](#how-long-a-call-waits)). No transaction is open meanwhile, and the agent's other calls run as usual.
5. The person opens the page with their personal token, reads the request and decides.
6. The server checks the decision before it goes to the system, runs the change and commits it. The agent gets the result a second or two after the person has allowed the change. If the person denied it, the agent gets their words.

If the agent has stopped waiting by then, the page shows a line to paste to it, with a button to copy it.

## What the person sees

The page is in Russian. It shows the requests of the agents the person may decide about, and those of the person's own agents, about which somebody else decides. It refreshes itself every few seconds. It has three lists: «Ждут решения» (nobody has decided yet), «Разрешали, но агент не вернулся» (allowed, and the agent did not use it in time) and «Решено» (decided).

![An open request on the page of approvals. An agent wants to lower the prices of 20 products by 10 percent. The page shows who asks, where, the rule, the reason, the SQL, and the buttons «Разрешить» and «Запретить»](assets/approval.png)

*An agent wants to change 20 rows, and its rule lets it change 12 without a person. Nothing is changed yet.*

| On the page | What it is |
|---|---|
| «Кто просит» | The agent, its department and its client |
| «Отвечает за агента» | The person who answers for the agent |
| «Где» | The server, by its name in the settings of `esapprove` |
| «Правило» | How much the agent may change without an approval |
| «Зачем, словами агента» | The reason the agent gave |
| «Номер» | The number of the action |
| «Что выполнится», «Операции 1С», «Что изменится», «Что вернётся» | What the approval is for: the SQL statement by statement, the operations of 1C, a table of fields with «Было» (was) and «Станет» (will be), or the action to be undone |
| «Разрешить» | Allow. If the text is longer than the screen, the button works only after the text has been scrolled to its end |
| «Запретить» | Deny. The words in the field above go to the agent |
| «Отозвать разрешение» | Take an approval back, until the agent has used it |

**What the eye misses is marked:** invisible characters and those that reverse the text, long runs of blank lines or spaces, and words with letters of two alphabets.

**A repeat is named.** If the same change of this agent has already gone, the page says when it went, who allowed it and how it ended.

A request has one of these states:

| State on the page | What it means |
|---|---|
| ждёт решения | Waits for a decision, for up to 24 hours |
| разрешено, агент ещё не выполнил | Allowed. The agent has 15 minutes to use it |
| разрешено и выполнено | Allowed, and the change is made |
| запрещено | Denied |
| разрешение прошло | The 15 minutes are over and the agent has not used the approval. The request is in the second list, with the name and the time of the earlier approval, and can be allowed again |
| агент спросил заново | The agent has asked about the same change again. Decide on the newer request |
| никто не решил | Nobody has decided within 24 hours. The agent has to ask again |
| больше не действует | The server came back from a copy and has forgotten this request ([more](#after-a-restore-from-a-copy)). The agent has to ask again |

## What an approval is good for

- **One run within 15 minutes.** An action that was rolled back does not spend the approval. One that was committed, or may have been, does.
- **Exactly what the person saw:** the tool and the text of the change (its SHA-256), for the agent that asked. The reason is not a part of it.
- **No more rows than the person was shown.** If the action would now change more, it is rolled back and asked about again.
- **In an HTTP system, only the values the person saw.** The server reads the record again. If somebody has changed these fields since, the approval no longer fits, and the change is asked about anew.
- **A denial is final** for its request.
- **Nothing without a rule.** If the agent's limits ask for no approvals at all, a number that comes with a change is not looked at, and the receipt names no approval.

How requests are counted:

- The same change asked for again, while the first request waits, is not a second request.
- No more than 32 requests of one agent wait at once. The next change is stopped without a request until people decide on some of them. An allowed request counts until the agent has used it or its 15 minutes are over.
- A request that the agent has made again gives way on the page to the newer one. This happens when the approval ran out, or when the change has grown.

### After a restore from a copy

A server that [came back from last night's copy](backup.md) does not know what the lost one did after it. A request that waits in the copy, or is allowed there, may have been carried out before the failure. If the old yes still worked, the change could be made twice.

So the restored server forgets every request that has not been carried out in the copy, the allowed ones too. The page shows them as «больше не действует», and a call with such a number is refused. The agent asks again. Then the page says above the new request that the same was asked before the restore, by whom it was allowed, and that nobody can see here whether it was made. It says so however much time has passed, until the same change has been made after the restore. **Look into the database or the system before you allow it.**

A request made after the copy and before the failure is not known here at all. So for a week the page has a line at its top: the server came back from a copy of that time, and what was asked and allowed after it is not here. A [stop of the agents](#stop-all-agents) after the copy is forgotten too, and the line says so.

## Who may decide

A person decides when three things are true:

1. They are on [the users file](people-and-tokens.md) with `approve` in their `access`, and the term of their token is not over.
2. The department of the agent is in their `sees`. `*` means all departments, and also agents without a department or not on the list. An agent without a department of its own is of its owner's.
3. The change is not of their own agent.

**Nobody decides on the change of their own agent:** of the agent that uses their token, of the model that they asked in [the company's chat](chat.md), or of an agent they answer for (`owner`), now or at the time when it asked. `esapprove` does not take such a decision, and `esmcp` would not follow it. The page says «через чат» next to a request that came from the chat.

The tokens of agents (with an `owner`) and of services that vouch for people do not decide.

**The token of a person who decides stays out of programs.** They type it in the browser. In the settings of Claude Code or Codex an agent could read it and press the button itself, for somebody else's request. So the agent of such a person has an entry and a token of its own. One command makes both entries:

```sh
esgate users add -name petrova -department "Development" -access approve -sees "Development" -agent-access llm,pg-shop -setup petrova.essetup
```

`petrova.essetup`, the file for petrova's machine, holds the token of `petrova-agent`. The commands refuse to write a token that decides into such a file. When `approve` comes later, to a person whose token may be on a machine already, the command and the installer give the right and warn, with the two commands that part them: [A manager and their agent](people-and-tokens.md#a-manager-and-their-agent).

## A small company

Nobody decides about their own agent, and there is no exception to that. So where one person decides about everything, usually the director, nobody can allow a large change of the director's own agent. The request waits for 24 hours and is closed. There are three ways out.

In the examples the server is `pg-shop`. The employees' agents change up to 50 rows by themselves, and up to 500 with an approval. The commands put new people on [the users file](people-and-tokens.md); for those who are on it already see [A manager and their agent](people-and-tokens.md#a-manager-and-their-agent). The other block is [`rules.json`](rules.md): if yours has rules of the gateway or of other servers too, keep them.

**1. A second person decides:** a deputy, or the accountant. Choose this if you have somebody.

```sh
sudo esgate users add -name director -access view,approve -sees "*" -agent-access llm,pg-shop -setup director.essetup
sudo esgate users add -name petrova -access approve -sees "*"
```

```json
{
  "groups": [
    {"name": "staff", "people": ["ivanov", "kim", "director-agent"]}
  ],
  "rules": [
    {"service": "pg-shop", "who": "staff", "access": "write", "row_limit": 500, "approve_over": 50, "window_rows": 1000, "window": "1h"},
    {"service": "pg-shop", "who": "*", "access": "read"}
  ]
}
```

petrova decides about the director's agent, and either of them about the employees' agents. She has no `view`: she sees the changes that wait, and not what people ask the model. If she works with an agent too, add `-agent-access llm,pg-shop -setup petrova.essetup` to her command and `petrova-agent` to the group. The director decides about that one.

**2. There is nobody else.** Give the director's agent a rule of its own, without `approve_over` and with a low `row_limit`.

```sh
sudo esgate users add -name director -access view,approve -sees "*" -agent-access llm,pg-shop -setup director.essetup
```

```json
{
  "groups": [
    {"name": "director", "people": ["director-agent"]},
    {"name": "staff", "people": ["ivanov", "kim"]}
  ],
  "rules": [
    {"service": "pg-shop", "who": "director", "access": "write", "row_limit": 100, "window_rows": 300, "window": "1h"},
    {"service": "pg-shop", "who": "staff", "access": "write", "row_limit": 500, "approve_over": 50, "window_rows": 1000, "window": "1h"},
    {"service": "pg-shop", "who": "*", "access": "read"}
  ]
}
```

The director's agent changes up to 100 rows an action and 300 rows an hour by itself. A larger change is refused at once, and nobody is asked. The first rule that fits decides, so keep this one above.

**3. The director does not use an agent.** Then one token is enough. The director types it in the browser, and no file for a machine is made.

```sh
sudo esgate users add -name director -access view,approve -sees "*"
```

```json
{
  "groups": [
    {"name": "staff", "people": ["ivanov", "kim"]}
  ],
  "rules": [
    {"service": "pg-shop", "who": "staff", "access": "write", "row_limit": 500, "approve_over": 50, "window_rows": 1000, "window": "1h"},
    {"service": "pg-shop", "who": "*", "access": "read"}
  ]
}
```

Every change that waits is then of somebody else's agent, and the director decides about it.

**See whether somebody can decide.** `esmcp -config FILE -check` reads the rules and the people. It names the agents whose large changes nobody can allow, and says why. This is what it prints when the director's agent stays in the group `staff` and nobody but the director decides:

```text
warning: nobody can decide on changes of more than 50 rows by director-agent: director has approve, but it is their own agent
warning: a change that nobody can decide on waits 24 hours and is closed. Let one more person decide (approve and sees on the users list), or give the agent a rule without approve_over (docs/approvals.md, A small company)
```

- **It is a warning.** The exit code stays 0. The server starts, with the same lines in its log, and `install-mcp.sh` and `install-mcp.ps1` repeat them at their end.
- **It is about the agents that may come now:** the employees with this server in their `access`, their agents, and `agents` of the server's settings. Run the check again after you have changed the list or the rules.
- **A new rules file** can be checked before it replaces the old one: `esmcp -config FILE -check -rules NEW`.
- **About one agent** ask `esgate policy can -config gate.json -name director-agent`. Under a rule with `approve_over` it says who may allow the changes, or why nobody can.
- **The page has to be named `approve`** in `access`. If you gave it another name (`service` of `esapprove`), these checks do not find those who decide. `esapprove -check` does.

## How long a call waits

The call with the number waits until a person has decided, for as long as both the server and the client allow. The longest time is `wait` of [the section approvals](#settings-of-esmcp-the-section-approvals): an hour by default.

| Client | How long the call waits | What the client needs |
|---|---|---|
| Claude Code | As long as `wait` says | Nothing |
| Codex | Up to 10 minutes | The header `x-es-wait` with `600`, and `tool_timeout_sec = 900`. [`essetup`](employees-machines.md) and `setup-client.ps1` write both; by hand: [Codex](mcp-server.md#codex) |
| Any client that sends the header `X-ES-Wait: N` | N seconds, but not longer than `wait` | The header with the number of seconds the client stays on the line |
| Any other client | 45 seconds | Nothing. Many clients drop a call after a minute, so the server answers before that |

- **Claude Code.** Over the network the server answers with a stream, and every 15 seconds sends a sign that the call is alive. In an open session Claude Code moves a call that takes over two minutes to the background. It goes on talking with the person, and tells the agent when the result is there.
- **Codex** drops a call after a minute unless its config says otherwise. With the settings above the server waits up to 10 minutes and Codex up to 15, the change itself included.
- **When the time is over** the agent is told that nobody has decided yet. The request goes on waiting, and the agent may call again in the same way.
- **When the client cancels the call or closes the connection**, the wait ends and nothing runs unnoticed. The request stays on the page. Its approval is good for the next call with its number.
- **Up to 8 calls of one agent wait at once.** The next one is answered at once.
- **After the wait the person's token is checked again.** Access taken away while the call waited stops it.
- **With `"wait": "0s"`** calls do not wait. The agent is told to stop, and learns of the decision from the line the person pastes.

## Stop all agents

Something is wrong: prices have changed, orders vanish, and nobody knows yet why. The person presses «Остановить агентов» at the top of the page. From that moment no agent reads or changes anything through the servers of this page, until people let them go on.

![The page of approvals while the agents are stopped. A red box says who has stopped them, when and why, names the systems where no agent reads or changes anything, and has a button that lets them go on](assets/agents-stopped.png)

*Petrova has stopped the agents. Everybody who decides here sees it, and who may let them go on has the button for it.*

| Question | Answer |
|---|---|
| **Who can stop them** | Everybody who decides on this page. The reason is optional: a needless stop costs minutes |
| **Who can let them go on** | The person who stopped them, or a person who sees all departments (`"sees": ["*"]`). So the head of one department does not undo the stop of the director |
| **How long it holds** | Until a person lets them go on. It has no term, and a restart of the page or of a server does not end it |

What happens at the servers:

- **A new call is refused**, a read too. The agent is told who has stopped the agents, when and why, and that it must not retry or look for another way.
- **A change that is under way is not finished**, as long as that is possible. In PostgreSQL it is rolled back instead of committed. What has gone to 1C or to a system with an HTTP API cannot be called back.
- **A call that waits for a decision ends.** Its request stays on the page. An approval given meanwhile runs nothing, and its 15 minutes go by.
- **The receipts show it.** Each refusal has the cause `stopped`. It counts toward no limit and raises no alert.

What goes on: the models, the gateway and the [chat](chat.md). People get their answers there, without the databases.

**What the button does not reach:**

- a server without the section [`approvals`](#settings-of-esmcp-the-section-approvals). The installer writes it to every server of the machine; on a server set up by hand you write it. The page names the servers that stop, and `esmcp -check` prints `approvals:` when the section is there;
- a program that goes to the database with a password of its own, past `esmcp`;
- what Claude Code and Codex do with the files on a person's machine.

**When the page does not open**, the administrator stops the servers themselves: `sudo systemctl stop 'esmcp-*'`, and `start` with the names of the servers to go on.

If a server cannot read whether the agents are stopped, it refuses the call and says so in its log. After [a restore from a copy](#after-a-restore-from-a-copy) the page does not know of a stop that came after the copy: press the button again.

The stop and its end are [signed receipts](#decisions-as-evidence) of the page, with the name and the words.

## Set it up with the installer

One run of the installer on the office server sets up the page, for a new server or for one that is there already:

```sh
./install-mcp.sh --name pg-shop --approve-over 50 --approvers petrova     # Linux, as root
./install-mcp.sh --name crm --approve-over 0 --approvers petrova          # Linux, a system with an HTTP API
```

```powershell
.\install-mcp.ps1 -Name pg-shop -ApproveOver 50 -Approvers petrova        # Windows, as administrator
```

**Only the button that stops agents**, and no change that waits: leave out the number.

```sh
./install-mcp.sh --name pg-shop --approvers petrova                       # Linux
.\install-mcp.ps1 -Name pg-shop -Approvers petrova                        # Windows
```

The page is one for the whole machine. Every server the installer has set up there follows it, and so does every one that comes later. So the button stops the agents at all of them, whichever server you name in the command.

A person who is not on the list yet is added, and their token is printed: they type it on the page. A person on the list keeps their token. If it is for programs too, the script warns that it may be on their machine, and names [what to do](people-and-tokens.md#a-manager-and-their-agent).

At its end the script warns when nobody can decide about some agent, and names the agent: [A small company](#a-small-company).

What the script does and its other options: [Installing on Linux](install-linux.md), [Installing on Windows](install-windows.md).

So that those who decide hear of a request at once, name a Telegram chat or a webhook: [Tell people](monitoring.md#tell-people).

To stop asking people, take `approve_over` out of the rule.

## Set it up by hand

Do this for a machine of its own, or for other paths. `esapprove` is a service with a key of its own. [The manager's page](manager-page.md) only shows; it has no key to decide with.

`esapprove` reads the receipts of the servers, and the servers read its decisions. So they run on one machine, or share the two folders. Neither writes to the other's folder.

The steps are for Linux. The programs `esapprove` and `esreceipt` are in `/usr/local/bin`, and you work as root.

1. **Create the user of the service and its folders:**

   ```sh
   useradd --system --user-group --no-create-home --shell /usr/sbin/nologin esapprove
   install -d -o root -g esapprove -m 0750 /etc/esapprove
   install -d -o esapprove -g esapprove -m 0750 /var/lib/esapprove /var/lib/esapprove/receipts /var/lib/esapprove/head
   ```

   Put the certificate of the page into `/etc/esapprove/tls.crt` and its key into `/etc/esapprove/tls.key`. The user `esapprove` must be able to read them, and [the users file](people-and-tokens.md#keep-the-file-safe) too.

2. **Make the key** of the service:

   ```sh
   esreceipt keygen -key /etc/esapprove/esapprove.key
   chown esapprove: /etc/esapprove/esapprove.key
   ```

   Do not use the key of a server. `esapprove` refuses it, because the server could then approve for people. `esmcp` refuses its own key in `approvals` as well.

3. **Write the settings** to `/etc/esapprove/esapprove.json`. The long value of `gateway_key` is an example: put the public key of the server there, which `esmcp -config FILE -pubkey` prints.

   ```json
   {
     "listen": "0.0.0.0:8445",
     "tls_cert": "/etc/esapprove/tls.crt",
     "tls_key": "/etc/esapprove/tls.key",
     "users_file": "/etc/evidencestore/users.json",
     "service": "approve",
     "key": "/etc/esapprove/esapprove.key",
     "head": "/var/lib/esapprove/head/esapprove.head",
     "receipts": "/var/lib/esapprove/receipts/decisions.jsonl",
     "view_log": "/var/lib/esapprove/views.jsonl",
     "servers": [
       {"name": "Shop (PostgreSQL)", "receipts": ["/var/lib/esmcp/receipts/receipts.jsonl*"], "gateway_key": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}
     ]
   }
   ```

4. **Let the two services read each other's receipts.** With the users and folders of the systemd units:

   ```sh
   usermod -aG esmcp esapprove
   usermod -aG esapprove esmcp
   chmod 750 /var/lib/esmcp/receipts
   ```

5. **Name the people who decide.** The first command adds a person. The second is for a person who is on the list already; their token stays.

   ```sh
   esgate users add -name petrova -department "Development" -access approve -sees "Development"
   esgate users access -name petrova -access view,approve -sees "Development"
   ```

   If petrova works with an agent too, it needs [a token of its own](#who-may-decide).

6. **Check the settings of the page**, as the user of the service. The command reads what a start reads, and exits with 0 when all of it is good, 1 when not.

   ```sh
   sudo -u esapprove esapprove -config /etc/esapprove/esapprove.json -check
   ```

   ```
   server "Shop (PostgreSQL)": files of receipts: 1
   petrova decides about the agents of Development
   ```

   If it prints `nobody decides yet`, go back to step 5.

7. **Start the page** with the unit [`configs/systemd/esapprove.service`](../configs/systemd/esapprove.service) of the repository, and open its address in a browser. The page asks for a personal token.

   ```sh
   cp configs/systemd/esapprove.service /etc/systemd/system/
   systemctl enable --now esapprove
   ```

8. **Tell the server whose decisions it follows.** Print the public key of the page:

   ```sh
   esapprove -config /etc/esapprove/esapprove.json -pubkey
   ```

   Add the section `approvals` to the settings of `esmcp`, with that key in place of the example value:

   ```json
   {
     "approvals": {
       "receipts": "/var/lib/esapprove/receipts/decisions.jsonl",
       "gateway_key": "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
       "url": "https://approve.office.example:8445/",
       "wait": "1h"
     }
   }
   ```

   The other settings of the server stay as they are.

   With this section the server also follows [the button that stops all agents](#stop-all-agents).

   The server must also know whose agent each one is. Give every entry of `agents` an `owner`; over stdio set `owner` next to `agent`.

9. **Restart `esmcp`**, then add `approve_over` to [the rule](#when-a-change-waits).

10. **Check the server.**

    ```sh
    sudo -u esmcp esmcp -config /etc/esmcp/esmcp.json -check
    ```

    The rule has the words `and more than 50 with a person's approval`, and the last lines say where the decisions are read from and how long a call waits:

    ```
    approvals: the decisions of esapprove are read from /var/lib/esapprove/receipts/decisions.jsonl; a call waits for a decision up to 1h0m0s
    ```

    A line `warning: nobody can decide on …` names agents whose changes nobody could allow: [A small company](#a-small-company).

11. **Try it.** Let an agent change more rows than `approve_over`. The request appears on the page, and after «Разрешить» the agent gets its result.

On Windows `esapprove` runs as a service like `esmcp` (`esapprove-windows-amd64.exe`).

## Settings of esapprove

The file is `approve.json` by default (`-config`). Relative paths count from its folder. A key the program does not know stops the start. The example is in [`configs/esapprove.example.json`](../configs/esapprove.example.json).

| Setting | Type | Default | What it does |
|---|---|---|---|
| `listen` | text | required | The address and the port of the page |
| `tls_cert`, `tls_key` | paths | required outside a loopback address | The certificate and its key. The tokens of the people who approve go over the connection |
| `users_file` | path | required | The list of employees, the same as the gateway's |
| `service` | text | `"approve"` | The name of the page in `access` of the users file |
| `key` | path | required | The key that signs every decision (`esreceipt keygen`). It must be a key of its own |
| `receipts` | path | required | The file of the decisions. `esmcp` reads it |
| `gateway` | text | `"esapprove"` | The name of the chain of decisions |
| `head` | path | next to the key | The head of the chain. Its folder must exist and is not the folder of `receipts` |
| `servers` | list | required | The MCP servers whose changes are approved here |
| `servers[].name` | text | required | How the page calls the server: 1 to 64 characters, each name once |
| `servers[].receipts` | list of paths | required | The receipts files of the server. A mask such as `receipts.jsonl*` takes the rotated ones too |
| `servers[].gateway_key` | text | required, or `gateway_keys` | The public key of the server (`esmcp -pubkey`) |
| `servers[].gateway_keys` | list | none | The same as a list of keys with terms, after [a change of the key](receipts.md#keys) |
| `view_log` | path | the log of the service | Who opened which request, one line of JSON for each |
| `metrics_listen` | host:port | no page | Address of the `/metrics` page, for example `127.0.0.1:9468`: how many requests wait and for how long ([Monitoring](monitoring.md#the-page-of-approvals-and-the-witness)) |
| `log` | path | stderr; for a Windows service `esapprove.log` next to the settings | The log of the service |

| Flag | What it does |
|---|---|
| `-config FILE` | The settings file. `approve.json` by default |
| `-check` | Reads the settings, the key, the users file and the receipts of the servers as a start does, and prints the servers and who decides. Code 0: good; 1: not |
| `-pubkey` | Prints the public key of the page (64 hex) |
| `-version` | Prints the version |

## Settings of esmcp: the section approvals

The server needs the section for two things: the decisions on changes that wait, and [the button that stops all agents](#stop-all-agents). With a rule that has no `approve_over` it is there for the button alone.

| Setting | Type | Default | What it does |
|---|---|---|---|
| `approvals.receipts` | path | required | The file of the decisions of `esapprove`. The server only reads it |
| `approvals.gateway_key` | text | required, or `gateway_keys` | The public key of `esapprove` |
| `approvals.gateway_keys` | list | none | The same as a list of keys with terms |
| `approvals.gateway` | text | `"esapprove"` | The name of the chain of decisions, as `gateway` of `esapprove` |
| `approvals.url` | text | none | The address of the page, without `#`. It goes to the agent and into the alert. Without it people get the number alone |
| `approvals.wait` | duration | `"1h"` | The longest time a call waits for a decision, from `"0s"` to `"24h"` |

**A rule with `approve_over` and no section `approvals`.** The server does not start with it. A server that is running does take such a rules file, and refuses every change over `approve_over`, since nobody could decide. Its log has an ERROR, and the agent is told to go to the administrator. For 1C and an HTTP system the people of `notify` also get the alert `refused`. For PostgreSQL there is no alert about it, so check the server after an edit of the rules: `esmcp -config FILE -check`.

## Refusals and their causes

The cause is in the receipt of the action. The agent gets the words. A refusal of these kinds changes nothing in the system.

| Cause | What has happened | What to do |
|---|---|---|
| `needs-approval` | The change is over `approve_over` and waits for a person | Decide on the page |
| `needs-approval` | The section `approvals` is missing, so there is nowhere to ask | [Set the page up](#set-it-up-by-hand) |
| `needs-approval` | 32 requests of this agent already wait | Decide on those first |
| `needs-approval` | The same change already waits, or is already allowed: the agent is given its number | The agent calls again with that number |
| `needs-approval` | The change would now touch more rows than the person allowed | Decide on the new request |
| `not-approved` | Nobody has decided within the time the call waited | Decide; the agent calls again in the same way |
| `not-approved` | The approval is older than 15 minutes | Allow the request again on the page, or let the agent ask again |
| `not-approved` | The approval is spent: an action has run with it | The agent asks again, if the change is needed once more |
| `not-approved` | An action with this approval already went, and its outcome is not known | Do not repeat it. A person checks the first action |
| `not-approved` | The approval is for another change: the arguments differ, or the record in an HTTP system has changed | The agent repeats the call as it was, or asks about the new change |
| `not-approved` | No request of this agent has this number. A request is kept for 24 hours | The agent asks again |
| `not-approved` | The person has allowed a change of their own agent | Another person decides. There is none: [A small company](#a-small-company) |
| `not-approved` | The decision is dated later than the server's clock says: the clocks of the two services differ | Set the clocks |
| `denied` | The person has denied the change. The agent is told their words, and not to try another way | Talk with the person |
| `stopped` | [A person has stopped all agents](#stop-all-agents). Reads are refused too | The person who stopped them, or one who sees all departments, lets them go on |

When the client's access ended while the call waited, the answer is `401` and nothing was done.

What the page itself may say:

| On the page | Cause | What to do |
|---|---|---|
| The token does not fit | The person is not on the users file, or `approve` is not in their `access` | `esgate users access`, step 5 |
| Only a person decides | The token is of an agent or of a service | Use the token of a person: their own, not the one on their machine |
| The request is not found | The agent is not of the departments in `sees` | Add the department to `sees`, or ask another person |
| The request cannot be shown whole | A receipt is damaged, or its text is not the one the server asks about | Do not decide on it. The administrator checks the receipts file |
| The decision is not written, the request has changed | Somebody else has decided, or the agent has used the approval meanwhile | Read the request again |
| The decision is not written, the server could not keep it | The file of decisions or `view_log` cannot be written | See the log of `esapprove` |

## Decisions as evidence

A decision is a [receipt](receipts.md) signed by `esapprove`:

- the step is `allow` or `deny`, and `action` is the number of the request;
- `body` has the server, the agent, what was shown (`sum`, `rows`), who decided (`by`, `token_id`) and their words.

[A stop of the agents](#stop-all-agents) is a receipt with the step `stop`, its end one with the step `resume`. Both have a number of their own in `action`, and in `body` who pressed the button (`by`, `token_id`) and their words (`comment`).

When the action runs, the whole decision goes into the `approval` field of the action's intent. Who allowed it is in `approved`. When a person denied it, or has stopped the agents, the receipt of the refusal names them in `by`. The [manager's page](manager-page.md) links the two actions.

Send the decisions to the store as a source of their own, like the receipts of `esmcp`. Who opened which request is in `view_log`.

## Limits

- The person sees the text and the number of rows, not which rows they are. Only in a system with an HTTP API do they see the record itself.
- Whoever holds the person's token, or controls the browser they are signed in with, decides for them. The commands keep that token out of the settings of programs. A person can still paste it there.
- A decision cannot be forged without the key of `esapprove`. But whoever can write the file of decisions can take a line out of it. A withdrawal taken out leaves the earlier approval good until its 15 minutes are over, a stop taken out lets the agents go on after a restart of the server, and the chain shows the gap. Keep the folder writable for `esapprove` only.
- The page is in Russian only.

Checked with Claude Code and Codex on PostgreSQL and on a training 1C: [Testing](testing.md).

## See also

- [Rules](rules.md): `approve_over` and the other words
- [The MCP server](mcp-server.md): where a call goes before and after an approval
- [People and tokens](people-and-tokens.md): `access`, `sees` and `owner`
- [Undo](undo.md): when an approved change was wrong
