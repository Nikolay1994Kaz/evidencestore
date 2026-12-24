# A system with an HTTP API and an MCP server for an AI agent

[← README](../README.md) · [All pages](README.md)

`esmcp` with `"system": "http"` lets an AI agent read and change records of a system that has an HTTP API with JSON: a CRM, stock and orders, an issue tracker, a marketplace. A file describes the system: which requests to send, which fields the agent sees, and which it may change. The agent never gets the key of the system, and it cannot send a request of its own.

Descriptions of seven systems are ready: amoCRM, Bitrix24, MoySklad, Kaspi, Ozon, Jira Cloud and Yandex Tracker. For another system you [write one](http-description.md).

This page is for the administrator who connects such a system. The [receipts](receipts.md), the [rules](rules.md), the tokens and the [approval by a person](approvals.md) are the same as for [PostgreSQL](postgres.md) and [1C](1c.md). How the server runs is on the page of [the MCP server](mcp-server.md).

> **Try it on a record of your own first.** The ready descriptions were checked on stand-in servers that answer as the documentation of each system says. Of the live systems only Jira Cloud has been tried ([Testing](testing.md)).

On this page:

- [What it promises](#what-it-promises)
- [Setting it up](#setting-it-up)
- [Settings of the section http](#settings-of-the-section-http)
- [Ready descriptions](#ready-descriptions)
- [A description](#a-description)
- [Outcomes](#outcomes)
- [What a receipt keeps](#what-a-receipt-keeps)
- [Approval by a person](#approval-by-a-person)
- [Alerts](#alerts)
- [If something goes wrong](#if-something-goes-wrong)
- [Limits](#limits)

## What it promises

A system with an HTTP API gives no transaction. What was sent cannot be rolled back, and the system cannot say that a request was not made. So the promises are smaller than for PostgreSQL and 1C:

- **Only what the description names.** A field that the description does not name cannot be changed. Everything else in the answers of the system is left out before the agent sees it.
- **One call changes one record**, and at most `window_rows` records in a window. 50 an hour is a sensible limit.
- **The receipt says what was there and what the agent put there.** The server reads the record itself before the change. It writes a signed intent with both sets of values before the request goes.
- **The request goes once.** The server never repeats it. Each request has its own connection, and redirects are not followed, so nothing repeats it below the server either.
- **The server does not guess.** The answer of the system decides [the outcome](#outcomes). If the answer is lost or not clear, the server reads the record again. If the new values are not there, they may still come: the outcome is `unknown`, the agent is told not to repeat the change, and people get an alert.
- **The same change does not go twice unnoticed.** Many MCP clients stop waiting after a minute, and the model calls again. The server refuses [the same change](#the-same-change-again) and says what became of the first.

The server reads and changes records. It does not create or delete them, and there is no undo.

## Setting it up

The example is Jira Cloud. The other systems differ only in the description, the address and the key. On an office server with Linux [the installer](install-linux.md) does most of these steps in one run.

1. **Make an account for the server in the system.** It is a user for this server alone, with the rights it needs and no more. The history of the system then shows which changes were the agent's. Make the key under that user. For Jira it is an API token without scopes: a token with scopes works at another address.

2. **Take the description** and put it next to the settings of the server:

   ```sh
   sudo cp configs/systems/jira.json /etc/esmcp/jira.json
   ```

   This file is the rights of the agent. Whoever may write it decides what agents can do. Take out the tools and the fields you do not need.

3. **Put the key of the system into a file of its own.** Jira wants the email and the token together, in base64:

   ```sh
   sudo install -o esmcp -m 0600 /dev/null /etc/esmcp/jira.login
   printf '%s' 'bot@office.example:API_TOKEN' | base64 -w0 | sudo tee /etc/esmcp/jira.login > /dev/null
   ```

   For the other systems the file holds the key as the system gave it.

4. **Make the key that signs the receipts.** It is another key:

   ```sh
   esreceipt keygen -key /etc/esmcp/esmcp.key
   ```

5. **Write the settings** to `/etc/esmcp/esmcp.json`:

   ```json
   {
     "system": "http",
     "http": {
       "description": "/etc/esmcp/jira.json",
       "base_url": "https://example.atlassian.net",
       "secrets": {"login": "/etc/esmcp/jira.login"}
     },
     "listen": "0.0.0.0:8446",
     "tls_cert": "/etc/esmcp/tls.crt",
     "tls_key": "/etc/esmcp/tls.key",
     "users_file": "/etc/evidencestore/users.json",
     "service": "jira",
     "policy": "/etc/evidencestore/rules.json",
     "receipts": "/var/lib/esmcp/receipts/receipts.jsonl",
     "key": "/etc/esmcp/esmcp.key",
     "head": "/var/lib/esmcp/head/esmcp.head",
     "notify": {"to": [{"type": "telegram", "token": "123456:ABC", "chat": "-1001234567890"}]}
   }
   ```

   The repository has an example with approvals: [`configs/esmcp-http.example.json`](../configs/esmcp-http.example.json). The settings that every server has are on [the page of the server](mcp-server.md#the-settings-file). The receipts file belongs to this server alone.

6. **Write the rules** of this server into [the rules file](rules.md):

   ```json
   {
     "groups": [{"name": "support", "departments": ["Support"]}],
     "rules": [
       {"service": "jira", "who": "support", "access": "write", "row_limit": 1, "window_rows": 50, "window": "1h", "log_reads": true},
       {"service": "jira", "who": "*", "access": "read", "log_reads": true}
     ]
   }
   ```

   One call changes one record, so `row_limit` is 1. With `"approve_over": 0` every change [waits for a person](#approval-by-a-person).

7. **Check.** The command does not contact the system:

   ```sh
   esmcp -config /etc/esmcp/esmcp.json -check
   ```

   It prints the rules, and then what the agent will be able to read and change, with the request behind each tool. Three of the tools are left out here:

   ```text
   rules /etc/evidencestore/rules.json, version <SHA-256 of the file>: 2 rules of jira
   group support: departments Support
   rule 1: group support -> write: 1 rows an action, 50 rows in 1h, 10 actions a minute, reads of up to 200 rows, a receipt for each read
   rule 2: everyone the server lets in -> read: reads of up to 200 rows, a receipt for each read
   a call no rule lets through is refused
   alerts: to telegram, the queue is /var/lib/esmcp/receipts/receipts.alerts/alerts.jsonl; try them with -notify-test
   system jira, sha256 <SHA-256 of the description>
     the key is not accepted when the answer has X-Seraph-LoginReason: AUTHENTICATED_FAILED or AUTHENTICATION_DENIED
     list_transitions (key string): reads GET rest/api/3/issue/{key}/transitions, and the agent sees name, status (/to/name), transition (/id)
     update_issue (key string): changes assignee string (null empties it), duedate date (null empties it), priority string, summary string with PUT rest/api/3/issue/{key} {"fields":{"assignee":{"id":"{fields.assignee}"},"duedate":"{fields.duedate}","priority":{"name":"{fields.priority}"},"summary":"{fields.summary}"}}; made when the code is 204; checked with get_issue
     address https://example.atlassian.net
     login is read from /etc/esmcp/jira.login
   ```

   The command also reads the key of the server and the users file. If something is wrong, it says what, and ends with code 1.

8. **Send a test alert** to everyone in `notify`:

   ```sh
   esmcp -config /etc/esmcp/esmcp.json -notify-test
   ```

   ```text
   telegram: the target took the message; see that it is where the people who must know read it
   ```

9. **Start the server, let people in and connect their agents** as for any system: [Run it over the network](mcp-server.md#run-it-over-the-network), [Connect Claude Code and Codex](mcp-server.md#connect-claude-code-and-codex).

10. **Try it on a record of your own.** Ask the agent to read the record, to change one field and to change it back. Look at the record in the system itself.

11. **Put the last day of the key into a calendar.** Atlassian gives a token for a year at most, and revokes one that nobody has used for 90 days.

### Over stdio

For a trial the agent's client can start the server itself. In place of `listen`, `tls_cert`, `tls_key` and `users_file` the settings then have `"agent": "sales-bot"`, and with approvals also `owner`, the person who answers for the agent. The rules know such an agent by its name only: put `sales-bot` into `people` of a group. The server then runs as the user of the agent, and an agent with a shell can read the file with the key. Where the key must be out of its reach, run the server over the network.

## Settings of the section http

| Setting | Type | Default | What it does |
|---|---|---|---|
| `description` | path | required | The file that describes the system |
| `base_url` | address | required | The root of the API: `https`, or an address of this machine. A key that the system takes in the address stands in the path by name: `https://example.bitrix24.kz/rest/1/{webhook}` |
| `secrets` | names and paths | none | Files with keys, for the names in `base_url` and in the headers of the description. A file is read at every request, so a new key works without a restart. A key has at least 8 characters |
| `values` | names and texts | none | The same for values that are not secrets, such as the number of the organization |
| `ca` | path | none | Certificates to trust (PEM), if the certificate of the system is not from a well-known authority |
| `reply_timeout` | duration | `"30s"` | How long to wait for the answer to a read |
| `action_timeout` | duration | `"30s"` | How long to wait for the answer to a change |
| `settle_wait` | duration | `"15s"` | How long to look for the change in the record when its answer was lost |

Relative paths count from the folder of the settings file. The settings of PostgreSQL and the section `1c` are refused with `"system": "http"`.

The settings and the description are read at start: a change takes a restart. An action that was cut off before the change of `base_url`, `values` or the description ends as `unknown`.

### How long a call takes

With the default times the agent learns within a minute that the answer to its change was lost. Many MCP clients do not wait longer. If the system is slower, raise `action_timeout` together with the client's own limit on a call (Codex: `tool_timeout_sec`).

The longest call is two reads, the change, the longer of `reply_timeout` and `settle_wait`, and 5 seconds more. By default this is about 2 minutes.

### The key of the system

- **It goes only to the system.** It is not in the receipts, the log, the alerts or the output of `-check`.
- **It is hidden in what comes back.** If the system repeats the key in an answer or an error, as it is written in the file or in an address, the server takes it out.
- **An answer that is not JSON is not shown at all**, only its size.
- **A key written right into `base_url`** works and is hidden the same way. `-check` asks you to move it to a file.

## Ready descriptions

The files are in [`configs/systems`](../configs/systems).

| File | What an agent can do | `base_url` | Key |
|---|---|---|---|
| `amocrm.json` | Read and find deals, read pipelines. Change the name, price, stage, pipeline and responsible person of a deal | `https://example.amocrm.ru` | secret `token` |
| `bitrix24.json` | Read and find deals, read stages. Change the title, stage, sum, closing date and responsible person | `https://example.bitrix24.kz/rest/1/{webhook}` | secret `webhook`: an inbound webhook with the permission `crm` |
| `moysklad.json` | Read and find customer orders, read their states. Change the state, the comment and the posting | `https://api.moysklad.ru/api/remap/1.2` | secret `token` |
| `kaspi.json` | Read orders, the items of an order and the shop's own article of a product. Accept or cancel an order | `https://kaspi.kz/shop/api/v2` | secret `token` |
| `ozon.json` | Read prices. Set the price, the price before the discount and the lowest price | `https://api-seller.ozon.ru` | secret `key`, value `client` (Client-Id) |
| `jira.json` | Read an issue with its text, find issues, read transitions. Change the summary, assignee, priority and due date. Move an issue to another status | `https://example.atlassian.net` | secret `login`: `email:token` in base64 |
| `yandex-tracker.json` | The same for Yandex Tracker, and change the description of an issue | `https://api.tracker.yandex.net` | secret `token`, value `org` |

What to know about each:

- **Kaspi** has no test shop, and a buyer sees every change. Give its writers `"approve_over": 0`: nothing but your rule makes the server ask. An order is named by its code. The id that Kaspi wants with a change the server takes from the order as it reads it before the change, so the order a person saw is the one that changes.
- **Ozon** sets a price in rubles when the request names no currency. The description sends the currency the price already has, so a shop with a contract in tenge keeps its tenge.
- **Bitrix24** counts the sum of a deal with products from the products, unless the deal is in the mode of a manual sum. It ignores the sum that was sent. The server sees that the record has not changed and says `unknown`, not `committed`. Bitrix24 no longer develops these methods, in favour of its REST 3.0.
- **MoySklad** counts sums in hundredths of the currency.
- **Yandex Tracker**: an organization of Yandex Cloud needs the header `X-Cloud-Org-ID` in place of `X-Org-ID`. Change the name in the file. The version of the issue goes with the change, so the system itself refuses a change of what somebody has edited meanwhile.
- **Jira** does not say plainly that a token has ended. It answers a search with the code 200 and an empty list, and an issue with «does not exist» (404). The server knows such an answer by its header `X-Seraph-LoginReason` and tells the agent that the key is not accepted. Otherwise the agent would tell a person that there are no issues. An issue is read by version 2 of the API, which gives its description as text.
- **Jira and Yandex Tracker** take the assignee or the date off an issue when the agent gives `null`.
- **Jira and Yandex Tracker** change a status by a transition. `move_issue` takes the new status, and the server finds the transition that leads there in the list the system gives at that moment. If nothing leads there, it sends nothing and says where the issue can go. If several transitions do, the agent names one of them by its id.

## A description

A description is a JSON file with the tools of the agent. For each tool it names the request to send, the fields the agent sees, and for a change the fields it may set and the sign by which the system says that the change is made. The server checks the whole file at start and with `-check`.

Full page: [Describe a system of your own](http-description.md), with an example that grows step by step.

## Outcomes

`committed` means that the change is in the system. `failed` and `refused` mean that nothing changed. `unknown` means that a person has to look at the record.

**The system said that the change is made**

| What the server then found | Outcome in the receipt | The agent is told |
|---|---|---|
| The record has the new values | `committed`, `seen: new` | The values before and after |
| Some of the fields have other values | `committed`, `seen: other`, with `now`: what is there | That a rule of the system or a person changed them, or that the server may not set them. What is there |
| The record could not be read back, and the answer had a value that proves the change | `committed`, `seen: unread` | That it was not checked |
| The record could not be read back, and the answer had a code alone | `unknown` | Not to repeat it; to ask a person |
| After `settle_wait` the record still has the previous values | `unknown` | Not to repeat it; to ask a person |

**The answer was lost or not clear**

An answer is not clear in these cases: it broke off or timed out; it is a code of 5xx or 408, a redirect, or a page instead of JSON; a 200 has both the sign of a success and the words of a refusal; a 200 says that the key is not accepted.

| What the server then found | Outcome in the receipt | The agent is told |
|---|---|---|
| The record has the new values | `committed`, with `settled` | That the change is made |
| The record does not have them after `settle_wait` | `unknown` | Not to repeat it, because it may still come; to ask a person |

**The server was killed in the middle of the change**

After its start the server reads the record. The system may still be at work on the request, so the server looks for the new values as long as it would have looked without the crash: `action_timeout` and `settle_wait` together, from the start of the action. The agent's next change waits for this.

| What the server then found | Outcome in the receipt | What to do |
|---|---|---|
| The record has the new values | `committed`, with `settled` | Nothing |
| It does not have them when the time is over | `unknown`, cause `cannot-tell` | A person looks at the record. The same change is not sent again [for ten minutes](#the-same-change-again) |

**The system refused, or nothing was sent**

| What happened | Outcome in the receipt | The agent is told |
|---|---|---|
| The system refused: a code of 4xx other than 408, a sign that the description calls a refusal, or the words of an error with a 200 and no sign of a success | `failed` | The words of the system |
| The system refused, and the record has the new values. A proxy before the system may send a request twice, and the refusal is of the second | `committed`, with `settled` and `refused` | That the change is made, by this request or by somebody else |
| The system could not be reached | `failed` | That nothing was sent |
| The record could not be read before the change: there is none, the system does not answer, or it does not accept the key | `failed` | That nothing was sent, and why. If it is the key, to tell the person who runs the server |
| The record already has these values | no receipt | `unchanged`: nothing was sent |
| The client gave up before the request was sent | `failed`, cause `cancelled` | No answer |

**The server refused**

| What happened | Outcome in the receipt | The agent is told |
|---|---|---|
| Every change waits for a person, and there is no approval | `refused`, cause `needs-approval` | The number of the request, and where a person decides |
| The limit of the window is used up | `refused`, cause `window-rows` | Not to go on; to ask a person |
| [The same change](#the-same-change-again) went a short while ago | `refused`, cause `repeated`, with `repeats`: its number | What became of the first |

The other causes are the same for all systems: [Causes of refusals](rules.md#causes-of-refusals).

**The server was killed or crashed between the intent and the outcome**

At its next start or call the server reads the record.

| What it found | Outcome in the receipt |
|---|---|
| The record has the new values | `committed`, with `settled` |
| The record does not have them, or the description, `base_url` or `values` have changed since | `unknown`, cause `cannot-tell`. People get an alert |
| The record cannot be read: the system does not answer, or does not accept the key | None yet. The server asks again, and takes a new key in the file without a restart |

A client that gives up after the request was sent does not stop it. The server waits for the answer, and the receipt says what happened. The same is true when the program that started the server over stdio dies, or its window is closed.

### The same change again

A change is the same when the same agent sends the same new values to the same record with the same tool. The server does not send it again:

| What became of the first | How long the repeat is refused |
|---|---|
| Nobody knows its outcome | 10 minutes |
| The record showed something else after it. A rule of the system may have moved the record on, and the repeat would move it back | 10 minutes |
| It was made, and the client may not have waited for the answer: it cancelled the call, the call took longer than 10 seconds, or the server was restarted in the middle (`unheard` in the receipt of the first) | Once. The refusal tells the agent of it, and the next call is a new change |

- The server remembers the last 16 changes of each agent.
- A change of the same record with other values goes as usual. So does the same change when the record already shows it: the answer is `unchanged`.
- Where every change waits for a person, the person decides on a repeat too. The page says that it is one: when the same change went, who allowed it and how it ended.

## What a receipt keeps

| Field | What it holds |
|---|---|
| `change` in the intent | The system, the SHA-256 of the description by which the agent worked, the record (such as `{"id": 410}`), and `before` and `after` of the fields that change |
| `change` in the outcome | The same, if it is not longer than 4 KiB. A longer one is there as `change_sha256`, with the `record` |
| `seen` | What the record showed after the change: `new`, `other` or `unread` |
| `now` | What is in the record instead |
| `settled` | The outcome was found by reading the record, not from the answer |

A call that the rules refused has what the agent asked for.

**The values are in the receipts whole**, names and phone numbers among them. Close the receipts as you close the system, and send them to the store as a source of their own ([Gateway receipts](receipts.md)).

**Reads** leave a receipt when the rule asks for it (`log_reads`, or a limit of reads): the tool, its arguments, and how many records and bytes the agent was given, without the values ([What agents read](reads.md)). Otherwise a read leaves one only when it is refused.

A manager sees each change on [the manager's page](manager-page.md): the field, what was there, what the agent asked for and what turned out to be there.

## Approval by a person

With `"approve_over": 0` in the rule and the section `approvals` in the settings, every change waits for a person:

1. The server reads the record, sends nothing, and gives the agent the number of the request.
2. On the page of `esapprove` the person sees the record, each field, its present value and the new one. The person allows or denies the change.
3. The agent repeats the call with that number, and this call [waits for the decision](approvals.md#how-long-a-call-waits).
4. After the approval the server reads the record again. If somebody has changed these fields since, the approval no longer fits, and the server asks anew.

Write 0 and no other number: one call changes one record, so a larger number asks nobody. `-check` says so. How to set it up: [Approvals](approvals.md).

## Alerts

No collector reads such a system, so the server tells people itself. The section `notify` works for [1C](1c.md) too. For PostgreSQL it is refused, because there [the collector](postgres-collector.md#alerts) sends the alerts. In an office set up by the installer you need not write it: a server without `notify` takes the target of the gateway ([Tell people](monitoring.md#tell-people)).

```json
{
  "notify": {
    "to": [
      {"type": "telegram", "token": "123456:ABC", "chat": "-1001234567890"},
      {"type": "json", "url": "https://alerts.office.example/esmcp"}
    ]
  }
}
```

| Setting | Type | Default | What it does |
|---|---|---|---|
| `notify.to` | list | required | The targets, at least one |
| `notify.file` | path | `receipts.alerts/alerts.jsonl`, next to `receipts.jsonl` | The file of alerts. Each server has its own |
| `type` of a target | `telegram`, `slack` or `json` | required | A Telegram bot, a Slack-compatible webhook, or an address of your own that takes JSON |
| `token`, `chat` of a target | texts | required for `telegram` | The token of the bot and the chat |
| `url` of a target | address | required for `slack` and `json` | Where to send: `https`, or `http` to this machine. For `telegram` it is the address of a Bot API of your own |
| `name` of a target | up to 32 lowercase letters, digits, `-` and `_` | the type | How `-check` and `-notify-test` name it. Two targets of one type need different names |

| Alert | When |
|---|---|
| `commit-unknown` | The outcome of a change is not known, and a person has to check the record. Also for a change cut off by a stop of the server that the record does not show |
| `needs-approval` | A change waits for a decision, with the link to it. Once for each request |
| `refused` | The server stopped the agent at a limit. About the rate once a minute at most, about the limit of reads once a window, about another limit once in ten minutes for an agent |
| `role-not-own` | 1C only: the 1C user of the server is not only the server's, and [every call is refused](1c.md#if-something-goes-wrong) |

- **What an alert says:** the system, the record by its number, the agent and its reason. Not the values before and after.
- **A messenger that is down gets the alert later.** The alert is written to the file first and sent from there.
- **What raises no alert:** a refusal by the rules, a denial by a person, a change sent already, an error of the system. They are in the receipts.
- **Over stdio** there are as many servers as sessions. One of them sends, and the last to end sends what is left.
- **A change cut off by a stop** gets its alert without a new call of the agent: if the system does not answer when the server starts, the server keeps asking.
- **One alert can be lost**: when the server is killed in the milliseconds between the receipt of an `unknown` outcome and the line of the alert. The change is still on the manager's page.

## If something goes wrong

| What you see | Cause | What to do |
|---|---|---|
| `jira did not accept the key of this server (401): …` | The key is wrong or has ended | Put a new key into its file. No restart is needed |
| `… and answered as to a stranger (200), so what it said means nothing` | The same, for a system that does not answer 401 | The same |
| The agent finds nothing, and the records are there | The system may take a wrong key for a stranger's | Try a search with a wrong key. If the list is empty again, add [`key_refused`](http-description.md#a-key-the-system-does-not-accept) to the description |
| `jira answered 200 with something that is not JSON (… bytes)` | `base_url` leads to a page of the site, a login page or a proxy | Correct `base_url`: it is the root of the API |
| `secrets.token: the description needs it: …` | The settings do not name the file with this key | Name it in `secrets`, or in `values` if it is not a secret |
| `secrets.token: neither the description nor base_url uses it` | The name is misspelled, or not needed | Use the name that the description has in `{…}` |
| `… characters: a key this short cannot be kept out of the answers; …` | A key of fewer than 8 characters | If it is not a secret, put it into `values` |
| `note: rule 1: approve_over 5 asks nobody here: …` | One call changes one record | Write `"approve_over": 0` |
| `list_transitions has nothing with status Done now; it has: …` | No transition leads from the present status to that one | Move the issue through a status that the list names |
| The outcome is `unknown`, and the record has the old values | The system took the request and did not use the value, or uses it later | Look at the record. If the system is slow, raise `settle_wait` |
| The outcome is `committed` with `seen: other` | A rule of the system changed the value, or the key has no right to set the field | Compare `now` in the receipt with what the agent asked for |
| The agent's client stops waiting | The client's limit is shorter than the call | [How long a call takes](#how-long-a-call-takes) |
| No alert comes | The target does not take it | `esmcp -config FILE -notify-test` names the target that failed |

Messages about a description itself are on [its page](http-description.md#common-mistakes).

## Limits

- **Somebody else may change the record between the read and the write.** The system has no lock to hold. Where it has a version of the record, name it in [`version`](http-description.md#a-tool-that-changes), and the system refuses the change itself. Elsewhere the later change wins, and the receipt has the value the server saw.
- **There is no second witness.** For PostgreSQL and 1C the database's own log confirms what the agent did. Here the receipts are the word of this server, and the history of the system is the only other record. Compare them when it matters.
- **A change made past the server**, by a person or with another key, is not seen.
- **What the system does after a change** by its own rules (a mail to the client, a task, a stage of another deal) is not in the receipt, and `window_rows` does not count it.
- **The rights of the server's user in the system are the outer bound.** Tools that find records pass the words of the agent to the system. The agent reads whatever that user may read, in the fields of `show`, and [the rule](reads.md) limits how much.
- **The words of a refusal** go to the agent, into the receipt and into the alert as the system wrote them. If the system puts values of the record there, they go too.
- **The same change is stopped, not the same intention.** After an `unknown` the agent can still send a slightly different change.
- **Creating records and undoing changes are not built.** A lost answer to a request that creates a record leaves nothing to look at, unless the record can carry the number of the action.

The limits of the format, such as the size of an answer and how dates are compared, are on the page of [the description](http-description.md#limits-of-the-format).

## See also

- [Describe a system of your own](http-description.md): the format of the description
- [Rules](rules.md): who may read and who may change
- [Approvals](approvals.md): every change waits for a person
- [The MCP server](mcp-server.md): network, tokens, clients, flags
- [1C:Enterprise](1c.md): the same for 1C
