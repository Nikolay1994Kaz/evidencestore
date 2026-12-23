# A system with an HTTP API and an MCP server for an AI agent

[← README](../README.md)

`esmcp` with `"system": "http"` lets an AI agent read and change records of a system that has an HTTP API with JSON: a CRM, stock and orders, an issue tracker, a marketplace. The receipts, the rules, the tokens and the approval by a person are the same as for [PostgreSQL](postgres.md) and [1C](1c.md). There is no code for each system: a file describes it, which requests to send, which fields the agent sees and which it may change. The agent never gets the key of the system, and it cannot send a request of its own.

Ready descriptions, in [`configs/systems`](../configs/systems): amoCRM, Bitrix24, МойСклад, Kaspi Магазин, Ozon, Jira Cloud and Yandex Tracker.

Status: checked on stand-in servers that answer as the documentation of each system says. **Of the live systems only Jira Cloud has been tried** (December 2026), and it answered [an old token](#ready-descriptions) as no stand-in of ours did. On 23 December 2026 agents did whole tasks of a made-up company through these servers, with PostgreSQL and a training 1C next to them, and each of the seven systems was made to fail in ten ways ([How it was tested](testing.md#a-whole-office-on-one-machine)). So before an agent works in yours, [try the description on a record of your own](#setting-it-up). The server reads and changes records; it does not create or delete them, and there is no undo.

## What it promises

A system with an HTTP API gives no transaction: what was sent cannot be rolled back, and the system cannot say that a request was not made. So the promises are smaller than for PostgreSQL and 1C, and they are these:

- **Only what the description names.** The tools, the requests, the fields. A field the description does not name cannot be changed, and everything else in the answers of the system is left out before the agent sees it.
- **One call changes one record**, and at most `window_rows` records in a window: 50 an hour is a sensible limit.
- **The receipt says what was there and what the agent put there.** The server reads the record itself before the change, and a signed intent with both sets of values is written before the request goes.
- **The request goes once.** The server never repeats it, and neither does the HTTP library under it: each request has its own connection, and redirects are not followed.
- **The answer of the system decides the outcome, and the server does not guess.** When there is no answer, or an unclear one, the server reads the record again: if the new values are there, the change is made. If they are not, it may still come, and the outcome is `unknown`: the agent is told not to repeat it, and people get an alert.
- **The same change does not go twice unnoticed.** Many MCP clients stop waiting after a minute, nobody reads the words «do not repeat it», and the model calls again. The server refuses [the same change](#the-same-change-again) and says what became of the first.

## Setting it up

1. Create a user of the system for this server alone, with the rights it needs and no more, and make the key (a token, a webhook) under that user. The history of the system then shows which changes were the agent's.
2. Take a ready description or [write one](#a-description), and put it next to the settings of the server. It is the rights of the agent: whoever may write it decides what agents can do. Take out the tools and the fields you do not need.
3. Write the settings, with the key of the system in a file of its own. The other `key` signs the receipts: `esreceipt keygen -key /etc/esmcp/esmcp.key` makes it.

   ```json
   {
     "system": "http",
     "http": {
       "description": "amocrm.json",
       "base_url": "https://example.amocrm.ru",
       "secrets": {"token": "amocrm.token"}
     },
     "notify": {"to": [{"type": "telegram", "token": "123456:ABC…", "chat": "-1001234567890"}]},
     "agent": "sales-bot",
     "receipts": "/var/lib/esmcp/crm/receipts.jsonl",
     "key": "/etc/esmcp/esmcp.key",
     "service": "crm",
     "policy": "/etc/evidencestore/rules.json"
   }
   ```

   A whole example, for the network mode with an approval: [`configs/esmcp-http.example.json`](../configs/esmcp-http.example.json).
4. Write the rules of the service in the [rules file](postgres.md#who-may-do-what-the-rules). With `"approve_over": 0` every change [waits for a person](#approval-by-a-person), and then the settings need the section `approvals` too, and over stdio `owner`, the person who answers for the agent:

   ```json
   {"service": "crm", "who": "sales", "access": "write", "row_limit": 1, "window_rows": 50, "window": "1h", "approve_over": 0},
   {"service": "crm", "who": "*", "access": "read"}
   ```
5. `esmcp -config mcp.json -check` prints what the agent will be able to read and change, with the requests behind it, and says what is wrong in the files, the server's key and the users file among them. `esmcp -config mcp.json -notify-test` sends a test message to everyone in `notify`.
6. Try it on a record of your own: read it, change one field and change it back, and look at the record in the system itself.

On Linux [`install-mcp.sh`](postgres.md#on-linux-in-one-run) does steps 3 and 4 for the network mode: it copies the description and the keys the settings name next to the settings of the server (`system.json`, `token.key`), where only the service and root read them, and gives `--writers` 50 records an hour. On Windows `install-mcp.ps1` does not copy these files yet: install such a server [by hand](postgres.md#on-windows), and close the description and the keys as the settings.

The section `http`:

| Setting | What it is |
|---|---|
| `description` | the file that describes the system; its path is taken from the settings file |
| `base_url` | the root of the API; `https`, or an address of this machine. A key that the system takes in the address goes into the path by name: `https://example.bitrix24.kz/rest/1/{webhook}` |
| `secrets` | name → file with the key, for the names in `base_url` and in the headers of the description. The file is read at every request, so a new key works without a restart |
| `values` | the same for values that are not secrets, such as the number of the organization |
| `ca` | certificates to trust (PEM), if the system's certificate is not from a well-known authority |
| `reply_timeout`, `action_timeout` | how long to wait for the answer to a read (30 s) and to a change (30 s) |
| `settle_wait` | how long to look for a change in the record when its answer was lost (15 s) |

With these times the agent learns within a minute that the answer to its change was lost: many MCP clients do not wait longer. If the system is slower, raise `action_timeout` together with the client's own limit on a call (Codex: `tool_timeout_sec`). A call takes at most two reads, the change and `settle_wait` with 5 seconds more: 2 minutes by default.

The settings of PostgreSQL and the section `1c` are refused with `"system": "http"`. The network mode, the agents' tokens, the list of people, `approvals` and the rules work as for the other systems. The receipts file is this server's own, not one of another server.

The key goes only to the system. It is not in the receipts, the log, the alerts or the output of `-check`, and it is taken out of the texts of errors and out of everything the system answers, should the system repeat it as it is written in its file or in an address. What the system answers when it does not answer with JSON is not shown at all, only its size. A key written right into `base_url` works and is hidden the same way, and `-check` asks to move it to a file.

## Ready descriptions

| File | What the agent does | `base_url`, `secrets` and `values` | Written from |
|---|---|---|---|
| `amocrm.json` | reads and finds deals, reads pipelines; changes the name, price, stage and responsible person of a deal | `https://example.amocrm.ru`; secret `token` | the page of the leads API, December 2026 |
| `bitrix24.json` | reads and finds deals, reads stages; changes the title, stage, sum, closing date and responsible person | `https://example.bitrix24.kz/rest/1/{webhook}`; secret `webhook` (an inbound webhook with the permission `crm`) | the pages of `crm.deal.*`, December 2026 |
| `moysklad.json` | reads and finds customer orders, reads their states; changes the state, the comment and the posting | `https://api.moysklad.ru/api/remap/1.2`; secret `token` | the documentation of JSON API 1.2, December 2026 |
| `kaspi.json` | reads orders, the items of one and the shop's own article of a product; accepts or cancels an order | `https://kaspi.kz/shop/api/v2`; secret `token` | the partner's guide, December 2026 |
| `ozon.json` | reads prices; sets the price, the price before the discount and the lowest price | `https://api-seller.ozon.ru`; secret `key`, value `client` (Client-Id) | partly from the documentation, partly from the examples of others, December 2026 |
| `jira.json` | reads an issue with its text, finds issues, reads transitions; changes the summary, assignee, priority and due date; moves an issue to another status | `https://example.atlassian.net`; secret `login` (`email:token` in base64) | the documentation of REST API 3, and tried on a live site, December 2026; an issue is read by version 2, which gives its description as text |
| `yandex-tracker.json` | the same for Yandex Tracker, and the description of an issue | `https://api.tracker.yandex.net`; secret `token`, value `org` | the documentation of API v3, December 2026 |

- **Kaspi has no test shop**, and a buyer sees every change: give its writers `"approve_over": 0`. Nothing but your rule makes the server ask. An order is named by its code; the id that Kaspi wants with a change the server takes from the order it has just read, so the order a person saw is the one that changes.
- **Ozon** sets a price in rubles when the request names no currency. The description sends the currency the price has now, so a shop with a contract in tenge keeps its tenge.
- **Bitrix24** counts the sum of a deal with products from the products, unless the deal is in the mode of a manual sum, and ignores the one sent. The server sees that the record has not changed and says `unknown`, not `committed`. Bitrix24 no longer develops these methods, in favour of its REST 3.0.
- **Yandex Tracker**: an organization of Yandex Cloud takes the header `X-Cloud-Org-ID` in place of `X-Org-ID`: change the name in the file. The version of the issue goes with the change, so the system itself refuses a change of what somebody has edited meanwhile.
- **Jira: put the last day of the token into a calendar.** Atlassian gives a token for a year at most, and revokes one that nobody has used for 90 days. After that Jira does not say so plainly: it answers a search with a code of 200 and an empty list, and an issue with «does not exist» (404). The server knows such an answer by its header `X-Seraph-LoginReason` ([`key_refused`](#a-description)) and tells the agent that the key is not accepted; otherwise the agent would tell a person that there are no issues. Take a token without scopes: one with scopes works at another address.
- **Jira and Tracker**: `null` takes the assignee or the date off an issue.
- **Jira and Tracker** change a status by a transition. `move_issue` takes the new status, and the server finds the transition that leads there in the list the system gives at that moment. If nothing leads there, it sends nothing and says where the issue can go; if several transitions do, the agent names one of them by its id.

## A description

```json
{
  "name": "crm",
  "about": "The deals of our CRM. A stage is NEW, WORK or WON.",
  "headers": {"Authorization": "Bearer {token}"},
  "error": "/error/message",
  "tools": {
    "get_deal": {
      "kind": "read",
      "about": "Read a deal by its number.",
      "args": {"id": "integer"},
      "request": {"method": "GET", "path": "deals/{id}"},
      "result": "/data",
      "show": {"title": "/title", "stage": "/stage/code", "sum": "/sum"}
    },
    "update_deal": {
      "kind": "update",
      "about": "Change the stage or the sum of a deal.",
      "read": "get_deal",
      "args": {
        "id": "integer",
        "fields": {
          "stage": {"type": "string", "enum": ["NEW", "WORK", "WON"]},
          "sum": "number"
        }
      },
      "request": {"method": "PATCH", "path": "deals/{id}", "body": {"stage": {"code": "{fields.stage}"}, "sum": "{fields.sum}"}},
      "ok": {"/data/id": "{id}"}
    }
  }
}
```

The file is checked whole at start and by `-check`, strictly: an unknown word, a key written twice, a field that is changed and not read back, or an argument that goes nowhere is an error with its place. Places in answers are JSON Pointers (`/data/id`, `/items/0`).

Of the file: `name` (it is in the receipts), `about` (told to the model), `headers` of every request, `error` (where an answer has the words of a refusal: a place, or a list of them), `refused` and `key_refused` (below), `tools`. The words at `error` are all that the agent, the receipt and the alert get of a refusal; without them, only the code. Name them, or nobody will know why the system refused.

`key_refused` is for a system that does not answer 401 to a key it does not accept, but goes on as with a stranger: finds nothing, or says that there is no such record. It names the header of the answer that gives this away, and its values: `{"X-Seraph-LoginReason": ["AUTHENTICATED_FAILED"]}`. Such an answer is not read, whatever its code. Try it: put a wrong key into the file and search for something that is there. An empty list with no error means that your system is one of these.

Of every tool:

| Word | What it says |
|---|---|
| `kind` | `read` or `update`. `create` and `delete` are refused in this version |
| `about` | what the tool is for, told to the model |
| `args` | the arguments: a name and a type. In `fields` of an `update`, the fields that may be changed |
| `request` | `method` (`GET` or `POST` to read; `POST`, `PUT` or `PATCH` to change), `path` under `base_url`, `query`, `headers`, `body` |

A type is `string`, `integer`, `number`, `boolean` or `date` (`YYYY-MM-DD`), or an object with `type` and any of: `about`; `enum`, the only values taken; `pattern`, a regular expression for the whole string; `optional`, for an argument; `"as": "string"`, a number sent in quotes. For a field, also: `"null": true`, when it may be emptied: the agent gives `null`, `null` goes where the value would, and the person who allows the change sees an empty new value; `"absent_when_empty": true`, when the system leaves an empty field out of the record; `"expect": true`, a field that the request does not name but changes, such as the status after a transition. It must be tied to what is sent, by `find` or by an `enum` of one value: otherwise a person would allow the word of the model. The request changes such a field in any case, so every call must name it, as it must the fields `find` looks by: the person sees only what is named. A transition is best a tool of its own, without other fields.

`{id}`, `{fields}`, `{fields.stage}` in `path`, `query` and `body` are the values of the model. What it did not give is not sent:

- a field, with the object or the item of a list it stands in, if nothing else was given there: `{"stage": {"code": "{fields.stage}"}}` goes whole or not at all;
- an argument with `"optional": true`, alone: a constant next to it stays, so `{"filter": {"closed": false, "stage": "{stage}"}}` finds only open deals with a stage and without one. With `"optional": "part"` it takes along the object, the item or the text it stands in, as a field does: say so of a condition such as `{"field": "STAGE", "op": "=", "value": "{stage}"}`;
- an object or a list left empty.

In a path, a value is one part of it: letters, digits and `_ . ~ @ + = -`. Free text of the model is taken only as a whole value, not as a part of another text, where it could change the meaning of the rest; with `enum` or `pattern` it may be a part. `{token}` in `headers` comes from `secrets` or `values` of the settings.

Of a tool that reads: `result`, where the answer has the record or the list of them (the whole answer without it), and `show`, what the agent sees: names of fields, or names with their places. Of a list, at most `max_rows` records of the agent's rule are given, and the answer says `truncated`.

A system gives a long list in pages, and an agent that got one page would call it everything. `more` says how to tell: the place in the answer that has something when there are more records (`"/next"`, `"/nextPageToken"`), or, where the system does not say, how many records make a full page (`50`). The answer then says `truncated` too, and the agent is told not to count by it. A list cut this way is not good for `find`: nothing is sent.

Of a tool that changes:

| Word | What it says |
|---|---|
| `read` | the tool of the kind `read` that gives the record before and after the change; it must show every field that may be changed. An argument of the change that it shows under the same name (`id` and `ID` are one) must be the same in the record, or nothing is sent: show the number of the record |
| `ok` | how the system says that the change is made, all of it: a value in the answer (`{"/result": true}`), the value that must come back (`{"/id": "{id}"}`) or the code (`{"status": 204}`). Name a value where the system gives one: a code of 200 is also what a proxy or a page of «we are under maintenance» answers |
| `refused` | the values that mean «not done» with any code, such as `{"/error": ["QUERY_LIMIT_EXCEEDED"]}` with a 503 |
| `version` | the place in the record of a value that has to go back with the change as `{version}`, in the query, the body or a header: the version of the record, by which the system refuses a change of what somebody has edited meanwhile, the currency of a price, or the inner id of a record that people know by its number |
| `find` | what the server looks up in the system itself before the change and sends as `{found}`: `{"in": "list_transitions", "by": {"status": "{fields.status}"}, "take": "transition"}` finds, in the list of the tool `list_transitions`, the item whose `status` is the one the agent gave, and takes its `transition`. There must be exactly one |

A comparison goes by the type: `1000000` and `"1000000.00"` are the same number, `Y`, `1` and `true` the same boolean, and a date is compared by the day, as the system writes it.

`-check` prints each tool with its request, and names the arguments of a change that the record cannot confirm.

## Outcomes

| What happened | Outcome in the receipt | The agent is told |
|---|---|---|
| the system said that the change is made, and the record has it | `committed`, `seen: new` | the values before and after |
| the system said so, and the record shows something else in some of the fields | `committed`, `seen: other`, `now` with what is there | that a rule of the system or a person changed them, or the server may not set them; what is there now |
| the system said so with a value in its answer, and the record could not be read back | `committed`, `seen: unread` | that it was not checked |
| the system said so with a code alone, and the record could not be read back | `unknown` | not to repeat it; to ask a person |
| the system said so, and the record still has the previous values after `settle_wait` | `unknown` | not to repeat it; to ask a person |
| the answer was lost, broke off, or was not clear (a 5xx, a page instead of JSON, a redirect, a timeout, a 200 with both the sign of a success and the words of a refusal, or a 200 with `key_refused`), and the record has the new values | `committed`, with `settled` | that the change is made |
| the same, and the record does not have them after `settle_wait` | `unknown` | not to repeat it: it may still come; to ask a person |
| the system refused: a code of 4xx other than 408, a sign of `refused`, or words at `error` with a 200 and no sign of a success | `failed` | the words of the system |
| the system refused, and the record has the new values: a proxy before the system may send a request twice, and the refusal is of the second | `committed`, with `settled` and `refused` | that it is made, by this request or by somebody else |
| the system could not be reached | `failed`: nothing was sent | that nothing was sent |
| the record already has these values | no receipt | `unchanged`: nothing was sent |
| the record could not be read before the change: there is none, the system does not answer, or it does not accept the key | `failed`: nothing was sent | why; of the key, to tell the person who runs the server |
| every change waits for a person (`approve_over: 0`), and there is no approval | `refused`, cause `needs-approval` | the number of the action that waits and where a person decides |
| the limit of the window | `refused`, cause `window-rows` | not to go on, to ask a person |
| [the same change](#the-same-change-again) went a short while ago | `refused`, cause `repeated`, `repeats` with its number | what became of the first |
| the client gave up before the request was sent | `failed`, cause `cancelled` | no answer |
| the server was killed or crashed between the intent and the outcome, and the record has the new values | `committed`, with `settled`, at the next start or call | nothing new |
| the same, and the record does not have them | `unknown`, cause `cannot-tell` | nothing new; people get an alert |
| the same, and the record cannot be read now: the system does not answer, or does not accept the key | none yet: the server asks again, and a new key in the file is taken without a restart | nothing new |

A client that gives up after the request was sent does not stop it: the server waits for the answer, and the receipt says what happened. So it does when the program that started the server over stdio dies, or its window is closed.

### The same change again

A change is the same when the same agent sends the same new values to the same record with the same tool. The server does not send it again

- for 10 minutes, if nobody knows the outcome of the first, or if the record showed something else after it: a rule of the system may have moved the record on, and the repeat would move it back;
- once, if the first was made and the client may not have waited for the answer: it cancelled the call, the call took longer than 10 seconds, or the server was restarted in the middle (`unheard` in the receipt of the first). The refusal tells the agent of it, and the next call is a new change.

A change of the same record with other values goes as usual, and so does the same change when the record already shows it (`unchanged`). Where every change waits for a person, the person decides on a repeat too, and the page says that it is one: when the same change went, who allowed it and how it ended.

## What a receipt keeps

The intent has `change`: the system, the SHA-256 of the description by which the agent worked, the record (`{"id": 410}`), `before` and `after` of the fields that change. The outcome repeats it, up to 4 KiB; a longer one is there as `change_sha256` with the `record`. `seen` says what the record showed afterwards, `now` what is there instead. A call the rules refused has what the agent asked for. The values are in the receipts whole, names and phone numbers among them: close the receipts as you close the system, and send them to the store as a source of their own ([Gateway receipts](receipts.md)). Reads leave no receipt unless they are refused.

A manager sees each change on the [manager's page](llm-gateway.md#what-agents-did-in-the-databases): the field, what was there, what the agent asked for and what turned out to be there.

## Approval by a person

With `"approve_over": 0` in the rule and the section `approvals` in the settings, every change waits for a person: the server reads the record, sends nothing, and gives the agent the number of the request. On the page of `esapprove` the person sees the record, each field, its present value and the new one, and allows or denies it. The agent repeats the call with that number, and the call [waits for the decision](postgres.md#how-long-a-call-waits) as it does for the databases. When it is allowed, the server reads the record again: if somebody has changed these fields since, the approval no longer fits, and the change is asked about anew. [How it works](postgres.md#approval-by-a-person).

On Linux one run sets it up, with the page where people decide, for a new server or for one that is there: `./install-mcp.sh --name crm --approve-over 0 --approvers petrova`. Only 0 is taken: one call changes one record, so a larger number would never ask anybody, and `-check` says so of a rule written by hand.

## Alerts

No collector reads this system, so the server tells people itself, through the section `notify`: the same targets as in [the collector](postgres.md#alerts) (`telegram`, `slack`, `json`). It works for `"system": "1c"` too, and is refused for PostgreSQL, where the collector tells them.

| Alert | When |
|---|---|
| `commit-unknown` | the outcome of a change is not known: the record has to be checked by a person. Also a change cut off by a stop of the server that the record does not show |
| `needs-approval` | a change waits for a decision, with the link to it; once for each request |
| `refused` | the server stopped the agent at a limit; about the rate, once a minute at most, about another limit, once in ten minutes for an agent |

An alert names the system, the record by its number, the agent and its reason, not the values before and after. It is written to a file next to the receipts, `receipts.alerts/alerts.jsonl` for `receipts.jsonl` (`notify.file` names another place, one for each server), and sent from there, so a messenger that is down gets it later. Over stdio there are as many servers as sessions, and one of them sends; the last to end sends what is left. If the system does not answer when the server starts, the server keeps asking it about the changes cut off before, so the alert about them does not wait for the next call of the agent. A refusal by the rules, a denial by a person, a change sent already and an error of the system raise no alert: they are in the receipts.

## Limits

- **Between the read and the write somebody else may change the record.** The system has no lock to hold. Where it has a version of the record, name it in `version`, and the system refuses the change itself; elsewhere the later change wins, and the receipt has the value the server saw.
- **There is no second witness.** For PostgreSQL and 1C the database's own log confirms what the agent did. Here the receipts are the word of this server, and the history of the system is the only other record: compare them when it matters.
- A change made past the server, by a person or with another key, is not seen.
- Over stdio the server runs as the user of the agent, and an agent with a shell can read what that user can: the file with the key among them. Where the key must be out of its reach, run the server over the network.
- The server checks that the record it reads is the one that changes only by the arguments the read shows. Of a description of your own, `-check` names the arguments it cannot check.
- A date is compared by the day the system writes. A system that answers in UTC writes `2027-02-27T19:00:00Z` for 28 February in Almaty, and the server takes it for the 27th.
- The words of a refusal at `error` go to the agent, into the receipt and into the alert as the system wrote them. If the system puts values of the record there, they go too.
- An answer longer than 4 MiB, or with more than 100,000 values, is not read. Reads are not limited in number or pace: the system's own limit is the only one.
- An agent is stopped at the same change, not at the same intention: it can still send a slightly different one after an `unknown`.
- If the server is killed in the milliseconds between the receipt of an `unknown` outcome and the line of the alert, nobody is told of it: it is on the manager's page.
- What the system does after a change, by its own rules (a mail to the client, a task, a stage of another deal), is not in the receipt, and `window_rows` does not count it.
- `find_…` tools pass the words or the query of the agent to the system, and the agent reads whatever the user of the server may read, in the fields of `show`. The rights of that user are the outer bound.
- The settings of the server and the description are read at start: a change of the description takes a restart, and an action cut off before it with another description is `unknown`.
- Creating records and undoing changes are not built. A lost answer to a request that creates leaves nothing to look at, unless the record can carry the number of the action.
