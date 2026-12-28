# Task numbers

[← README](../README.md) · [All pages](README.md)

Many companies keep their work in Jira, YouTrack or another tracker with numbered tasks. The [gateway](llm-gateway.md) can find the number of a task in what a person types to a model, and write it into the [receipts](gateway-receipts.md) of the work that follows. The [manager's page](manager-page.md) then shows each task: who worked on it, how many requests and tokens it took, and what the agents changed in the databases for it.

This page is for the administrator who turns this on, and for the manager who reads the result.

**On this page**

- [Turn it on](#turn-it-on)
- [What counts as a number](#what-counts-as-a-number)
- [How long a number holds](#how-long-a-number-holds)
- [What the receipt says](#what-the-receipt-says)
- [What the manager's page shows](#what-the-managers-page-shows)
- [Actions in the databases](#actions-in-the-databases)
- [If something goes wrong](#if-something-goes-wrong)
- [Limits](#limits)

## Turn it on

1. Name the prefixes of your task numbers in the [settings of the gateway](gateway-settings.md#change-a-setting). The prefix of `PAY-142` is `PAY`:

   ```json
   "tickets": ["PAY", "CRM"]
   ```

   A prefix is 1 to 32 letters, digits and `_`, with a letter first. The letters may be of any alphabet: `ОПЛАТА` is a prefix too. There may be up to 200 prefixes. Only these prefixes count. Without a list, `UTF-8` and `GPT-4` would pass for tasks.

2. Check the settings. `-check` prints the line:

   ```text
   tickets: a task number in the person's text, such as PAY-142, goes into the receipts of the requests of the session, until the person names another; prefixes PAY, CRM
   ```

3. Restart the gateway.

4. Tell the employees to name the task once in each conversation, in their own words. They change nothing in their programs.

**Check that it works.** Ask a model something with a number in it: `Fix the refund, PAY-142`. On the manager's page the request has a label `PAY-142` with the words «по тексту запроса» (by the text of the request), and the tab «Задачи» (tasks) is there.

## What counts as a number

The number has to stand on its own in the text that the person typed. Upper and lower case are the same, and the receipt has the prefix as the settings spell it.

| In the person's text | Task |
|---|---|
| `Fix the refund, PAY-142` | `PAY-142` |
| `the branch fix/pay-142-login` | `PAY-142` |
| `https://jira.office.example/browse/PAY-142` | `PAY-142` |
| `PAY-142, then CRM-8` | `PAY-142`: the first number of a message counts |
| `XPAY-142`, `MY_PAY-142` | None: these are other projects |
| `PAY-142a`, `PAY-142.3`, `CRM-2026-12-22` | None: something else, such as a version or a date |

A number has at most 9 digits. The dash may be the short dash or the non-breaking hyphen that an editor puts in place of `-`.

**Only the words of the person count.** The gateway does not look at:

- what the client puts around these words: reminders with the text of `CLAUDE.md`, `AGENTS.md`, the file open in the editor, the output of commands, the summary after a compaction of the conversation;
- the results of tools;
- the words of the model.

## How long a number holds

A person names the task once, and the agent then sends the model dozens of requests. So the number holds **until the end of the session, or until the person names another one**. The steps of the agent, its subagents and a compaction of the conversation keep it.

- **A session** is the one that the client names. Claude Code and Codex name it. In [Open WebUI](chat.md) it is the conversation. It works in [observation](observation.md) too.
- **Without a session**, only the request with the number in it has the number. This holds for a client that names no session, and for a text that a person sent on [an AI site](browser.md).
- **Several messages in one request**, as when a person interrupts a question and sends another one: the last message with a number counts.
- **A session is one person's.** Nobody else gets its number, even with the same session id.
- **Long silence.** The gateway forgets a session after 30 days without a request. It remembers up to 100,000 sessions.
- **After a restart** the gateway reads the numbers back from its receipts on the disk: the newest 128 MiB, at most 30 days old. The gateway deletes an old file once the collector has sent it to the store. A session whose receipts are gone has no number until the person names it again.

## What the receipt says

The request receipt gets the field `ticket`:

| Field | What it holds |
|---|---|
| `id` | The number, such as `PAY-142` |
| `by` | `text`: the number is in the text of this request. `session`: an earlier request of the session named it |
| `req` | With `session`: the `req` of the request that named it |

```json
"ticket": {"id": "PAY-142", "by": "text"}
```

```json
"ticket": {"id": "PAY-142", "by": "session", "req": "c64b5432cafbd705"}
```

## What the manager's page shows

The tab «Задачи» is on the [manager's page](manager-page.md) when the requests that you may see have task numbers. It lists the tasks, the latest first:

| Column | Meaning |
|---|---|
| «Задача» | The number |
| «Кто работал» | The people |
| «Сеансов», «Запросов» | How many sessions and requests |
| «Токены: вход / выход» | Tokens in and out |
| «Отказы и сбои» | Requests that the [rules](rules.md) refused, and requests that failed |
| «Последний запрос» | The time of the last request |

The list shows the latest 200 tasks. Use the search, the dates, the employee and the department to find the others.

### The page of one task

Click a task in the list, or its number anywhere on the manager's page.

![The page of the task OPS-7: 12 requests, one session, 180 thousand tokens in, 7 actions in the databases with one of them stopped; the person, the model, the first question, and under them the actions in Jira and Ozon](assets/task.png)

From top to bottom it has:

1. **Counts**: requests, sessions, tokens in and out, refusals, failures, and actions in the databases.
2. **«Кто работал» and «Модели»**: the people and the models, each with requests and tokens.
3. **«Сеансы»**: the sessions, with the first question of each. A click leaves only this session in the feed below. A second click brings all back.
4. **«Действия в базах»**: what the agents did in the databases for this task. It needs the [receipts of the servers](manager-page.md#add-the-servers-receipts).
5. **«Лента запросов»**: the requests of the task, folded into questions and steps as in the main list, with the same search and filters.

The tables show up to 100 people, sessions and actions. The rest are a count.

**The page of a task has an address**, `…/#task=PAY-142`. Put it into the task in your tracker. Whoever opens it signs in with their own token, and sees only the people whom they may see. If they may see nobody who worked on the task, the page says that there is no such task among the requests they see. «← назад» (back) and the button of the browser return to where you were, with the same filters.

**Input tokens are the whole input.** The API of Anthropic counts what it reads from its cache and writes to it apart from `input_tokens`. With Claude Code that is nearly all of the input. The page adds the two, and the hint at the number says how much went through the cache.

**Failures** do not include the errors of the client's own service requests, such as the title of a conversation or the check of the limit at a start.

## Actions in the databases

The page ties an action in PostgreSQL, in 1C or in a system with an HTTP API to the question it was done for. It does this by the number of the action, not by time:

1. The [MCP server](mcp-server.md) gives the agent the number of each action it runs (`action_id`).
2. The client sends the result of the tool to the model, with the number in it.
3. The gateway writes the number into the receipt of that request: `tool_results.actions`, at most 20 numbers. It does not write the result itself.

An action from [the chat](chat.md#how-the-agent-works) also has the number of the conversation in its own receipt. When its result never reached the model, because the person pressed "stop" or the server stopped, the page finds the question by that number.

So you can go both ways. The card of an action names its question («Запрос сотрудника, за которым шло действие») and opens it. The card of a request opens the actions whose results it brought to the model. In the tab of [actions](manager-page.md#what-agents-did-in-the-databases) each row has the number of the task.

A client that talks to the model past the gateway leaves no such number, and neither does [observation](observation.md). The card then says that the request is not among those that the page sees.

## If something goes wrong

| What you see | Why | What to do |
|---|---|---|
| The gateway does not start: `tickets "…": a prefix of a task number …` | The prefix has a dash, a space or a digit in front, or is longer than 32 characters | Write only the part before the dash |
| `tickets "…": the prefix is named twice` | The same prefix, perhaps in another case | Remove one |
| There is no tab «Задачи» | No request that you may see has a number yet | Ask one question with a number. Look at the line `tickets:` of `-check`, and restart the gateway after a change |
| A request has no number | Its prefix is not in `tickets`, or the number stands only in a file, in a tool's result or in `CLAUDE.md` | Name the prefix. Type the number in the question |
| A request has the number of the last task | Nobody named the new one in this session | Name the new task, or start a new conversation |
| A task has no actions in the databases | The page has no receipts of the servers, or the agent's requests to the model do not go through the gateway | [Add the servers' receipts](manager-page.md#add-the-servers-receipts) |

## Limits

- **The number is the person's word, not the tracker's.** The gateway does not ask Jira whether the task exists. A person can mistype a number, and the page says so with «по тексту запроса».
- **A task that nobody named is not seen.** If a person takes up another task without a word, that work stays under the old number until the session ends.
- The number is looked for only in requests that come after the setting is on. Older receipts do not change.

## See also

- [The manager's page](manager-page.md): the list of requests and the tab of actions
- [Receipts of the gateway](gateway-receipts.md): every field of a receipt
- [Settings of the gateway](gateway-settings.md#task-numbers): the setting `tickets`
- [The MCP server](mcp-server.md): where the actions in the databases come from
