# What agents read

[← README](../README.md) · [All pages](README.md)

An agent with a right to read can take a table out in small parts: 500 reads of 200 rows are 100,000 customers. This page shows how to bound what agents take out of a database, a 1C base or a system with an HTTP API through [the MCP server](mcp-server.md). It is for the administrator who writes the rules, and for the security officer who wants to know what the limit stops and what it does not.

On this page:

- [Step 1. Close what the agent does not need](#step-1-close-what-the-agent-does-not-need)
- [Step 2. Count the reads first](#step-2-count-the-reads-first)
- [Step 3. Choose the limit from the page](#step-3-choose-the-limit-from-the-page)
- [Step 4. Set the limit](#step-4-set-the-limit)
- [What happens at the limit](#what-happens-at-the-limit)
- [What a receipt of a read holds](#what-a-receipt-of-a-read-holds)
- [What the answer to a change tells](#what-the-answer-to-a-change-tells)
- [How the limit is counted](#how-the-limit-is-counted)
- [Limits of this protection](#limits-of-this-protection)

## Step 1. Close what the agent does not need

The rights of the server's own account in the system are the first lock. An agent that finds customers by name and city needs neither their phones nor their tax numbers.

| System | What closes the data |
|---|---|
| PostgreSQL | The rights of the server's role. They work by column too |
| A system with an HTTP API | [The description](http.md#a-description): a field that is not in `show` does not reach the agent |
| 1C | The rights of the 1C user of the server |

In PostgreSQL, take the right to read the whole table away and give the columns back:

```sql
REVOKE SELECT ON customers FROM esmcp_bot;
GRANT SELECT (id, name, city, visits) ON customers TO esmcp_bot;
```

The database then refuses a query that names a closed column, in `WHERE` and in a total too. It refuses `SELECT *` as well: the agent has to name the columns.

- The collector and the operator's `esundo` have roles of their own and still see every column.
- The agent's own undo tools work under the server's role and compare whole rows. They cannot check a table with a closed column. A person undoes such an action with [`esundo`](undo.md).
- The script of `escollect -setup-sql` gives the server's role the right to read every table under watch as a whole. After each run of that script, run the two commands above again.

## Step 2. Count the reads first

Set `"log_reads": true` in the [rule](rules.md) of the agents. The rules that the installers write have it already.

```json
{"service": "pg-shop", "who": "managers", "access": "read", "log_reads": true}
```

Each read then leaves a signed receipt with its size, without the data. Nothing is limited yet, and nobody is stopped. Let the agents do their ordinary work for some days.

## Step 3. Choose the limit from the page

Open [the manager's page](manager-page.md), the tab with what agents did in the databases. It sums the reads of the last seven days by agent and server, and shows the busiest hour of each in rows and in bytes.

Take a limit above the busiest hour of ordinary work.

## Step 4. Set the limit

Add the limits and the window to the rule:

```json
{"service": "pg-shop", "who": "managers", "access": "read", "max_rows": 200, "window_read_rows": 2000, "window_read_kb": 500, "window": "1h"}
```

| Word of the rule | What it bounds | Default |
|---|---|---|
| `max_rows` | The rows one read gives | 200 |
| `window_read_rows` | The rows all reads of the agent give in `window` | no limit |
| `window_read_kb` | The kilobytes all reads of the agent give in `window` | no limit |
| `window` | The time the limits are counted over. In a rule to write it is one window for the changes and for the reads | required with either limit |
| `log_reads` | A receipt for every read. A limit of reads turns it on by itself, and `false` next to a limit is an error of the file | `false` |

The ranges of the numbers are on [the page of the rules](rules.md).

**Give both numbers.** A query can glue a thousand phones into one row (`string_agg`). By the rows that is one, by the bytes it is a thousand.

The server reads the rules again without a restart, within 10 seconds. To check the file before that, run `esmcp -config FILE -check`. It prints, for this rule:

```
rule 1: group managers -> read: reads of up to 200 rows, all reads up to 2000 rows and 500 KB in 1h, a receipt for each read
```

## What happens at the limit

- **The agent knows the limit beforehand.** The description of `query` names both numbers and the window, and says that past them reads are refused and people are told.
- **A read that would go over is refused** with the cause `read-limit`. The agent gets nothing of it, also when the query has already run.
- **Once the limit is used up**, further reads do not reach the system at all.
- **The agent is told what to do instead:**

  ```
  action 20261224T120000Z-1f2e3d4c5b6a was refused: the reads of this agent gave 1900 rows and 310 KB in the last 1h, and this one has 200 rows and 33 KB more; the limit is 2000 rows and 500 KB in 1h. Nothing of this read is given. Do not split it into smaller reads and do not retry in a loop: ask for a total instead of the rows, or ask a person
  ```

- **People get an alert** at the first refusal, and then once a window at most. For PostgreSQL the [collector](postgres-collector.md#alerts) sends it, for 1C and an HTTP system the server itself ([Alerts](http.md#alerts)). The refused read stands on the manager's page among the actions.

## What a receipt of a read holds

| Field | What it says |
|---|---|
| The agent, the time, the query | Who asked, when and what |
| `via` | The service that named the person, such as the company's [chat](chat.md). Absent when the call came with the person's own token |
| `session`, `turn` | In a call from the chat: the conversation, and the place in it. `turn.after` is the message after which the question stands (absent for the first question of a conversation), `turn.answer` the answer that was being written |
| `outcome` | `read`, `failed` or `refused` |
| `read` | The size of what the agent was given, such as `{"rows": 120, "bytes": 8431}` |

The data is not in the receipt. The text of the system's error is not there either, because an error can repeat the data. The receipt is signed and chained like the receipt of an action.

A preview of an undo (`undo_preview`) is a read too. For the rows that somebody changed after the action it shows the earlier and the present values. Its receipt names the action instead of a query, and its rows are those it showed.

**The answer goes to the agent after its receipt is on the disk.** If the receipt cannot be written, the agent gets no data and is told why. This costs a read one more write to the disk, a few milliseconds. The reads and the actions of one server share one chain of receipts.

## What the answer to a change tells

`execute` returns no rows, but its answer can still carry data. A database repeats values in the text of an error, and an agent could make a statement fail on purpose to read them there. It can also make the number of rows of a statement say something: `UPDATE 7` may be a digit of a phone. So for a server before PostgreSQL:

| Part of the answer | What the agent gets |
|---|---|
| An error before anything ran: a misspelt table, a wrong literal | The full text. It has only the agent's own words and names from the catalog |
| An error of a statement that has already run, of a deferred constraint, of the commit or of an undo | The code, the kind, and the names of the constraint, the column and the table. No values |
| The words of your own function or trigger (`RAISE EXCEPTION`), of a missing right, of a statement cancelled by a timeout or stopped by a lock | The first 300 bytes, because the agent needs them. They are counted with the reads |
| The number of rows of `INSERT`, `UPDATE`, `DELETE` and `MERGE` | As before. Counted with the reads, about ten bytes a statement |
| The number of rows of a `SELECT` inside `execute` | Not given: the answer says `SELECT` |
| The rows in `conflicts` of `undo_apply` | Their keys. With `log_reads` or a limit of reads the values are left to `undo_preview` |

An error then looks like this:

```
action 20261224T120000Z-1f2e3d4c5b6a failed and was rolled back: postgres: ERROR: unique_violation (constraint "clients_phone_key", table "public.clients") (SQLSTATE 23505)
```

**Past the limit of reads, changes still go through.** The agent is told whether the action is committed, without the numbers of rows and without the words of a trigger. The receipt of such an action has `untold`, and the numbers are in it for people.

**No receipt has the text of such an error**, whatever the rule. A receipt goes to the evidence store, and data is erased there only by the month, not by person ([Destroying a month's key](keys.md#destroying-a-months-key)). The full text is in the log of the database, where PostgreSQL writes it by itself.

## How the limit is counted

- The limit is counted for the agent, over all its sessions. A restart does not reset it.
- The bytes are those of the answer as the agent gets it, with the names of the columns. The bytes of an error are counted too. A kilobyte is 1024 bytes.
- The numbers of rows and the words of a trigger in the answer to a change are counted in bytes, not in rows. Their size is in the receipt of the action, in `told`. The manager's page does not add them to the reads.
- The window is counted in 32 parts. A read is forgotten up to one part later than the window says, never earlier.

## Limits of this protection

- The limit bounds how much, not what: 200 rows are 200 customers. What an agent must never see is closed by the rights ([step 1](#step-1-close-what-the-agent-does-not-need)).
- An agent that may change rows always learns whether an action went through, how long it took, with which code it failed, and how many rows a refused action would have changed. That is a few bytes an action, and they are not counted. `actions_per_minute` bounds how many actions there are, so set it next to a limit of reads.
- With `window_read_rows` alone, one row can hold a thousand phones, and so can the text of an error of `query`. `window_read_kb` bounds both.
- For 1C and a system with an HTTP API the answer to a change is not counted. It names the objects that were changed, and in an HTTP system it shows the earlier values of the changed fields: one record an action. The text of an error goes to the agent and into the receipt as the system gave it. There an agent sends values, not expressions, so it cannot choose what the system repeats.
- Reads past the MCP server, such as the agent's own read-only connection to the database, are neither counted nor in the receipts.

## See also

- [Rules](rules.md): every word of the rules file
- [The MCP server](mcp-server.md): how a call goes, and the settings
- [The manager's page](manager-page.md): what agents read and changed
- [Gateway receipts](receipts.md): the format of the receipts
