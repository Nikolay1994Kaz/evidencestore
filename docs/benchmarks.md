# Benchmarks

[← README](../README.md) · [All pages](README.md)

How much time, memory and disk evidencestore takes, measured on stands. The page is for an administrator who chooses a machine, and for anybody who wants to know whether agents will feel the layer. Whether the product works right is another question: [How it was tested](testing.md).

On this page:

- [The short answers](#the-short-answers)
- [The stands](#the-stands)
- [What the layer costs an agent](#what-the-layer-costs-an-agent)
- [The gateway under load](#the-gateway-under-load)
- [The chat under load](#the-chat-under-load)
- [Private requests on the office's own model](#private-requests-on-the-offices-own-model)
- [A PostgreSQL cluster under load](#a-postgresql-cluster-under-load)
- [Recovery after a failure](#recovery-after-a-failure)
- [The store and the collector of files](#the-store-and-the-collector-of-files)
- [Proof bundles](#proof-bundles)
- [Disk](#disk)
- [Memory](#memory)
- [The manager's page](#the-managers-page)
- [The journal for yourself](#the-journal-for-yourself)
- [How soon a change takes effect](#how-soon-a-change-takes-effect)
- [Measure on your own machine](#measure-on-your-own-machine)
- [What these numbers do not show](#what-these-numbers-do-not-show)

## The short answers

| Question | Answer | Stand |
|---|---|---|
| What does the gateway add to a request to a model? | 16 ms at 10 KB, 50 ms at 200 KB, 118 ms at 1 MB | [office](#the-stands) |
| How long does a change of one row in PostgreSQL take through `esmcp`? | 23 ms, against 0.8 ms without it | office |
| How many changes a second does one `esmcp` server make? | about 50 on a busy cluster, 77 on a quiet database | cluster, office |
| How many requests a second does one gateway take? | 233 by itself, 284 in a later run with the collector and the store | gateway |
| How many people can ask the chat in the same second? | 100 on two cores: everybody got an answer, half of them within 16 s, the last one after 28 s. The model itself needed 6 s | chat |
| How far behind the database is the collector? | 0.1–0.3 s, at up to 3,000 transactions a second | cluster |
| How many records a second does the store take in? | 2,687 | log |
| How long do agents wait when the main database server dies? | about 22 s | cluster |
| How much disk does a receipt take? | about 1 KB for an action, about 15 KB for a request with its question and answer | office |

One thing stands behind most of these numbers: every [receipt](receipts.md) is flushed to the disk before the next step, one at a time. The disk of your server will give other numbers.

## The stands

Most numbers come from six stands; a table names its machine when it is another one. Each stand is one machine, so the load, the services and the databases took the processor and the disk from each other.

| Stand | Machine | What ran on it | When, on which code | Scripts |
|---|---|---|---|---|
| Office | a laptop, 12 threads, NVMe disk | the agents, all services, the databases; the systems behind the servers answered at once | 23 December 2026, v0.10.0 | not in the repository; [`step.sh`](#measure-on-your-own-machine) of the cluster stand measures the same calls |
| Cluster | a laptop, 12 threads, 15 GB of memory, NVMe disk | three PostgreSQL nodes, a pooler, an application, up to 50 agents, all services | 23 December 2026, after v0.10.0 | [`experiments/pg-load`](../experiments/pg-load/README.md) (its guide is in Russian) |
| Gateway | a Linux machine, 2 cores, ext4 | 300 clients, `esgate`, a stand-in for the model API that streams each answer in about 100 ms | 30 November and 1 December 2026, before v0.8.0 | not in the repository |
| Chat | a virtual machine, 2 cores, 8 GB of memory | Open WebUI 0.14.3, `esgate`, `esmcp`, PostgreSQL 16, up to 100 open pages, stand-ins for the model in the cloud and for the office's own, which send words at the speed of real ones | 2 January 2027, after v0.12.0 | [`scripts/chat-load.py`](../scripts/chat-load.py) |
| Log | a machine with 12 threads, NVMe disk | the store, a collector and a made-up log of a bank's AI assistant, mutual TLS over localhost | 7 November 2026, v0.4.0 | not in the repository |
| Local model | a Linux machine with a graphics card of 4 GB | LiteLLM and Ollama with `qwen3:4b-instruct` | 1–21 December 2026 | [`experiments/open-webui`](../experiments/open-webui/README.md) for the chat |

The full story of each run is in the [testing log](testing-log.md).

## What the layer costs an agent

Stand: office. Medians. The systems behind the servers answered at once, so this is the time of the layer itself.

| What | Through the layer | Without it |
|---|---|---|
| A request to a model, 10 KB | +16 ms | |
| A request of 200 KB, as in the middle of an agent's task | +50 ms | |
| A request of 1 MB | +118 ms | |
| Read one row from PostgreSQL | 3 ms | |
| Change one row in PostgreSQL | 23 ms (95%: 41 ms) | 0.8 ms |
| Read a deal of a CRM | 16 ms | |
| Change a deal: read it, change it, sign two receipts | 60 ms | |
| Nine sessions that change rows at once | 77 actions a second | 1,300 a second in one session |

Where the time goes:

- A request to a model is checked whole for [private data](private-requests.md) (Russian text here), and it has two receipts.
- A change has two receipts: the intent before it and the outcome after it.

A model takes seconds over one step, so a person does not notice these times.

## The gateway under load

Stand: gateway. 300 clients at once, each with an `esgate` in front of a stand-in for the model API.

| Load | Requests a second | Median delay | 99% | Memory of `esgate` |
|---|---|---|---|---|
| Each client waits 2–6 s between requests | 68 | 111 ms, against 104 ms straight to the API | 126 ms | 20 MB |
| No pauses | 233 at most | | | 75 MB at the peak |
| Pauses, with a collector and a store behind the gateway | 70 | | | |
| No pauses, with a collector and a store | 284 at most | | | 74 MB at the peak |
| Pauses, with a collector, a store and the [manager's page](manager-page.md), for two and a half minutes | 130 | | | |

There were no errors, and every receipt was intact. The store was never more than about a second behind the gateway, and it had every record as soon as the load ended.

The limits `max_requests` (256) and `max_requests_per_person` (16) are in [Settings of the gateway](gateway-settings.md).

## The chat under load

Stand: chat. Everybody has an account, an open page and a question of their own, and all press Enter in the same moment. People do not do that: this is the worst second of a day, not an ordinary one. In each cell: half of the people, and the last one.

| What everybody does at once | 30 people | 60 people | 100 people |
|---|---|---|---|
| Sign in with a password and open the page | 16 s, 17 s | 21 s, 25 s | 35 s, 44 s |
| Ask the cloud: the first word | 2.7 s, 4.1 s | 4.0 s, 13 s | 8.2 s, 23 s |
| The same: the whole answer. The model needs 5.8 s for it | 8.3 s, 9.0 s | 10 s, 19 s | 16 s, 28 s |
| Give the [assistant](chat.md#the-databases-in-the-chat) a task: read a row of PostgreSQL, change it, read it again, answer | 15 s, 16 s | 19 s, 25 s | 33 s, 50 s |

Nobody was refused, no question was lost, and every task changed its row.

**What it takes.** A question costs the chat about a quarter of a second of the processor, and the gateway a twentieth. Open WebUI is one process that does everything in turn, on one core: a faster core makes these times shorter, and more cores do not. The chat took 350 MB of memory at 30 people and 510 MB at 100, the gateway 26 to 31 MB.

**What broke first.** Without two settings that `install-chat.sh` and `esmcp` have now, sixty people were too many. The chat waited five seconds for its own database: 17 of 60 could not sign in, and a question or two ended with `database is locked`. And every employee held two connections of PostgreSQL, which gives a hundred to everybody together: none were left, for the company's other programs either, and 15 of 60 tasks did not change their row. Now the chat waits for a minute, and the server takes [20 connections](mcp-server.md#many-agents-and-the-connections-of-the-database) for everybody.

**The office's own model** answers few at once, so here the queue decides. 30 people ask it in the same moment; an answer of 200 words takes the model 5.5 s:

| How many it answers at once | Who keeps the queue | What people get |
|---|---|---|
| 4 | the model server | everybody an answer: half of them within 29 s, the last one after 53 s |
| 4 | the gateway, [`max_local_requests`](gateway-settings.md#the-queue-to-your-own-model) 4 | everybody an answer: within 24 s, after 46 s. The titles and the tags of the chat wait until the questions are through |
| 1 | the model server | everybody an answer: within 106 s, the last one after 196 s, in front of a page that says nothing |
| 1 | the gateway, `max_local_requests` 1 | 11 people an answer within a minute. 18 read after 2 to 3 seconds that the model is busy and when to ask again, and one after a minute |

What a real model does under this load depends on its graphics card. It was not measured.

## Private requests on the office's own model

Stand: local model. These are times of the model and the graphics card, not of the gateway. A larger card gives other times.

| What was asked | Time to the answer |
|---|---|
| Codex: a question with an ID number in it | 139 s |
| Codex: a file with a client's data, read by the agent | 12 s |
| Claude Code: the same file (15,257 tokens in the request) | 236 s |
| Claude Code and Codex: a question with an ID number, a card number and the company's name | 2.5–5 min |
| Claude Code: the next step after the agent read a private cell of a database | 5.5 min |
| Chat (Open WebUI), the model with a window of 4,096 tokens: a question about a document of 30,332 characters, to the first word | 9–21 s (30–34 s with the default settings of Open WebUI) |

The model read about 65 tokens a second. An agent sends its tools and instructions with every request, so a small question is a large request: Claude Code sent 33,616 tokens for one question. Give the model a context that holds them ([Private requests](private-requests.md)).

**Who waits when the model is busy** (2 January 2027). The server of llama.cpp answered one request at a time with a small model of random weights, about 90 tokens a second. An agent sent it six requests at once. A second later somebody asked a private question:

| Who keeps the queue | The answer to the private question began after |
|---|---|
| The model server, in the order the requests came | 7.5 s |
| The gateway, with [`max_local_requests`](gateway-settings.md#the-queue-to-your-own-model) set to 1 | 0.4 s |

Each of the agent's requests took a little over a second here. With a model that needs a minute for each, the difference is minutes.

## A PostgreSQL cluster under load

Stand: cluster. Three nodes (PostgreSQL 17.12, Patroni, one synchronous replica, HAProxy, PgBouncer 1.26 in transaction pooling). An application (`pgbench`) writes orders, payments and customers past the gateway. Agents read and change the same tables through `esmcp`. The collector reads the database log, and the store keeps every change.

### The collector keeps up

The delay is the time between a commit and its reading from the log.

| The application writes, transactions a second | Delay of the collector, median | Processor | Memory |
|---|---|---|---|
| 100 | 0.1–0.3 s | 0.08 of a core | 18 MB |
| 500 | 0.1–0.3 s | 0.28 | |
| 1,000 | 0.1–0.3 s | 0.35 | |
| 3,000 | 0.1–0.3 s, 5 s at most | 0.36 | 39 MB |

**The ceiling.** The collector was stopped and started again over the log that had piled up. It read 13,238 transactions a second, 22.5 MB of log a second. That is about four times what the application wrote.

**The application.** At 1,000 transactions a second it was not slowed. At 3,000 its own latency on this laptop went from 9 to 51 ms from run to run, with the collector and without it, so a small slowdown would not have shown.

### Agents are held by the receipts

Every receipt is on the disk before the next step, and all agents of a server write one chain.

| Agents, over 500 transactions a second of the application | Actions a second | A change, median | A read, median |
|---|---|---|---|
| 10, one action right after another | 52 | 149 ms | |
| 30, the same | 48 | 589 ms | |
| 50, the same | 49 | 988 ms (99%: 1.4 s) | 7 ms |
| 50, about 6 s between actions, over 1,000 transactions a second | | 34 ms (95%: 133 ms) | 10 ms |

About 50 actions a second is the limit of one server on this machine, however many agents there are. Agents that think between actions stay far from it. The setting `pooler_actions` bounds how many actions hold a connection of the pool at once: [Behind a connection pooler](mcp-server.md#behind-a-connection-pooler).

### Failures

Each under 800 transactions a second and 20 agents.

| What happened | The database writes again | The agents go on |
|---|---|---|
| `kill -9` of the primary | after 20.8 s | after 22.1 s |
| The primary froze (`pause`) | after 21.8 s | after 22.2 s |
| A planned switchover | after 9.6 s | after 8.9 s; 19.9 s with PgBouncer's default timeouts |
| `kill -9` of all our services at once | did not stop | after 2.5 s |

Meanwhile an agent is told that the database is unreachable and that nothing was changed. In a switchover or a freeze, one action of several hundred was cut off on its `COMMIT`. The agent is told that its outcome is unknown, and people get an alert.

### Nothing was lost

After all the failures every transaction in the tables was looked for in the bundle of the store:

| Who | Transactions | Row changes |
|---|---|---|
| The application | 161,925 | 614,006 |
| The agents | 6,157 actions | 15,450 |

None is missing, none is there twice, and none has another number of changes. No action that the agent was told is committed is absent, and none that it was told has failed is there.

### Ten hours without a stop

An application at 300 transactions a second and 20 agents with about 6 s between their actions, from 21:54 to 07:54. At the end the tables were compared with the bundles of the store.

| | In the database | In the store |
|---|---|---|
| Transactions of the application | 10,713,129 | none missing |
| Row changes, all of them | 40,711,556 | 40,711,556 |
| Actions of agents that changed rows | 79,430 | none missing, none twice |
| Row changes of the agents | 201,056 | 201,056 |

- **Receipts:** 211,877, every one intact. 38,333 of them are of reads.
- **Limits:** one agent was given more work than its limit of 2,000 rows an hour. It changed at most 1,995 in any hour and was refused 994 times.
- **The application:** no failed transaction, 4.7–8.1 ms each. No service was restarted.

What grew over the ten hours:

| Program | Memory at the start → at the end | Processor |
|---|---|---|
| The collector of the database log | 115 → 217 MB. It keeps the last 200,000 actions of agents, so it stops growing at about 400 MB | 0.16–0.26 of a core |
| The collector of the receipts | 17 → 18 MB | |
| The store | 30–50 MB, up to 722 MB while it builds a bundle of the whole night | |
| `esmcp` | 33–39 MB | 0.06–0.09 of a core |

The collector was 0.11–0.14 MB of log behind (median of each hour), 20 MB at most. On the disk the night took 2.9 GB of records in the store, 1.7 GB of the collector's index of transactions, which the undo reads, and 213 MB of receipts. The database itself had 2.9 GB.

One thing got slower: the agents' actions, by a quarter over the night. The reason and the repair are in the next section.

### After a day of work

A server before a database remembers for its limits what each agent has done in the last 24 hours. The state in the test is that of 200 agents after a full day. 20 sessions, the application at 300 transactions a second beside them.

| | v0.10.0 | v0.11.0 |
|---|---|---|
| Changes a second, without pauses, empty state | 50.5 | 54.5 |
| The same, after a day of 50 agents | 28.4 | 51.5 |
| The same, after a day of 200 agents | 10.9 | 50.2 |
| A change after a day of 200 agents, 2 s between actions: median (95%) | 203 ms (470 ms) | 46 ms (92 ms) |
| Written to the disk for one action after a day of 200 agents | 3.6 MB | 0.27 MB |

Before, the whole state was written with every receipt. Now the server writes what changed.

**Killed with a day of state.** The server was killed with `kill -9` seven times in 100 seconds, with 50 agents in its state, 30 of them at work. It answered again after 1.1 s each time. No agent got past its limit: five agents with 60 rows left changed 60, 60, 60, 60 and 32 rows; five that had used theirs up changed none in about 110 tries each. An action that the kill cut off counts as the largest one its rule allows, and that is why one agent stopped at 32.

**When the state file is lost**, the server counts the state anew from the receipts file: 45 s for 256,592 receipts (270 MB). The limits hold, and the first call waits.

**An hour with that state.** The load of the night again, with a day of 200 agents in the state of the server. From the 15th minute to the last a change took 45 to 47 ms, the median of each five minutes: it does not get slower any more. Afterwards the 1,058,277 transactions of the application and the 7,858 actions of the agents were looked for in the store. None was missing and none was there twice.

### The processor's power saving counts

20 agents with a day of state and 2 s between their actions, three turns of each kind, one after the other:

| The laptop | A change, median (95%) | A read, median |
|---|---|---|
| Quiet: the processor slows down and sleeps between the calls | 45–48 ms (63–81 ms) | 23–24 ms |
| Kept awake by idle loops of the lowest priority | 17–18 ms (31–41 ms) | 8–9 ms |

All other numbers from this laptop, on this page too, were taken with the power saving on. On a server for many agents, choose the performance profile of the processor (`cpupower frequency-set -g performance`, or `tuned-adm profile throughput-performance`).

**What the runs on the cluster do not show.** One machine, one disk and a network without distance: on servers of their own the numbers will differ. The database was small, under 100 MB in the steps and 3 GB at the end of the night, and the rows were short.

## Recovery after a failure

The failures of a database cluster are [above](#failures). The others:

| What happened | What followed | Stand |
|---|---|---|
| Restart of the whole server | 16 services up in 4 s | office |
| `kill -9` of a server before a database or a system | it answers again after 0.7 s | office, 24 December 2026 |
| `kill -9` of the page of approvals, with 4,800 decisions to read | the same after 1.3 s | office, 24 December 2026 |
| `kill -9` of the gateway | the same after 2.7 s: with rules it reads the receipts of the day first, 18,000 of them here | office, 24 December 2026 |
| Start of the gateway in the middle of a day, with 43,000 receipts to read | the port is open after 0.05 s, and nobody is refused; the first answer comes after 0.7 s, or after 1.3 s when every request has a limit. Before, the port was closed for 3.4 s | a virtual machine with 2 cores, 28 December 2026, the code after v0.11.0 |
| An update of the whole office in place, ten servers | 26 s; one service at a time is away | office, 24 December 2026 |
| The store and the collector killed while agents work | the agents went on; everything reached the store within 3 s | office |
| Restart of a Windows laptop | `esgate`, `esview`, `esmcp` and `escollect` up within 20 s, before there was a network | a Windows 10 laptop, 11 December 2026 |
| A collector with no way to the store for 2 h 43 min | it reached the store within a minute of getting one | the same laptop |

## The store and the collector of files

Stand: log. A month of traffic is 794,565 records.

| What | Result |
|---|---|
| Intake of the whole month | 296 s: 2,687 records a second |
| Space on the disk after it | 458 MB |
| Intake of large records (each model call writes a prompt of 100 KB, 18.7 KB a record on average), on a loaded machine | 360–410 records and 4 MB a second |

How long a collector waits for the store's signed receipt:

| Pace | Median | 99% |
|---|---|---|
| The modelled pace of the assistant | 0.54 s | 1.04 s |
| Ten times that pace | 0.66 s | 1.19 s |
| 2,179 records a second | 5.8 s | 7.8 s |

The start of the store checks every record against its chain. With 800,000 records that took 6 s on a test machine under load.

## Proof bundles

A [bundle](bundles.md) over a window of time carries every record of its source in that window. The records of others are in it closed, so its size follows the whole office and not one person.

| Bundle | Size | To build | To check with `esverify` |
|---|---|---|---|
| One client's 75 records out of a burst of 57,160, with 18,935 records of 799 clients in the window | 48 MB | up to 2.5 s | under 2 s |
| One employee's requests out of 48,000 records of the gateway (300 clients for three minutes) | 167 MB | | 4 s, 600 MB of memory |
| One client's records out of 5,815, with prompts of 100 KB | 156 MB, about 145 MB of it closed records of others | | |

At ten requests a second, an hour is 72,000 records and a bundle of about 250 MB. Keep the windows short.

The [check in a browser](check-in-browser.md) takes a fraction of a second for one record. A window of 30,000 records, a file of 45 MB, took about ten seconds, and the page does not answer meanwhile.

| What a bundle asks of the store | Time |
|---|---|
| A bundle of one record, at about 77,000 records, on a loaded host | 50–100 ms; intake waits meanwhile (measured on an older format of the bundle that reads the file once less) |
| A one-source bundle: the pass over the records of that source under the lock | 6 ms at 300,000 records, so about 0.2 s at 10 million |

## Disk

| What | Size | Stand |
|---|---|---|
| A receipt of an agent's action | about 1 KB | office |
| A receipt of a request to a model, with the question and the answer | about 15 KB | office |
| The same with the short texts of the load test, in the store | about 3.5 KB | gateway |
| The data of the store for 52,000 records of the gateway | 76 MB | gateway |
| The data of the store against what came in | 1.02 times at 18.7 KB a record, 2.28 times at 267 bytes a record | log |
| The list of the manager's page in PostgreSQL, 46,000 requests | 127 MB | gateway |
| The hashes of the tree over the chain (`tree.hashes`) | about 64 bytes a [link](how-it-works.md) | |
| The journal of a second time-stamp service (`tsa.archive`) | 100–300 MB a year with a time-stamp every ten minutes | |

The gateway deletes a rotated receipts file once the collectors named in `collector_spools` have sent it, so its own disk holds the last files only ([Settings of the gateway](gateway-settings.md)).

## Memory

| Program | Under what load | Memory |
|---|---|---|
| `esgate` | 68 requests a second | 20 MB |
| `esgate` | 233 requests a second | 75 MB at the peak |
| `escollect`, files | the receipts of up to 284 requests a second | 18 MB at the peak |
| `escollect`, the PostgreSQL log | 100 to 3,000 transactions a second | 18 to 39 MB |
| `escollect`, the 1C event log | one record of 60 MiB | 334 MB |
| `evidencestore` | the receipts of up to 284 requests a second | 24 MB at the peak |
| `evidencestore`, at start | 800,000 records | 120 MB |
| `esview`, the list in PostgreSQL | 46,000 requests | 20 MB |
| `esview`, the list in memory | the same | 123 MB |
| `esmcp` | a flood of 50 calls of 4 MiB from one agent, 35 of them refused | 172 MB |
| `esverify` | a bundle of 167 MB | 600 MB |

What grows with the load and with time:

- **A request in the gateway.** Its body is held in memory while it is forwarded, up to 40 MiB each. Reading it for the receipt takes up to about three times the body on top of that at the peak.
- **The private check.** It takes about 9 times the body for plain text and up to 40 times for text made of digits, measured on bodies of 39 MiB. Lower `max_requests` on a small server.
- **The index of the store.** 16 bytes a record and 24 bytes a link of the chain. With a link every second that is about 0.75 GB a year.

## The manager's page

The page keeps its list in memory or [in PostgreSQL](manager-page.md#the-list-in-postgres).

| What | The list in memory | The list in PostgreSQL |
|---|---|---|
| Reading 52,000 receipts for the first time | 9 s | 16 s |
| A restart after that | the same 9 s: it reads them again | 10 ms: nothing is read again |
| Memory of `esview` with these receipts | 74 MB | 16 MB |
| Size of the database | | 96 MB, with short texts |
| A page of 100 requests, with their 200 signatures checked | | 40 ms |
| A search | | 50–110 ms |
| The totals of every employee | | 5 ms |
| The list of 1,250 tasks over 500,000 requests | | 0.8 s |
| The page of one task; its list of 100 requests | | 60 ms; 40 ms |

PostgreSQL 16 ran on the same machine. The 500,000 requests were made up for the measurement.

| What | Time |
|---|---|
| The list in memory fills at a start | 0.2 ms a receipt: 100,000 take about 20 s |
| A new request appears on the open page | within 3 s |
| Moving the tables of 500,000 requests to a new version, once after an upgrade | 2 min 11 s |
| Filling new columns from the receipts in the database, after an upgrade that adds some | about 4 minutes for a million requests |

## The journal for yourself

[`esme`](esme.md) looks at the folder of the project before and after each command of an agent. With 5,000 files that have not changed, both looks together take about 0.04 s. The first look at a project takes as long as reading it.

## How soon a change takes effect

| What was changed | How soon | Where it was measured |
|---|---|---|
| A person's access to one server taken away in the users list | the server closed to them after 10.2 s, the gateway still open | Linux |
| A token revoked with `esgate users revoke` | refused within 11 s | a Windows 10 laptop |
| A client gives up on a call over the network | its statement left the database after 21 ms | PostgreSQL 16 over TLS |
| A receipts file rotated by the gateway | deleted after 38–42 s, once the collector had sent it | a Windows 10 laptop |

The programs read the users list, the rules file and a renewed certificate again at most every 10 seconds, so a change needs no restart.

## Measure on your own machine

The cluster stand is in the repository. It needs Linux with Docker (and its `compose` plugin), Go, `psql`, Python 3 and `systemd` user services. Use a test machine: the stand starts three database nodes and breaks them. All its ports are open on 127.0.0.1 only. Its messages and its [guide](../experiments/pg-load/README.md) are in Russian.

1. Build the image of the database nodes. The script of the failover stand does it on its first run (about 12 minutes, with its own checks):

   ```sh
   experiments/pg-ha/run.sh
   ```

2. Put the stand and the programs where the scripts look for them:

   ```sh
   mkdir -p ~/es-load/dist && cp -r experiments/pg-load ~/es-load/stand
   go build -o ~/es-load/dist/ ./cmd/evidencestore ./cmd/escollect ./cmd/esmcp ./cmd/esreceipt ./cmd/esverify ./cmd/esundo
   cd ~/es-load/stand
   ./fresh.sh
   ```

3. Run what you want to measure:

   ```sh
   ./step.sh app1000 1000 20 0        # 1,000 transactions a second for 20 s, no agents
   ./step.sh ag50 500 20 50 6         # 500 a second and 50 agents with pauses of about 6 s
   ./catchup.sh 5000 25               # the ceiling of the collector
   ./ab.sh 1000 3000                  # the application with the collector and without it, in turn
   ./crash.sh kill1 800 45 20 1 kill  # a failure: kill, pause, switch, collector, store, esmcp, all
   ./soak.sh night 10 300 20 6        # ten hours: 300 transactions a second, 20 agents
   ```

4. Compare the tables with the store. The window has to end at least two minutes ago:

   ```sh
   sleep 130 && python3 verify.py
   ```

The stand of the chat sets a whole office up, so it needs a machine that you can throw away, with Linux, `systemd`, Docker and PostgreSQL. Its folder `dist` holds the programs:

```sh
sudo python3 scripts/chat-load.py dist --people 60
```

The Go tests have benchmarks of single steps too. This one measures the private check on a text of 1 MiB and on a request with a picture:

```sh
go test -run '^$' -bench BenchmarkPrivateScanBody ./internal/llmgate/
```

On an installed system, read the numbers from `/metrics` of each program: [Monitoring](monitoring.md).

## What these numbers do not show

- **Servers of their own.** Every stand is one machine. A real network, power loss, production hardware and real traffic were not measured.
- **The load of an office on real model APIs.** The gateway and the chat ran under load only against stand-ins for them.
- **Windows.** The programs ran on Windows, but nothing was measured under load there.
- **Large databases.** The database of the cluster stand had 3 GB at most.

## See also

- [How it was tested](testing.md): what was checked, and against what
- [Testing log](testing-log.md): the runs these numbers come from
- [Monitoring](monitoring.md): the same numbers on your own server
- [Known limitations](limitations.md)
