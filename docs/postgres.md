# PostgreSQL and an MCP server for an AI agent

[← README](../README.md) · [All pages](README.md)

An AI agent works on a PostgreSQL database through an MCP server, `esmcp`. Every change to the tables you name reaches the store. The agent's own actions are kept whole, with the rows before and after, so that they can be undone. Every other change is kept as a fingerprint. People get alerts, and an operator undoes an action with two commands.

This page is the overview: how the parts work together, what they promise, how to try them on one machine, and which page to open for which task.

On this page:

- [How it works](#how-it-works)
- [Find your page](#find-your-page)
- [What it promises](#what-it-promises)
- [The trust boundary](#the-trust-boundary)
- [Try it in Docker](#try-it-in-docker)
- [The MCP server: esmcp](#the-mcp-server-esmcp)
- [Undo: esundo](#undo-esundo)
- [The collector's postgres input](#the-collectors-postgres-input)
- [A cluster with failover](#a-cluster-with-failover)
- [Alerts](#alerts)
- [Limits](#limits)

## How it works

```mermaid
flowchart LR
  A["AI agent"] --> M["esmcp"]
  M -->|SQL| D[("PostgreSQL")]
  M -->|signed receipts| R[("receipts file")]
  D -->|its log| C["escollect"]
  R --> C
  C -->|alerts| H["people"]
  C --> S[("store")]
  S -->|"undo, by esundo"| D
  %% The empty node at the end keeps GitHub's buttons off the last box.
  H & S ~~~ Z[" "]
  style Z fill:none,stroke:none
```

| Part | What it does |
|---|---|
| `esmcp` | The MCP server. It runs the agent's SQL in a transaction of its own, under a role of its own. Before the SQL it writes a signed intent with the id of the transaction, and after it the outcome |
| PostgreSQL | Is observed, not changed. There are no triggers, no marks and no key of ours in the database |
| `escollect` | The collector. It reads the log of the database by logical replication, and the receipts of `esmcp` |
| `evidencestore` | The store. It keeps the transactions and the receipts |
| `esapprove` | The page where a person allows or denies a large change |
| `esundo` | Takes the old rows from the store, checks them against the database and puts them back in one transaction |

## Find your page

| I want to | Open |
|---|---|
| See it work on one machine | [Try it in Docker](#try-it-in-docker), below |
| Install it on the office server | [Installing on Linux](install-linux.md), [Installing on Windows](install-windows.md) |
| Run the MCP server, and connect Claude Code and Codex | [The MCP server](mcp-server.md) |
| Say who may read, who may change, and how many rows | [Rules](rules.md) |
| Keep agents from taking a table out by reading | [What agents read](reads.md) |
| Let a person decide about large changes | [Approval by a person](approvals.md) |
| Prepare the database and set up the collector | [The collector's postgres input](postgres-collector.md) |
| Know what an alert means and what to do | [Alerts](postgres-collector.md#alerts) |
| Undo what an agent did | [Undo](undo.md) |
| Run it in a cluster, or behind PgBouncer | [A cluster with failover](postgres-cluster.md), [Behind a connection pooler](mcp-server.md#behind-a-connection-pooler) |
| See what the agents did, with reasons and undos | [The manager's page](manager-page.md) |
| Prove to somebody else what happened | [Proof bundles](bundles.md), [Gateway receipts](receipts.md) |

The same server also stands before [1C](1c.md) and [a system with an HTTP API](http.md).

## What it promises

**No transaction on the named tables gets past the store, whatever role it ran under. Whose it is comes from the signed receipt of the gateway, not from the database.** The gateway here is `esmcp`, and `esundo` for an undo. The log of the database names no role, so the collector does not take "who" from the database at all.

- **An action of an agent is kept whole**, with the rows before and after, so that `esundo` can undo it. `esmcp` signs an intent with the id of the transaction before the agent's SQL runs. The database gives the transaction to the collector only after the `COMMIT`, so the collector has the intent before it decides. The key that signs lies with the gateway. It is not in the database, in its log or in its copies. A [fence](#the-fence-of-the-transaction-id) keeps the database from giving this id to another transaction after a crash.
- **Any other change is kept as a fingerprint.** This holds for people, for applications, and for somebody who logs in with the server's role past the server. A fingerprint has the transaction id, the commit time, the tables, the keys of the rows, the kind of each change, and hashes of the old and the new row. It has no rows, so the change cannot be undone from the store. It shows up in the store up to a minute later. If only the gateway may write to your database, set `"require_gateway": true`: then each such change raises the alert `not-via-gateway`.
- **A database that went back is noticed.** The database may be restored from a copy, or a replica that lagged behind may take its place. The collector then raises `db-rewound`, and the intents of the earlier history decide nothing more. `esmcp` and `esundo` put the start time and the timeline of the database into every intent, so the decision follows the database's own clock and history. A switchover to a replica that holds everything the collector has read is [not such a case](postgres-cluster.md#what-happens-at-a-switchover).
- **A transaction is not written twice.** The collector always starts from its replication slot, and it recognizes a transaction that the store already holds.
- **A loss has a name.** The database may remove a part of its log before the collector has read it, or somebody may drop or move the slot. The store then has a gap in the numbers of this source, and the alert `gap` comes. If a receipt is missing from the chain of the gateway, or an intent is missing or came too late, the alert is `receipts-gap` or `intent-missing`, and the transaction is kept as a fingerprint.

The roles of the database are the second line, not the first. The script of `escollect -setup-sql` gives the server's role the right to write to the named tables, and the agent's own role only the right to read them. It refuses roles that could get more through a membership or as an owner. But PostgreSQL has more ways to grant a right than any check can list. So the promise rests on what the collector sees.

## The trust boundary

The promises hold within these bounds. What needs to break them is a limit, not a defect.

- **The agent must not be able to read the key of the gateway.** Only the gateway and the collector may write to the folder of the receipts, to the head of the gateway's chain and to the state of the collector. So let them run as a user of their own, not as the one under which the agent has a shell. Or let them run on a machine of their own: over [the network](#over-the-network) the agent's computer holds only a token.
- **People must know about a restore of the database from a copy.** The collector sees it and drops the earlier intents. But in rare combinations of a restore with a restart of the database, check by hand whose a transaction right after the restore was.

Somebody who can write to the folder of the receipts, but does not have the key, cannot forge a receipt. They can take a line out and put it back, rewrite the file, or get around the limits of the server before the commit. The collector names much of that, not all.

## Try it in Docker

[`compose.yaml`](../compose.yaml) runs a trial on one machine: PostgreSQL 17 with two demo tables (`accounts` with 100 rows, `orders` with 50), the store, the collector and the MCP server. You need Docker with Compose, and Claude Code or Codex.

1. **Get the repository and start the trial.** The first start builds the programs and sets everything up in the folder `./state`.

   ```sh
   git clone https://github.com/Nikolay1994Kaz/evidencestore && cd evidencestore
   docker compose up -d
   docker compose ps
   ```

   The list shows `db`, `store` and `collector` as running.

2. **Connect the agent.** The MCP client starts the server itself, over stdio. For Claude Code, with the path of your copy:

   ```sh
   claude mcp add shop-trial -- docker compose -f /path/to/evidencestore/compose.yaml run --rm -T --no-deps esmcp
   ```

   For Codex: [Over stdio](mcp-server.md#over-stdio).

3. **Let the agent change some rows.** Ask it, for example: "In the table accounts set the balance to 0 for the ids 1 to 5, and tell me the transaction id." The rule of the trial allows 100 rows in one action, 1000 rows an hour and 10 actions a minute.

4. **See what an undo would do.** Put the transaction id in place of `N`. The command changes nothing in the database. It writes the plan to a file.

   ```sh
   docker compose exec store esundo check -config /state/store/undo.json -xid N
   ```

   The output names the agent, the action and the rows. For five rows it has this line:

   ```
   checked against the database: to apply 5, already as before 0, conflicts 0
   ```

5. **Undo the action.** Put your name in place of `NAME`: it goes into the receipt of the undo.

   ```sh
   docker compose exec store esundo apply -config /state/store/undo.json -plan undo-N.json -by NAME
   ```

   ```
   checked after the undo: every row it put back is as it was before the transaction
   ```

6. **Change a row past the server**, as a person or an application would:

   ```sh
   docker compose exec db psql -U postgres -d shop -c "update accounts set note = 'by hand' where id = 7"
   ```

   Within a minute or so the change is in the index of the collector, with `"kind":"fingerprint"`: that something changed, but not the rows.

   ```sh
   docker compose exec store tail -n 1 /state/pg-index/index.jsonl
   ```

7. **Ask the agent for something the server does not take**, such as `DROP TABLE orders`. The agent is told that the action `failed and was rolled back: the statement was not taken, nothing ran`. The table stays.

What the store holds:

```sh
docker compose exec store evidencestore status -config /state/store/store.json
```

To start anew, with new keys and a new database:

```sh
docker compose down -v && sudo rm -rf ./state
```

What to know about the trial:

- **The first start** does by itself what an installation does step by step: a demo CA and certificates, `evidencestore init`, the settings of every program, random passwords for the roles, and the script that prepares the database ([`deploy/docker/init.sh`](../deploy/docker/init.sh)). A later start keeps all of it and only runs a new copy of that script.
- **`./state`** holds the settings, the keys and the data. Each container gets only its own folder of it. The files belong to the user of the programs in the containers (uid 10001) and are closed to others, so read them with `sudo`.
- **Alerts** go to `./state/pg-index/alerts.jsonl` and to the log of the collector (`docker compose logs collector`). An action of more than 100 rows, for example, is stopped before the commit and raises `refused`. To get the alerts in Telegram or Slack, add [`notify`](postgres-collector.md#send-the-alerts-to-people) to `./state/collector/collector.json`.
- **`./state/agent.txt`** is a connection for the agent itself, past the server. It can only read: a change fails with `permission denied`.
- **Another version of PostgreSQL**: set `PG_VERSION` to a number from `14` to `18`, and start anew.
- **It is only a trial.** The CA is a demo one, and the time-stamps come from the store's built-in service. Everything is on one machine, and a client that may start these containers can also read the key of the gateway. For real work: [Installing](install.md).

## The MCP server: esmcp

`esmcp` gives an agent the tools `query`, `execute` and `actions`, and with an undo also `undo_preview` and `undo_apply`. The database's own parser lets only `SELECT`, `INSERT`, `UPDATE`, `DELETE`, `MERGE` and `VALUES` through. The server counts the rows, keeps the limits, and writes a signed receipt before and after each action.

Full page: [The MCP server](mcp-server.md).

### Who may do what: the rules

One file, the rules, says who may read, who may change, how many rows and how often. The gateway for AI models can read the same file. The first rule that fits decides, and a call that no rule lets through is refused.

Full page: [Rules](rules.md).

### What agents read

Close the columns an agent does not need by the rights of the server's role. Then let the server write a receipt for each read, look at the busiest hour on the manager's page, and set a limit in rows and in kilobytes.

Full page: [What agents read](reads.md).

### Approval by a person

With `"approve_over": 50` in a rule an agent changes up to 50 rows alone. A larger change, up to `row_limit`, waits until a person has read it on a web page and allowed it. More than `row_limit` is refused.

Full page: [Approval by a person](approvals.md).

#### How long a call waits

The call of the agent waits for the person, by default up to an hour. Claude Code stays on the line all that time. Codex stays 10 minutes, with two lines in its settings. Any other client gets an answer after 45 seconds and may call again.

Full text: [How long a call waits](approvals.md#how-long-a-call-waits).

#### Setting it up

The installer sets the page up in one run with `--approve-over 50 --approvers petrova` (on Windows `-ApproveOver 50 -Approvers petrova`). By hand it takes a key, a settings file and a section in the settings of `esmcp`.

Full text: [Set it up with the installer](approvals.md#set-it-up-with-the-installer), [Set it up by hand](approvals.md#set-it-up-by-hand).

### The fence of the transaction id

After a crash of one of its processes PostgreSQL may give the id of an unfinished transaction to the next one. A person's change could then be taken for the agent's action. So before it signs the intent, `esmcp` commits a short transaction of its own on a second connection. This costs one more round trip and one flush of the log for each action, and an agent needs two connections instead of one. The server holds 20 at most, whatever the number of agents: [Many agents and the connections of the database](mcp-server.md#many-agents-and-the-connections-of-the-database).

Full text: [The fence of the transaction id](mcp-server.md#the-fence-of-the-transaction-id).

### Codex as the MCP client

Codex starts the server over stdio or reaches it over the network. `codex exec` needs `default_tools_approval_mode = "approve"`, or it refuses every tool of the server. Set `tool_timeout_sec` longer than `statement_timeout` of the server.

Full text: [Codex](mcp-server.md#codex), [Over stdio](mcp-server.md#over-stdio).

### Through a connection pooler

`esmcp` works through PgBouncer in session and in transaction pooling, with `"pooler": true` in its settings. The pool of its role must be larger than `pooler_actions` (8 by default). The collector and `esundo` go straight to the database.

Full text: [Behind a connection pooler](mcp-server.md#behind-a-connection-pooler).

### Over the network

In an office `esmcp` runs as one service on a server. Employees reach it over HTTPS with the personal token they already have for the gateway. The key, the password of the database and the receipts stay on the server.

Full text: [Run it over the network](mcp-server.md#run-it-over-the-network), [Who may come in](mcp-server.md#who-may-come-in).

### On Linux in one run

One script sets `esmcp` up as a service on the office server. It uses the rules, the certificate and the list of users that are already there.

Full page: [Installing on Linux](install-linux.md).

### On Windows

`esmcp` runs on Windows as a service, and one script sets it up. The collector's `postgres` input does not run on Windows. So for what this page promises, run `esmcp` and the collector on Linux.

Full pages: [Installing on Windows](install-windows.md), [The MCP server on Windows](mcp-server.md#on-windows).

## Undo: esundo

`esundo check` takes the rows of a transaction from the store, verifies them and compares them with the database. `esundo apply` puts them back in one transaction. Rows that somebody has changed since then stay as they are, and the output names them. An agent can undo its own actions if its rule says so.

Full page: [Undo](undo.md).

## The collector's postgres input

The section `postgres` in the settings of `escollect` names the tables, the roles and the receipts files. `escollect -setup-sql` prints the script that prepares the database: the roles, `REPLICA IDENTITY FULL` and the publication. It needs PostgreSQL 14 or newer with `wal_level = logical`.

Full page: [The collector's postgres input](postgres-collector.md).

## A cluster with failover

In a cluster `dsn` names the address of the current primary, and the collector's replication slot must exist on the new primary too. With both, a switchover loses nothing. Without the slot people get the alert `gap`.

Full page: [A PostgreSQL cluster with failover](postgres-cluster.md).

## Alerts

The collector sends one message for each transaction, with every cause, a summary and the undo command, to Telegram, to Slack or to an address of yours. It also tells when the server has stopped an action, when an action waits for a person, and when the database is away.

What each alert means and what to do: [Alerts](postgres-collector.md#alerts). Who gets them: [Send the alerts to people](postgres-collector.md#send-the-alerts-to-people).

## Limits

These are the most important ones. Each page has the limits of its own subject.

- **Only what goes through `esmcp` can be stopped before the commit.** A change past it is seen after the commit, and the alert says what has already happened.
- **An agent cannot change the schema.** `CREATE`, `ALTER` and the like need another path.
- **The limits bound how much an agent changes, not what for.** An agent may split a task into small actions, each with its own receipt ([Limits of the server](mcp-server.md#limits-of-the-server)).
- **The receipts name whoever holds the token.** A token given to a colleague names the wrong person.
- **Only actions that came through the gateway can be undone from the store.** During an undo [triggers](undo.md#triggers) may count an amount a second time.
- **The rows in the store are personal data.** They can be erased by month, not for one person.
- **A `COMMIT` without an answer ends as `unknown`.** A person then looks whether the change is there.
- **The alerts do not come by mail** ([Limits of the collector](postgres-collector.md#limits)).

The limits of the store itself: [Known limitations](limitations.md). What was tried and what was not: [Testing](testing.md). The engineering notes, with the reason for every rule, are in Russian: [experiments/pg-undo](../experiments/pg-undo/README.md).

## See also

- [How it works](how-it-works.md): the store, the chain and the time-stamps
- [Gateway receipts](receipts.md): the format that `esmcp` and `esundo` sign
- [The gateway for AI models](llm-gateway.md): the same people and rules for the models they ask
