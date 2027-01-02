# The MCP server: esmcp

[← README](../README.md) · [All pages](README.md)

`esmcp` stands between AI agents and one system of the company: a PostgreSQL database, a 1C base or a system with an HTTP API. Agents call its tools over MCP. The server checks the rule of each call, runs the call under an account of its own, keeps the limits and writes signed receipts.

This page is for the administrator who runs the server, whatever the system behind it is. What belongs to one system only has its own page: [PostgreSQL](postgres.md), [1C](1c.md), [a system with an HTTP API](http.md).

On this page:

- [What a call goes through](#what-a-call-goes-through)
- [Two ways to run it](#two-ways-to-run-it)
- [Run it over the network](#run-it-over-the-network)
- [Who may come in](#who-may-come-in)
- [Connect Claude Code and Codex](#connect-claude-code-and-codex)
- [What the agent sees](#what-the-agent-sees)
- [Limits and what happens at each](#limits-and-what-happens-at-each)
- [The settings file](#the-settings-file)
- [Flags of the program](#flags-of-the-program)
- [Receipts, the key and the chain head](#receipts-the-key-and-the-chain-head)
- [An action cut off in the middle](#an-action-cut-off-in-the-middle)
- [The fence of the transaction id](#the-fence-of-the-transaction-id)
- [Behind a connection pooler](#behind-a-connection-pooler)
- [The HTTP interface](#the-http-interface)
- [On Windows](#on-windows)
- [Check that it works](#check-that-it-works)
- [If something goes wrong](#if-something-goes-wrong)
- [Limits of the server](#limits-of-the-server)

## What a call goes through

```mermaid
flowchart LR
  A["Agent"] --> R["Rule and limits"] --> I["Intent receipt"] --> S["The system"] --> O["Outcome receipt"] --> B["Answer"]
  R -.-> X["Refusal receipt"]
  %% The empty node at the end keeps GitHub's buttons off the last box.
  B ~~~ Z[" "]
  style Z fill:none,stroke:none
```

1. **Who calls.** Over the network the token names the agent. Over stdio the settings name it. What the client says about itself does not count.
2. **The rule.** The first [rule](rules.md) of this server that fits the agent says what it may do. If no rule fits, the server refuses the call.
3. **The limits.** Before a change starts, the server counts the agent's actions of the last minute and the rows it has changed in its window.
4. **The intent.** The server writes a signed receipt with the number of the action, the agent, the exact text of the change and the reason the agent gave. This comes before the agent's SQL runs, and before anything goes to 1C or to an HTTP system.
5. **The system.** PostgreSQL and 1C run the whole action as one transaction. If it changes too many rows, it is rolled back. If it needs [a person's approval](approvals.md), it waits for one.
6. **The outcome.** The server writes a second signed receipt with what happened. Then the agent gets its answer.

A refusal leaves a receipt too, with its cause. A read has no intent; it leaves one receipt when the rule asks for it ([What agents read](reads.md)). Every receipt names the rule that decided and the version of the rules file.

The outcome of an action is one of these:

| Outcome | What it means |
|---|---|
| `committed` | The change is in the system |
| `failed` | Nothing changed: an error, a timeout, or a client that gave up |
| `refused` | Nothing changed: a rule, a limit or a missing approval stopped the action |
| `unknown` | The connection broke at the commit, or the system cannot tell. The change may be there. The agent is told not to repeat it, and a person checks |
| `pending` | Only in the list of `actions`: the action still runs, or its outcome is not settled yet |
| `escaped` | PostgreSQL only: the agent's SQL closed the server's transaction itself, so a part of it may be committed past the limits. This is a safeguard: the server's way of sending SQL keeps it from happening |

## Two ways to run it

| | Over stdio | Over the network |
|---|---|---|
| Who starts the server | The agent's MCP client, on the agent's computer | A service on a server next to the system |
| Where the key and the password of the system lie | On the agent's computer, next to an agent that may have a shell | On the server only |
| What the agent's computer needs | The program, its settings and the key | No program of evidencestore: the address and a token are enough. Windows computers included |
| How many agents | One: `agent` in the settings names it | Many: the token of each request names the agent |
| When to choose it | A trial, or one agent on a machine where the server runs as another user or in a container | An office |

In both cases the server must run as a user that is not the one the agent has a shell as. See [the trust boundary](postgres.md#the-trust-boundary).

One server stands before one system. For two databases run two servers, each with its own port, its own `service` name and its own receipts file.

## Run it over the network

The installers do all of this in one run on the office server: [Linux](install-linux.md), [Windows](install-windows.md). The steps below are for a server on a Linux machine of its own. The programs `esmcp` and `esreceipt` are in `/usr/local/bin`, and you work as root.

1. **Give the server an account in the system.** For PostgreSQL the script of `escollect -setup-sql` creates the role ([Prepare the database](postgres-collector.md#prepare-the-database)). For 1C it is [a 1C user of its own](1c.md#setting-up-1c). For a system with an HTTP API it is [a key of that system](http.md#setting-it-up).

2. **Create the user of the service and its folders.** The other users of the machine cannot look into them.

   ```sh
   useradd --system --user-group --no-create-home --shell /usr/sbin/nologin esmcp
   install -d -o root -g esmcp -m 0750 /etc/esmcp
   install -d -o esmcp -g esmcp -m 0750 /var/lib/esmcp /var/lib/esmcp/receipts
   install -d -o esmcp -g esmcp -m 0700 /var/lib/esmcp/head
   ```

3. **Make the key** that signs the receipts. Only the service may read it.

   ```sh
   esreceipt keygen -key /etc/esmcp/esmcp.key
   chown esmcp: /etc/esmcp/esmcp.key
   ```

4. **Get a TLS certificate** for the server's name from the CA of the office. Put it into `/etc/esmcp/tls.crt` and its key into `/etc/esmcp/tls.key`, so that the user `esmcp` can read both. Outside a loopback address the server does not start without one, because tokens, SQL and rows of the database go over the connection. The server takes a renewed certificate without a restart. Keep the port open for the office network or a VPN only. The cloud model never calls the server; the client on the employee's computer does.

5. **Write the rules** of this server into [the rules file](rules.md), for example:

   ```json
   {
     "groups": [{"name": "devs", "departments": ["Development"]}],
     "rules": [
       {"service": "pg-shop", "who": "devs", "access": "write", "row_limit": 100, "window_rows": 1000, "window": "1h"},
       {"service": "pg-shop", "who": "*", "access": "read", "log_reads": true}
     ]
   }
   ```

6. **Let people in.** Add the name of the server to the access of each person on the users file ([People and tokens](people-and-tokens.md)):

   ```sh
   esgate users access -name ivanov -access llm,pg-shop
   ```

   The server reads its own copies of the users file and of the rules file. Copy both into `/etc/evidencestore` on its machine, and copy them again after each change. The user `esmcp` must be able to read them, and only root may change them.

7. **Write the settings** to `/etc/esmcp/esmcp.json`. Put your own names, addresses and paths into it. The long value of `token_sha256` is an example: `esmcp -new-token` prints a token and the value for the settings. If no program needs a token of its own, leave out `agents`. A full example is in the repository: [`configs/esmcp-network.example.json`](../configs/esmcp-network.example.json).

   ```json
   {
     "dsn": "host=db01 port=5432 user=esmcp_bot dbname=shop sslmode=verify-full sslrootcert=/etc/esmcp/db-ca.pem",
     "listen": "0.0.0.0:8444",
     "tls_cert": "/etc/esmcp/tls.crt",
     "tls_key": "/etc/esmcp/tls.key",
     "users_file": "/etc/evidencestore/users.json",
     "service": "pg-shop",
     "policy": "/etc/evidencestore/rules.json",
     "agents": [
       {"name": "nightly-report", "token_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "owner": "petrova"}
     ],
     "receipts": "/var/lib/esmcp/receipts/receipts.jsonl",
     "key": "/etc/esmcp/esmcp.key",
     "head": "/var/lib/esmcp/head/esmcp.head",
     "pg_source": "pg-agent"
   }
   ```

8. **Put the password** of the server's role into `/etc/esmcp/esmcp.env` as a line `PGPASSWORD=…` (owner root, mode 0600). It may also stand in `dsn` as `password=`.

9. **Check the settings and the rules**, as the user of the service. The command does not connect to the database.

   ```sh
   sudo -u esmcp esmcp -config /etc/esmcp/esmcp.json -check
   ```

   It prints the rules as the server reads them and exits with code 0:

   ```
   rules /etc/evidencestore/rules.json, version <SHA-256 of the file>: 2 rules of pg-shop
   group devs: departments Development
   rule 1: group devs -> write: 100 rows an action, 1000 rows in 1h, 10 actions a minute, reads of up to 200 rows
   rule 2: everyone the server lets in -> read: reads of up to 200 rows, a receipt for each read
   a call no rule lets through is refused
   ```

   A line `note: … is not checked` names a file that this user cannot read. The server does not start until it can.

10. **Start the service** with the unit [`configs/systemd/esmcp.service`](../configs/systemd/esmcp.service) of the repository. It runs the server as the user `esmcp`, keeps its data in `/var/lib/esmcp` and gives it a read-only `/etc`, which is why `head` stands in the settings above.

    ```sh
    cp configs/systemd/esmcp.service /etc/systemd/system/
    systemctl enable --now esmcp
    curl https://mcp.office.example:8444/healthz
    ```

    The last command answers `ok`. It needs no token. If it does not, `journalctl -u esmcp` says why the server has stopped.

11. **Give the public key of the server** to the store and to the collector, so that they can check the receipts:

    ```sh
    esmcp -config /etc/esmcp/esmcp.json -pubkey
    ```

    The key goes into `gateway_key` of the receipts source of the [store](configuration.md#store) and, for PostgreSQL, into `receipts.gateway_keys` of [the collector's postgres input](postgres-collector.md). The collector reads the receipts file, so it runs on the same machine.

## Who may come in

| Who | Where the token is listed | How to take the access away |
|---|---|---|
| An employee, with the personal token they already have for the gateway | The users file (`users_file`), with this server's `service` in `access` | Take the person off the file, or the service out of their `access`. The answer is `401` within 10 seconds |
| An employee in the company's [chat](chat.md), named by the chat | The users file: the chat's own entry with `vouches`, and the employee's with the `email` they sign in with. Both have this server in `access` | The same, for the person or for the chat as a whole. The answer is `403` within 10 seconds |
| A program, such as a nightly report, that also uses the gateway | The users file, as an entry with an `owner`: the person who answers for it | The same as for an employee |
| A program that uses this server only, or any agent of a server without a users file | `agents` of the settings. `esmcp -new-token` prints the token and its SHA-256; the settings hold only the hash | Remove its line and restart the service |

- **The users file is the one the gateway `esgate` reads.** The token that names a person to the gateway names them here too. So what they asked a model and what their agent then did in the database stand under one name.
- **The server reads the file again without a restart**, at a call, at most every 10 seconds.
- **Somebody the server does not let in gets `401`**, the same answer as for a token that nobody holds. The server's log names them.
- **The chat comes with one token for all its people**, and names the person in a header of each call ([A service that signs people in itself](people-and-tokens.md#a-service-that-signs-people-in-itself)). The call is then that person's: their name, their rules, their queue, their limits. A person the chat may not name, or a call in which it names nobody, gets `403` with what the administrator should do. Such a header means nothing next to a personal token.
- **Refusals do not fill the log.** The server writes the first 20 in a minute as they are and counts the rest in one line, for strangers and for people it knows apart. Connections that break off before a request count as strangers.
- **The department of a person**, for the rules, comes from the users file. Agents of `agents` have no department: the rules know them by name.
- **All clients of one employee are one agent here** (the chat, Claude Code, Codex, two windows of any of them), because they come under one name: one connection to the database, one queue, one set of limits. The calls of one agent run one at a time. Different agents work at once.

A name and a token belong to one agent. The server refuses a users file that gives a name or a token from `agents` to a person it lets in, or that lists such a token under another name. At start the server then stops. Later it keeps the previous list, without the people whose lines the refused list takes off or changes. A token revoked in the same edit stops working as everywhere, and whoever the edit adds waits until the list is corrected. A program may stand on the users file under its own name and token as well, to reach the gateway.

## Connect Claude Code and Codex

On an employee's machine [`essetup`](employees-machines.md) writes these settings. The commands below do the same by hand, once per employee, with the personal token that the gateway already takes.

### Claude Code

```sh
claude mcp add --transport http shop-db https://mcp.office.example:8444/mcp --header "Authorization: Bearer estk_…"
```

`claude mcp list` then shows the server as connected. With a wrong token it shows `HTTP 401`.

### Codex

In `~/.codex/config.toml`, with the personal token in the environment variable `ES_TOKEN`, as for the gateway:

```toml
[mcp_servers.shop-db]
url = "https://mcp.office.example:8444/mcp"
bearer_token_env_var = "ES_TOKEN"
# a call may wait for a person's decision, and Codex drops a call after a minute by default
http_headers = { "x-es-wait" = "600" }
tool_timeout_sec = 900
```

The last two lines matter when changes need [an approval](approvals.md#how-long-a-call-waits). `tool_timeout_sec` must also be longer than `statement_timeout` of the server, or Codex gives up on long actions.

`codex exec` asks no one, so by default it refuses every tool call of the server (`MCP tool call requires approval`). Add this line to the same table:

```toml
default_tools_approval_mode = "approve"
```

Approving the tools of this server is safe to the extent of its limits. What the agent may do to the database is decided by `esmcp`, not by the client.

### Over stdio

The MCP client starts the server itself. This is the setting of Codex for [the trial in Docker](postgres.md#try-it-in-docker):

```toml
[mcp_servers.esmcp]
command = "docker"
args = ["compose", "-f", "/path/to/evidencestore/compose.yaml", "run", "--rm", "-T", "--no-deps", "esmcp"]
startup_timeout_sec = 90
default_tools_approval_mode = "approve"
```

Without Docker the command is `esmcp -config mcp.json`. The log of the server goes to stderr. Its settings name the agent instead of `listen`, tokens and the users file:

```json
{
  "dsn": "host=db user=esmcp_bot dbname=shop sslmode=verify-full",
  "agent": "support-bot",
  "service": "pg-shop",
  "policy": "/etc/evidencestore/rules.json",
  "receipts": "/var/lib/esmcp/receipts.jsonl",
  "key": "/etc/esmcp/esmcp.key",
  "pg_source": "pg-agent"
}
```

## What the agent sees

The list of tools follows the agent's rule, and the descriptions carry the limits of that rule. So the agent knows its limits before it meets them.

| Tool | With which rule | What it does |
|---|---|---|
| `query` | `read` or `write` | Runs one `SELECT` in a read-only transaction. Gives at most `max_rows` rows of the rule (200 by default) and at most 16 MB of them. The rest of the answer is not kept, and the result says `truncated` |
| `actions` | `read` or `write` | Lists the agent's latest actions from its receipts, made in any of its sessions, with their transaction ids and outcomes. Undos and refused reads are in the list. `limit` is 1 to 50, 10 by default |
| `execute` | `write` | Runs a change as one transaction: one statement in `sql`, or up to 100 in `statements`, in order. `reason` says why, and goes into the receipts. The answer has the number of the action, its transaction, its outcome and what each statement did |
| `undo_preview` | `write`, when the settings have `undo` | Shows what undoing one of the agent's own actions would change. Changes nothing. Counts as [a read](reads.md) |
| `undo_apply` | `write` with `"undo": true`, when the settings have `undo` | [Undoes one of the agent's own actions](undo.md#undo-by-an-agent) |

These are the tools of PostgreSQL. The tools of [1C](1c.md#tools) and of [a system with an HTTP API](http.md) are on their pages.

**When a statement fails.** An error found before anything ran, such as a misspelt table, comes to the agent in full. An error of a statement that has already run comes without the values: `unique_violation (constraint "clients_phone_key", table "public.clients") (SQLSTATE 23505)`. PostgreSQL would repeat the row in it, and an agent could read the table that way ([What the answer to a change tells](reads.md#what-the-answer-to-a-change-tells)). The words of your own triggers do reach the agent. The full text is in the log of the database.

With limits, the answer of `execute` also has `rows`: how many rows the action changed in all. A `note` says so when triggers, cascades or `WITH` changed more rows than the statements report.

**Which SQL runs.** Each statement goes to the database wrapped in `PREPARE` over the extended protocol, so the database's own parser lets only `SELECT`, `INSERT`, `UPDATE`, `DELETE`, `MERGE` and `VALUES` through. `BEGIN`, `COMMIT`, `SET`, `DO`, `CALL`, `COPY` and schema changes are refused before anything runs. One statement that creates a table does pass that parser: `SELECT … INTO`. The server knows it by the database's answer (the tag `SELECT` with no description of rows) and rolls the action back with the outcome `failed`. The server runs the transaction, and nothing is committed before its own `COMMIT`. Every call starts with `DISCARD ALL`, or with the same cleaning inside the transaction when the server stands [behind a pooler](#behind-a-connection-pooler).

## Limits and what happens at each

The first three limits stand in [the rules file](rules.md), the other two in the settings of the server.

| Limit | What it stops | What happens | Cause in the receipt |
|---|---|---|---|
| `row_limit` of the rule | One action changes too many rows | Rolled back before the commit | `row-limit` |
| `window_rows` per `window` of the rule | The agent splits a large change into parts within one window | The part that overflows the window is rolled back before the commit | `window-rows` |
| `actions_per_minute` of the rule | An agent in a loop | Refused before the action reaches the database | `rate` |
| `statement_timeout` | A query that hangs or waits on a lock | Cancelled on the database server; the connection is closed | `timeout`, with the outcome `failed` |
| `reply_timeout` | A database that stops answering without closing the connection: a frozen machine, a `COMMIT` that waits for a synchronous replica | The connection is closed. On `COMMIT` the outcome is `unknown`: the action may have been committed, and people get the alert `commit-unknown` | `unknown` |

In each case the agent is told not to split the change, not to retry it, and to call a person. The receipts keep the outcome and its cause. People get an alert: for PostgreSQL from [the collector](postgres-collector.md#alerts), for 1C and an HTTP system from the server itself ([Alerts](http.md#alerts)). A refusal by a rule (`no-rule`, `read-only`, `no-undo`) raises no alert; a manager sees it on [the manager's page](manager-page.md).

- **What a row is** depends on the system. In PostgreSQL the database itself counts the rows, from the statistics of the transaction, so changes made by triggers, by cascades and inside `WITH` count. In 1C a row is an object or a register record ([1C](1c.md#outcomes)). In a system with an HTTP API one action changes one record.
- **The limits are counted for the agent**, over all its sessions. A restart does not reset them.
- **Between what an agent may do alone and what it may not do at all** there is a third way: [approval by a person](approvals.md).
- **All agents at once** are stopped by a person, with [one button on the page of approvals](approvals.md#stop-all-agents). Then every call is refused, reads too, with the cause `stopped`.

**What `reply_timeout` covers.** It is how long the server waits for an answer to the queries it sends itself: `BEGIN`, its settings, the row count, `COMMIT`, the queries of the undo. The agent's own SQL is under `statement_timeout`. If the database accepts the request to cancel and still does not answer, the connection is closed 5 seconds later.

**What the limits do not do.** They bound how much an agent changes and how fast, not what it sets out to do. An agent may split a task into actions within the limit of one action, and wait for the window to free up before the next part. The server refuses none of them, though it tells the agent not to split. Each part is an action with its own receipt and reason. If you want a slower pace, lower `window_rows` or lengthen `window`.

## The settings file

The file is JSON in UTF-8, `mcp.json` by default (`-config`). A key the program does not know stops the start. Relative paths count from the folder of the file. A duration is a string such as `"90s"`, `"1m"` or `"1h"`. The server reads the file at start; it reads the rules file, the users file and the certificate again by itself.

### The system

| Setting | Type | Default | What it does |
|---|---|---|---|
| `system` | text | `"postgres"` | What stands behind the server: `"postgres"`, `"1c"` or `"http"` |
| `dsn` | text | required for PostgreSQL | How to connect to the database: [the keys of dsn](#the-keys-of-dsn) |
| `pg_source` | text | `"postgres"` | The name of the database's source in the store. The intents refer to it. The same name goes into `receipts.source` of the collector |
| `statement_timeout` | duration | `"1m"` | How long one statement of the agent may run. `"0s"`: no limit |
| `lock_timeout` | duration | `"10s"` | How long a statement waits for a lock somebody else holds. `"0s"`: no limit |
| `reply_timeout` | duration | `statement_timeout` plus 15 seconds | How long the server waits for the answer to its own queries. `"0s"` turns it off. It is also off when `statement_timeout` is `"0s"` and this setting is absent |
| `pooler` | true or false | `false` | `dsn` leads to [a connection pooler](#behind-a-connection-pooler) |
| `pooler_actions` | number, 1 or more | `8` | How many actions of all agents run at once through the pooler. Only with `"pooler": true` |
| `undo` | section | none | Where the images of rows come from for `undo_preview` and `undo_apply`: [the settings of undo](undo.md#settings) |
| `1c` | section | required for 1C | The address and the user of 1C: [1C](1c.md#the-server-esmcp) |
| `http` | section | required for an HTTP system | The description of the system, its address and keys: [HTTP systems](http.md#setting-it-up) |

`dsn`, `pg_source`, `statement_timeout`, `lock_timeout`, `reply_timeout`, `pooler`, `pooler_actions` and `undo` are for PostgreSQL. With another system the server refuses them: the timeouts of 1C and of an HTTP system stand in their sections.

### The keys of dsn

`dsn` is a line of `key=value` pairs with spaces between them. A value with spaces stands in single quotes. A key that is not in this table is refused.

| Key | Default | What it does |
|---|---|---|
| `host` | `localhost` | The name or the address of the database. A value that starts with `/` is the folder of a unix socket |
| `port` | `5432` | The port |
| `user` | required | The role of the server. It must be a role of its own |
| `password` | `PGPASSWORD` of the environment | The password of the role |
| `dbname` | the same as `user` | The database |
| `sslmode` | `disable` | `disable`: no encryption. `require`: encryption without a check of the certificate. `verify-full`: encryption, and the certificate must match the host |
| `sslrootcert` | the CAs the system trusts | The CA file for `verify-full` |
| `application_name` | `esmcp/` and the name of the agent | What the database shows in `pg_stat_activity` |

The password does not go in clear text over an open network. The database may ask for it that way (`password` in `pg_hba.conf`). If the connection is then neither encrypted nor to the same machine, `esmcp` refuses to log in. Use `sslmode=require` or `verify-full`, or `scram-sha-256` on the database server. A SCRAM login counts only after the server has proved that it knows the password. A server that names more than 10 million SCRAM iterations is refused (PostgreSQL uses 4,096). The same rules hold for `esundo`, `escollect` and `esview`.

### Who calls: stdio

| Setting | Type | Default | What it does |
|---|---|---|---|
| `agent` | text | required | The name of the agent. It goes into every receipt, and the rules know the agent by it |
| `owner` | text | none | The person who answers for the agent, as on the users list. Required with `approvals`: nobody approves the changes of their own agent |

### Who calls: the network

| Setting | Type | Default | What it does |
|---|---|---|---|
| `listen` | text | empty: stdio | The address and the port, such as `"0.0.0.0:8444"` |
| `tls_cert`, `tls_key` | paths | required outside a loopback address | The certificate and its key. They go together. TLS 1.2 or newer |
| `users_file` | path | none | The list of employees and their tokens, the same as the gateway's |
| `agents` | list | none | Agents with tokens of this server: `name` (1 to 128 characters), `token_sha256` (64 hex) and `owner`, the person who answers for the agent. Each agent has a token of its own. With `approvals` every entry needs an `owner` |
| `allowed_origins` | list | empty | Exact values of the `Origin` header the server accepts. A request with any other `Origin` is refused |
| `idle_close` | duration | `"5m"` | A connection to the database without calls for this long is closed. The next call opens a new one and checks the role again. `"0s"`: never |
| `max_connections` | number, 2 or more | `20` | How many connections to PostgreSQL the server holds at most, for all agents together: [Many agents](#many-agents-and-the-connections-of-the-database). Not with `"pooler": true`, and not for 1C or an HTTP system |
| `metrics_listen` | host:port | no page | Address of the `/metrics` page, for example `127.0.0.1:9471`: calls, changes and what the rules stopped, without names of agents ([Monitoring](monitoring.md#the-servers-before-databases-and-systems)). Each server on a machine needs a port of its own |

The network mode needs `agents` or `users_file`. `agent` and `owner` at the top of the file are for stdio only. The settings of this table except `listen` are refused over stdio.

### Rules, approvals and alerts

| Setting | Type | Default | What it does |
|---|---|---|---|
| `service` | text | required | The name of this server in the rules file and in `access` of the users file: 1 to 64 letters, digits and `.` `_` `-` |
| `policy` | path | required | [The rules file](rules.md), one for the whole office |
| `approvals` | section | none | Whose decisions the server follows when a rule has `approve_over`, and whose button [stops all agents](approvals.md#stop-all-agents): [Approvals](approvals.md#settings-of-esmcp-the-section-approvals) |
| `notify` | section | none | Who gets the alerts of the server. For 1C and HTTP systems only: [Alerts](http.md#alerts). For PostgreSQL the collector sends them |

The limits `max_rows`, `action_row_limit`, `actions_per_minute`, `window_rows` and `window` were in this file in earlier versions. The server refuses them at start and prints the rule to write in their place.

### Receipts, key and log

| Setting | Type | Default | What it does |
|---|---|---|---|
| `receipts` | path | required | The receipts file. The server creates its folder. Each server has a file of its own |
| `key` | path | required | The key that signs every receipt: Ed25519 in PKCS#8 PEM (`esreceipt keygen`) |
| `gateway` | text | `"esmcp"` | The name of the chain of receipts: 1 to 128 letters, digits and `.` `_` `:` `-` |
| `head` | path | `<key>.head-<16 hex>`, next to the key | The head of the chain. The server must be able to write it. Its folder must exist and is not the folder of the receipts |
| `log` | path | stderr; for a Windows service `esmcp.log` next to the settings | The log of the server. It is appended to |

## Flags of the program

| Flag | What it does |
|---|---|
| `-config FILE` | The settings file. `mcp.json` by default |
| `-check` | Reads the settings, the rules, the key, the key in `approvals` and the users file as a start does, prints the rules of this server and exits. Code 0: all of it is good; 1: not. A line `warning:` names [agents on whose changes nobody can decide](approvals.md#a-small-company); the code stays 0. Says so when a person [has stopped the agents](approvals.md#stop-all-agents) |
| `-check -rules NEW` | The same check for a new rules file, before it replaces the old one. It checks the rules, and whether somebody can decide under them, but not the key |
| `-setup-sql -tables public.orders,public.customers` | Prints the SQL that makes the role of `dsn` in the database, with the rights on these tables and nothing else. A superuser of the database runs it. With `-read-only` the role may only read them |
| `-pubkey` | Prints the public key of the server (64 hex) |
| `-new-token` | Prints a new token for an agent and its SHA-256 for `agents`. The token is shown only once |
| `-notify-test` | Sends a test message to every target of `notify` and says which did not take it |
| `-version` | Prints the version |

## Receipts, the key and the chain head

The server writes these files. Keep them apart:

| File | Who needs to read it | What it is |
|---|---|---|
| `key` | Only the server | Whoever has it can write receipts in the server's name |
| `receipts` | The collector, [`esview`](manager-page.md) and [`esapprove`](approvals.md) | The signed receipts, one JSON line each ([format](receipts.md)) |
| `head` | Only the server | The end of the chain, and the state of the server: actions without an outcome, what each agent has spent in its window, requests for approval |
| `<head>.state` | Only the server | The larger part of that state once it is over 32 KB: many agents, or a day of work. The head names it by its hash, so the two belong together |

- **All agents of a server share one chain.** Every receipt names its agent (`agent`) and, for a program, its `owner`. A call that came through a service such as the chat has the name of that service in `via`; a call with the person's own token has no such field. A call from the chat also has its conversation (`session`) and the place in it (`turn`), the same conversation as in the receipts of the gateway. `client` is the program that sent the call, by its own word.
- **Only the server writes these files.** Next to them lie its lock files (`….lock`). Whoever writes the receipts folder without the key cannot forge a receipt, but can take lines out or rewrite the file. The collector names much of that, not all.
- **`head` must not lie in the receipts folder**, and the server must be able to write it. Otherwise the server does not start.
- **One file for each server.** The head holds what the server's limits count, folded by the server's own system. A server of 1C on the file of a PostgreSQL server, or the other way round, is refused at start.
- **You may rotate the receipts file** (`mv`, `copytruncate`, compression, another directory). The limits and the settling of actions do not read it, so neither a rotation nor a damaged or copied line changes them.
- **After [a restore from a copy](backup.md)** the server goes on from the state that is in the head of the copy. The limits and the settling of actions hold also when the receipts file was rotated before the copy.
- **If the head or `<head>.state` is lost**, the server rebuilds the state from the current receipts file and writes a WARN to its log. The limits hold, and the first call waits: about a minute for 300,000 receipts. An action cut off before a rotation is then not settled, and the window does not count what lies only in rotated files.
- **`actions` and the undo tools read the whole receipts file at every call** and check every signature. With hundreds of thousands of receipts in one file a call takes seconds. After a rotation the calls are fast again, but the agent's undo tools no longer find an action from the rotated file. The operator's [`esundo`](undo.md) goes by the transaction id and does not need the file.

To change the key later, see [Keys of gateway receipts](receipts.md#keys).

## An action cut off in the middle

An action can end without its outcome: the server was killed or crashed, a call failed inside the server, or a receipt could not be written. The server then asks the system what became of the action, and writes the outcome itself, marked `settled`.

It asks:

- at its next start, in the background, for every agent with such an action. If the system does not answer, the server asks again, after 5 seconds at first and every 5 minutes in the end;
- when the agent calls `actions` or makes its next action, in any of its sessions.

For PostgreSQL the question is the status of the transaction (`pg_xact_status`):

| Answer of the database | Outcome |
|---|---|
| The transaction is committed | `committed` with `rows_unknown`: the database does not keep the number of rows, so the window counts the action's limit |
| It is not | `failed` |
| The database was started again or changed its timeline since the action, so the id may name another transaction: its machine crashed, it was restored from a copy, a replica took its place | `unknown` with the cause `cannot-tell`. The server's log has an ERROR, and the collector raises `commit-unknown`. A person checks the transaction |

Until the outcome is known, the window counts the action as the most it could have changed: `row_limit`, or the whole window without it. With the defaults that leaves room for nothing else. The next action of the agent is then refused with `action … was cut off in the middle, and the outcome is not known yet`. The limit is not used up and nobody has to raise it: the agent tries again in a minute.

### When the server's machine vanishes

A service that is killed, or a machine that restarts, closes its connections, and PostgreSQL rolls the action back at once. A machine that loses its power or its network says nothing. The server asks PostgreSQL to check the connection:

| Parameter | Value | What it ends |
|---|---|---|
| `tcp_keepalives_idle`, `tcp_keepalives_interval`, `tcp_keepalives_count` | 15 s, 5 s, 3 | A session in which nothing goes on |
| `tcp_user_timeout` | 30 s | A session whose last answer was not received |

The server sends these at its login, so there is nothing to set up. A statement that runs at that moment goes on to its end, or to `statement_timeout` and 5 seconds. Then PostgreSQL notices the loss within about 30 seconds, rolls the action back and lets its rows go. Until then everybody who wants to change these rows waits.

- PostgreSQL on Windows does not support `tcp_user_timeout`. It lets the server in and writes `setsockopt(TCP_USER_TIMEOUT) not supported` to its log at each login, which does no harm. A session whose answer was lost ends there when the system gives the connection up, or after 5 minutes (`idle_in_transaction_session_timeout`).
- Behind a connection pooler PostgreSQL sees the pooler and not the server. Set the times there. For PgBouncer they are `tcp_keepalive`, `tcp_keepidle`, `tcp_keepintvl`, `tcp_keepcnt` and `tcp_user_timeout`.

For 1C and an HTTP system see their tables of outcomes: [1C](1c.md#outcomes), [HTTP](http.md#outcomes).

## The fence of the transaction id

This is about PostgreSQL only. It explains why the server needs two connections.

PostgreSQL gives a transaction its id without writing the id to its log. When one of its processes crashes (the OOM killer, a fault in an extension), the database restarts all of them and replays its log, without a new start time. The id of a transaction that had not written to the log yet then goes to the next transaction that asks. A person's change would be taken for the agent's action, verified as such and offered for undo.

The fence prevents this. After the action's transaction has got its id, and before the intent, the server commits a short transaction of its own on a second connection:

- its id is greater than the id of the action;
- it writes a non-transactional logical message with the prefix `evidencestore` to the log;
- it waits until the log is on the disk (`synchronous_commit = local`, whatever the default of the role is).

After that the database gives only greater ids, crash or not. If the fence fails, the action does not run: there is no intent, the transaction is rolled back, and the agent is told why. `esundo apply` fences its undo in the same way.

What it costs and needs:

- one more round trip and one flush of the log for each action and each undo;
- two connections for an agent instead of one: the server counts them in its [`max_connections`](#many-agents-and-the-connections-of-the-database), and the connection limit of the role must not be lower;
- the right `EXECUTE` on `pg_logical_emit_message`, which every role has by default. A program that reads logical messages from the log sees one for each action.

## Many agents and the connections of the database

An agent keeps its connection between calls, so that the next call does not wait for a new one, and an agent that changes rows takes two. PostgreSQL gives 100 connections to everybody together unless you raise that. In the company's chat [every employee is an agent](chat.md#the-databases-in-the-chat), and without a limit sixty people who ask at once would take them all: the company's other programs would be refused with `remaining connection slots are reserved`.

So the server holds at most `max_connections` of them, 20 by default: ten agents at a time.

- An agent without a connection takes the one that has been idle longest. The agent that had it notices nothing: its next call opens a new one.
- When every connection is in the middle of a call, a new call waits until one ends, up to a minute. Then it is refused, and nothing was done.
- A call that waits for a [person's approval](approvals.md) holds no connection.

Raise `max_connections` when many agents run long queries at the same time, and keep it well under the `max_connections` of the database itself. Each server counts its own: two servers before one database hold 40. For hundreds of agents take a [connection pooler](#behind-a-connection-pooler).

## Behind a connection pooler

`dsn` may point at PgBouncer, in session or in transaction pooling mode. This is for PostgreSQL only.

1. Point `dsn` at the pooler and set `"pooler": true`:

   ```json
   {
     "dsn": "host=pgbouncer port=6432 user=esmcp_bot dbname=shop sslmode=verify-full",
     "pooler": true,
     "pooler_actions": 8,
     "listen": "0.0.0.0:8444",
     "tls_cert": "/etc/esmcp/tls.crt",
     "tls_key": "/etc/esmcp/tls.key",
     "users_file": "/etc/evidencestore/users.json",
     "service": "pg-shop",
     "policy": "/etc/evidencestore/rules.json",
     "receipts": "/var/lib/esmcp/receipts/receipts.jsonl",
     "key": "/etc/esmcp/esmcp.key",
     "head": "/var/lib/esmcp/head/esmcp.head",
     "pg_source": "pg-agent"
   }
   ```

2. Give the server's role a pool larger than `pooler_actions`. PgBouncer's `default_pool_size` is 20 by default, and that is enough for the default 8.
3. Do not let other programs log in to the pooler with this role. The pool belongs to the server.

**How many actions run at once.** An action holds one connection of the pool with its transaction, and needs a second one for [the fence](#the-fence-of-the-transaction-id). `pooler_actions` is how many actions of all the agents run at once. The others wait their turn for up to a minute; then the server refuses them, and nothing has changed. If the pool is too small, an action fails after 10 seconds and says which two numbers to compare. Each process of the server counts its own actions. With several processes on one pool, such as one for each agent over stdio, the pool must hold the actions of all of them.

**Session or transaction pooling.** In session pooling every agent holds up to two connections of the pool until `idle_close`, so the pool must be twice the number of agents. For many agents take transaction pooling.

**What changes in the server.** Without `"pooler": true` the server sends its session settings as startup parameters, and a pooler refuses them. With it the server sends no such parameters and keeps nothing in the session. Every call is one transaction. Inside it the server sets what it needs with `SET LOCAL`: the text format of values, the timeouts, its role and search path. It cleans the connection as `DISCARD ALL` does, at the start and again after the agent's statements, before `COMMIT`. So nothing that the agent's SQL leaves (a session setting, an advisory lock, a prepared statement) reaches whoever gets the connection next, and nothing left by others reaches the agent's action.

The limits, the timer that cancels a statement, the receipts and the undo tools work the same. The request to cancel goes through the pooler. The undo tools keep nothing in the session either: each of their queries runs inside a transaction that starts with the same cleaning and settings, and `undo_preview` uses a read-only one that is rolled back. The fence is a transaction of its own, on a second client connection to the pooler. The collector does not go through a pooler: it reads the log of the database over a replication connection to the primary.

In a cluster, let PgBouncer notice a switchover sooner: [settings for the pooler](postgres-cluster.md#the-pooler-in-a-cluster).

Checked with PgBouncer in both pooling modes ([Testing](testing.md)). Other poolers were not tried.

## The HTTP interface

This section is for a developer of an MCP client, and for whoever reads the log of the server.

- The endpoint is `/mcp`. It takes `POST`; `GET` and `DELETE` get `405`. `/healthz` answers `ok` without a token.
- Both eras of MCP are served, as over stdio. `2026-07-28`: every request carries its version, and `MCP-Protocol-Version`, `Mcp-Method` and `Mcp-Name` must match the body. `2024-11-05` to `2025-11-25`: with `initialize`, which issues an `Mcp-Session-Id`. The id only limits a cancel to its own session. The server keeps no state behind it.
- An answer is a single JSON object. One kind of call is answered with a stream (SSE): a call that waits for [a person's decision](approvals.md#how-long-a-call-waits), if the client accepts streams.

| Code | When |
|---|---|
| `202` | A notification, or a call the client has cancelled. No body |
| `400` | A header does not match the body or is missing (`-32020`), the version of the protocol is not served (`-32022`), or the body cannot be read |
| `401` | No token, a wrong one, or a token of somebody this server does not let in |
| `403` | The request has an `Origin` that `allowed_origins` does not name. Command-line clients send none and a browser does, so a web page open on an employee's computer is refused |
| `404` | Another path, or an MCP method the server does not know (`2026-07-28`) |
| `405` | Any method but `POST` on `/mcp` |
| `413` | A body over 4 MiB |
| `429` | The agent has 16 calls on the server already: being read, waiting or running. The body is not read, so an agent cannot fill the memory of the service with its own queue |
| `503` | The server is stopping. The call has not started |

**A client that gives up on a call cancels it.**

- A `2026-07-28` client cancels by closing the connection. A client of the earlier revisions sends `notifications/cancelled`, keeps the connection and gets `202` with no body. Claude Code does this. The cancel reaches calls of its own session only, because two windows of one employee share a token and count their request ids from zero each.
- The agent's statement is cancelled in the database, as on `statement_timeout`. The action rolls back. Its outcome is `failed` with the cause `cancelled` and how the client gave up. There is no alert.
- A call that still waits for its turn leaves without starting, and leaves no receipt.
- The cancel works up to the `COMMIT` of the action. A `COMMIT` already sent runs to its end, and so does an undo that has started to apply.
- A broken connection counts as a cancel in the earlier revisions too, though they advise otherwise for the sake of resuming the stream. This server has no stream to resume. The answer could never reach the client, and an agent that does not learn about an action repeats it.

**A stop of the service.** Calls that wait in a queue get `503` and do not start. Calls in progress run to their end and write their outcome. With the default settings this can take about 4 minutes, so the systemd unit has `TimeoutStopSec=5min`.

## On Windows

`esmcp` runs on Windows too: on the server of 1C, or next to a PostgreSQL that runs on Windows. The installer and the commands by hand are in [Installing on Windows](install-windows.md). What differs from Linux:

- As a service the program serves the network mode only. It refuses settings without `listen`.
- The log goes to `log`, by default `esmcp.log` next to the settings. A service that cannot open its log writes why to the Windows event log (Application, source `esmcp`).
- The server refuses to start when its settings, their folder, the key, `tls_key`, the receipts folder or the folder of the log is open to Everyone, Users or another wide group. The message names the `icacls` commands that close it. The rules file and the users file are checked in the same way.
- Nothing rotates the receipts file on Windows. Rename it to a name that starts with its own (`receipts.jsonl.1`): the server and the collector follow the rename.
- The collector's `postgres` input does not run on Windows, and it reads the receipts file of the server. So next to an `esmcp` on Windows no collector matches the transactions of PostgreSQL to the receipts. If you need what [the PostgreSQL page](postgres.md#what-it-promises) promises, run `esmcp` and the collector on Linux.

## Check that it works

| What to check | How | A good result |
|---|---|---|
| The settings and the rules | `esmcp -config FILE -check` | The rules of this server, exit code 0 |
| The service is up | `curl https://mcp.office.example:8444/healthz` | `ok` |
| A client gets in | `claude mcp list` on the employee's computer | The server is connected |
| The rule is the right one | Ask the agent to list its tools | An agent with a rule to read has no `execute` |
| The receipts are written | [`esreceipt verify`](receipts.md) on the receipts file, with the key of `esmcp -pubkey` | The chain is intact |
| The database and the receipts meet | Let the agent change one row, then see [Who did it](postgres-collector.md#who-did-it) | The transaction is in the store whole, as the agent's action |

## If something goes wrong

| What you see | Cause | What to do |
|---|---|---|
| Every call is refused. The log says `no rule of the rules file is for this server` | The rules file has no rule with this `service` | Add a rule. The server reads the file again within 10 seconds |
| The log says `rules not reloaded: the previous version stays in use` | The new rules file has an error | Run `esmcp -config FILE -check`: it says what is wrong |
| `the limits are in the rules file now (policy)` at start | The settings are from an earlier version | Move the limits to the rules, as the message shows |
| `the role of the MCP server is not its own: …`, at start or at every call, reads too | The role can do more than it was granted, or another role can become it. The usual case is a new `SECURITY DEFINER` function | Take away the right that the message names ([Rights added later](postgres-collector.md#rights-added-later)). The calls go on without a restart |
| `the database is unreachable: the role of the server is checked when a connection is made` | The database did not answer at start | Nothing, if the database comes back: the server listens all the same |
| `the head of the gateway's chain … lies in the directory of the receipts file` | `head` is in the receipts folder | Name a file in another folder that only the server writes |
| `the head of the gateway's chain … cannot be written` | The folder of `head` does not exist: the server does not make it. Or it is read-only, like the folder of the key under the systemd unit or in Docker | Make the folder for the user of the service, or set `head` to a path the server may write |
| `the receipts file is kept by a server of another system` | Two servers share one file | Give each its own `receipts` |
| `unsupported startup parameter: extra_float_digits` | `dsn` leads to PgBouncer, and `pooler` is not set | Set `"pooler": true`. Do not use `ignore_startup_parameters`: the pooler would drop the settings silently |
| `the connection pooler has most likely no free connection for it` | The pool of the role is not larger than `pooler_actions` | Raise `default_pool_size`, or lower `pooler_actions` |
| `8 other actions have been running in the database for 1m0s, and this server runs no more at once` | Long actions of other agents hold all places | Try later. If it happens often, raise `pooler_actions` and the pool together |
| `other agents have held all the connections of this server to the system for a minute: nothing was done` | More agents than half of `max_connections` run long calls at once | Try later. If it happens often, raise [`max_connections`](#many-agents-and-the-connections-of-the-database) |
| `the server asks for the password in clear text over an unencrypted connection: refused` | `password` in `pg_hba.conf`, and no encryption | `sslmode=require` or `verify-full`, or `scram-sha-256` on the database server |
| `401` in the client | The token is not on the users file, `access` lacks this service, or the line in `agents` is gone | See the server's log: it names a person it knows. Then [People and tokens](people-and-tokens.md) |
| `MCP tool call requires approval` in Codex | `codex exec` asks nobody | `default_tools_approval_mode = "approve"` ([Codex](#codex)) |
| An agent gives up on long actions | The timeout of the client is shorter than `statement_timeout` | Raise it in the client (Codex: `tool_timeout_sec`) |
| The agent says that an action `may have been committed` | The connection broke during `COMMIT`, or the database did not answer in time | Look at the transaction before anybody repeats the change. `actions` shows the outcome later, if the database can tell it |
| `a service serves the network mode: set listen` | A Windows service with settings for stdio | Set `listen` |

## Limits of the server

- The limits stop only actions that go through `esmcp`. A change past the server is seen after its commit, by [the collector](postgres-collector.md).
- The limit of actions a minute works on one machine. In the network mode all agents go through one.
- The agent named in the receipts is whoever holds the token. A personal token given to a colleague, or copied from an employee's computer, names the employee.
- Over stdio a client that gives up on a call does not stop it. The call runs to its end within `statement_timeout`, and an action may commit; `actions` shows its outcome. On SIGTERM, Ctrl+C or a closed terminal (SIGHUP) the server lets the call in progress finish and write its outcome, and then exits. A client that dies in the middle does not take the server with it.
- An answer of `query` waits for a client that reads slowly, with no time limit. So an agent with a token can hold memory that way: up to 16 answers at once.
- The text of a database error in the answer to `query` is kept to its first 8 KiB for each field, because PostgreSQL repeats in an error what it was given.
- A `COMMIT` that the database does not answer within `reply_timeout` ends as `unknown`, like a broken connection. With `reply_timeout` off the call waits until TCP gives up.
- An agent that needs to change the schema of a database needs another path: only `SELECT`, `INSERT`, `UPDATE`, `DELETE`, `MERGE` and `VALUES` go through.

## See also

- [Rules](rules.md): who may do what, one file for the gateway and all servers
- [Approvals](approvals.md): a person decides about large changes
- [What agents read](reads.md): how to bound reads
- [The collector's postgres input](postgres-collector.md): what the store keeps, and the alerts
- [Gateway receipts](receipts.md): the format of the receipts and how to check them
