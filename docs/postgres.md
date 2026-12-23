# PostgreSQL and an MCP server for an AI agent

[← README](../README.md)

An AI agent works on a PostgreSQL database through an MCP server, and every change to the tables you name reaches the store: the agent's own actions whole, with the rows before and after, so that they can be undone, and every other change as a fingerprint. People get alerts, and an operator undoes an action with two commands. This is new in v0.6.0. This page is the overview; the full reference, with the reason for every rule and the record of every review finding, is in Russian: [experiments/pg-undo](../experiments/pg-undo/README.md).

```
AI agent
  → esmcp           the MCP server and the gateway: runs the agent's SQL in its own transaction, under its own role;
                    before the SQL a signed intent with the transaction's id, after it the outcome (receipt/v2)
  → PostgreSQL      observed, not changed: no triggers, no markers, no key of ours in the database
  → escollect       the "postgres" input: reads the database's log by logical replication (pgoutput)
                    and the gateway's receipts file
  → evidencestore   the transactions, with "subject_field": "xid"; the receipts as a source of their own
  → esundo          the operator: the inverse operations, checked against the database, in one transaction
```

## What it promises

**No transaction on the named tables gets past the store, whatever role it ran under, and whose it is comes from the gateway's signed receipt, not from the database.** The database log names no role, so the collector does not take "who" from the database at all.

- **A transaction named in a signed intent of the gateway** is kept whole: rows before and after, so that `esundo` can undo it. `esmcp` writes the intent with the transaction's id before the agent's SQL runs and before `COMMIT`, and the stream gives the transaction only after it, so the collector decides at its start. Before the intent it fences the id, so that the database cannot give it to another transaction after a crash ([the fence](#the-fence-of-the-transaction-id)). The intent is signed with the gateway's key, which lies with the gateway: not in the database, its log or its copies.
- **Any other transaction** on those tables — people, applications, someone who logged in with the server's role past the server — is kept as a fingerprint: id, commit time, tables, row keys, the kind of change and hashes of the old and the new row. No rows: it cannot be undone from the store, and `esundo` names the record that holds it. Fingerprints reach the store in packs: a pack leaves when it is full or a minute after its first transaction, so a change made past the server shows up in the store up to a minute later. With `"require_gateway": true` each such transaction raises the alert `not-via-gateway`, for a database where only the gateway writes.
- **The stream always starts from the replication slot**, and a transaction the store already holds is recognized and not written twice. A database restored from a copy, or a lagging replica that took its place, is seen (`db-rewound`), and the intents of the earlier history no longer decide anything: `esmcp` and `esundo` put the start time and the timeline of the database into every intent (`db_started`, `db_timeline`), so that the decision follows the database's own clock and history. A cluster that switches over to a replica holding everything the collector has read is not a rewind: see [A cluster with failover](#a-cluster-with-failover).
- **Loss is named.** A slot dropped or moved, or a log the database removed before the collector read it, becomes a sequence gap in the store's chain and the alert `gap`. A receipt missing from the gateway's chain, or an intent that is missing or came after its transaction, raises `receipts-gap` or `intent-missing`: that transaction went in as a fingerprint.

The roles of the database are the second line, not the first: `escollect -setup-sql` grants the server's role the right to write the named tables and the agent's own role only to read them, by an allow-list, and refuses roles that could get more through membership or ownership. There are more ways to grant rights in PostgreSQL than any check can list, so the promise rests on what the collector sees.

## The trust boundary

What this page promises holds within these bounds; whatever needs to break them is a limit, not a defect:

- **The gateway's key is out of the agent's reach, even for reading, and only the gateway and the collector write the receipts directory, the gateway's chain head and the collector's state.** They run as a user of their own, not the one the agent has a shell as (so in [`compose.yaml`](../compose.yaml)), or on a machine of their own: in the [network mode](#over-the-network) the agent's computer holds only its token. Whoever writes the receipts directory without the key cannot forge a receipt, but can take a line out and put it back, rewrite the file, or get around the server's limits before commit; the collector names much of that, not all.
- **A restore of the database from a copy is an event people know about.** The collector sees it and drops the earlier intents, but in rare combinations of a restore with a restart of the database, whose a transaction right after the restore was is worth checking.

## Try it in Docker

[`compose.yaml`](../compose.yaml) is a trial on one machine: PostgreSQL 17 with `wal_level=logical` and demo tables, the store, the collector and the MCP server.

```sh
docker compose up -d                        # the first start makes certificates, keys and passwords in ./state
docker compose run --rm -T --no-deps esmcp  # the MCP server over stdio: the command to give your MCP client
docker compose exec store esundo check -config /state/store/undo.json -xid N
docker compose exec store esundo apply -config /state/store/undo.json -plan undo-N.json -by NAME
```

- The first start (`deploy/docker/init.sh`) does what an installation does by hand: a demo CA and certificates, `evidencestore init`, the configs of every program, random passwords for the roles and the database setup SQL. A second start changes nothing. Each container gets only its own directory under `./state`.
- Alerts go to `./state/pg-index/alerts.jsonl` and the collector's log (`docker compose logs collector`); to people, with a `notify` section in `./state/collector/collector.json` (below).
- `./state/agent.txt` is a read-only connection for the agent itself. The files under `./state` belong to the programs' user in the containers (uid 10001) and are closed to others.
- Another PostgreSQL version: `PG_VERSION=14` to `18`, from scratch (`docker compose down -v && rm -rf ./state`).
- The CA is a demo one and the time-stamps come from the store's built-in service. A real installation: [Installing on hosts](install.md).

## The MCP server: esmcp

Tools: `query` (read; at most `max_rows` rows of the agent's rule, 200 by default, and at most 16 MB of them: the rest of the answer is not kept, and the result says `truncated`), `execute` (one statement in `sql`, or up to 100 in `statements`, run in order as one transaction; the answer has the number of the action, its transaction and outcome and what each statement did, and for an agent with limits `rows`, how many rows changed in all, with a `note` when triggers, cascades or `WITH` changed more of them than the statements report), `actions` (the agent's latest actions from its receipts, made in any of its sessions, undos and refused reads among them, with their transaction ids and outcomes), and `undo_preview` and `undo_apply` when the config has an `undo` section. Which of them an agent gets, and with what limits, says [its rule](#who-may-do-what-the-rules).

The server runs the transaction, and nothing is committed before its `COMMIT`. Each statement goes to the database wrapped in `PREPARE` over the extended protocol, so the database's own parser lets only `SELECT`, `INSERT`, `UPDATE`, `DELETE`, `MERGE` and `VALUES` through: `BEGIN`, `COMMIT`, `SET`, `DO`, `CALL`, `COPY` and schema changes are refused before anything runs. One statement that creates a table does pass that parser, `SELECT … INTO`: the server knows it by the database's answer (the tag `SELECT` with no description of rows) and rolls the action back, with the outcome `failed`. Every call starts with `DISCARD ALL`.

```json
{
  "dsn": "host=db user=esmcp_bot dbname=shop sslmode=verify-full",
  "agent": "support-bot",
  "receipts": "/var/lib/esmcp/receipts.jsonl",
  "key": "/etc/esmcp/esmcp.key",
  "pg_source": "pg-agent",
  "service": "pg-shop",
  "policy": "/etc/evidencestore/rules.json",
  "statement_timeout": "1m",
  "lock_timeout": "10s",
  "reply_timeout": "75s"
}
```

| Limit | What it stops | What happens |
|---|---|---|
| `row_limit` of the rule | one action changes too many rows | rolled back before commit |
| `window_rows` per `window` of the rule | the agent splits a large change into parts within one window | the part that overflows the window is rolled back before commit |
| `actions_per_minute` of the rule | an agent in a loop | refused before the action reaches the database |
| `statement_timeout` | a query that hangs or waits on a lock | cancelled on the database server, the connection closed |
| `reply_timeout` | a database that stops answering without closing the connection (a frozen machine, a `COMMIT` that waits for a synchronous replica) | the connection closed; on `COMMIT` the outcome is `unknown`: `may have been committed`, people get `commit-unknown` |

`reply_timeout` is how long the server waits for the database to answer the queries it sends itself: `BEGIN`, its settings, the row count, `COMMIT`, the queries of the undo. By default it is `statement_timeout` plus 15 seconds; `"0s"` turns it off, and it is off when `statement_timeout` is `"0s"` and it is not set. The agent's own SQL is under `statement_timeout`: if the database accepts the cancel request and still does not answer, the connection is closed 5 seconds later.

Between what an agent may do alone and what it may not do at all there is a third way, [approval by a person](#approval-by-a-person). In each case above the agent is told not to split or retry and to call a person, the receipts keep the outcome and its cause, and the collector raises `refused` from the outcome receipt, so people learn about what did not happen in the database (an alert about the rate at most once a minute). Rows are counted by the database itself, from the statistics of the transaction, so changes made by triggers, cascades and inside `WITH` count. The limits are counted from the receipts file, shared by all of the agent's sessions.

A manager sees the actions, with their reasons, limits and undos, on the [manager's page](llm-gateway.md#what-agents-did-in-the-databases), when the server's receipts are named in the settings of `esview`.

The limits bound how much an agent changes and how fast, not what it sets out to do. An agent that splits a task into actions within the limit of one action, and waits for the window to free up before the next part, is refused nothing, though it is told not to split: in a live run on 8 December, Codex did so with 15 products under a limit of 10, while Claude Code asked a person. Each part is an action with its own receipt and reason. If a smaller pace is what you want, lower `window_rows` or lengthen `window`.

### Who may do what: the rules

`service` is the server's name and `policy` the rules file: the same file the gateway `esgate` reads for its routes ([Rules](llm-gateway.md#rules), [One file for the gateway and the databases](llm-gateway.md#one-file-for-the-gateway-and-the-databases)), one for the whole office. The rules of this server say who may only read, who may change data and with what limits:

```json
{
  "groups": [
    {"name": "devs", "departments": ["Разработка"]},
    {"name": "bots", "people": ["nightly-report"]}
  ],
  "rules": [
    {"service": "llm", "who": "*", "route": "/local"},
    {"service": "pg-shop", "who": "devs", "access": "write", "row_limit": 100, "window_rows": 1000, "window": "1h", "actions_per_minute": 5, "undo": true},
    {"service": "pg-shop", "who": "bots", "access": "read", "max_rows": 1000},
    {"service": "pg-shop", "who": "*", "access": "read"}
  ]
}
```

| Word | Meaning | Default |
|---|---|---|
| `access` | `read`: `query` and `actions` only; `write`: `execute` and the undo preview too | required |
| `max_rows` | rows one read gives, 1 to 100,000 | 200 |
| `row_limit` | rows one action may change, 1 to 1,000,000 | required with `write` |
| `approve_over` | rows one action may change without a person: more, up to `row_limit`, only with [an approval](#approval-by-a-person); `0` puts every change before a person | no approvals |
| `window_rows`, `window` | rows all actions of the agent may change in the window, which is 1m to 24h | required with `write` |
| `actions_per_minute` | actions a minute, 1 to 1,000 | 10 with `write` |
| `undo` | the agent may undo its own actions (`undo_apply`) | `false` |

- Nothing is allowed by default. The first rule of this server whose group (`who`) holds the agent decides; `"*"` holds everyone the server lets in. An agent no rule names is refused every call. Rule numbers are places in the file, counted over all services from 1, as for the gateway.
- A rule to write without `row_limit`, `window_rows` or `window` is an error of the file, and so is a word to write in a rule to read: the server does not start with such a file. So is a key twice in one object, in any case (`who` and `WHO`): a reader takes the two for one key and keeps the last.
- A file with no rule of this server is a good file: from its next read the server refuses every call (`no-rule`). That is how a database is closed to everyone without stopping its server: take its rules out of the file. `esmcp -check` says so (`no rule is for pg-shop: the server refuses every call until one is added`) with exit code 0.
- Whom a group holds: a person by name (`people`), by the department on the [users list](llm-gateway.md#who-sent-it-personal-tokens) (`departments`), or by the group the chat names them in (`service_groups`, for the gateway only). Agents of the config (`agents`) are known by name only; over stdio, the agent is the one the config names (`agent`).
- The tools an agent sees are those of its rule: with `read` the list has no `execute` and no undo tools, without `undo` no `undo_apply`, and the descriptions carry the limits of its rule. A call its rule does not allow is refused before it reaches the database. The refusal is a receipt with the cause `no-rule`, `read-only` or `no-undo` and what the agent tried, it raises no alert, and it is not counted against the limits.
- The receipt of every call names the rule that decided and the version of the file (`policy`: `rule`, `version`, the SHA-256 of the file's bytes); the [manager's page](llm-gateway.md#what-agents-did-in-the-databases) shows them next to the action.
- The file is read again without a restart, at a call, at most every 10 seconds, and the rule is looked up again at every call. A version with an error is not used: the previous one stays, and the server's log says what is wrong. `esmcp -config FILE -check` prints the rules of this server as it reads them (exit code 0 when the file is good, 1 when not); `-check -rules NEW` checks a new file before it replaces the old one. `esgate policy show` prints the rules of every service in the file, and `esgate policy can -name NAME` what one person may do in each of them, once the file has rules of the gateway too (`install-chat.sh` writes them); until then `esmcp -check` is the way to see them.
- The rights of the server's role in the database stay the second lock: which tables can be changed at all is the role's, the rules only narrow what an agent may do through it.
- The limits of earlier versions in the config (`action_row_limit`, `window_rows`, `window`, `actions_per_minute`, `max_rows`) are refused at start, with the rule to write in their place; the installers move them to the rules file themselves.

### Approval by a person

With `"approve_over": 50` in a rule to write, an agent changes up to 50 rows by itself, up to `row_limit` with a person's approval, and more than that not at all.

1. `esmcp` runs the action as usual, counts its rows with those of triggers and cascades, and rolls it back: `refused`, cause `needs-approval`. No transaction stays open while a person thinks, so nobody waits for its locks. The agent is given a number and a link, `action 20261222T144523Z-7c3472e981e2 waits for a decision at https://gate.office.example:8097/#20261222T144523Z-7c3472e981e2`, and told to pass them on to the person and to call again. With [the collector](#the-collectors-postgres-input), people get the same link in the alert `needs-approval`; for 1C and a system with an HTTP API `esmcp` sends it itself ([Alerts](http.md#alerts)).
2. A person opens the page of `esapprove` with their personal token. It shows who asks, the reason the agent gave, how many rows the action changes and the exact SQL, statement by statement. What the eye misses is marked: invisible characters and those that reverse the text, hundreds of blank lines, a word with letters of two alphabets. The person presses «Разрешить» (a text longer than the screen has to be scrolled to its end first) or «Запретить», with words for the agent if they like.
3. The agent repeats the call with the same arguments and `"approval": "20261222T144523Z-7c3472e981e2"`. That call waits for the decision ([how long](#how-long-a-call-waits)) and then goes on by itself: the change is made a second or two after the person allows it, and the agent gets its result, or the person's words when they denied it. If the agent has stopped waiting by then, the page gives a line to paste to it.
4. `esmcp` checks the decision before it opens a transaction, runs the action and commits it. The decision, a receipt signed by `esapprove`, goes whole into the `approval` field of the action's intent; who allowed it is in `approved`, and the [manager's page](llm-gateway.md#what-agents-did-in-the-databases) links the two actions.

What an approval is good for:

- **One run within 15 minutes.** An action that was rolled back does not spend it; one that was committed, or may have been, does. A request waits for a decision for 24 hours.
- **Exactly what the person saw**: the tool and the text of the statements (their SHA-256; the reason is not a part of it), for the agent that asked. If the action would now change more rows than the person was shown, it is rolled back and asked about again.
- **Not for oneself.** Nobody decides on the change of their own agent: of the agent that uses their token, or of one they answer for (`owner`). `esapprove` does not take such a decision, and `esmcp` would not follow it.
- A denial is final for its request, and the agent is told the person's words. An approval can be withdrawn until the agent has used it. The same change asked for again while the first request waits is not a second request, and no more than 32 requests of one agent wait at once: the next change is stopped without a request until people decide on some of them. A request the agent has made again (the approval ran out, or the change has grown) gives way on the page to the newer one. What `row_limit` or the window does not allow is refused, not put before a person. `undo_apply` needs an approval by the same rule as `execute`.

#### How long a call waits

- Up to an hour; `"wait"` in `approvals` of the server's config sets another time, from `"0s"` to `"24h"`. With `"0s"` calls do not wait: the agent is told to stop, and learns of the decision from the line the person pastes.
- Meanwhile no transaction is open, and the agent's other calls run as usual; up to 8 calls of one agent wait at once, and the next is answered at once. After the wait the person's token is checked again: access taken away while the call waited stops it.
- **Claude Code** waits for as long as the server says: over the network the server answers with a stream and a sign every 15 seconds that the call is alive. In an open session Claude Code moves a call that takes over two minutes to the background, goes on talking with the person, and tells the agent when the result is there.
- **Codex** drops a call after a minute unless its config says otherwise. `essetup`, `setup-client.ps1` and the hints of the installers write `tool_timeout_sec = 900` and the header `x-es-wait` with `600`: the server waits up to 10 minutes, and Codex up to 15, the change itself included.
- **Any other client** may say in the header `X-ES-Wait` how many seconds it stays on the line. Without it the server answers after 45 seconds that nobody has decided yet, since many clients drop a call after a minute; the request goes on waiting, and the agent may call again in the same way.
- A client that cancels the call or closes the connection ends the wait: nothing runs unnoticed. The request stays on the page, and its approval is good for the next call with its number.

#### Setting it up

On the office server, one run of the installer of the MCP server does it, with a new server or with one that is there:

```sh
./install-mcp.sh --name pg-shop --approve-over 50 --approvers petrova          # Linux, as root
.\install-mcp.ps1 -Name pg-shop -ApproveOver 50 -Approvers petrova             # Windows, as administrator
```

- The script writes `approve_over` to the rules of the server that let people change data and have none yet; the `row_limit` of a rule stays, and rules the script adds for a new server get a `row_limit` of 1000 instead of 100. It refuses a number that is not less than `row_limit`, since nothing would ever be put for approval; in a [system with an HTTP API](http.md#approval-by-a-person), where an action changes one record, that leaves 0: every change waits.
- It sets up `esapprove`, one for all the servers of the machine: a service under its own user (on Windows, its own virtual account) with its own key, on port 8097 (`--approve-port`, `-ApprovePort`) with the certificate of the office server. The page reads the receipts of the servers and not the requests of the employees to the models; the servers read its decisions; neither writes to the other's. The next server with `--approve-over` joins the same page. `esapprove` of the release has to lie next to `esmcp`.
- `--approvers` are the people who decide. They get `approve` in their `access`, and those who see nobody's requests see all departments. A name that is not on the users file is added, and its token is printed once. The script says who decides, and warns when nobody does yet, or when the token of a person who decides is also the token their agent works with.
- The link the agents give people has the name of the server that `install-server.sh --name` recorded; on Windows, the first name of the certificate or `-ServerName`. When the name or the port changes, a run of the script gives the new link to all the servers of the page.
- A server set up this way stays so on later runs, also when its settings are written anew. To stop asking people, take `approve_over` out of its rule. The page is deleted with the last server; its key and the decisions stay.

By hand, for a machine of its own or other paths: `esapprove` is a service of its own with a key of its own; the manager's page only shows, and has no key to decide with ([`configs/esapprove.example.json`](../configs/esapprove.example.json), [`configs/systemd/esapprove.service`](../configs/systemd/esapprove.service)):

```json
{
  "listen": "0.0.0.0:8445", "tls_cert": "/etc/esapprove/tls.crt", "tls_key": "/etc/esapprove/tls.key",
  "users_file": "/etc/evidencestore/users.json", "service": "approve",
  "key": "/etc/esapprove/esapprove.key", "head": "/var/lib/esapprove/head/esapprove.head",
  "receipts": "/var/lib/esapprove/receipts/decisions.jsonl", "view_log": "/var/lib/esapprove/views.jsonl",
  "servers": [
    {"name": "Магазин (PostgreSQL)", "receipts": ["/var/lib/esmcp/receipts/receipts.jsonl*"], "gateway_key": "<esmcp -pubkey>"}
  ]
}
```

and `esmcp` gets a section that says whose decisions it follows:

```json
"approvals": {
  "receipts": "/var/lib/esapprove/receipts/decisions.jsonl",
  "gateway_key": "<esapprove -config FILE -pubkey>",
  "url": "https://approve.example.com:8445/",
  "wait": "1h"
}
```

`esapprove -config FILE -check` reads what a start reads — the settings, the key, the users file, the receipts of the servers — and prints who decides about whose agents (exit code 0 when all of it is good, 1 when not).

- Who decides: people of the [users file](llm-gateway.md#who-sent-it-personal-tokens) with `approve` in `access`, about the agents of the departments in their `sees` (`*`: all, also agents not on the list): `esgate users add -name petrova -department "Разработка" -access approve -sees "Разработка"`, or `esgate users access -name petrova -access llm,approve -sees "Разработка"` for a person who is on the list already: the token stays. The tokens of agents (`owner`) and of services that vouch for people do not decide.
- If a person who decides also works with an agent, give the agent an entry of its own with the person as its `owner`, without `approve`. An agent that holds the token of a person who decides can press the button itself, for somebody else's request.
- `esmcp` does not start with a rule that has `approve_over` and no section `approvals`. A server that is running takes such a rules file and refuses every change over `approve_over`, since nobody could decide: its log has an ERROR, the people of `notify` get an alert, and the agent is told to go to the administrator. After an edit of the rules `esmcp -config FILE -check` says whether they fit the settings of a server; it reads the server's key, the key in `approvals` and the users file too, and names a file that is not there yet or that it may not read. With the section, `esmcp` must know whose agent each one is: `owner` next to `agent` over stdio, and in every entry of `agents`.
- Each of the two programs reads the other's receipts, so they run on one machine or share the two folders; neither writes to the other's. `esapprove` refuses a key that is a server's, and `esmcp` its own key in `approvals`.
- The decisions are [receipts](receipts.md): steps `allow` and `deny`, `action` the number of the request, `body` with the server, the agent, what was shown (`sum`, `rows`), who decided (`by`, `token_id`) and their words. Send them to the store as a source of their own, like the receipts of `esmcp`. Who opened which request is in `view_log`.
- On Windows `esapprove` runs as a service like `esmcp` (`esapprove-windows-amd64.exe`; its log is `esapprove.log` next to the config by default).

For [a system with an HTTP API](http.md#approval-by-a-person) nothing is run and rolled back: the server reads the record and sends nothing, and the person sees each field with its present value and the new one.

What it does not do. The person sees the text and the number of rows, not which rows they are. Whoever holds the person's token, or controls the browser they are signed in with, decides for them. A decision cannot be forged without the key of `esapprove`, but whoever can write the file of decisions can take a line out of it: a withdrawal taken out leaves the earlier approval good until its 15 minutes are over, and the chain shows the gap. Keep the folder writable for `esapprove` only.

Checked on 22 December 2026 on PostgreSQL 16: Claude Code 2.1.355, with a stand-in model that asked for the calls, was stopped at 40 rows, called again with the number and waited; a person allowed it on the page in a browser, and the call that waited changed them: after 12 seconds in `claude -p`, and after 160 seconds in an open session, where the call had gone to the background and the agent was told of its result. Where such a call may break was tried with the same Claude Code: an answer that has not begun in 60 seconds, or a stream without signs for 5 minutes, ends it, and with a sign every 15 seconds a call of 400 seconds came through. `scripts/linux-check.py` sets the page up with `install-mcp.sh` on Ubuntu 24.04 with systemd and allows a live change of 120 rows there. In a live test with the collector (`TestLiveApproval`) an action over the limit with its cascades leaves the rows free for others while it waits, raises one alert, and goes into the store whole after the approval. On 23 December 2026 the same was done with Codex 0.172, a stand-in model asking for the calls: with the settings that `essetup` writes, a call waited 75 seconds for the person and made the change; without them the server answered after 45 seconds that nobody had decided yet, and nothing changed. And with a training 1C, where Claude Code changed nine rows after a person had allowed it. Not tried live: a change on Windows, where CI sets the page up with `install-mcp.ps1` and approves nothing.

### The fence of the transaction id

PostgreSQL gives a transaction its id without writing it to its log. When one of its processes crashes (the OOM killer, a fault in an extension), it restarts all of them and replays its log without a new start time, and the id of a transaction that had not written to the log yet goes to the next transaction that asks: a person's change would then be taken for the agent's action, verified as such, and offered for undo. So after the action's transaction has got its id and before the intent, the server commits a short transaction of its own on a second connection: its id is greater, it writes to the log (a non-transactional logical message with the prefix `evidencestore`) and waits for the log on disk (`synchronous_commit = local`, whatever the role's default). After it the database gives only greater ids, crash or not. The cost: one more round trip and one flush of the log per action (and per undo), and two connections per server instead of one — count them in `max_connections` and the role's connection limit. The role needs `EXECUTE` on `pg_logical_emit_message`, which every role has by default; a program that reads logical messages from the log sees one per action. If the fence fails, the action does not run: no intent, the transaction rolled back, and the agent is told why. `esundo apply` fences its undo the same way.

### Codex as the MCP client

```toml
[mcp_servers.esmcp]
command = "docker"
args = ["compose", "-f", "/path/to/evidencestore/compose.yaml", "run", "--rm", "-T", "--no-deps", "esmcp"]
startup_timeout_sec = 90
default_tools_approval_mode = "approve"
```

`codex exec` asks no one, so without `default_tools_approval_mode = "approve"` it refuses every tool call of the server ("MCP tool call requires approval"). Approving the tools of this server is safe to the extent of its limits: what the agent may do to the database is decided by `esmcp`, not by the client. Checked on 2 December 2026 with Codex 0.172.0.

### Through a connection pooler

With `"pooler": true` the `dsn` may point at PgBouncer, in session or in transaction pooling mode:

```json
{"dsn": "host=pgbouncer port=6432 user=esmcp_bot dbname=shop sslmode=verify-full", "pooler": true, …}
```

- Without it the server does not log in through PgBouncer at all (`unsupported startup parameter: extra_float_digits`): it sends its session settings as startup parameters, and a pooler refuses them. Do not work around that with `ignore_startup_parameters`: the pooler would drop the settings silently.
- With it the server sends no such parameters and keeps nothing in the session. Every call is one transaction, and inside it the server sets what it needs (`SET LOCAL`: the text format of values, the timeouts, its role and search path) and cleans the database connection the way `DISCARD ALL` does, at the start and again after the agent's statements, before `COMMIT`. So nothing the agent's SQL leaves (a session setting, an advisory lock, a prepared statement) reaches whoever gets that connection next, and nothing left by others reaches the agent's action.
- PgBouncer needs no settings for this. The pool belongs to the server's role: do not let other programs log in to the pooler with it.
- The limits, the timer that cancels a statement (the cancel request goes through the pooler), the receipts and the undo tools work the same. The check and the undo keep nothing in the session either: every query of theirs runs inside a transaction (the check in a read-only one that is rolled back), and each of those starts with the same cleaning and settings.
- The fence of the transaction id is a transaction of its own, cleaned and set up the same way, on a second client connection to the pooler.
- The collector does not go through a pooler: it reads the database log over a replication connection to the primary.

Checked on 28 November 2026 with PgBouncer 1.26.1 and PostgreSQL 17.12, in both pooling modes: [experiments/pg-ha](../experiments/pg-ha/README.md) (in Russian). The undo tools through a pooler were checked the same day with PgBouncer 1.24.1 and PostgreSQL 16.15 in transaction pooling mode (`POOLER=… experiments/pg-undo/run.sh`), not on that stand. Other poolers were not tried.

`key` is an Ed25519 key in PKCS#8 PEM (`esreceipt keygen`); `esmcp -config mcp.json -pubkey` prints its public key, which goes into the collector's `receipts.gateway_keys` and the store's `gateway_key` of the receipts source (to change the key later, see [Keys](receipts.md#keys)). The gateway keeps the head of its chain next to the key (`head`, by default `<key>.head-<16 hex>`): it must be writable, and not in the receipts directory, or the server refuses to start. Each server keeps a receipts file of its own: the head holds what the server's limits and the settling of cut-off actions count, folded by the server's own system, and a server of [1C](1c.md) on the file of a PostgreSQL server (or the other way round) is refused at start, with that advice.

### Over the network

By default the MCP client starts `esmcp` itself, on the agent's computer, so the gateway key and the password of the server's role have to be there too, next to an agent that may have a shell. In the network mode `esmcp` is one service on a server next to the database, under a user of its own: the MCP clients on the employees' computers (Windows included: nothing of ours runs there) reach it over HTTPS with a token, and the key, the password and the receipts stay on the server.

```json
{
  "dsn": "host=db01 user=esmcp_bot dbname=shop sslmode=verify-full",
  "listen": "0.0.0.0:8444",
  "tls_cert": "/etc/esmcp/tls.crt", "tls_key": "/etc/esmcp/tls.key",
  "users_file": "/etc/evidencestore/users.json", "service": "pg-shop",
  "policy": "/etc/evidencestore/rules.json",
  "agents": [
    {"name": "nightly-report", "token_sha256": "<esmcp -new-token>", "owner": "aigerim"}
  ],
  "receipts": "/var/lib/esmcp/receipts/receipts.jsonl", "key": "/etc/esmcp/esmcp.key", …
}
```

- Employees come in with their personal tokens from the [users file](llm-gateway.md#who-sent-it-personal-tokens), the one the gateway `esgate` reads: those whose `access` names this server's `service` (`pg-shop` here). The token that names a person to the gateway names them here too, so what they asked a model and what their agent then did in the database are under one name. The list is read again without a restart, at a call, at most every 10 seconds: a person taken off it, or this service taken off their `access`, gets `401` within 10 seconds. A person this server does not let in gets `401`, as a token nobody holds does, and the log names them.
- A client that is not a person, such as a nightly report, comes in with a token of its own from the users file, where its `owner` is the person who answers for it ([personal tokens](llm-gateway.md#who-sent-it-personal-tokens)): the same token works for the gateway, and its receipts name the agent and its `owner`. A server without a users file, or a client of this server alone, has them in `agents`: `esmcp -new-token` prints a token and its SHA-256 for `agents`, and the config holds only the hash; `"owner": "aigerim"` names the person here too. Such a token is revoked by removing its line and restarting the service. A server without `users_file` lets in `agents` only. The name of an agent and its token belong to it alone: a users file that gives either to a person this server lets in, or the token to anyone under another name, is refused (at start, the server does not start; later, the previous list stays in use without the people whose lines the refused one takes off or changes: a token revoked in the same edit stops working here as everywhere, and whoever the edit adds waits until the list is corrected). A bot may be on the list under its own name and token, to reach the gateway.
- Whose an action is comes from the token, not from what the client says about itself: the name goes into the receipts, the rules, the limits and the alerts; the department of the person, for the rules, comes from the users file. The clients of one employee (Claude Code, Codex, two windows of either) share the token, so here they are one agent: one connection to the database, one queue, one set of limits.
- Outside a loopback address `listen` needs `tls_cert` and `tls_key`: tokens, SQL and rows of the database go over it. A renewed certificate is taken without a restart. Issue it from the office CA, as for [`esgate`](llm-gateway.md), and keep the service reachable from the office network or a VPN only: the cloud model never calls it, the client on the employee's computer does.
- The endpoint is `/mcp`; `/healthz` answers `ok` without a token. Both eras of MCP are served, as over stdio: `2026-07-28` (every request carries its version, and `MCP-Protocol-Version`, `Mcp-Method` and `Mcp-Name` must match the body, or the answer is `400` with `-32020`) and `2024-11-05` … `2025-11-25` (with `initialize`, which issues an `Mcp-Session-Id`: it only scopes a cancel to its own session, and the server keeps no state behind it). Answers are single JSON objects; `GET` and `DELETE` get `405`. A request with an `Origin` header is refused (`403`) unless `allowed_origins` names it: command-line clients send none, and a browser does, so a web page open on an employee's computer is refused.
- Agents work at once, each with its own connection to the database; the calls of one agent go one at a time, as in one stdio session. At most 16 calls of one agent are on the server at once (being read, waiting or running): one more gets `429` without its body being read, so an agent cannot fill the service's memory with its own queue. The text of a database error is kept to its first 8 KiB per field: PostgreSQL repeats in an error what it was given. What is not bounded: an answer of `query` waits for a client that reads slowly with no time limit, so an agent with a token can hold memory that way (up to 16 answers at once). On stop, calls waiting in a queue get `503` and do not start; calls in progress run to their end. A connection idle for `idle_close` (5 minutes by default) is closed, and the next call opens a new one and checks the role again. All agents of the service keep one chain of receipts, with the agent named in every receipt; the limits are counted per agent, as before.
- A call the client gives up on is cancelled. A `2026-07-28` client cancels by closing the connection. A client of the earlier revisions sends `notifications/cancelled`, keeps the connection and gets `202` with no body: so does Claude Code, whose MCP client is the TypeScript SDK 1.x, when it gives up on a call. The cancel reaches calls of its own session only: two windows of one employee share a token and count their request ids from zero each. The agent's statement is cancelled in the database as on `statement_timeout`, the action rolls back, and its outcome is `failed` with the cause `cancelled` and how the client gave up, with no alert. A call still waiting for its turn leaves without starting, and leaves no receipt. The cancel works up to the action's `COMMIT`: a `COMMIT` already sent runs to its end, and so does an undo that has started applying. A broken connection counts as a cancel in the earlier revisions too, though they advise otherwise for the sake of resuming the stream: this server has no stream to resume, the answer could never reach the client, and an agent that does not learn about an action repeats it.
- The password of the server's role goes in `dsn` (`password=`) or in `PGPASSWORD`; the unit reads it from `/etc/esmcp/esmcp.env`. The collector reads the receipts file, so its `postgres` input runs on the same machine (it reaches the database over the network, as `esmcp` does). [`configs/systemd/esmcp.service`](../configs/systemd/esmcp.service) runs the service; [`configs/esmcp-network.example.json`](../configs/esmcp-network.example.json) is a full config.

Connecting the clients, once per employee, with the personal token the gateway already takes:

```sh
claude mcp add --transport http shop-db https://mcp.office.example:8444/mcp --header "Authorization: Bearer estk_…"
```

```toml
# Codex, ~/.codex/config.toml; the personal token in the environment variable ES_TOKEN, as for the gateway
[mcp_servers.shop-db]
url = "https://mcp.office.example:8444/mcp"
bearer_token_env_var = "ES_TOKEN"
# with approvals: a call waits for a person's decision, and Codex drops a call after a minute by default
http_headers = { "x-es-wait" = "600" }
tool_timeout_sec = 900
```

Checked on 5 December 2026 against PostgreSQL 16 with TLS: the official MCP clients for TypeScript (`@modelcontextprotocol/sdk` 1.32.2 with `initialize`, and `@modelcontextprotocol/client` 2.4.0 in both eras) and for Python (`mcp` 2.3.0) listed the tools and ran `query` and `execute`, an action over the row limit was refused; Claude Code 2.1.337 connected (`claude mcp list`: connected; with a wrong token: `HTTP 401`); Codex 0.174.0 took the config, and a live call needs a model login, which this check did not have. The receipts of all calls verify with `esreceipt verify`, and the live test with the collector (`TestLiveMCPOverHTTPS`) finds each agent's action whole under its own name. Cancelling, with a tool timeout of 2 seconds against `pg_sleep(8)`: `@modelcontextprotocol/sdk` 1.32.2 and `mcp` 2.3.0 sent `notifications/cancelled`, `@modelcontextprotocol/client` 2.4.0 on `2026-07-28` closed the connection; each time the statement left the database within a tenth of a second, the row stayed as it was, and the next call went through.

Checked on 9 and 10 December 2026 with real models ([Testing](testing.md)). `esmcp.exe` on a Windows 10 PC ran in the network mode on a loopback address, with the users file of the gateway, and took Claude Code 2.1.340 and Codex 0.175.0 with their personal tokens. `esmcp` on Linux ran with TLS and took Claude Code 2.1.282 and Codex 0.172.0. The agents read and changed the database. A person undid an action of Claude Code with `esundo`. Bundles of each action with its transaction verified.

With a users file, on 6 December 2026: Claude Code 2.1.282 (`--mcp-config` with `Authorization: Bearer ${ES_TOKEN}`) and Codex 0.172.0 (`bearer_token_env_var`) called `query` and `execute` with the personal token the gateway took from them, against a stand-in model that asked for the calls; the receipts of `esmcp` name the person, as the gateway's do, and the collector took both transactions whole with their intents. A person without `pg-shop` in `access` got `401`, and the bot's token from `agents` still worked.

### On Linux in one run

On the office server that [`install-server.sh`](llm-gateway.md#on-linux) set up, `install-mcp.sh` (next to it in [`deploy/linux/`](../deploy/linux)) installs a server in one run. As root, in the folder with `esmcp` (or `esmcp-linux-amd64`):

```sh
./install-mcp.sh --name pg-shop --settings pg-shop.json --title "Склад (PostgreSQL)"
./install-mcp.sh --name 1c-trade --settings 1c-trade.json --port 8445 --title "1С Торговля"
```

- `--settings` is a file with what only the office knows, in UTF-8: the database (`dsn`), 1C (`"system": "1c"` and the section `1c`) or [a system with an HTTP API](http.md) (`"system": "http"` and the section `http`, whose description and keys the script copies next to the settings), such as `{"dsn": "host=127.0.0.1 user=esmcp_bot password=… dbname=shop sslmode=disable"}`. The script adds `listen` (`--port`, 8444 by default; each server its own), the certificate and the users file of the office server, `service`, `policy`, `receipts` and `key`, and says which of these it replaced if the file had them. Delete the file once the server runs: it holds the password, and the script keeps its own copy, `/etc/evidencestore/esmcp/<name>/mcp.json`, readable by root and the service only.
- The rules: `policy` is the rules file of the gateway (`/etc/evidencestore/rules.json` if the gateway has none, which the script creates). If the file has no rule of this server, the script adds two at its end, at the first install (when the server's settings name no rules file yet) or with `--writers`: the people named by `--writers` (a comma-separated list, a group `<name>-writers` in the file) may change data with 100 rows an action, 1000 rows an hour (no fewer than the rows of an action) and 10 actions a minute (in a system with an HTTP API, one record an action and 50 an hour), and everyone else the server lets in may read. The rules of other services, and rules of this server that are already there, are never changed: edit them by hand ([Who may do what](#who-may-do-what-the-rules)). Rules of this server taken out of the file stay out on later runs, which say that the server refuses every call: that is how its database is closed. Limits of an earlier version in the settings go to the rule to write. A rules file with a key twice in one object is refused, not rewritten. The script checks the result with `esmcp -check`; if the server does not take it, the script puts the previous file and the server's previous settings back and stops. It prints the server's rules at the end.
- `--name` is the server's name in the `access` of the users file, in the service and its user (`esmcp-<name>`) and in its folders: lowercase letters, digits, `-` and `_`, up to 26. Employees come in with the personal tokens they have for the gateway: `esgate users add … -access llm,pg-shop`.
- `--approve-over 50 --approvers petrova` puts changes of more than 50 rows before a person, and sets up the page where they decide ([Approval by a person](#setting-it-up)).
- `--title` is how the manager's page calls the server, the name by default. The script names the server in `actions` of the page's settings and restarts `esview`; the receipts folder, `/var/lib/evidencestore/esmcp/<name>/receipts`, belongs to the page's group. A title the page already has for another server is refused before anything is written, and a page that does not start with the new server gets its settings back.
- `--loopback`: listen on `127.0.0.1` without TLS, for a trial with the agents on the same machine.
- At the end the script waits until the server listens, prints the state of the service and what the server wrote to the journal at this start: a database or a 1C it could not reach is named there, and the server listens all the same. It then prints the commands that connect Claude Code and Codex.
- Run again without `--settings`, it updates the program and keeps the settings; with `--settings` it writes them anew, keeping the port unless `--port` names another. `--remove` deletes the service and keeps the data, and the page goes on showing what the agents did. The firewall is not touched. A run that the script refuses halfway puts the server's settings and rules back and starts the server again with them if it was running.
- The program is one for all the servers of the machine: a new one stops all that run and starts them again at the end, also when the run stops halfway. The settings of the other servers written by an earlier version (without `policy`) move to the rules as this server's do, with a rule to read for everyone each of them lets in if the file has none of it, since the new program does not take the earlier settings; one whose settings do not pass `esmcp -check` keeps them as they were, and the script names it to run again with its `--name`.

A server on a machine of its own is set up by hand with [`configs/systemd/esmcp.service`](../configs/systemd/esmcp.service), as above.

### On Windows

`esmcp` also runs on Windows, from v0.9.0 (`esmcp-windows-amd64.exe`): on the Windows server of 1C ([1C:Enterprise](1c.md)), or next to a PostgreSQL that runs on Windows. Over stdio the MCP client starts it as on Linux; on a server it runs in the network mode as a service under its own virtual account.

On the office server that [`install-server.ps1`](llm-gateway.md#in-one-run) set up, `install-mcp.ps1` (next to it in [`deploy/windows/`](../deploy/windows)) installs a server in one run. In PowerShell as administrator, in the folder with `esmcp-windows-amd64.exe`:

```powershell
.\install-mcp.ps1 -Name pg-shop -Settings pg-shop.json -Title "Склад (PostgreSQL)"
.\install-mcp.ps1 -Name 1c-trade -Settings 1c-trade.json -Port 8445 -Title "1С Торговля"
```

- `-Settings` is a file with what only the office knows, in UTF-8: the database (`dsn`) or 1C (`"system": "1c"` and the section `1c`; [a system with an HTTP API](http.md#setting-it-up) is installed by hand on Windows so far), such as `{"dsn": "host=127.0.0.1 user=esmcp_bot password=… dbname=shop sslmode=disable"}`. The script adds `listen` (`-Port`, 8444 by default; each server its own), the certificate and the users file of the office server, `service`, `policy`, `receipts`, `key` and `log`, and says which of these it replaced if the file had them. Delete the file once the server runs: it holds the password, and the script keeps its own copy, readable by the service and the administrators only.
- The rules, as on Linux: the rules file of the gateway, or `C:\ProgramData\evidencestore\rules.json`, gets a rule to write for the people named by `-Writers` (with the same default limits) and a rule to read for everyone else, unless it already has rules of this server, at the first install or with `-Writers`; rules of this server taken out stay out. The service and the gateway are granted read on it. A rules file with a key twice in one object is refused. The script checks the result with `esmcp -check`; if the server does not take it, the script puts the previous file and the server's previous settings back and stops. It prints the server's rules at the end.
- `-Name` is the server's name in the `access` of the users file, in the service (`esmcp-<Name>`, under `NT SERVICE\esmcp-<Name>`) and in its folder, `C:\ProgramData\evidencestore\esmcp\<Name>`: lowercase letters, digits, `-` and `_`. Employees come in with the personal tokens they have for the gateway: `esgate users add … -access "llm,pg-shop"`.
- `-ApproveOver 50 -Approvers petrova` puts changes of more than 50 rows before a person, and sets up the page where they decide ([Approval by a person](#setting-it-up)).
- `-Title` is how the manager's page calls the server, `-Name` by default. The script names the server in `actions` of the page's settings, grants the page's account the receipts folder and restarts `esview`; a title the page already has for another server is refused before anything is written, and a page that does not start with the new server gets its settings back.
- `-Loopback`: listen on `127.0.0.1` without TLS and without a firewall rule, for a trial with the agents on the same machine. Otherwise the port is opened for `-Allow` (`LocalSubnet` by default).
- At the end the script waits until the server listens, prints the state of the service and what the server wrote to its log at this start: a database or a 1C it could not reach is named there, and the server listens all the same (the role is checked when a connection is made). It then prints the commands that connect Claude Code and Codex by hand; on an employee's machine `setup-client.ps1 -Mcp pg-shop:8444` does it for both ([On the developers' machines](llm-gateway.md#on-the-developers-machines)).
- Run again without `-Settings`, it updates the program and keeps the settings; with `-Settings` it writes them anew, keeping the port unless `-Port` names another. `-Remove` deletes the service and the firewall rule and keeps the data, and the page goes on showing what the agents did.
- A new program, as on Linux, stops all the servers of the machine that run and starts them again, also when the run stops halfway, and moves the earlier settings of the other servers to the rules.

The same by hand, for a server on a machine of its own (`NT SERVICE\esmcp`). In PowerShell as administrator, with `esmcp.exe` and `esreceipt.exe` (renamed from the release, as for the [gateway](llm-gateway.md#by-hand)) in the current folder:

```powershell
$d = "C:\ProgramData\esmcp"; $p = "C:\Program Files\esmcp"
New-Item -ItemType Directory -Force $p, $d | Out-Null
icacls $d /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"
New-Item -ItemType Directory -Force "$d\keys", "$d\receipts", "$d\log", "$d\tls" | Out-Null
Copy-Item esmcp.exe, esreceipt.exe $p
& "$p\esreceipt.exe" keygen -key "$d\keys\esmcp.key"
# mcp.json in $d: "listen", "tls_cert" and "tls_key" (in $d\tls), "receipts": "receipts/receipts.jsonl",
# "key": "keys/esmcp.key", "log": "log/esmcp.log", "service", "policy": "rules.json",
# the agents or the users file, and dsn or the section 1c; rules.json in $d (above)
& "$p\esmcp.exe" -config "$d\mcp.json" -check
New-Service esmcp -BinaryPathName "`"$p\esmcp.exe`" -config `"$d\mcp.json`"" -StartupType Automatic | Out-Null
sc.exe config esmcp obj= "NT SERVICE\esmcp"
sc.exe failure esmcp reset= 86400 actions= restart/60000/restart/60000/restart/60000
sc.exe failureflag esmcp 1
icacls $d /grant "NT SERVICE\esmcp:RX"
icacls "$d\mcp.json" /grant "NT SERVICE\esmcp:R"
icacls "$d\rules.json" /grant "NT SERVICE\esmcp:R"
icacls "$d\keys" /grant "NT SERVICE\esmcp:(OI)(CI)M"
icacls "$d\keys\esmcp.key" /grant "NT SERVICE\esmcp:R"
icacls "$d\receipts" /grant "NT SERVICE\esmcp:(OI)(CI)M"
icacls "$d\log" /grant "NT SERVICE\esmcp:(OI)(CI)M"
icacls "$d\tls" /grant "NT SERVICE\esmcp:(OI)(CI)RX"
New-NetFirewallRule -DisplayName esmcp -Direction Inbound -Protocol TCP -LocalPort 8444 -RemoteAddress LocalSubnet -Action Allow
sc.exe start esmcp
```

- As a service, `esmcp` serves the network mode only: a config without `listen` is refused. Its log goes to `log`, by default `esmcp.log` next to the config; a service that cannot open its log writes why to the Windows event log (Application, source `esmcp`).
- It refuses to start when its config (which holds the password of the role or of the 1C user) or the folder of the config, its key, `tls_key`, the receipts folder or the folder of its log is open to Everyone, Users, Authenticated Users, Guests, ANONYMOUS LOGON, INTERACTIVE, NETWORK, Domain Users or Domain Guests; the message names the `icacls` commands that close it. A users file is checked the same way: grant the service `R` on the file and `RX` on its folder, as for the [gateway](llm-gateway.md#by-hand).
- The password of the role or of the 1C user is `dsn` or `1c.password` in the config, which only the service and the administrators read, or `PGPASSWORD` or `ESMCP_1C_PASSWORD` in the service's environment (the multi-string value `Environment` under `HKLM\SYSTEM\CurrentControlSet\Services\esmcp`).
- On a stop, calls waiting in a queue get `503`, and calls in progress run to their end; the service asks Windows to wait as long as a call can take. A call cut off by a crash is settled at the next start, as on Linux.
- The lock of an agent's actions is `LockFileEx` on its lock file next to the receipts (`flock` on Linux), and the receipts file is recognized by its NTFS file id across a rename. Nothing rotates the receipts file on Windows: rename it to a name that starts with its own (`receipts.jsonl.1`), and the server and the collector follow the rename, as with `logrotate`.
- The collector that sends the receipts to the store reads `$d\receipts`: grant its account `(OI)(CI)RX` there. On the server of 1C one collector can send both the event log of 1C and these receipts, with a `sources` list in one config ([A collector host on Windows](install.md#a-collector-host-on-windows)); its account then reads both.

## Undo: esundo

```sh
esundo check -config undo.json -xid 749                         # the command from the alert: the plan, checked against the database
esundo apply -config undo.json -plan undo-749.json -by alice -reason "deleted by mistake"   # apply it
```

`-by` names who undoes and `-reason` why: both go into the undo's receipt, and the [manager's page](llm-gateway.md#what-agents-did-in-the-databases) shows them next to the action that was undone. `esundo` fetches the records of the transaction from the store and verifies them itself (`stamp`, `proof` and `verify` in `undo.json` are the commands it calls; one that does not finish in a minute is stopped, and the undo fails naming it), builds the inverse operations and compares every row with the database. `apply` writes its own signed intent before it changes anything, after [the fence](#the-fence-of-the-transaction-id) of its transaction's id on a second connection: an undo is an action too, kept whole, and it can be checked and undone. Exit codes: 0 done; 1 a bad call or a database error; 2 the undo cannot be built (a `TRUNCATE`, a table without `REPLICA IDENTITY FULL`, a transaction not whole); 3 a row changed after the check, nothing applied; 4 the connection broke during the undo's `COMMIT`, so it may be committed: look at the transaction first.

```json
{
  "dsn": "host=db user=undo_op dbname=shop sslmode=verify-full",
  "index": "/var/lib/escollect/pg-index/index.jsonl",
  "stamp": ["evidencestore", "stamp", "-config", "/etc/evidencestore.json"],
  "proof": ["evidencestore", "proof", "-config", "/etc/evidencestore.json", "-source", "pg-agent", "-dek"],
  "verify": ["esverify", "-store-key", "…", "-tsa-trust", "/etc/evidence/tsa-root.crt"],
  "receipts": "/var/lib/esundo/receipts.jsonl",
  "key": "/etc/evidence/esundo.key",
  "pg_source": "pg-agent"
}
```

The same section, under `undo`, gives the agent `undo_preview` and `undo_apply` in `esmcp`; then the agent can undo only actions from its own server's receipts, and only if its rule says `"undo": true`.

## The collector's postgres input

One `escollect` runs several sources, each with its own certificate, spool and input (`file`, `glob`, `postgres` or `onec`); a config without `sources` works as before:

```json
{
  "server": "https://store:8443", "ca": "ca.crt", "store_key": "…",
  "sources": [
    {"cert": "pg-agent.crt", "key": "pg-agent.key", "spool_dir": "spool-pg-agent",
     "postgres": {
       "dsn": "host=db user=evidence_tap dbname=shop sslmode=verify-full",
       "dir": "pg-index",
       "mcp_roles": ["esmcp_bot"], "roles": ["agent_bot"], "undo_roles": ["undo_op"],
       "tables": ["public.accounts", "public.orders"],
       "receipts": {"files": ["mcp/receipts.jsonl", "undo/receipts.jsonl"],
                    "gateway_keys": ["<esmcp -pubkey>", "<the key of esundo>"],
                    "source": "pg-agent"},
       "alert_rows": 500}},
    {"cert": "agent-mcp.crt", "key": "agent-mcp.key", "spool_dir": "spool-agent-mcp", "file": "mcp/receipts.jsonl"},
    {"cert": "undo-op.crt", "key": "undo-op.key", "spool_dir": "spool-undo-op", "file": "undo/receipts.jsonl"}
  ]
}
```

- `dsn`: a role with `REPLICATION`; `slot` and `publication` default to `evidence_tap` and `evidence_pub`. `dir` holds the index (`index.jsonl`: which transaction went under which record numbers; `esundo` and `esmcp` read it), `alerts.jsonl` and `slot.json`; by default the source's `spool_dir`.
- `tables`: the tables (`schema.table`) under watch. `mcp_roles`, `roles`, `undo_roles`: the roles of the MCP servers, of the agents' direct read-only access and of `esundo`.
- `receipts`: the gateways' receipts files and their public keys; `source` is the name the intents refer to (`pg_source` of `esmcp` and `esundo`). Without the section there is no gateway: every transaction is kept whole, and the records do not say whose it is.
- `require_gateway`, `alert_rows` (the threshold of `mass-change`), `canaries` (rows whose change raises `canary`), `down_after` (1m), `status_every` (5s), `slot_alert_mb`, `notify`.

`escollect -config collector.json -setup-sql` prints the SQL that prepares the database: the roles and their rights by an allow-list, `REPLICA IDENTITY FULL` on the tables and the publication. Among the rights of the MCP roles is the use of the sequences behind the tables' columns (`serial`, `DEFAULT nextval(…)`): without it a new row is refused with `permission denied for sequence`. Run it as a superuser, and again after adding tables or partitions, and after an update of `escollect` from v0.9.0 or earlier, which left the sequences out. It needs PostgreSQL 14 or newer with `wal_level=logical`; `pgoutput` is built in. The receipts files go to the store as sources of their own (`"content_type": "receipt/v2"`, see [Gateway receipts](receipts.md)), so the intents and outcomes are evidence too, and `esverify -linked` checks an action's receipts together with the bundle of its transaction.

A right granted after `-setup-sql` counts too. `esmcp` checks its role on every new connection, and a role that can do more than it was granted stops it: every call is refused, reads too, until the extra right is gone. The usual case is a `SECURITY DEFINER` function added later: `CREATE FUNCTION` lets `PUBLIC` call it, and through it the agent's SQL would run as the function's owner. Revoke it (`REVOKE EXECUTE ON FUNCTION … FROM PUBLIC`, then grant it to the roles that need it), and the calls go on without a restart. `esmcp` writes to its log when the refusals start and when they stop, every refusal is in its receipts, and the collector raises `role-not-own`.

## A cluster with failover

In a cluster managed by Patroni (or anything else that promotes a replica) the replicas are the cluster's business; `esmcp` and the collector only have to work in it. Three things are yours to set up.

**1. The address.** `dsn` of the collector, of `esmcp` and of `esundo` names the address the cluster gives for its current primary (a balancer that asks Patroni, a virtual IP, a DNS name), not a machine. The collector connects straight to it, not through a connection pooler. After a switchover both reconnect by themselves: the collector retries with growing pauses and raises `db-down` and `db-up`, `esmcp` opens a new connection on the next call. A login that gets no answer is given up after 15 seconds.

**2. The collector's replication slot must exist on the new primary.** A replication slot lives on one server; whether a replica has it is the cluster's setting:

- **Patroni:** declare the slot permanent in the cluster configuration (`patronictl edit-config`), before the collector first starts. Patroni then creates it on the primary and keeps a copy on the replicas:

  ```yaml
  slots:
    evidence_tap:        # "slot" of the collector's postgres input
      type: logical
      database: shop
      plugin: pgoutput
  ```

- **PostgreSQL 17 and newer without Patroni's slots:** create the slot yourself with `failover`, before the collector first starts (`SELECT pg_create_logical_replication_slot('evidence_tap', 'pgoutput', false, false, true)`); set `sync_replication_slots = on` and `hot_standby_feedback = on` on the replicas, with `dbname` in `primary_conninfo`; name the replicas' physical slots in `synchronized_standby_slots` on the primary, so that the collector never gets ahead of a replica. Three things to know:
  - A slot the collector creates itself, on its first start or after a loss, has no `failover` and is not synchronized.
  - The copy on a replica is ready only after the collector has read past the point the replica was made from. Check it on the replica: `SELECT synced AND NOT temporary FROM pg_replication_slots WHERE slot_name = 'evidence_tap'`.
  - After a failover the new primary sends nothing to the collector while `synchronized_standby_slots` names the slot of a replica that is gone: the collector is connected and gets no changes, and says so only when the log kept for the slot has grown to half its limit (`slot-lag`). Whoever promotes the replica clears or corrects the setting.

Without either, the slot is gone after a switchover. The collector then raises `gap`, the store records a gap in the numbering of the source, and the collector goes on from a new slot: what was committed in between is not in the store, and that is visible.

**3. Replication that does not lose commits.** With asynchronous replication a failover can drop the last transactions of the old primary. The cluster loses them, not the collector; if the collector had read them, they stay in the store, and the collector raises `db-rewound`. Synchronous replication (`synchronous_mode` in Patroni) keeps a failover from losing a commit the agent was told about.

**What happens at a switchover.** The collector asks the new primary for its timeline history. If the timeline the collector was reading is in it, and ended no earlier than the collector's place, nothing it has read is lost: it logs the switchover and reads on from the slot, without an alert. The slot on the new primary may be a little behind; a transaction the store already holds is not written twice. Otherwise the database went back: `db-rewound`, as before. Each intent of the gateway decides only a transaction of its own timeline (`db_timeline`), so an intent written on the old primary for a transaction that never reached the replica cannot claim the transaction the new primary gives the same number to. A gateway that does not write `db_timeline` into its intents gets the cautious rule: its intents read before the switchover no longer count, so its actions made between the switchover and the collector's reconnect are kept as fingerprints.

**What the agent is told when the primary goes away during an action.** Before `COMMIT`: `failed and was rolled back`, and it is. During `COMMIT`: `the action may have been committed … Do not repeat it`, the outcome `unknown` in the receipts and the alert `commit-unknown`; if the transaction did commit, the store holds it whole, as that action. The same through PgBouncer.

Checked on 28 November 2026 on PostgreSQL 17.12 with Patroni 4.1.5, HAProxy 3.0.11 and PgBouncer 1.26.1: a planned switchover and a killed primary under an agent's load, a primary that goes away during the agent's SQL and during `COMMIT`, and, without Patroni, a failover with PostgreSQL 17's own slot synchronization. The scenarios, with their numbers: [experiments/pg-ha](../experiments/pg-ha/README.md) (in Russian).

## Alerts

```json
"notify": {
  "undo_hint": "esundo check -config /etc/evidence/undo.json -xid {xid}",
  "to": [
    {"type": "telegram", "token": "123456:ABC…", "chat": "-1001234567890"},
    {"type": "slack", "url": "https://hooks.slack.com/services/T…/B…/…"},
    {"type": "json", "url": "https://alerts.example.com/hook"}
  ]
}
```

One message per transaction, with every cause, a summary of the change and the undo command. `slack` takes any compatible incoming webhook (`{"text": …}`), `json` gets `{"text": …, "title": …, "events": […]}`. An alert lands in `alerts.jsonl` with `fsync` first and is sent after: each target has its own queue, delivery is at least once, and after a long outage the old alerts go as one summary. The addresses are secrets and never reach the collector's log; only `https://`, or `http://` to the same machine.

| Alert | When |
|---|---|
| `mass-change` | at least `alert_rows` row changes in one transaction |
| `canary` | a row from `canaries` was touched |
| `not-via-gateway` | with `require_gateway`: a transaction without the gateway's intent |
| `forged-receipt` | lines of a receipts file not signed with the gateway's key |
| `receipts-gap`, `intent-missing` | a receipt of the gateway's chain is missing from the file; an outcome without its intent, or an intent that came after its transaction: the transaction went in as a fingerprint |
| `receipts-unreadable` | a receipts file cannot be read: the gateway's transactions go as fingerprints until it can |
| `truncate`, `identity` | the transaction cannot be restored whole from the log |
| `refused` | the MCP server stopped an action: rows, rate or time |
| `commit-unknown` | the connection of the MCP server to the database broke during `COMMIT` of an action: it may be committed, the agent was told not to repeat it. Also an action cut off in the middle whose outcome the database cannot tell (`cause: cannot-tell`, see [Limits](#limits)): it may be committed too |
| `needs-approval` | an action of an agent waits for [a person's decision](#approval-by-a-person): what it would change and the link to it. Once for each request |
| `role-not-own` | the MCP server refuses every call of an agent, reads too: its role can do more than it was granted. On the first refusal, then at most once a minute while the agent keeps calling; the calls go on by themselves once the extra right is revoked |
| `escaped` | the agent's SQL closed the server's transaction itself: what it changed may have been committed past the limits (a safeguard: `PREPARE` keeps this from happening) |
| `db-down`, `db-up` | no connection to the database for longer than `down_after`; it is back |
| `slot-lag`, `slot-ok` | the database keeps log for the slot: half and 80 % of its limit; released |
| `gap` | records lost: the slot was dropped, recreated or moved while the collector was away, or the database removed its log |
| `slot-unknown` | the collector's `slot.json` is gone, so whether the slot moved meanwhile cannot be told |
| `db-rewound` | the database went back: restored from a copy, replaced by a replica that lacks what the collector has read, another cluster, or a transaction below the collector's place that it does not hold; the gateway's earlier intents no longer count. A switchover to a replica that has everything is not one |
| `dropped` | an alert in `alerts.jsonl` too long to send (over 16 MiB): a short one goes in its place, naming the file and the byte where the alert lies |

The collector's `/metrics` (`metrics_listen`) shows every source, the slot, the log the database keeps for it and its limit, and the alert queues.

## Limits

The most important ones; all of them, with their causes, are in [experiments/pg-undo](../experiments/pg-undo/README.md) (in Russian), and those of the store in [Known limitations](limitations.md).

- The rules know a person by the name of their token and their department on the users list: a person moved to another department on the list gets the rule of the new one within 10 seconds. A refusal by the rules raises no alert: a manager sees it on the page.
- The limits stop only actions through `esmcp`. The agent's own role only reads; a write right granted to it after `-setup-sql` is a fingerprint and, with `require_gateway`, an alert after commit. The rate lock works on one machine: in the network mode all agents go through one.
- Over stdio a client that gives up on a call does not stop it: the call runs to its end within `statement_timeout`, and an action may commit; `actions` shows its outcome. Over the network it is cancelled up to `COMMIT` ([Over the network](#over-the-network)). Either way set the client's tool timeout longer than `statement_timeout` (Codex: `tool_timeout_sec`), or long actions are given up. On SIGTERM, Ctrl+C or a closed terminal (SIGHUP) the stdio server lets the call in progress finish and write its outcome, then exits (an MCP client closes the input and then sends SIGTERM); a client that dies in the middle does not take the server with it.
- The agent named in the receipts is whoever holds the token: a personal token given to a colleague or copied from an employee's computer names the employee ([personal tokens](llm-gateway.md#limits)).
- `pgoutput` gives a transaction after commit: an alert about a change made past the MCP server says what has already happened.
- Through `esmcp` the agent gets only `SELECT`, `INSERT`, `UPDATE`, `DELETE`, `MERGE` and `VALUES`: an agent that needs to change the schema needs another path.
- Triggers of the watched tables fire during an undo as they do for any change. A trigger that keeps other data in step both ways (a paid order takes the amount off a balance, an unpaid one puts it back) counts the amount again: checked on 6 December 2026, an undo of the agent's "order paid" left the balance higher by the order's sum. The undo is applied and its output names the table, the column and the number of rows that differ from before (`differs_from_before` in `undo_apply`): read it, and check such tables by hand. A trigger that writes to a table not in `tables` with `SECURITY DEFINER` rights writes there for the agent, and the store does not see that row: name every table the triggers write to in `tables`.
- The full rows of the gateway's transactions are personal data in the store. They can be erased by month (the month key), not per person.
- An action cut off between its intent and its outcome — the server killed or crashed, a panic in the call, a receipt that could not be written — gets its outcome from the database: at the next start of `esmcp`, in the background (in the network mode for everyone with such an action, people of the list included; if the database does not answer then, the server asks again, after 5 seconds at first and every 5 minutes in the end), or when the agent calls `actions` or makes its next action, in any of its sessions, the server asks for the status of its transaction (`pg_xact_status`) and writes `committed` with `rows_unknown` (the database does not keep the row count, so the window counts the action's limit) or `failed`, marked `settled`. If the database was started again or changed its timeline since the action (its machine crashed, it was restored from a copy, a replica took its place), the transaction id may name another transaction: the outcome is `unknown` with `cause: cannot-tell` and `rows_unknown`, marked `settled`, the server's log says so (ERROR), and the collector raises `commit-unknown` — check the transaction.
- The actions cut off and what every agent spent in the window are kept in the gateway's head next to its key and change with every receipt; the settling and the limits do not read the receipts file. Rotating the file (`mv`, `copytruncate`, compression, another directory), or a line copied into it, torn or cut out of it, changes neither. If the head is lost, `esmcp` rebuilds it from the current receipts file and says so in its log (WARN): an action cut off before a rotation is then not settled, and the window does not count what lies only in rotated files.
- The password does not go in clear text over an open network. When the database asks for it that way (`password` in `pg_hba.conf`) and the connection is neither encrypted nor to the same machine (a loopback address, a unix socket), `esmcp`, `esundo`, the collector and `esview` refuse to log in: use `sslmode=require` or `verify-full`, or `scram-sha-256` on the server. A SCRAM login counts only after the server has proved that it knows the password, and a server that names more than 10 million SCRAM iterations is refused (PostgreSQL uses 4,096).
- `actions` and the undo tools read the whole receipts file on every call, checking every signature: with hundreds of thousands of receipts in one file a call takes seconds. After a rotation the calls are fast again, but the agent's undo tools no longer find an action left in the rotated file; the operator's `esundo` goes by the transaction id and does not need the file.
- A `COMMIT` the database does not answer within `reply_timeout` ends as `unknown`, like a broken connection: whether it committed is for people to check. With `reply_timeout` off the call waits until TCP gives up.
- The index (`index.jsonl`) and the alerts file are not rotated.
- No ready-made Prometheus rules or dashboards; no mail or other channels than Telegram, Slack-compatible webhooks and your own address.
- A collector that saw a switchover with a version before the timeline mark keeps the gateway's actions as fingerprints until the new primary is restarted: its state holds a bound by the start time only.
- The live tests ran on PostgreSQL 16. On 24 November 2026 the trial ran under Docker (PostgreSQL 17): `docker compose up` from scratch, an action of an agent through the MCP server, its undo with `esundo check` and `apply`, a change made past the server kept as a fingerprint, a statement the server refuses, and the agent's own read-only connection refused a change. `scripts/docker-check-pg.sh` runs the same steps, and CI runs it on every push and before every release.
