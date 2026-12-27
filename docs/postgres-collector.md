# The collector's postgres input

[← README](../README.md) · [All pages](README.md)

The collector `escollect` reads the log of a PostgreSQL database and sends the changes of the tables you name to the store. It also writes to people in Telegram, in Slack or to an address of yours when something is wrong. This page is for the administrator who sets it up next to [the MCP server](mcp-server.md), and for whoever has got an alert and wants to know what to do.

On this page:

- [What it keeps](#what-it-keeps)
- [What you need](#what-you-need)
- [Set it up](#set-it-up)
- [Prepare the database](#prepare-the-database): [what the script does](#what-the-script-does), [what it refuses](#what-the-script-refuses), [when to run it again](#when-to-run-it-again), [rights added later](#rights-added-later)
- [Settings](#settings)
- [Who did it](#who-did-it)
- [Alerts](#alerts): what each means and what to do
- [Send the alerts to people](#send-the-alerts-to-people)
- [The log the database keeps for the slot](#the-log-the-database-keeps-for-the-slot): [after a restore of the server from a copy](#after-a-restore-of-the-server-from-a-copy)
- [Files in `dir`](#files-in-dir)
- [Check that it works](#check-that-it-works)
- [If something goes wrong](#if-something-goes-wrong)
- [Limits](#limits)

## What it keeps

The collector reads the log by logical replication. It sees every committed transaction on the named tables, whatever role it ran under. It puts no triggers and no marks of its own into the database.

```mermaid
flowchart LR
  M["an agent,<br/>through esmcp"] -->|signed intent| R[("receipts file")] --> C["escollect"]
  M -->|SQL| D[("PostgreSQL")]
  P["people, applications"] --> D
  D -->|log| C
  C -->|alerts| H["people"]
  C --> S[("store")]
  %% The empty node at the end keeps GitHub's buttons off the last box.
  H & S ~~~ Z[" "]
  style Z fill:none,stroke:none
```

| Transaction | What goes to the store | Can it be undone? |
|---|---|---|
| An action of an agent through `esmcp`, or an undo by `esundo`: a signed receipt of this gateway names the transaction | The whole transaction: every row before and after | [Yes](undo.md) |
| Any other transaction on these tables: people, applications, somebody who logged in with the server's role past the server | A fingerprint: the transaction id, the commit time, the tables, the keys of the rows, the kind of each change, and a hash of the old and of the new row. No rows | No. `esundo` names the record that holds the fingerprint |
| Every transaction, if the settings have no section `receipts` | The whole transaction. The records do not say whose it is | Yes |

- **Fingerprints travel in packs.** A pack leaves when it is full (500 transactions, or 700 KB of compressed data), before the next whole transaction, or a minute after its first transaction. So a change made past the gateway shows up in the store up to a minute later. Its alert does not wait for the pack.
- **A loss is visible.** If the database removed a part of its log before the collector read it, the store records a gap in the numbers of this source, and people get the alert `gap`.
- **Nothing is written twice.** After a broken connection or a crash the database sends again what the collector had not confirmed. The collector recognizes a transaction that it already has.

## What you need

| What | Why |
|---|---|
| PostgreSQL 14 or newer with `wal_level = logical` | Only then can the log be read as rows. A change of `wal_level` needs a restart of the database. The output plugin `pgoutput` is built in |
| A limit in `max_slot_wal_keep_size`, for example `2GB` | Without a limit a stopped collector lets the log of the database grow until the disk is full. See [the log the database keeps](#the-log-the-database-keeps-for-the-slot) |
| A primary key on every watched table and partition | The undo finds a row by its key |
| Linux for the collector | This input is not available on Windows |
| Read access to the receipts files of `esmcp` and `esundo` | The collector learns from them whose a transaction is. So it runs on the machine where these files lie |
| A direct connection to the database | Replication does not go through a connection pooler. In a cluster, `dsn` names [the address of the current primary](postgres-cluster.md). The collector keeps two connections open |

## Set it up

1. **Name the sources in the settings of the store** ([Sources](configuration.md#sources)). The database is one source. Each receipts file is a source of its own, so that the receipts are evidence too.

   ```json
   {
     "sources": [
       {"name": "pg-agent", "content_type": "pg/before-images-v1", "subject_field": "xid", "retention_months": 1},
       {"name": "agent-mcp", "content_type": "receipt/v2", "subject_field": "action", "retention_months": 12,
        "gateway_key": "0000000000000000000000000000000000000000000000000000000000000000"},
       {"name": "undo-op", "content_type": "receipt/v2", "subject_field": "action", "retention_months": 12,
        "gateway_key": "1111111111111111111111111111111111111111111111111111111111111111"}
     ]
   }
   ```

   `"subject_field": "xid"` lets the store find the records of one transaction. `esverify -linked` then checks the receipts of an action together with the bundle of its transaction ([What a bundle proves](receipts.md#what-a-bundle-proves)). The numbers of months are an example: see [How long a month is kept](keys.md#how-long-a-month-is-kept).

2. **Create the user of the collector** and put the certificates next to its settings. The programs `escollect` and `esreceipt` are in `/usr/local/bin`, and you work as root. Each source has a certificate of its own from the CA that the store trusts, with the name of the source as its CommonName ([Sources](configuration.md#sources)). The user `escollect` must be able to read the certificates and their keys.

   ```sh
   useradd --system --user-group --no-create-home --shell /usr/sbin/nologin escollect
   install -d -o root -g escollect -m 0750 /etc/escollect
   ```

3. **Write the settings of the collector**, for example `/etc/escollect/shop.json`. One process serves all three sources.

   ```json
   {
     "server": "https://store.office.example:8443",
     "ca": "ca.crt",
     "store_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
     "metrics_listen": "127.0.0.1:9465",
     "sources": [
       {
         "cert": "pg-agent.crt",
         "key": "pg-agent.key",
         "spool_dir": "/var/lib/escollect/shop/pg-agent",
         "postgres": {
           "dsn": "host=db user=evidence_tap dbname=shop sslmode=verify-full",
           "dir": "/var/lib/escollect/shop/index",
           "mcp_roles": ["esmcp_bot"],
           "roles": ["agent_bot"],
           "undo_roles": ["undo_op"],
           "tables": ["public.accounts", "public.orders"],
           "receipts": {
             "files": ["/var/lib/esmcp/receipts/receipts.jsonl", "/var/lib/esundo/receipts.jsonl"],
             "gateway_keys": [
               "0000000000000000000000000000000000000000000000000000000000000000",
               "1111111111111111111111111111111111111111111111111111111111111111"
             ],
             "source": "pg-agent"
           },
           "alert_rows": 500
         }
       },
       {
         "cert": "agent-mcp.crt",
         "key": "agent-mcp.key",
         "spool_dir": "/var/lib/escollect/shop/agent-mcp",
         "file": "/var/lib/esmcp/receipts/receipts.jsonl",
         "from_start": true
       },
       {
         "cert": "undo-op.crt",
         "key": "undo-op.key",
         "spool_dir": "/var/lib/escollect/shop/undo-op",
         "file": "/var/lib/esundo/receipts.jsonl",
         "from_start": true
       }
     ]
   }
   ```

   Put your own values in place of these:

   | Value | Where it comes from |
   |---|---|
   | `store_key` | `evidencestore init` prints it |
   | The first key of `gateway_keys`, and `gateway_key` of `agent-mcp` in the store | `esmcp -config /etc/esmcp/esmcp.json -pubkey` |
   | The second key of `gateway_keys`, and `gateway_key` of `undo-op` in the store | `esreceipt pubkey -key /etc/evidence/esundo.key`, after you have [set `esundo` up](undo.md#set-it-up) |
   | `pg-agent` in `source` | The name of the database's source in the store. `pg_source` of `esmcp` and of `esundo` must be the same |
   | The password of `evidence_tap` | You set it when you prepare the database. It stands in `dsn` as `password=`, or in the environment variable `PGPASSWORD` |

   Without `esundo`, leave out its source, its receipts file and its key.

4. **[Prepare the database](#prepare-the-database)** with the script that the collector prints from these settings.

5. **Let the collector read the receipts.** Its user must be able to read both receipts files and their folders. With the systemd units of this repository:

   ```sh
   usermod -aG esmcp escollect
   chmod 750 /var/lib/esmcp/receipts
   install -d -g escollect -m 2750 /var/lib/esundo
   ```

   The first two lines let the collector read the receipts of `esmcp`: a folder that the server has made itself is closed to everybody else. The third makes the folder for the receipts of `esundo`. The files there get the group of the collector.

6. **Start the collector**, for example with the unit [`configs/systemd/escollect@.service`](../configs/systemd/escollect@.service) of the repository:

   ```sh
   cp configs/systemd/escollect@.service /etc/systemd/system/
   systemctl enable --now escollect@shop
   journalctl -u escollect@shop
   ```

   At the first start the log says `replication slot created: the server keeps its log for the collector from here`, and then `reading the database log`. Changes made before the first of these lines are not in the store.

   If the store does not answer yet, the slot is there all the same, and the collector waits for the store ([Collector](configuration.md#example-of-the-collectors-file)). The changes of that time come when it answers. If the store refuses the collector instead, the collector drops the slot it has just made and stops.

7. **[Check that it works](#check-that-it-works)**, and [send the alerts to people](#send-the-alerts-to-people).

## Prepare the database

The collector does not change the database itself. It prints a script, and a superuser of the database runs it.

1. Print the script and read it. Its comments are in Russian.

   ```sh
   escollect -config /etc/escollect/shop.json -setup-sql > setup.sql
   ```

2. Run it as a superuser, in the database with the tables:

   ```sh
   psql -v ON_ERROR_STOP=1 -U postgres -d shop -f setup.sql
   ```

   The script is one transaction. If it finds something it does not accept, it stops with `ERROR: evidencestore: …` and a hint, and nothing in the database has changed.

3. Give the new roles their passwords. The script creates roles without one.

   ```sql
   ALTER ROLE evidence_tap PASSWORD 'a long random one';
   ALTER ROLE esmcp_bot PASSWORD 'another one';
   ALTER ROLE undo_op PASSWORD 'another one';
   ALTER ROLE agent_bot PASSWORD 'another one';
   ```

   The agent must not know the passwords of `esmcp_bot` and `undo_op`. Whoever has them can write to the tables past the gateway.

### What the script does

| For | What it does |
|---|---|
| The roles in `mcp_roles` | Creates them if they are absent. Grants `SELECT`, `INSERT`, `UPDATE` and `DELETE` on the named tables and their partitions, and the use of the sequences behind their columns (`serial`, `DEFAULT nextval(…)`). Without the sequences a new row is refused with `permission denied for sequence` |
| The roles in `undo_roles` | Creates them. Grants the same rights on the tables, without the sequences |
| The roles in `roles` | Creates them. Grants only `SELECT`. A right to write that such a role had before is taken away |
| The roles in `mcp_roles` and `roles` | Sets default time limits: 60 seconds for a statement, 10 seconds for a lock, 5 minutes for an idle transaction |
| The role of the collector | Creates it with `REPLICATION` and without rights on the tables |
| The tables and their partitions | Sets `REPLICA IDENTITY FULL`, so that the log holds the old rows |
| The publication | Creates it anew with exactly these tables |
| `PUBLIC` | Takes away the right to end or cancel sessions (`pg_terminate_backend`, `pg_cancel_backend`): with it the agent's SQL could end the session of the server in the middle of an action. Members of `pg_signal_backend` keep the right. An application that needs it gets it for its own role. `Ctrl+C` in `psql` still works |
| What old versions left | Removes the schema `evidence` and the role `evidence_owner` |

### What the script refuses

| The error names | Why it stops | What to do |
|---|---|---|
| A table without a primary key | The undo finds rows by their key | Give the table a primary key, or take it out of `tables` |
| A virtual generated column (PostgreSQL 18) | PostgreSQL refuses `UPDATE` and `DELETE` on such a table with `REPLICA IDENTITY FULL` | Take the table out of `tables`, or make the column `STORED` |
| A role that is a superuser, may replicate or may create roles | Such a role can do anything | Name a new role |
| A role of the agent or of the server that is a member of another role | Rights come through the membership that the script does not know | Revoke the membership |
| Somebody who can become the role of the server | They could write to the tables past the gateway | Revoke that membership |
| A `SECURITY DEFINER` function, a foreign server, or a function or table of the system that the role can use | The agent's SQL runs with the rights of the server's role | Revoke the right, from `PUBLIC` too. Then grant it to the roles that need it |
| Something that a role of the agent or of the server owns | An owner changes and drops its objects past the log | Look at the object and drop it (`DROP OWNED BY …`). Do not `REASSIGN` it |
| A right to `TRUNCATE` or to create triggers on a watched table, or the ownership of one | Rows would go past the log | Revoke it, from `PUBLIC` too |
| A right of the agent's own role to write, on a table, a column or a view | The agent writes only through the server | Revoke it |
| Default privileges that would give such rights on new tables | A new partition would get them | `ALTER DEFAULT PRIVILEGES … REVOKE` |
| A right to `CREATE` in a schema or in the database | A function of the agent could stand in for one of the system | `REVOKE CREATE ON SCHEMA public FROM PUBLIC`. PostgreSQL 14 grants this right to everybody |
| A right to set a server parameter (PostgreSQL 15 and newer) | It could switch off triggers or the count of rows | Revoke it |

The rights are the second line of defence, not the first. PostgreSQL has more ways to grant a right than any check can list. So what this page promises rests on what the collector sees in the log.

### When to run it again

- After you add a table to `tables`, or a partition to a watched table. A partition made after the setup has no `REPLICA IDENTITY FULL`, and the collector raises `identity`.
- After an update of `escollect` from v0.9.0 or earlier: those versions left the sequences out.

The script grants `SELECT` on whole tables. If you had [closed columns to the agent](reads.md), close them again after each run.

### Rights added later

A right granted after the script counts too. `esmcp` checks its role on every new connection. A role that can do more than it was granted stops the server: every call is refused, reads too, until the extra right is gone.

The usual case is a `SECURITY DEFINER` function that somebody adds later. `CREATE FUNCTION` lets `PUBLIC` call it, and through it the agent's SQL would run as the owner of the function. Take the right away and grant it to the roles that need it:

```sql
REVOKE EXECUTE ON FUNCTION close_month(date) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION close_month(date) TO accounting;
```

The calls then go on without a restart. `esmcp` writes to its log when the refusals start and when they stop. Every refusal is in its receipts, and the collector raises `role-not-own`.

A right to write that somebody grants to the agent's own role (`roles`) does not stop anything. Each change made with it is a fingerprint and, with `require_gateway`, an alert after the commit.

## Settings

These keys stand in the section `postgres` of a source. The keys around it, such as `server`, `cert` and `spool_dir`, are on the page [Configuration](configuration.md#settings-of-the-collector). A relative path counts from the folder of the settings file.

| Setting | Type | Default | What it does |
|---|---|---|---|
| `dsn` | text | required | How to connect: [the keys of dsn](mcp-server.md#the-keys-of-dsn). The role has `REPLICATION` and is none of the roles below |
| `tables` | list | required | The watched tables, each as `schema.table` |
| `mcp_roles` | list | required | The roles of the MCP servers. They write to the tables |
| `roles` | list | none | The roles for the agents' own direct access. They only read |
| `undo_roles` | list | none | The roles of `esundo` |
| `receipts` | section | none | [The receipts of the gateways](#the-section-receipts). Without it every transaction is kept whole, and the records do not say whose it is |
| `require_gateway` | true or false | `false` | Raises `not-via-gateway` for each transaction without an intent. For a database where only the gateway writes. Needs `receipts` |
| `slot` | text | `"evidence_tap"` | The name of the replication slot. The collector creates the slot at its first start |
| `publication` | text | `"evidence_pub"` | The name of the publication that the script creates |
| `dir` | path | `spool_dir` of the source | The folder of [the index and the alerts](#files-in-dir) |
| `alert_rows` | number | `0`: off | Raises `mass-change` at this many row changes in one transaction |
| `canaries` | list | none | Rows that nobody has a reason to touch, for example `{"table": "public.accounts", "column": "id", "value": "3"}`. A change of such a row raises `canary`. The value is a text and is compared with the old and the new row |
| `down_after` | duration | `"1m"` | How long the database may be away before `db-down`. One second or more |
| `slot_alert_mb` | number | `0`: off | A threshold of your own for `slot-lag`, in megabytes, in addition to 50 % and 80 % of the limit of the database |
| `status_every` | duration | `"5s"` | How often the collector tells the database how far it has read while nothing changes. From `1s` to `30s`, and less than `wal_sender_timeout` of the database |
| `notify` | section | none | [Who gets the alerts](#send-the-alerts-to-people). Without it they are only in `alerts.jsonl` and in the collector's log |

Each role stands in one of the three lists only. A name of a role has 1 to 63 bytes.

### The section `receipts`

| Setting | Type | Default | What it does |
|---|---|---|---|
| `files` | list of paths | required | The receipts files of the gateways that write to this database: `receipts` of `esmcp` and of `esundo`. Each file once |
| `gateway_keys` | list | required | The public keys of these gateways, 64 hex characters each. How to change a key: [Keys](receipts.md#keys) |
| `source` | text | `"postgres"` | The name of the database's source in the store, as `pg_source` in the settings of `esmcp` and `esundo` |

The collector follows a receipts file through its rotation. It also reads a file that was renamed while the collector was stopped, if the file lies in the same folder and is not compressed. A path must name an ordinary file, not a link.

## Who did it

The log of a database does not name the role that made a change. So the collector does not take "who" from the database at all. It takes it from the receipts that the gateways sign:

1. `esmcp` writes a signed intent with the id of the transaction before the agent's SQL runs, and so before `COMMIT`. `esundo` does the same for an undo.
2. The database gives the transaction to the collector only after the `COMMIT`. By then the intent is in the receipts file.
3. The collector looks for an intent with this transaction id and checks its signature. If there is one, the transaction is kept whole, with the agent, the action and the reason. If there is none, it is kept as a fingerprint.

What follows from that:

- **The key that signs lies with the gateway.** It is not in the database, in its log or in its copies.
- **A person who logs in with the server's role is seen.** There is no intent for the transaction, so it becomes a fingerprint, with `require_gateway` also an alert. The fingerprint does not say which role it was.
- **One intent decides one transaction.** A database restored from a copy gives the same ids again. The gateways therefore put the start time and the timeline of the database into every intent (`db_started`, `db_timeline`), and [the fence](mcp-server.md#the-fence-of-the-transaction-id) keeps an id from being given twice after a crash.
- **After a restore the earlier intents no longer count** (`db-rewound`). In rare combinations of a restore with a restart of the database it is worth checking by hand whose a transaction right after the restore was.

`require_gateway` is for a database where only the gateway writes. In a database where people work in an application, each of their changes would raise an alert.

## Alerts

There is one message for each transaction, with every cause, a summary of the change and the command that shows the undo:

```
evidencestore, database shop: agent transaction 749
• canary: public.accounts: the canary row id=3 was touched (U)
• mass-change: 1173 row changes in one transaction (the threshold is 500)
action: 20261121T154707Z-1dd00158ac08, agent support-bot (receipt 21 of gateway esmcp) — reason given: "close inactive accounts"
changed: 1173 rows — public.accounts (updated 667, deleted 1); public.orders (inserted 1, deleted 503); public.docs (updated 1)
store records: 3–4
undo preview: esundo check -config /etc/evidence/undo.json -xid 749
```

The command is not shown for a fingerprint, for a `TRUNCATE` and for an undo.

### What an agent did or tried

| Alert | When it comes | What to do |
|---|---|---|
| `needs-approval` | An action of an agent waits for a person. The message says how many rows it would change and gives the link. Once for each request | Open the link and decide: [Approval by a person](approvals.md) |
| `refused` | The MCP server stopped an action: too many rows, too many actions a minute, too long. Or it stopped reads over the limit. Nothing has changed. For the number of actions the alert comes at most once a minute, for reads at most once a window | The agent was told to call a person. If the work is right, change the limit in [the rules](rules.md) or let a person do it |
| `mass-change` | One transaction made at least `alert_rows` row changes | Read the reason in the message. [Undo it](undo.md) if it is wrong |
| `canary` | Somebody touched a row from `canaries` | Find out who did it and why. The message names the action, if there is one |
| `commit-unknown` | The connection of the MCP server to the database broke during `COMMIT`. Or an action was cut off in the middle, and the database cannot tell how it ended (`cause: cannot-tell`). The change may be committed. The agent was told not to repeat it | Check the transaction. If it was committed, the store holds it whole, and `esundo check -xid N` finds it |
| `role-not-own` | The MCP server refuses every call of an agent, reads too, because its role can do more than it was granted. On the first refusal, then at most once a minute while the agent keeps calling | Take away the right that the message names: [Rights added later](#rights-added-later) |
| `escaped` | The agent's SQL closed the server's transaction itself. What it changed may be committed past the limits. This is a safeguard: the way `esmcp` runs SQL keeps it from happening | Check the transaction in the message and the ones after it. They come as fingerprints |

A refusal by the rules raises no alert, and neither does an approval that a person has denied. Both are in the receipts and on [the manager's page](manager-page.md).

### Changes past the gateway, and the receipts

| Alert | When it comes | What to do |
|---|---|---|
| `not-via-gateway` | With `require_gateway`: a transaction without the intent of a gateway | Find out who changed the rows. The message names the tables and the number of rows. The rows themselves are not in the store |
| `intent-missing` | The outcome of an action came without its intent, or the intent came after its transaction. The transaction is kept as a fingerprint | Find out who can write to the folder of the receipts: somebody took a line out while the action ran. It also happens when a file was rotated and compressed while the collector was stopped |
| `receipts-gap` | A receipt between two others is missing from the file | The same. The store keeps whatever it has read of them |
| `forged-receipt` | A receipts file has lines that no known key of a gateway has signed, or that a key has signed which the gateway no longer uses | Such lines decide nothing. A gateway that died in the middle of a line leaves one too. If you have given a gateway a new key, add it to `gateway_keys`. Otherwise find out who writes to the file |
| `receipts-unreadable` | A receipts file cannot be read. Until it can, the actions of the gateway are kept as fingerprints. A second alert says when the file can be read again | Look at the path and the rights: it must be an ordinary file that the user of the collector may read |

### The tables

| Alert | When it comes | What to do |
|---|---|---|
| `identity` | A table or a partition has no `REPLICA IDENTITY FULL`, so its changes cannot be undone. When the collector connects, and with a transaction on such a table. For transactions past the gateway once an hour for each table | [Run the script again](#when-to-run-it-again). The usual case is a partition made after the setup |
| `truncate` | Somebody emptied a table with `TRUNCATE`. The log does not hold the rows | Restore the rows from a backup. An agent cannot do this through `esmcp` |

### The database and the collector

| Alert | When it comes | What to do |
|---|---|---|
| `db-down`, `db-up` | There has been no connection to the database for longer than `down_after`. The connection is back | The message names the reason. The collector reads the changes later, as long as the database keeps its log |
| `slot-lag`, `slot-ok` | The log that the database keeps for the slot has reached 50 %, and again 80 %, of its limit, or your own threshold. The log is released | [The log the database keeps for the slot](#the-log-the-database-keeps-for-the-slot) |
| `gap` | Records are lost. The slot was dropped, made anew or moved while the collector was away, or the database removed its log. After [a restore of the server from a copy](#after-a-restore-of-the-server-from-a-copy) the alert says so | The store does not have the changes of that time: look for them in the database. Then find the cause: a collector that was stopped for too long, a limit that is too small, or [a cluster whose new primary has no slot](postgres-cluster.md) |
| `slot-unknown` | The file `slot.json` of the collector is gone. So nobody can tell whether the slot was moved meanwhile | Find out who removed the file. If the slot was moved, the changes in between are lost, and the store shows no gap |
| `db-rewound` | The database went back. It was restored from a copy, a replica that lacks what the collector has read took its place, or it is another cluster. The earlier intents of the gateways no longer count | If you restored the database, this is the expected alert. Otherwise find out who did. What the collector had read stays in the store |
| `dropped` | An alert was too long to send (over 16 MiB). A short one goes in its place | Read the long one in `alerts.jsonl`. The message names the byte where it starts |

1C and systems with an HTTP API have no such collector. For them `esmcp` sends the alerts itself: [Alerts](http.md#alerts).

## Send the alerts to people

Without this section the alerts are only in `alerts.jsonl` and in the log of the collector. Add the key `notify` to the section `postgres` (its other keys are left out here):

```json
{
  "postgres": {
    "notify": {
      "undo_hint": "esundo check -config /etc/evidence/undo.json -xid {xid}",
      "to": [
        {"type": "telegram", "token": "123456:ABC-example", "chat": "-1001234567890"},
        {"type": "slack", "url": "https://hooks.slack.com/services/T000/B000/example"},
        {"type": "json", "url": "https://alerts.office.example/hook"}
      ]
    }
  }
}
```

`undo_hint` is the command that the message shows to look at the undo. The program puts the transaction id in place of `{xid}`. The default is `esundo check -config undo.json -xid {xid}`.

| Key of a target | Type | Default | What it does |
|---|---|---|---|
| `type` | text | required | `telegram`: a message of a bot. `slack`: any incoming webhook that takes `{"text": …}`. `json`: your own address, which gets `{"text": …, "title": …, "events": […]}` |
| `token` | text | required for `telegram` | The token of the bot, from @BotFather |
| `chat` | text | required for `telegram` | The number of the chat, or `@channel`. The bot must be in the chat |
| `url` | address | required for `slack` and `json` | The address of the webhook. For `telegram`: your own Bot API server, if you have one |
| `name` | text | the `type` | The name of the target in the log, in the metrics and in the file `notify-<name>.json`. Two targets of one type need different names. Lowercase letters, digits, `-` and `_`, up to 32 |

How the alerts travel:

- An alert is first written to `alerts.jsonl` on the disk and then sent. If a target does not answer, the alert waits there. The collector goes on reading the database meanwhile.
- Each target has a queue of its own. One that does not answer does not hold back the others.
- Every alert arrives at least once. After a crash of the collector a message may come twice.
- After a long outage of a target the old alerts go as one summary, and the last ten one by one.
- A new target gets only the alerts that come after it was added.
- The addresses are secrets, because they hold keys. They never reach the log of the collector. An address starts with `https://`, or with `http://` if it is on the same machine.
- If the machine needs a proxy to reach the internet, set `HTTPS_PROXY` for the collector. Only the alerts use it.
- The metric `escollect_alerts_target_failing` is 1 while a target refuses its messages ([Monitoring](monitoring.md#the-collector)).

## The log the database keeps for the slot

PostgreSQL keeps its log for the collector in a replication slot, until the collector confirms what it has read. The collector confirms a transaction only after it has written it to its own spool on the disk.

| What happens | The log of the database | The collector |
|---|---|---|
| The store cannot be reached | Is released as usual | Goes on reading. Its spool grows instead |
| The store cannot be reached at the very first start | Grows, up to `max_slot_wal_keep_size` | Waits for the store, and raises `slot-lag` |
| The collector is stopped, or cannot reach the database | Grows, up to `max_slot_wal_keep_size` | Reads what it has missed when it is back |
| A transaction in the database stays open for long | Grows, though the collector keeps up | Raises `slot-lag` |
| The log reaches the limit | The database removes it at its next checkpoint. The changes are lost for the collector | Raises `gap`, leaves a gap in the numbers and goes on from a new slot |
| There is no limit (`max_slot_wal_keep_size = -1`) | Grows until the disk is full | Warns in its log when it connects |

- The limit decides how long the collector may be away without a loss.
- The collector asks the database every 10 seconds how much it keeps. `slot-lag` comes at 50 % and at 80 % of the limit, `slot-ok` when the log is below 40 % again. If there is no limit, or a large one, set a threshold of your own with `slot_alert_mb`. For it `slot-ok` comes below 80 % of the threshold.
- The metrics show the same numbers: [Monitoring](monitoring.md#the-collector).

**If you change the name of the slot or stop using the collector, drop the old slot.** Otherwise the database keeps its log for nobody. Stop the collector first:

```sql
SELECT pg_drop_replication_slot('evidence_tap');
```

### After a restore of the server from a copy

The server of the collector died and [came back from last night's copy](backup.md). The lost collector had read on after the copy and had confirmed it to the database, so the slot stands further than the copy knows. The restored collector goes on from the slot. The message of its alert `gap` names both places and the time of the copy.

- **The changes in between are in the store**, as far as the lost collector had sent them. They do not come a second time.
- **They cannot be undone from the new server.** `index.jsonl` does not know them, so `esundo` does not find an agent's action of that time. Undo by hand, with the rows from the store.
- **A change of an agent that comes right after the restore may be kept as a fingerprint** if its receipt was written by the lost server and is not in the copy.

A collector you installed by hand has to be told before its first start: [When the spool comes from an old copy](configuration.md#when-the-spool-comes-from-an-old-copy). Otherwise its alert blames a role with `REPLICATION`.

## Files in `dir`

| File | What it holds |
|---|---|
| `index.jsonl` | Which transaction lies under which record numbers of the store. `esundo` and the undo tools of `esmcp` read it. About 0.1 KB for a fingerprint and 0.3 KB for a whole transaction |
| `alerts.jsonl` | Every alert, one JSON line each |
| `notify-<name>.json` | How far the alerts have been sent to this target |
| `slot.json` | The slot, and the place the collector has confirmed. If it is gone, the alert `slot-unknown` comes |
| `receipts.json`, `receipts-spent.jsonl`, `receipts-alerted.jsonl` | How far the receipts are read, which intent has decided which transaction, and which outcomes are already handled |

The collector creates the folder and the files for its own user only. So `esundo` runs as that user or as root.

`index.jsonl` is not evidence. Without it the records of a transaction are found in the store by the subject `xid` ([One subject](bundles.md#one-subject)).

The files of the spool are on the page [Configuration](configuration.md#files-in-spool_dir).

## Check that it works

1. Look at the metrics. The value must be 1:

   ```sh
   curl -s http://127.0.0.1:9465/metrics | grep escollect_postgres_connected
   ```

2. Let an agent change one row through `esmcp`. Its answer has the id of the transaction. Then ask for the undo, which changes nothing:

   ```sh
   esundo check -config /etc/evidence/undo.json -xid 749
   ```

   The output names the agent, the action and the row ([Undo an action](undo.md#undo-an-action)).

3. Change one row past the gateway, for example in `psql`, and note the transaction id:

   ```sql
   BEGIN;
   UPDATE public.accounts SET note = note WHERE id = 1;
   SELECT pg_current_xact_id();
   COMMIT;
   ```

   After a minute `esundo check` for this id answers that the transaction `did not come through the gateway: the store keeps only its fingerprint`. With `require_gateway` the alert `not-via-gateway` has come at once.

4. To see an alert arrive, let the agent change more rows than its `row_limit`. The action is refused, nothing changes, and people get `refused`.

## If something goes wrong

| What you see | Cause | What to do |
|---|---|---|
| `wal_level is replica: logical decoding needs wal_level = logical (a restart)` | The database does not write what the collector needs | Set `wal_level = logical` and restart the database |
| `publication evidence_pub does not exist: run the script printed by escollect -setup-sql` | The script has not run in this database | [Prepare the database](#prepare-the-database) |
| `replication slot evidence_tap exists, but it is not a pgoutput slot` | A slot of another program has this name | Give the collector another name in `slot` |
| `the "postgres" input is not available on windows: run this source's collector on Linux` | This input is only for Linux | Run the collector on a Linux machine that can read the receipts files |
| The agent gets `permission denied for sequence …` | The script came from v0.9.0 or earlier | Print the script with the new `escollect` and run it again |
| Every action of the agent is kept as a fingerprint, with the alert `forged-receipt` | The key of the server is not in `gateway_keys` | Add what `esmcp -pubkey` prints, and restart the collector |
| Every action of the agent is kept as a fingerprint, and no alert speaks of the receipts | `source` is not the same as `pg_source` of `esmcp`, or the receipts file of this server is not in `files` | Correct the settings and restart the collector. The transactions of the time before stay fingerprints |
| `alert not delivered; it waits in the alerts file: check the notify settings (key, chat, address)` in the log | The target refuses: a wrong token, a bot that is not in the chat, a webhook that was withdrawn | Correct the target. The alerts that wait are then sent |
| The collector does not start and names `slot.json` | The file is damaged | Take it away and start again. The collector raises `slot-unknown` |
| The store says that the collector is silent, during one very large change | The collector reads a transaction in one go and sends nothing meanwhile | Wait: it catches up by itself |

## Limits

- **An alert about a change past the gateway comes after the change.** The database gives a transaction to the collector only after the commit. Before the commit only `esmcp` can stop something, and only for agents that go through it.
- **Tables that are not in `tables` are not watched.** If a trigger writes to another table, name that table too.
- **Changes of the schema are not in the log.** The collector sees rows, not `CREATE`, `ALTER` or `DROP`.
- **A superuser of the database can switch off the slot**, and whoever has the key of a gateway can sign in its name. Both are outside [the trust boundary](postgres.md#the-trust-boundary).
- **The rows in the store are personal data.** They can be erased by month, with [the key of the month](keys.md#destroying-a-months-key), not for one person.
- **A hash can give a value away.** If a row has few possible values, such as a flag or a status, somebody can try them all. The bodies in the store are encrypted, but whoever gets a bundle sees the hashes.
- **Alerts are not records in the store.** There is no proof that people were warned.
- **`index.jsonl` and `alerts.jsonl` are not rotated.**
- **The only channels are Telegram, webhooks compatible with Slack, and your own address.** There is no mail. The numbers of the collector are on [the graphs](graphs.md), and Prometheus has [ready alert rules](monitoring.md#alert-rules-for-prometheus) for them.
- **Text in Mattermost and Rocket.Chat is not escaped.** These programs show Markdown, so a reason that an agent gives may appear with formatting. For Slack the text is escaped.
- **The collector remembers the latest 200,000 intents.** If it falls behind the gateway by more actions than that, the older ones are kept as fingerprints.

## See also

- [Undo: esundo](undo.md): what to do after an alert about a wrong change
- [The MCP server](mcp-server.md): limits, receipts and the settings of `esmcp`
- [A cluster with failover](postgres-cluster.md): the slot on the new primary
- [Monitoring](monitoring.md#the-collector): the metrics of the collector
- [PostgreSQL and an MCP server for an AI agent](postgres.md): the overview and the trial in Docker
