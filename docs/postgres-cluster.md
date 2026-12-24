# A PostgreSQL cluster with failover

[← README](../README.md) · [All pages](README.md)

In a cluster a replica becomes the primary when the old primary goes away. Patroni, or another program that promotes a replica, takes care of that. The collector, `esmcp` and `esundo` have to go on working after the change. This page tells the administrator of such a cluster what to set up and what to expect. For a database on one server you do not need it.

On this page:

- [What you set up](#what-you-set-up): the address, the slot, the replication
- [The pooler in a cluster](#the-pooler-in-a-cluster)
- [What happens at a switchover](#what-happens-at-a-switchover)
- [When the primary goes away during an action](#when-the-primary-goes-away-during-an-action)
- [What to check](#what-to-check)
- [If something goes wrong](#if-something-goes-wrong)
- [Limits](#limits)

## What you set up

```mermaid
flowchart LR
  M["esmcp"] --> B["PgBouncer,<br/>if you have one"] --> A["address of<br/>the primary"]
  C["escollect"] --> A
  U["esundo"] --> A
  A --> P[("primary")]
  A -.->|after a switchover| R[("replica")]
  P -->|replication, with the slot| R
  %% The empty node at the end keeps GitHub's buttons off the last box.
  R ~~~ Z[" "]
  style Z fill:none,stroke:none
```

Three things are yours. The replicas themselves are the business of the cluster.

### 1. The address of the primary

`dsn` of the collector, of `esmcp` and of `esundo` names the address that the cluster gives for its current primary: a balancer that asks Patroni, a virtual IP or a DNS name. It does not name one machine. `host` takes one address, not a list.

The collector and `esundo` connect straight to this address, not through a connection pooler. `esmcp` may go [through PgBouncer](#the-pooler-in-a-cluster).

### 2. The collector's slot on the new primary

The database keeps its log for the collector in [a replication slot](postgres-collector.md#the-log-the-database-keeps-for-the-slot). A slot lives on one server. Whether a replica has a copy of it is a setting of the cluster. Take one of the two ways below, before the collector starts for the first time.

**With Patroni.** Declare the slot permanent in the configuration of the cluster (`patronictl edit-config`):

```yaml
slots:
  evidence_tap:        # "slot" of the collector's postgres input
    type: logical
    database: shop
    plugin: pgoutput
```

Patroni then creates the slot on the primary and keeps a copy on the replicas.

**With PostgreSQL 17 or newer, without the slots of Patroni:**

1. Create the slot yourself, on the primary, in the database with the tables. The last argument is `failover`:

   ```sql
   SELECT pg_create_logical_replication_slot('evidence_tap', 'pgoutput', false, false, true);
   ```

2. On the replicas set `sync_replication_slots = on` and `hot_standby_feedback = on`, and add `dbname` to `primary_conninfo`.

3. On the primary name the physical slots of the replicas in `synchronized_standby_slots`. Then the collector never gets ahead of a replica.

4. Start the collector, and check the copy on the replica. The answer must be `t`:

   ```sql
   SELECT synced AND NOT temporary FROM pg_replication_slots WHERE slot_name = 'evidence_tap';
   ```

   The copy is ready only after the collector has read past the point the replica was made from.

5. Tell whoever promotes a replica to clear or correct `synchronized_standby_slots` on the new primary. As long as the setting names the slot of a replica that is gone, the new primary sends nothing to the collector:

   ```sql
   ALTER SYSTEM SET synchronized_standby_slots = '';
   SELECT pg_reload_conf();
   ```

A slot that the collector creates itself, at its first start or after a loss, has no `failover`, and PostgreSQL does not copy it to the replicas.

**Without either way** the slot is gone after a switchover. The collector then raises `gap`, the store records a gap in the numbers of the source, and the collector goes on from a new slot. What was committed in between is not in the store, and that is visible.

### 3. Replication that does not lose commits

With asynchronous replication a failover can drop the last transactions of the old primary. The cluster loses them, not the collector. If the collector had read them, they stay in the store, and the collector raises `db-rewound`.

Synchronous replication (`synchronous_mode` in Patroni) keeps a failover from losing a commit that the agent was told about.

## The pooler in a cluster

If `esmcp` works [behind PgBouncer](mcp-server.md#behind-a-connection-pooler), let the pooler notice a switchover sooner. In its settings:

```ini
server_connect_timeout = 3
server_login_retry = 1
```

A connection that PgBouncer opens at the moment of the switch can stay without an answer. With the default of 15 seconds every agent waits for it.

## What happens at a switchover

1. The connections break. The collector tries again with growing pauses, up to 30 seconds. If the database is away for longer than `down_after`, it raises `db-down`, and `db-up` when the connection is back. `esmcp` opens a new connection at the next call. A login that gets no answer is given up after 15 seconds.

2. The collector asks the new primary for the history of its timelines and compares it with what it has read:

   | What the history shows | What the collector does |
   |---|---|
   | The timeline it was reading is there and ended no earlier than the collector's place | Nothing it has read is lost. It writes the switchover to its log and reads on from the slot, without an alert |
   | It is not there, or it ended earlier | The database went back. The collector raises `db-rewound`, and the earlier intents of the gateways no longer count |

3. The slot on the new primary may be a little behind. The database then sends some transactions again, and the collector does not write them twice.

**The ids of transactions.** The new primary may give the id of a transaction that never reached the replica to another transaction. An intent decides only a transaction of its own timeline (`db_timeline` in the intent), so the intent from the old primary cannot claim it. `esmcp` and `esundo` write `db_timeline`. For a gateway that does not, a careful rule holds: its intents that were read before the switchover no longer count. So its actions between the switchover and the moment the collector is back are kept as fingerprints.

## When the primary goes away during an action

| When | What the agent is told | What is in the database |
|---|---|---|
| Before `COMMIT` | `failed and was rolled back` | Nothing has changed, and the agent may try again |
| During `COMMIT` | `the action may have been committed … Do not repeat it` | The change may be there. The receipts have the outcome `unknown`, and people get the alert `commit-unknown`. If the transaction was committed, the store holds it whole, as this action |

It is the same through PgBouncer.

For the operator's undo see [After a failover or a restore](undo.md#after-a-failover-or-a-restore).

## What to check

Try a planned switchover before the agents start to work:

1. Before the switchover, look at the slot on the replica:

   ```sql
   SELECT slot_name, plugin, wal_status FROM pg_replication_slots WHERE slot_name = 'evidence_tap';
   ```

   One row must come back. With the slots of PostgreSQL 17 use the query of step 4 [above](#2-the-collectors-slot-on-the-new-primary).

2. Switch over, with Patroni for example by `patronictl switchover`.

3. Read the log of the collector. A good switchover is one line:

   ```
   the database cluster switched over to another server, and everything the collector has read is in its history
   ```

   There must be no alert `gap` and no `db-rewound`.

4. Let an agent change a row through `esmcp`, and run `esundo check -xid N` for its transaction. The output must name the action of the agent. So the transaction is in the store whole, not as a fingerprint.

After a primary has crashed, also look at the actions with the outcome `unknown`. The alerts `commit-unknown` name them.

## If something goes wrong

| What you see | Cause | What to do |
|---|---|---|
| `gap` right after a switchover | The new primary had no slot of the collector | Set up [the slot](#2-the-collectors-slot-on-the-new-primary). The store does not have the changes of that time: look for them in the database |
| After a failover the collector is connected, and no changes arrive. Later `slot-lag` comes | `synchronized_standby_slots` names the slot of a replica that is gone. The collector notices it only when the log kept for the slot has grown to half its limit | Clear or correct the setting on the new primary |
| `db-rewound` after a failover | The replica lacked transactions that the collector had read | This is what asynchronous replication may do. The lost transactions are still in the store. To avoid it, use synchronous replication |
| `synced AND NOT temporary` stays `f` on the replica | The collector has not read past the point the replica was made from | Start the collector and let some changes through. Then check again |
| Every agent waits for 15 seconds after a switchover | PgBouncer waits for a connection that will not be answered | [The pooler in a cluster](#the-pooler-in-a-cluster) |

## Limits

- A slot of its own on the new primary is a setting of the cluster. The collector cannot make it there.
- If a collector older than v0.8.0 has seen a switchover, its state knows only the start time of the database. After the update it keeps the actions of the gateway as fingerprints until the new primary is restarted.
- This was checked with Patroni, HAProxy and PgBouncer, and with the slot synchronization of PostgreSQL 17 without Patroni. A failover that loses commits was not tried ([What is not tested](testing.md#what-is-not-tested)).

## See also

- [The collector's postgres input](postgres-collector.md): the slot, the alerts and the settings
- [The MCP server: behind a connection pooler](mcp-server.md#behind-a-connection-pooler)
- [Undo: esundo](undo.md)
- [Testing](testing.md): what was run on a cluster under load
