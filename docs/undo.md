# Undo: esundo

[← README](../README.md) · [All pages](README.md)

`esundo` puts back the rows that one transaction changed in PostgreSQL. It takes the rows as they were before from the store, compares each of them with the database, and changes only the rows that nobody has touched since. This page is for the operator who has got an alert, or who sees a wrong action on [the manager's page](manager-page.md). An agent may also undo its own actions, if its rule says so.

For 1C and for systems with an HTTP API there is no undo.

On this page:

- [Undo an action](#undo-an-action)
- [Conflicts](#conflicts)
- [What the undo does in the database](#what-the-undo-does-in-the-database)
- [Set it up](#set-it-up)
- [Settings](#settings)
- [Commands and exit codes](#commands-and-exit-codes)
- [Undo by an agent](#undo-by-an-agent)
- [What cannot be undone](#what-cannot-be-undone)
- [Compare a row from a backup](#compare-a-row-from-a-backup)
- [Triggers](#triggers)
- [After a failover or a restore](#after-a-failover-or-a-restore)
- [If something goes wrong](#if-something-goes-wrong)
- [Limits](#limits)

## Undo an action

You need the id of the transaction. The alert has it, together with the whole first command. The manager's page and the receipts of the action have it too.

Run `esundo` as root, or as a user who may read the collector's `index.jsonl` and the key of `esundo`. The collector writes its files for its own user only.

1. **Check.** The command changes nothing. It builds a plan and compares it with the database.

   ```sh
   esundo check -config undo.json -xid 749
   ```

   ```
   fetched from the store and verified: 1 records
   transaction 749: 1 store records, 5 row changes
     action 20261121T154707Z-1dd00158ac08: gateway esmcp (receipt 21), agent support-bot, tool execute, reason: "close inactive accounts"
     public.accounts: inserts 0, updates 5, deletes 0
     undo steps 5: restore values 5, restore deleted rows 0, remove inserted rows 0; rows touched more than once 0; no net change 0
   checked against the database: to apply 5, already as before 0, conflicts 0
     search_path of the check and the undo: pg_catalog, pg_temp
   checked plan written to undo-749.json
   to apply it: esundo apply -config undo.json -plan undo-749.json -by YOUR_NAME -reason "…"
   ```

2. **Read the plan.** Is it the action you mean? The line `action` names the agent and the reason it gave. The line `to apply` says how many rows get their old values back. If there are [conflicts](#conflicts), read each of them.

3. **Apply.** `-by` names who undoes, and `-reason` says why. Both go into the receipt of the undo.

   ```sh
   esundo apply -config undo.json -plan undo-749.json -by petrova -reason "deleted by mistake"
   ```

   ```
   undo applied: 5 steps in transaction 812
     checked after the undo: every row it put back is as it was before the transaction
   ```

The undo is one transaction: all steps go through, or none does. If a row has changed between the check and the apply, nothing is applied (exit code 3). Run the check again.

The manager's page shows the undo next to the action, with who did it and why.

## Conflicts

A conflict is a row that is not as the transaction left it. Somebody has worked with it since, so the undo does not touch it. The check names each conflict, up to 10 of them (`-show` prints more):

```
  CONFLICT, step 3: public.accounts (id=3): the row was changed after the transaction
      balance: was «100.00», the transaction left «0.00», now «50.00»
  the undo leaves conflicting rows alone: a person decides about each
```

| What the check says | What it means |
|---|---|
| `the row was changed after the transaction` | The values are not the ones the transaction left |
| `the row is gone` | Somebody has deleted the row |
| `a row with this key exists again` | The transaction deleted the row, and there is a new one with its key |
| `the old key is taken by another row` | The transaction changed the key, and another row has the old one |
| `rows the undo does not own refer to it: …` | The transaction inserted the row, and other rows refer to it. Removing it would delete them or rewrite their reference |

The other rows of the transaction are undone as usual. There is no choice for each conflict: correct such a row by hand, or leave it. Rows that are `already as before` need nothing.

After an apply with conflicts the program says how many rows it has left alone:

```
  left alone: 1 of the 5 rows of the transaction, already as before or in a conflict: esundo check names them
```

## What the undo does in the database

1. `esundo` asks the store for the records of the transaction and verifies them itself. It trusts the keys in its own settings, not the one who gives the records.
2. It builds the inverse operations: old values for changed rows, deleted rows back with their keys, inserted rows out.
3. `apply` opens a transaction, takes its id, and protects the id with [the fence](mcp-server.md#the-fence-of-the-transaction-id) on a second connection.
4. It writes its own signed receipt before it changes anything.
5. It changes the rows, compares them with what they were before the transaction, and commits.

So an undo is an action too. The collector keeps it whole, and it can be checked and undone like any other.

If the database refuses the steps in the order of the journal, because a cascade had made a part of the changes, the program tries once more in the order of the foreign keys, and says so.

## Set it up

`esundo` takes the rows from the store and reads the index of the collector. So it runs where both are, as root.

1. **Make its key and the folder for its receipts.** The program makes neither folder itself.

   ```sh
   install -d -m 0700 /etc/evidence
   esreceipt keygen -key /etc/evidence/esundo.key
   install -d -g escollect -m 2750 /var/lib/esundo
   ```

   The second command prints the public key. `escollect` is the user of the collector: it must be able to read the receipts.

2. **Tell the collector and the store about it**: the role in `undo_roles`, the receipts file and the public key in `receipts`, and a source for the receipts ([Set it up](postgres-collector.md#set-it-up)). The script of `escollect -setup-sql` makes the role in the database.

3. **Write `/etc/evidence/undo.json`** after the example below. The password of the role stands in `dsn` as `password=`, or in the environment variable `PGPASSWORD`.

4. **Try it** on a small action of an agent: `esundo check` must name the agent and the rows ([Check that it works](postgres-collector.md#check-that-it-works)).

## Settings

The file is `undo.json`. The same keys, without `dsn`, `receipts`, `key`, `gateway`, `pg_source` and `head`, stand in the section `undo` of [the settings of esmcp](mcp-server.md#the-settings-file). Relative paths of `index`, `receipts`, `key` and `head` count from the folder of the file. A key the program does not know is refused.

The long value after `-store-key` is an example: put the public key of your store there, which `evidencestore init` prints, or the path of a file that holds it.

```json
{
  "dsn": "host=db user=undo_op dbname=shop sslmode=verify-full",
  "index": "/var/lib/escollect/shop/index/index.jsonl",
  "stamp": ["evidencestore", "stamp", "-config", "/etc/evidencestore.json"],
  "proof": ["evidencestore", "proof", "-config", "/etc/evidencestore.json", "-source", "pg-agent", "-dek"],
  "verify": ["esverify", "-store-key", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "-tsa-trust", "/etc/evidence/tsa-root.crt"],
  "receipts": "/var/lib/esundo/receipts.jsonl",
  "key": "/etc/evidence/esundo.key",
  "pg_source": "pg-agent"
}
```

| Setting | Type | Default | What it does |
|---|---|---|---|
| `dsn` | text | required for a check against the database | How to connect: [the keys of dsn](mcp-server.md#the-keys-of-dsn). Straight to the database, not through a connection pooler. The role is one of `undo_roles` of [the collector](postgres-collector.md) |
| `index` | path | required | `index.jsonl` of the collector's postgres input: which transaction lies under which record numbers |
| `proof` | list of words | required | The command that gives the bundle of a record. The program adds `-seq N -out FILE` |
| `verify` | list of words | required | The command that checks a bundle. The program adds `-proof FILE -body FILE` |
| `stamp` | list of words | none | A command to call before `proof`, so that a fresh record gets its time-stamp |
| `wait` | duration | `"15s"` | How long to wait for a transaction that the collector has not read yet, or a record that has not reached the store |
| `search_path` | list of schemas | empty | [Schemas for triggers](#triggers-that-name-tables-without-a-schema) |
| `receipts` | path | required for `apply` | The receipts file of `esundo`. Its folder must exist. The collector reads it |
| `key` | path | required for `apply` | The key that signs the receipts (`esreceipt keygen`). Its public key goes into `gateway_keys` of the collector |
| `gateway` | text | `"esundo"` | The name of the chain of receipts |
| `pg_source` | text | `"postgres"` | The name of the database's source in the store, as in the settings of `esmcp` |
| `head` | path | next to `key` | The head of the chain. It must be writable, and not in the folder of `receipts` |

`stamp`, `proof` and `verify` are lists: the program and its arguments, without a shell. A command that does not finish in a minute is stopped, and the undo fails naming it. If the store is on another machine, put your own commands there that reach it.

## Commands and exit codes

| Command | What it does |
|---|---|
| `esundo check -config undo.json -xid N` | Fetches the records from the store, builds the plan, compares it with the database and writes `undo-N.json` into the current folder |
| `esundo check -bodies DIR -xid N [-dsn DSN] [-out FILE]` | The same from record bodies that `esverify -bodies DIR` has written, without the store. Without `-dsn` the plan is only printed |
| `esundo apply -config undo.json -plan FILE -by NAME [-reason WHY]` | Applies a checked plan |
| `esundo version` | Prints the version |

The plan holds values of rows, so only its owner can read the file.

More flags of `check`: `-out FILE` for another name of the plan, `-show N` for how many conflicts to print, `-search-path a,b` instead of `search_path`.

| Exit code | What it means | What to do |
|---|---|---|
| 0 | Done | |
| 1 | An error of the call or of the database | Read the message |
| 2 | The undo cannot be built: [what cannot be undone](#what-cannot-be-undone). A misspelt flag gives 2 as well | Read the message |
| 3 | A row has changed after the check. Nothing is applied | Check again |
| 4 | The connection broke during the undo's `COMMIT`. The undo may be committed | Look at the transaction first: run the check again. If it finds the rows `already as before`, the undo went through |

## Undo by an agent

An agent gets the tools `undo_preview` and `undo_apply` when two things are set:

1. The settings of its `esmcp` have the section `undo`, with the keys from `index` to `search_path` of the table above. The server must be able to call the commands of the store and `esverify`.
2. Its [rule](rules.md) says `"undo": true`. Without it an agent that may write gets only `undo_preview`.

What the agent can do with them:

- It undoes only its own actions, and only those in the current receipts file of this server. After a rotation of the file ask the operator.
- It does not undo an undo: that would make the first change again.
- The undo counts as an action. The limits of the rule hold for it, and so does [the approval by a person](approvals.md).
- The answer of `undo_preview` has `to_apply`, `already_as_before`, `conflicts_total` and up to 20 `conflicts`. The answer of `undo_apply` has the number of the undo, its transaction, `applied`, and `differs_from_before` when [triggers](#triggers) changed the values.
- With `log_reads` or a limit of reads in the rule, a preview is [a read](reads.md#what-a-receipt-of-a-read-holds): it leaves a receipt and counts toward the limit. The `conflicts` of `undo_apply` then name the rows without their values.
- If the store has another transaction under this id, the undo is refused, and the agent is told to ask a person.

## What cannot be undone

| Case | Why |
|---|---|
| A change past the gateway: by a person, an application, or the server's role used directly | The store keeps only its fingerprint, not the rows. The message names the record that holds it. Restore the rows from a backup: [Compare a row from a backup](#compare-a-row-from-a-backup) |
| `TRUNCATE` | The log of the database does not hold the rows. An agent cannot run it through `esmcp` |
| A table without a primary key | A row cannot be addressed |
| A table without `REPLICA IDENTITY FULL` | The log has no old rows. [The setup script](postgres-collector.md#prepare-the-database) sets it. A partition made after the setup needs the script again |
| A table altered in the transaction, or with other columns now than then | The images do not fit |
| A transaction that is not whole in the store | A part is missing |
| A row moved onto a key that the same transaction has used, or a key deleted twice in it | Not handled |
| A transaction of a month whose key has been erased in the store | The rows are gone for good |

In all these cases `esundo` changes nothing. When it refuses to build the undo, the exit code is 2.

## Compare a row from a backup

After a change past the gateway the store has a hash of the old row and of the new one. The hash tells whether a row from a backup is the row that was changed. There is no ready command for this. You get the pack with the hash from the store ([`evidencestore proof`](bundles.md)), take its body out with `esverify -body`, and compute the hash of the backup row in the database that holds the backup.

The hash is the first 16 bytes of SHA-256 in base64 without `=`. It goes over the columns one after another, in the order of the table:

- `NULL` is `-`;
- a value is the length of its text in bytes of UTF-8, then `:`, then the text;
- the text is what `format('%s', …)` gives, not `::text`. The two differ for `bool`, `char(n)` and `inet`;
- before PostgreSQL 18 generated columns are left out.

For a table `accounts` with the columns `id` and `note`:

```sql
SET TimeZone = 'UTC'; SET DateStyle = 'ISO, YMD'; SET IntervalStyle = 'postgres';
SET extra_float_digits = 3; SET bytea_output = 'hex'; SET search_path = pg_catalog, pg_temp;
SELECT id, rtrim(encode(substr(sha256(convert_to(concat(
         CASE WHEN id IS NULL THEN '-' ELSE octet_length(convert_to(format('%s', id), 'UTF8')) || ':' || format('%s', id) END,
         CASE WHEN note IS NULL THEN '-' ELSE octet_length(convert_to(format('%s', note), 'UTF8')) || ':' || format('%s', note) END
         -- every other column of the table, in order
       ), 'UTF8')), 1, 16), 'base64'), '=')
FROM public.accounts WHERE id = 6;
```

A table without `REPLICA IDENTITY FULL` has no hash of the old row.

## Triggers

Triggers of the watched tables fire during an undo as they do for any change. The undo does not switch them off.

Some triggers keep other data in step both ways. A paid order takes the amount off a balance, and an unpaid one puts it back. The undo of "order paid" puts back the old values of both rows, and the trigger counts the amount again. The balance is then higher by the sum of the order.

The undo is applied in such a case, and the program names what differs:

```
  checked after the undo: the rows are back, but not all values are as they were before the transaction.
  Triggers of these tables rewrote what the undo put back (the undo does not switch triggers off):
    public.category.last_update: 3 rows
```

For an agent this is `differs_from_before` in the answer of `undo_apply`. Read these lines, and check such tables by hand.

Name every table that the triggers write to in `tables` of [the collector](postgres-collector.md#settings). A trigger with `SECURITY DEFINER` rights may write for the agent to a table that is not named there, and the store does not see that row.

### Triggers that name tables without a schema

The check and the undo run with the search path `pg_catalog, pg_temp`. The path of the role and of the database is not used. If a trigger names its tables or functions without a schema, the undo fails, and the message says what to name. Name the schemas in `search_path`, for example `"search_path": ["public"]`.

In `undo.json` this is a key at the top, in the settings of `esmcp` a key of the section `undo`. Schemas `pg_*` and `"$user"` are not taken.

Each schema must exist, and nobody whom the undo does not trust may create objects there: a function created there would run with the rights of the undo. Trusted are superusers, the owner of the database, the owners of the tables in the undo, and roles that can become the role of the undo. Otherwise the undo refuses (exit code 2) and names the role.

A plan that was checked with one search path is not applied with another: run the check again.

## After a failover or a restore

- `dsn` names the address the cluster gives for its current primary, not one machine ([A cluster](postgres-cluster.md)).
- If the primary goes away during the check or before the `COMMIT`, nothing is changed. Run the command again.
- If it goes away during the `COMMIT`, the exit code is 4: see [the table](#commands-and-exit-codes).
- After a restore from a copy, or a failover that lost transactions, the database may give a transaction id a second time. `esundo` takes the latest transaction of the store with this id. Compare the action, the agent and the reason that the check prints with the action you mean.

## If something goes wrong

| What you see | Cause | What to do |
|---|---|---|
| `transaction N is not in the collector's index` | It changed no watched table, or the collector has not read it yet. The fingerprint of a change past the gateway comes up to a minute after the commit | Wait a minute and try again. Then check `tables` and the collector |
| `transaction N did not come through the gateway: the store keeps only its fingerprint, in record M` | The change went past `esmcp` | [Compare a row from a backup](#compare-a-row-from-a-backup). The recipe is on this page |
| `record N: …: it did not finish in time and was stopped` | A command of the store hangs | Run the command by hand and see why |
| `apply writes the undo's receipt before its changes … give -config with receipts and key` | `apply` without `receipts` or `key` | Add both to `undo.json` |
| `the plan was checked with search_path …, and the undo settings now say …` | The settings have changed since the check | Check again |
| `permission denied for table …` | The transaction inserted a row that another table refers to with `ON DELETE CASCADE`, and the role of the undo may not read that table | `GRANT SELECT` on it to the role of the undo |
| `permission denied for schema …` for `undo_apply` | The type of a column lies in a schema where the role of the server has no `USAGE` | `GRANT USAGE` on the schema, or undo with `esundo` |

## Limits

- The undo goes for one transaction at a time.
- Rows are compared as text. That holds for types without an equality of their own as well, such as `point`, `json` and `xml`.
- When the undo gives a row its old key back, rows of others that began to refer to the new key follow it (`ON UPDATE CASCADE`) or lose the reference. The check does not name them.
- Generated columns are not written: the database computes them. Identity columns get their old numbers back.
- `undo_apply` reads the whole receipts file at each call. `esundo` does not need that file.

## See also

- [The collector's postgres input](postgres-collector.md): where the rows come from, and the alerts with the command
- [The MCP server](mcp-server.md): the tools of the agent
- [A cluster with failover](postgres-cluster.md)
- [Bundles](bundles.md): what the store gives and how it is checked
