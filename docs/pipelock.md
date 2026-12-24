# Gateway journals (Pipelock)

[← README](../README.md) · [All pages](README.md)

[Pipelock](https://github.com/luckyPipewrench/pipelock) is a gateway for AI agents from another project. Its flight recorder writes a journal in JSONL. Every entry holds the hash of the entry before it, and checkpoints are signed with the gateway's Ed25519 key. The store takes this journal as it is, checks it at intake and can prove any entry later. This page is for an administrator who runs Pipelock.

For any other gateway there is a common format, one signed line for each step, which the store checks with the same machinery: [Gateway receipts](receipts.md).

**On this page**

- [Set it up](#set-it-up)
- [Try it](#try-it)
- [What the store checks at intake](#what-the-store-checks-at-intake)
- [What a bundle proves](#what-a-bundle-proves)
- [If something goes wrong](#if-something-goes-wrong)
- [Limits](#limits)

## Set it up

1. **Let Pipelock sign its checkpoints.** In its own settings the flight recorder is on and has a signing key:

   ```yaml
   flight_recorder:
     enabled: true
     dir: "/var/lib/pipelock/recorder"
     signing_key_path: "/etc/pipelock/signing.json"
     sign_checkpoints: true
   ```

2. **Take the public key** of the gateway, 64 hex characters:

   ```sh
   pipelock signing pubkey --key-file /etc/pipelock/signing.json --out signing.pub
   ```

3. **Add a source** to the settings of the [store](configuration.md#sources), and restart the store:

   ```json
   {"name": "agent-gw", "content_type": "pipelock/recorder", "gateway_key": "<64 hex>", "retention_months": 36}
   ```

   | Setting | For a Pipelock source |
   |---|---|
   | `content_type` | `pipelock/recorder` |
   | `gateway_key` | The key from step 2. Without it the store checks the hashes and the links of the entries, but nobody checks the signatures of the checkpoints at intake |
   | `gateway_keys` | Refused. A Pipelock source has one key |
   | `subject_field` | Refused. The verdicts of the store show the session of every entry in the open, so the records of one subject would not keep the others closed |

4. **Point a [collector](configuration.md#collector) at the files.** Pipelock writes every shard to a new file, so give a mask:

   ```json
   {"glob": "/var/lib/pipelock/recorder/evidence-*.jsonl", "from_start": true}
   ```

   The full example is [`configs/collector.pipelock.example.json`](../configs/collector.pipelock.example.json).

5. **Check one entry** with your own copy of the gateway's key. How long to wait for the time-stamps, and what the other flags mean: [Proof bundles](bundles.md#make-a-bundle).

   ```sh
   evidencestore proof -config store.json -source agent-gw -seq 3 -dek -out proof-3.json
   esverify -proof proof-3.json -store-key KEY -tsa-trust ROOT -gateway-key <64 hex>
   ```

   The report names the entry and the checkpoint that covers it:

   ```text
   Gateway journal entry: seq …, session …, hash …
   Covered by gateway checkpoint seq …
   ```

## Try it

The demo runs the whole path with a real Pipelock on one machine: gateway, collector, store, `esverify`. It needs a `pipelock` binary, bash, python3, curl and Go, or binaries of a release instead of Go:

```sh
PIPELOCK_BIN=/path/to/pipelock scripts/demo-pipelock.sh
```

An "agent" asks for addresses that Pipelock blocks on the spot, so no request leaves the machine. The store takes the journal in, and a bundle of one entry is checked with the gateway's key. Then the script changes an entry after the gateway wrote it. The store keeps the entry as it came, and its verdict says what is wrong with it.

| Variable | Default | What it sets |
|---|---|---|
| `PIPELOCK_BIN` | required | The Pipelock binary |
| `PORT` | `18444` | The port of the store |
| `ES_BIN` | none | A directory with ready binaries of evidencestore. Without it the script builds them |
| `WORK` | a new temporary directory | Where the files of the demo go |

## What the store checks at intake

| What | How |
|---|---|
| The hash of every entry | Recomputed from the fields that Pipelock itself hashes, for the versions 1 to 3 of its entries |
| The link to the entry before it (`prev_hash`) | For each writer by itself |
| The signature of every checkpoint | With the key from `gateway_key` |

Nothing is rejected. The store keeps the entry as received and writes a verdict into its chain next to it. The verdict names the session, the writer, the type of the entry and its chain fields (`seq`, `hash`, `prev_hash`), and says what fits and what does not. It is readable without a key, and it stays readable after the month key is [destroyed](keys.md#destroying-a-months-key).

| `link` in the verdict | Meaning |
|---|---|
| `genesis` | The first entry of a chain |
| `linked` | It follows the writer's entry before it |
| `first-seen` | The chain began before the first entry of it that the store received |
| `broken` | It does not follow the entry before it: entries are missing, reordered or replaced |

The `signature` of a checkpoint is `valid`, `invalid`, or `no-key` when the source has no `gateway_key`.

An entry that is not intact counts in the metric `evidencestore_gateway_problems_total` ([Monitoring](monitoring.md)) and goes to the store's log as `gateway journal: entry is not intact`.

## What a bundle proves

A bundle of one entry shows that its body is exactly this entry of the gateway: the hash is computed again from the body, without the store. It also shows that a checkpoint signed by the gateway covers the entry. Pass the gateway's key to `esverify -gateway-key` to check that signature yourself.

| Line of the report | What it means |
|---|---|
| `the gateway verdict describes this record`, `the gateway verdict is in the chain (Merkle path)` | The verdict of the store speaks of this record and stands in the chain |
| `the entry is intact in the gateway chain (checked by the store at intake)` | The store found the hash and the link good |
| `the body is that very gateway journal entry (hash recomputed)` | The hash of the open body is the one in the verdict. Only in a bundle made with `-dek` |
| `a gateway checkpoint after the entry is in the chain` | A signed checkpoint of the same chain comes after the entry |
| `the checkpoint is signed with the pinned gateway key` | With `-gateway-key`: you checked the signature yourself. If you give several keys, one that fits is enough, and their periods are not compared |

A bundle over a window of the source carries the verdicts, but it does not check the signatures of the checkpoints again. For that take the bundle of one entry. An entry that the store found broken stays closed in a window. The bundle of that one entry shows what is wrong with it.

## If something goes wrong

| What you see | Cause | What to do |
|---|---|---|
| The store does not start: `gateway_keys is used only with content_type "receipt/v2" …` or `subject_field is not for content_type "pipelock/recorder" …` | A setting that this type does not have | Use `gateway_key`, and remove `subject_field` |
| The store's log: `hash does not match the entry` | The entry was changed after Pipelock wrote it | Compare the record with the file of the gateway |
| The store's log: `link` is `broken` | Entries between the two did not reach the store | Look for a shard that the collector has not read |
| The store's log: `checkpoint signature does not verify with the pinned gateway key` | `gateway_key` is not the key of this gateway, or somebody else wrote the checkpoint | Compare `gateway_key` with the output of `pipelock signing pubkey` |
| The store's log: `gateway: unsupported entry version …` | Pipelock wrote a version of the entry that the store does not know | The entry is stored, but its hash is not checked |
| `esverify`: `the bundle has no gateway checkpoint after the entry: …` | The checkpoint has not arrived yet, or the chain breaks before it | Ask for the bundle again after the next checkpoint |
| `esverify`: `there is a checkpoint after the entry, but nobody checked its signature: …` | Neither the source nor you gave the gateway's key | Pass `-gateway-key` |

## Limits

- **The links between the entry and the checkpoint** were checked by the store at intake. The bundle does not carry the entries in between.
- **A restart of Pipelock starts a new chain.** The signed `chain-link` file that connects two sessions is not checked.
- **Receipts inside the entries** have signatures and a chain of their own (`chain_prev_hash`). They are not checked.
- **One writer for each recorder directory.**
- **A line over 1,047,552 bytes** is cut into several records, and every piece fails the check of the entry.

Checked with Pipelock v3.6.0: [How it was tested](testing.md).

## See also

- [Gateway receipts](receipts.md): the format for every other gateway
- [Proof bundles](bundles.md): ask for one and check it
- [How log files are followed](configuration.md#how-log-files-are-followed): shards, rotation, restarts
