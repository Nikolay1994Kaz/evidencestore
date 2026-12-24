# Witnesses

[← README](../README.md) · [All pages](README.md)

A witness keeps the signed heads of the store's chain where the store's administrator cannot reach them. With a witness, an auditor can see that nobody rewrote the chain. This page is for the administrator who sets a witness up, for the organization that runs one, and for the auditor who checks a proof against it.

## On this page

- [Why a witness is needed](#why-a-witness-is-needed)
- [Which witness to choose](#which-witness-to-choose)
- [Witness of the chain heads](#witness-of-the-chain-heads): a bucket, a directory, or a mailed statement
- [Cosigning witnesses (C2SP)](#cosigning-witnesses-c2sp): the program `eswitness`
- [Collectors as witnesses](#collectors-as-witnesses)
- [Check a proof against a witness](#check-a-proof-against-a-witness)
- [When a witness reports a difference](#when-a-witness-reports-a-difference)
- [If something goes wrong](#if-something-goes-wrong)
- [Limits](#limits)

## Why a witness is needed

Whoever is root on the host of the store can delete or rewrite its files. Whoever holds `sign.key` can sign a second version of the chain, and a bundle from this second version verifies on its own. Only someone who saw a head of the chain early, and who keeps it out of that administrator's reach, can show the difference. This is a witness.

A **head** is a short signed statement about the whole chain. It holds the name of the store, the number of links and the root of a tree over all links. The tree is a Merkle tree (RFC 6962), the format is a [C2SP checkpoint](https://c2sp.org/tlog-checkpoint), and the signature is made with `sign.key`. So one head fixes everything in the chain before it. A few hashes show whether one head extends another. The time-stamps of the time-stamp service certify the same number and the same root.

What a witness learns is the pace at which the store grows. It gets no records and no names of sources.

What a witness cannot do:

- **It does not prevent a rewrite.** It shows it to someone who checks.
- **It does not bring records back.** For that you need a [copy](copy-and-witness.md).
- **It fixes only what was in the chain when it received a head.** A rewrite before the first head after the record is not caught. The store sends a head every `witness.every`, one minute by default.

## Which witness to choose

```mermaid
flowchart LR
  S["Store"] -- "signed heads" --> B["Bucket"]
  S -- "signed heads" --> W["eswitness"]
  W -- "cosignatures" --> S
  S -- "a head with every answer" --> C["Collectors"]
  B --> A["Auditor: esverify"]
  W -- "verifier key" --> A
  C --> A
```

| | Bucket (`witness.url`) | Cosigning witness (`witness.cosigners`) | Collectors |
|---|---|---|---|
| **Choose it when** | You can have a bucket with a lock in someone else's account, and nobody wants to run a program | An auditor, a partner or a regulator agrees to run a small program | The store and the sources have different administrators |
| **Who must hold it** | Anyone but the store's administrator | Anyone but the store's administrator | The administrators of the sources |
| **What you set up** | A bucket and one setting | `eswitness` on their host and one setting | Nothing. It always works |
| **Does it check the heads itself** | No, it only keeps them | Yes. It signs only a head that extends the last one it signed | Yes. It reports a head that does not extend the last one |
| **Whose clock dates a head** | The bucket's | The witness's | The collector's |
| **What the auditor takes from it** | All versions of the heads, and the list of versions | Its verifier key. The signatures are in the bundle | The head files of the collector |
| **Flag of `esverify`** | `-heads DIR` | `-witness-key VKEY` | `-heads DIR` |
| **Weak point** | The store's administrator can add a head later, under an unused number. The time of receipt shows it | Whoever controls its host or its key can sign any history | An administrator of both sides can rewrite the collectors' files |

You can use all three together. The smallest witness needs no set-up at all: a [statement by mail](#a-statement-by-mail-or-in-print) once a day.

## Witness of the chain heads

With `witness.url` the store sends its signed heads to an S3 bucket or to a directory, as files `heads/<number>.json`. The number has 20 digits. It sends:

- the head under every time-stamp; a bundle of one record ends there;
- the head of the link that holds this time-stamp; a bundle over a window ends there;
- the current head, every `witness.every`.

**With a [copy](copy-and-witness.md) configured, the witness never gets ahead of the copy.** The store sends only heads that the copy already holds after a good pass. So a restore from the copy cannot contradict the witness. The heads reach the witness up to `replica.every` later.

### Set up a witness bucket

1. **Decide who owns the account.** The store's administrator must not control it: the auditor, another organization, or a cloud account under someone else. S3 on a host where the store's administrator is root is a backup and not a witness: root deletes or rewrites its files past S3.

2. **Create the bucket with S3 Object Lock in compliance mode.** Before the retention ends, not even the owner of the account can delete a locked object. Object Lock keeps versioning on: an overwrite adds a version, and the original one stays. On AWS, the owner of the account runs:

   ```sh
   aws s3api create-bucket --bucket evidence-heads --object-lock-enabled-for-bucket
   aws s3api put-object-lock-configuration --bucket evidence-heads \
     --object-lock-configuration '{"ObjectLockEnabled": "Enabled", "Rule": {"DefaultRetention": {"Mode": "COMPLIANCE", "Years": 5}}}'
   ```

   Choose a retention that is as long as you must be able to prove your records.

3. **Create a user for the store that may only write objects** (`s3:PutObject` under your prefix) and nothing else. On S3-compatible storage other than AWS, check that this user cannot set the `LastModified` time of an object.

4. **Name the bucket in the settings of the store.** The address must differ from `replica.url`:

   ```json
   "witness": {"url": "s3://evidence-heads/store-1?endpoint=https://s3.eu-central-1.amazonaws.com&region=eu-central-1"}
   ```

5. **Give the store the keys of this user**, in its environment. The store takes them only from these variables and never uses the keys of the copy here:

   ```
   ES_WITNESS_ACCESS_KEY_ID=…
   ES_WITNESS_SECRET_ACCESS_KEY=…
   ```

   `ES_WITNESS_SESSION_TOKEN` is read too. The store finds the region as [for the copy](copy-and-witness.md#set-up-the-copy).

6. **Restart the store and check.** The time of the last sent head must be about now, and the errors must not grow:

   ```sh
   curl -s http://127.0.0.1:9464/metrics | grep evidencestore_witness
   ```

   The owner of the bucket sees new files under `store-1/heads/`.

Checked with MinIO and not with AWS itself ([How it was tested](testing.md)).

### A witness in a directory

`witness.url` may also be a directory: `file:///mnt/auditor/heads`. Create it yourself on the mounted disk. The store does not create it, and while it is missing, every send fails.

A directory keeps no time of receipt that you can trust: whoever writes a file sets its time. So it works only together with snapshots that you take of it on a schedule. A head then counts as received at your first snapshot that holds it. A rewrite made before that snapshot is not caught.

### A statement by mail or in print

Anything that the administrator cannot take back is a witness. This command prints the current signed head:

```sh
evidencestore statement -config evidencestore.json
```

Mail it to the auditor or publish it, for example once a day. The auditor checks against these heads in the same way, with a directory of their own for them. With a copy configured, `statement` gives the head that the copy holds, as for any witness. So a restore from the copy does not contradict it.

## Cosigning witnesses (C2SP)

A bucket only stores heads. A cosigning witness answers for itself: it signs a head only when the head extends the last one that it signed for this store. Its signature, the cosignature, carries the time. So whoever holds `sign.key` cannot get a cosignature with an earlier time, and cannot slip in a head that the witness did not check.

The store speaks the open C2SP protocols [tlog-witness](https://c2sp.org/tlog-witness) and [tlog-cosignature](https://c2sp.org/tlog-cosignature) (Ed25519, `cosignature/v1`). `eswitness` is such a witness and comes with evidencestore. It was checked against `eswitness`, the test vectors of the specifications and the Go implementation of signed notes, not against the witnesses of other projects ([How it was tested](testing.md)). A witness of another project needs the key of the store in its own format: `log_vkey` in `evidencestore status`.

### Set up a cosigning witness

The first five steps are for the organization that runs the witness. The store's administrator must not control this host or its key: whoever controls them can sign any history. `eswitness` runs on Linux, not on Windows.

1. **Put the program** `eswitness` from the [release archive](install.md) into `/usr/local/bin`. Create a user and the directory for its data:

   ```sh
   sudo useradd --system --home-dir /var/lib/eswitness --shell /usr/sbin/nologin eswitness
   sudo install -d -o eswitness -g eswitness -m 0700 /var/lib/eswitness
   ```

2. **Write the settings** `/etc/eswitness/eswitness.json`. `store_key` is the public key of the store, as `evidencestore init` printed it. Ask the store's administrator for it. The same file is in [`configs/eswitness.example.json`](../configs/eswitness.example.json).

   ```json
   {
     "name": "witness.example/w1",
     "listen": ":8444",
     "data_dir": "/var/lib/eswitness",
     "tls": {"cert": "/etc/eswitness/server.crt", "key": "/etc/eswitness/server.key"},
     "logs": [
       {"store_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}
     ]
   }
   ```

3. **Create the key of the witness**, once:

   ```sh
   sudo -u eswitness eswitness init -config /etc/eswitness/eswitness.json
   ```

   The program prints the verifier key. It has the form `<name>+<8 hex digits>+<base64>`. `eswitness vkey` prints it again at any time.

4. **Start the service** with the [unit](../configs/systemd/eswitness.service) from the repository:

   ```sh
   sudo cp eswitness.service /etc/systemd/system/
   sudo systemctl enable --now eswitness
   journalctl -u eswitness -n 5
   ```

   The log has the line `eswitness listening` with the name, the address, the number of stores and the verifier key.

5. **Give the verifier key to the store's administrator and to the auditors.** Give it to the auditors yourself. A key that comes from the host of the store proves nothing.

6. **On the store**, name the witness in the settings:

   ```json
   "witness": {
     "cosigners": [
       {
         "url": "https://witness.example:8444",
         "key": "witness.example/w1+490ca8b1+BAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
       }
     ]
   }
   ```

   The store sends heads to `<url>/add-checkpoint` and follows no redirects. When the system does not know the CA of the witness's certificate, name its PEM file in `ca`. Up to 8 witnesses are possible, with or without `witness.url` ([All settings](configuration.md#keys-copy-witnesses-and-seal)).

7. **Restart the store and check.** After a minute or two, `cosigners` in the status shows the last head that the witness signed (`cosigned_head`), when (`last_cosigned_at`), and no `last_error`:

   ```sh
   evidencestore status -config evidencestore.json
   ```

### Settings of eswitness

| Setting | Type | Default | What it does |
|---|---|---|---|
| `name` | text | required | The name of the witness. It goes into every cosignature and into the verifier key. Take a URL without the scheme that its operator controls, such as `witness.example/w1`. Up to 255 bytes, no spaces, no `+` |
| `listen` | host:port | required | The address where the witness takes heads |
| `data_dir` | path | required | The directory of its key and its state |
| `tls.cert`, `tls.key` | paths | none | The HTTPS certificate and its key (PEM), both or neither. A renewed pair needs no restart: the witness reads it at a new connection, at most every 10 seconds. Without `tls` the witness speaks plain HTTP, for a TLS proxy in front of it. The cosignature does not depend on the transport |
| `logs[].store_key` | text | required, one or more | The stores that this witness signs for, each by its public key |

The program reads one JSON file, always named with `-config`. A relative path counts from the directory of this file. Exit code 2 means a wrong call or wrong settings, 1 any other error.

| Command | What it does |
|---|---|
| `eswitness init -config FILE` | Creates `data_dir/witness.key` and prints the verifier key. It refuses when there is a key |
| `eswitness vkey -config FILE` | Prints the verifier key |
| `eswitness serve -config FILE` | Takes heads and signs them |
| `eswitness version` | Prints the version |

| In `data_dir` | What it is |
|---|---|
| `witness.key` | The private key of the witness |
| `state/` | One file for each store: the last head it signed. The file is on the disk before the witness answers |
| `cosigned.jsonl` | The journal of all heads it signed. When it is over 64 MiB, the next start cuts it down to the last head of each store |
| `refused.jsonl` | The evidence of a second history, see [When a witness reports a difference](#when-a-witness-reports-a-difference) |
| `LOCK` | The lock of the running process |

| Address | What it does |
|---|---|
| `POST /add-checkpoint` | Takes a head with the proof that it extends the last one, and answers with the cosignature. The same head sent again gets the same cosignature, and nothing is written |
| `GET /<sha256 of the store's origin, lower-case hex>/checkpoint` | Gives the last head it signed for a store, with the store's signature and its own |

`/add-checkpoint` answers 200 with the cosignature, 409 with the size of its last head when the proof starts at another head, 422 when the head does not extend the last one, 403 when the signature is not by the `store_key`, and 404 for a store that is not in `logs`.

**The clock.** A cosignature carries the time of the witness's clock. When this clock steps back a little, as NTP does, the cosignatures keep the time of the last one. When it is set right after it ran far ahead, they take the current time again.

### A witness never forgets

A witness that forgot a head it signed would sign a second history under the same key, and no auditor could tell. This is the very thing it exists to catch.

- **Never move its state aside.**
- **Never bring its `data_dir` back from an older backup.**

`eswitness` refuses to start when the state of a store is damaged, missing, or older than its journal.

**Start a new witness** when the history of the store changed, or when the witness lost its `data_dir`:

1. On the witness's host, run `eswitness init` with a new `data_dir`. This makes a new key.
2. Give the new verifier key to the auditors and to the store's administrator.
3. On the store, put the new key into `key` and move the old one into `old_keys` of the same entry. Up to 4 old keys are possible.

   ```json
   {
     "url": "https://witness.example:8444",
     "key": "witness.example/w1+490ca8b1+BAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
     "old_keys": ["witness.example/w1+09d03806+BAICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIC"]
   }
   ```

The store sends no more heads to an old key. The cosignatures it already has under this key still go into the bundles. An auditor who has the old key checks the history before the change with it. An auditor with the new key checks what came after. Without `old_keys` the store leaves the old cosignatures out, and bundles of earlier records fail for auditors who have the old key.

### What the store does with a cosigning witness

- **It sends the same heads** as to a bucket, each with a proof that it extends the last head that the witness signed. With a copy configured, it sends only heads that the copy holds. Otherwise a restore could end the chain before a head that the witness signed, and the witness would never sign for that store again.
- **Each witness has its own loop.** A witness that hangs, up to 30 seconds a request, does not hold up the others.
- **It checks every cosignature** with the configured key and keeps it in `data_dir/cosign/cosignatures.jsonl`. Do not remove this file: a witness keeps only its latest head and cannot give an older cosignature again. The file goes to the copy and comes back with `restore`. A file that was removed while the store runs is read on from the open file until the next start.
- **It asks again when it must.** After a start it goes on from the last head it has a cosignature of. When a crash lost a cosignature that the witness had given, the store asks for this head again.
- **It puts cosignatures into every bundle.** For each witness, the bundle carries the cosignature of the first head at or after the link of the record. For a bundle over a window this is the end of its stretch, and for a bundle of one source the link of the time-stamp that closes it. A bundle of one record carries one more: of the first head at or after the link of its second time-stamp T2. It vouches for T2 when the certificate of the time-stamp service is revoked for a stolen key ([Revoked certificates of a time-stamp service](revoked-tsa.md)).

## Collectors as witnesses

When the store and the sources have different administrators, the collectors catch a rewritten chain themselves. No third party is needed, and there is nothing to switch on.

1. The collector names the last head it accepted in every request.
2. Every answer of the store, to records and to a heartbeat, carries its signed head and a few hashes which prove that it extends that last one. With a copy configured, this is the head that the copy holds. Until the first pass of the copy after a start, the answer carries no head.
3. The collector checks the signature with `store_key`. It checks that the chain did not get shorter, that a head of the same length has the same root, and the proof.
4. A head that passes becomes its last one. The first head after the installation is taken on trust, as `store_key` is.

The collector writes the last head to its `spool_dir`, at most every [`checkpoint_every`](configuration.md#settings-of-the-collector) (10 minutes by default) and when it stops:

| File | What it holds |
|---|---|
| `checkpoint.json` | The last head. After a restart the collector goes on from it. If the file is gone, it goes on from the last head in the journal |
| `checkpoints.jsonl` | The journal of heads. Each line has the time by the collector's clock (`received_at`). The lines keep the order of receipt |
| `checkpoints-conflict.jsonl` | Pairs of heads that do not fit together, see [below](#a-collector-reports-a-difference) |

**Keep `replica.every` of the store under three `checkpoint_every`.** With a copy, heads move on at the pace of its passes. Otherwise the collectors report, between two passes, that the store shows them no new head.

None of this stops the delivery of records. A head file that cannot be written gives an error in the log. A line that a crash cut off is removed at the next start.

## Check a proof against a witness

This part is for the auditor. Take the heads and the keys from the witness yourself, and never from the store's administrator.

### With a cosigning witness

```sh
esverify -proof proof.json -store-key KEY -tsa-trust tsa-root.crt \
  -witness-key "witness.example/w1+490ca8b1+BAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
```

`-witness-key` takes the verifier key or a file that holds it. Repeat the flag for more witnesses. Every witness that you name must have signed a head at or after the record, and the chain in the bundle must agree with this head. The report then says:

```
witness witness.example/w1 cosigned head 90412 at 2026-12-08 10:01:00 UTC, after checking that it extends every head it had cosigned before: …
```

- A value that reads as a key and also names a file is refused. Pass the key itself, or the file as `./NAME`. The same is true for `-store-key` and `-gateway-key`.
- The store's own key is refused as `-witness-key`: the store's administrator holds its signatures.
- Without `-witness-key` the cosignatures are not checked. The report says how many the bundle carries.
- Use the `esverify` of the same release as the store. A version older than the cosignatures ignores them.

### With a bucket

1. Make a directory, and download the list of all versions into it, one file for each bucket. Leave out `--max-items`: `esverify` refuses a list that was saved page by page.

   ```sh
   mkdir heads
   aws s3api list-object-versions --bucket evidence-heads --prefix store-1/heads/ > heads/versions.json
   ```

2. Download **every version** that the list names, each into its own file named after its version ID. A plain read is not enough: a newer version or a delete marker hides the locked version from it.

   ```sh
   aws s3api list-object-versions --bucket evidence-heads --prefix store-1/heads/ \
     --query 'Versions[].[Key,VersionId]' --output text |
   while read -r key id; do
     aws s3api get-object --bucket evidence-heads --key "$key" --version-id "$id" "heads/$id.json"
   done
   ```

   For other S3-compatible storage add `--endpoint-url` to every command.

3. Check the bundle:

   ```sh
   esverify -proof proof.json -store-key KEY -tsa-trust tsa-root.crt -heads heads
   ```

   The report has a line like this one:

   ```
   ✔ the chain in the bundle agrees with the heads the witness saw — head 90412, which the witness received first, at 2026-12-08 10:01:00 UTC; 1440 heads signed with the store key, 0 of 1440 entries are not such heads, 1440 versions in the S3 versions list
   ```

### With the collectors' files

Copy `checkpoints.jsonl`, `checkpoint.json` and `checkpoints-conflict.jsonl` from the `spool_dir` of each collector into a subdirectory of its own, and name the parent directory:

```sh
esverify -proof proof.json -store-key KEY -tsa-trust tsa-root.crt -heads heads
```

`esverify` reads the files as they are. A torn line costs only itself. From a line of the conflict file, the head that the collector held counts as its head. The head that it refused is evidence and never fixes a record.

### When the bundle is too short

The head that fixes the record may lie past the end of the bundle. The report then names the head to ask for. Ask the store for a longer bundle and check it again:

```sh
evidencestore proof -config evidencestore.json -source app-1 -seq 42 -to-head 90412 -out proof.json
```

### How `esverify` chooses the head

- **The head that the witness received first counts.** `esverify` looks at the heads at or after the link of the record and takes the one that the witness received first. At equal times it takes the higher number. The bundle must reach this head and agree with it.
- **Why not the lowest number.** The store's administrator holds `sign.key` and the keys of the bucket. They can sign a head later and add it under an unused number between the record and the head that fixes it. Object Lock does not stop adding. By number this head comes first, but it reached the witness later, after heads with higher numbers.
- **Each witness counts on its own, by its own clock.** The bundle must reach the head of every one of them. `esverify` never compares the times of different witnesses: a collector may have received the honest head earlier and written it to its journal later, and its clock may be behind.
- **Two different heads with one number** prove that the store signed two versions of the chain. When this touches the part of the chain with the record, the bundle does not verify. Elsewhere the record stays proven, and the report names the second version.
- **A file that is not a head** signed with the store key is skipped.

### Which files belong to which witness

| Witness | How `esverify` knows it |
|---|---|
| A bucket | By its list of versions, one list for each bucket. The files of the versions may lie anywhere in the directory |
| A collector | By its files `checkpoints.jsonl`, `checkpoint.json` and `checkpoints-conflict.jsonl` in one subdirectory, or with a common prefix, such as `A-checkpoints.jsonl`. A journal that the collector set aside (`….unverified-<time>`) counts with them. A file under another name is a witness of its own |
| Heads without a time | By the subdirectory |

So give each collector, and each witness without times, a subdirectory of its own.

### Where the times come from

**A bucket.** S3 gives each version the time when it received it (`LastModified`). On AWS the writer cannot choose this time.

- `esverify` finds the version of a file by its ETag, which is the MD5 of an upload in one part. The store writes each head with one `PUT`.
- On a bucket where the ETag is not an MD5 (SSE-KMS), it finds the version by the name of the file: the version ID with `.json`. Versions from before versioning was on all have the ID `null`; they are found by the ETag only.
- A head that is stored more than once counts from its earliest version.
- A file that found its version gets the time of this version only. What the file says inside, such as `received_at`, was written by whoever put it into the bucket.
- A file named after a version ID is this version and nothing else. A file that matches a version only by its bytes, such as a mailed statement of the same head, also counts as a witness without a time in its subdirectory. So a copy that the administrator puts into the bucket later does not swallow it.
- A version that is not a head, such as junk put over a head, counts as downloaded and changes nothing.
- A version in the list without a file fails the check when it lies in the bundle's part of the chain, or when it was received no later than the head that fixes the record. Download it.

**A collector.** The lines of its journal carry `received_at`, by the collector's clock.

**Heads without times.** A bucket without the list of versions, a mailed statement and a directory have no time that `esverify` can read. It then takes the first head by number, and the report says that the heads carry no time of receipt. Check the times yourself, for each witness on its own, with a directory of its own:

1. The report names a head, `head N`. No head with a higher number may have reached this witness before head N.
2. If one did, head N was added later and fixes nothing. Take the first head above N that passes this check, ask for a bundle up to it (`-to-head M`) and verify it again.

For a mailed statement, take the time when your mail server received it, not the date in the message. For a published one, take the date of the publication.

## When a witness reports a difference

A difference means one of two things: someone rewrote the chain, or the store lost data and went on without it. Both heads are signed by the store, so together they are evidence. Keep them. Do not delete anything on the store before you know which case it is.

### `esverify` reports a difference

| Message | What it means |
|---|---|
| "the witness holds two different heads number …, both signed with the store key: this part of the chain exists in two versions" | The store signed two versions of the part with the record. The bundle does not verify |
| "the chain in the bundle up to link … differs from head … the witness saw: the chain was rewritten after the witness saw it" | The bundle comes from another version of the chain than the witness saw |
| "witness … cosigned head … with a root that differs from the chain in the bundle" | The same, shown by a cosigning witness |
| "the chain in the bundle agrees with head … that a collector refused" | The store showed this collector a second history, or lost the end of its chain. This holds even when another collector accepted the same head: it may have taken it on trust as its first one |
| A note: "the witness holds two versions of the chain …: this record's part of the chain is not among them" | The record stays proven. But the store signed a second history somewhere: a rewrite, or a store that lost data without a copy. Ask its operator |
| A note: "a collector refused … heads signed with the store key" | The same, from a collector's conflict file |
| "witness … dates its cosignature …, before the TSA time-stamp …: its clock was behind" | No difference in the chain. The time of this cosignature cannot be relied on |

### A cosigning witness refuses the store

The log of the store has the error under `cosigners`, `last_error` in the status holds it, and the metric `evidencestore_cosigner_errors_total` grows.

1. **Read `last_error`** and find out whether `data_dir` was restored or lost data:

   | `last_error` | What it means |
   |---|---|
   | "the witness refused the head: the consistency proof from the last head it cosigned does not verify …" | The witness answered 422. It holds another history of this chain: a rewrite, or a `data_dir` that lost heads which the witness had seen. The metric `evidencestore_cosigner_refused` is 1. The store offers this head again every `witness.every`, and no head after it |
   | "the witness has cosigned head …, and this chain has fewer links …" | The store lost the end of its chain, for example after a restore from an older copy, or the witness saw another history. The witness gets no head |
   | "the witness reports head …, older than head … it has cosigned for this store: it lost its state …" | The witness is at fault, not the store. The metric `evidencestore_cosigner_lost_state` is 1. The store does not go on from the older head |

2. **Ask the operator of the witness** for `refused.jsonl`. There `eswitness` keeps the proof of a second history: a head with the same size as one that it signed and with another root, both signed by the store. Its log has one error about it. A consistency proof that does not verify is only a warning in the log, at most once a minute: the sender supplies the proof, and anyone who holds a signed head can send a wrong one.

3. **When the cause is known and accepted,** go on with [a new witness key](#a-witness-never-forgets). Tell the auditors why.

### A collector reports a difference

The log of the collector has the error "the store's chain does not extend the head this collector holds: the store rewrote or lost its history". The collector writes both heads to `checkpoints-conflict.jsonl`, keeps its last head and goes on delivering records: to stop would put the records at risk. The error comes again at most once per `checkpoint_every`.

An honest restore from a copy does not look like this, because the store gives the collectors only heads that the copy holds. A store without a copy that lost the end of its chain does look like this, and rightly: its history did change.

To accept the new history after you have looked into it:

1. Stop the collector.
2. Move `checkpoint.json`, `checkpoints.jsonl` and `checkpoints-conflict.jsonl` out of `spool_dir`. Keep them as evidence.
3. Start the collector. It takes the next head as its first.

Do not give an auditor the old conflict file together with the new journal. Bundles of the new history agree with heads that the old file calls refused, and they would not verify.

## If something goes wrong

| What you see | Why | What to do |
|---|---|---|
| The store does not start: "s3 credentials not set (ES_WITNESS_ACCESS_KEY_ID/ES_WITNESS_SECRET_ACCESS_KEY)" | The service has no keys for the witness bucket | Set both variables in its environment |
| `evidencestore_witness_errors_total` grows; the log says `witness` with an error | The bucket or the directory does not answer, the user may not write, or the directory is missing | Read the error in the log. Heads under time-stamps wait in memory until the store stops |
| `last_error`: "the witness answered without a cosignature by its configured key" | `key` in the settings is not the key of this witness | Take the output of `eswitness vkey` |
| `last_error`: "HTTP 404 …" | The witness does not know this store | Its operator adds `store_key` to `logs` |
| `last_error`: "HTTP 403 …" | The signature of the head does not fit the `store_key` in the settings of the witness | Compare it with `public_key` in `evidencestore status` |
| `eswitness`: "… does not exist: run eswitness init first" | There is no key yet, or `data_dir` is wrong | Run `init` once, or fix the path |
| `eswitness`: "… already exists: the witness has a key; eswitness vkey prints it" | `init` was run before | Use `eswitness vkey` |
| `eswitness` does not start: the state of a store "is missing", "does not parse" or is "older than head …" | Someone moved or restored its files | [Start a new witness](#a-witness-never-forgets) |
| `esverify`: "the S3 versions list … is one page of several" | The list was saved with `--max-items` | Save it again without this option |
| `esverify`: "… no file in the heads directory is that version" | A version was not downloaded | Download it under its version ID |
| `esverify`: "the bundle ends at link …, before head … the witness …" | The bundle is too short | [Ask for a longer one](#when-the-bundle-is-too-short) |
| `esverify`: "the bundle carries no cosignature of witness …" | The witness has signed no head since the record, or someone took the cosignature out | Ask for the bundle again later |
| `esverify`: "the witness has no head at or after the record's link yet" | The record is newer than the last head you downloaded | Download the heads again later |
| Collector: "the store has not shown a head of its chain that extends the one this collector holds …" | For more than three `checkpoint_every` the store sent no head, no proof, or the same head while records went in. Its `tree.hashes` may be damaged, or the copy does not move | Look at the log of the store and at the metrics of the copy. Meanwhile this collector does not witness the chain. Time while requests fail does not count; the time between answers does |
| Collector: "the store sent a newer head of its chain without a proof that it extends the last one" | The store sends no proof while its `tree.hashes` is damaged, and with a copy no head at all | A restart of the store rebuilds the file. The collector keeps its last head meanwhile |
| Collector: "… cannot be read or does not verify with store_key: it is set aside with the head journal" | `checkpoint.json` is damaged, or `store_key` was changed | The collector goes on and takes the next head as its first. The old files have the ending `.unverified-<time>` |

## Limits

- **A rewrite before the first head is not caught.** The gap is `witness.every`, plus one pass of the copy when you have one.
- **Different lengths are not compared.** A store that shows two collectors two histories is caught where a bundle covers heads of both, or where two heads have the same number of links. `esverify` does not compare heads of different lengths with each other.
- **Collectors help only against the store's administrator.** Whoever administers the sources too can rewrite the collectors' files.
- **A collector's journal has no gap for a head that was added later.** The store cannot put a head there. A head of a rewritten chain gets into the journal only when the rewrite comes after the last head that the collector saved.
- **A cosigning witness is trusted for its clock and its key.**
- **Heads that were not sent before the store stops are not sent again.** The next head that the witness gets fixes their records.

More limits of witnesses are in [Known limitations](limitations.md#witnesses).

## See also

- [Copy, restore and a damaged record](copy-and-witness.md)
- [What is proven, and what is not](what-is-proven.md)
- [Bundles over a window of time](bundles.md)
- [Monitoring](monitoring.md): alerts on witnesses
- [Settings of the store](configuration.md#keys-copy-witnesses-and-seal)
