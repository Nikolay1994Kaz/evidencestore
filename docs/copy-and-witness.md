# Copy, restore and the witness

[← README](../README.md) · [All pages](README.md)

The store can keep an encrypted copy of itself in another place and come back from it after a disk is lost. This page is for the administrator of the store. It shows how to set up the copy, how to restore the store, and what to do when a record on the disk is damaged.

A copy is not a witness. The copy is the store's own; it saves your data. A [witness](witnesses.md) belongs to someone else; it shows that nobody rewrote the chain. The last three sections say which kinds of witnesses there are.

The commands use the names and paths of a store that was set up by hand with the systemd unit. Another installation has other ones: [Where the files are](configuration.md#where-the-files-are).

## On this page

- [Copy and restore](#copy-and-restore): [set up the copy](#set-up-the-copy), [what is in the copy](#what-is-in-the-copy), [who can read it](#who-can-read-the-copy), [restore the store](#restore-the-store), [check the restored store](#check-the-restored-store), [what a restore does not bring back](#what-a-restore-does-not-bring-back), [a restored store writes a new copy](#a-restored-store-writes-a-new-copy)
- [A damaged record](#a-damaged-record)
- [Witness of the chain heads](#witness-of-the-chain-heads)
- [Cosigning witnesses (C2SP)](#cosigning-witnesses-c2sp)
- [Collectors as witnesses](#collectors-as-witnesses)
- [If something goes wrong](#if-something-goes-wrong)

## Copy and restore

With `replica.url` in its settings, the store copies its evidence log and its chain to a directory or to an S3 bucket, once a minute by default (`replica.every`). It sends only what is new. It never deletes anything from the copy.

### Set up the copy

1. **Give the keys a place of their own.** Set `keys.backup_dir` to a directory on another disk ([Keys and retention](keys.md#where-the-keys-lie)). The chunks of the copy are encrypted with `copy.key`, 32 random bytes that `init` makes. When this key is lost together with `data_dir`, the copy cannot be restored. So the store refuses `replica.url` without `keys.backup_dir`, and it copies nothing until `copy.key` has landed there.

2. **Choose the place of the copy** and write it into the settings of the store.

   ```json
   "replica": {"url": "s3://evidence-copy/store-1?endpoint=https://s3.office.example&region=us-east-1"}
   ```

   ```json
   "replica": {"url": "file:///mnt/copy/evidencestore"}
   ```

   - **S3.** Any S3-compatible storage works. The user of the copy needs the rights to list, to read and to write objects. Without `endpoint=`, the store takes AWS. The region is `region=` in the address, otherwise the variable `AWS_REGION`, otherwise `us-east-1`.
   - **A directory.** Create it yourself, on the mounted disk, as a directory inside the disk and not the mount point itself. The store never creates it: a missing directory looks like an NFS or rclone mount that is not there. Until it exists, every pass fails and nothing lands on the local disk.

3. **Give the store its keys for S3.** It takes them from the environment: `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`, and `AWS_SESSION_TOKEN` if you use one. For the systemd service, put them into a file that only root can read, and name the file in `sudo systemctl edit evidencestore`:

   ```ini
   [Service]
   EnvironmentFile=/etc/evidencestore/s3.env
   ```

   For a copy in a directory, the same file of the service must allow the path, because the [unit](../configs/systemd/evidencestore.service) lets the service write to the directories it names and to no others:

   ```ini
   [Service]
   ReadWritePaths=/mnt/copy/evidencestore
   ```

4. **Restart the store** and wait for the first pass. It starts one `replica.every` after the start.

   ```sh
   sudo systemctl restart evidencestore
   ```

5. **Check that the copy moves.** The time of the last good pass must be about now, and the number of errors must not grow:

   ```sh
   curl -s http://127.0.0.1:9464/metrics | grep evidencestore_replica
   ```

   Look at `evidencestore_replica_last_success_timestamp_seconds` and `evidencestore_replica_errors_total`. The page exists when `metrics_listen` is set ([Monitoring](monitoring.md)). The copy has a file under `heads/`.

### What is in the copy

| In the copy | Where | Encrypted |
|---|---|---|
| The evidence log | `evidence/<file>/<from>-<to>` | yes |
| The chain and its leaves | `chain/<file>/<from>-<to>` | yes |
| The signatures of the cosigning witnesses | `cosign/cosignatures.jsonl/<from>-<to>` | yes |
| The time-stamps of the second time-stamp service | `tsa/archive.jsonl/<from>-<to>` | yes |
| The signed chain heads | `heads/<number>.json` | no: the copy is checked against them |

| Not in the copy | Where it comes from after a loss |
|---|---|
| `keyring.dat`, `sign.key`, `copy.key` | `keys.backup_dir` |
| The root keys | `keys.roots_mirror_dir` |
| The settings and the TLS certificates | Your own backup of `/etc/evidencestore` |
| `seal.tsr`, the time-stamp over the [seal](keys.md#a-seal-on-the-store-key) | The store takes a new one, with a later time |
| `tree.hashes` | The store builds it from the chain at the start |

Keys never go to the copy.

### Who can read the copy

The chunks are encrypted with AES-256-GCM. Each chunk is bound to its name, so a chunk that was moved to another name, offset or generation does not open.

| Who | What they see |
|---|---|
| Whoever reads the copy | The sizes of the chunks and when they arrive, the names of the files (a name carries the number of the file's first record or leaf) and the signed heads. So they see how fast the store grows. They see no source name, no record and no receive time |
| Whoever also has `copy.key` | Source names, record numbers and receive times. The bodies stay encrypted with the month keys |

### Restore the store

You need four things: the copy, `keys.backup_dir`, the root keys (`roots_dir` or `keys.roots_mirror_dir`) and the public key of the store. This is the key that `init` printed and that the collectors have as `store_key`.

1. Prepare the new host: the program, the settings file, the TLS certificates, the mounted disks with the keys. Set the S3 keys in the environment, as above. `data_dir` must be empty or absent. **Do not run `init`.**

2. Keep every other copy of `data_dir` that you still have, a damaged one too.

3. Run `restore` as the user of the store:

   ```sh
   sudo -u evidencestore evidencestore restore -config /etc/evidencestore/evidencestore.json -store-key KEY
   ```

   For a copy in S3, the command itself needs the keys in its environment. `sudo` drops the environment, so name the variables: `sudo -u evidencestore --preserve-env=AWS_ACCESS_KEY_ID,AWS_SECRET_ACCESS_KEY evidencestore restore …`

   | Flag | Default | What it does |
   |---|---|---|
   | `-store-key` | required | The public key of the store. The signed head in the copy is checked with it |
   | `-from` | `replica.url` | The address of the copy |
   | `-copy-key` | `copy.key` in `keys.backup_dir` | The file with the key that opens the chunks |

   The command rebuilds the evidence log and the chain. It checks the chain against the latest signed head whose link the copy holds: the root of the tree over the links up to this head must be the root in the head. It cuts the chain at this head and takes nothing that the head does not sign. Then it prints what is left to do:

   ```
   restored 7 files, 48211930 bytes; chain links verified up to signed head 90412
   restored from copy generation 0; the store writes the copy on as generation 1, from scratch (gen/00000000000000000001/ in the copy; earlier generations stay as they are)
   …
   copy.key is in /var/lib/evidencestore already (it opened the copy);
   now put keyring.dat into /var/lib/evidencestore and sign.key into /var/lib/evidencestore/chain (from keys.backup_dir),
   make sure roots_dir /var/lib/evidencestore-roots exists (the store reads missing roots from the mirror /mnt/roots-mirror/evidencestore),
   then run `evidencestore serve` and check `evidencestore status` for orphan_roots
   ```

4. Put the keys back, as the user of the store:

   ```sh
   sudo -u evidencestore cp /mnt/backup/evidencestore-keyring/keyring.dat /var/lib/evidencestore/
   sudo -u evidencestore cp /mnt/backup/evidencestore-keyring/sign.key /var/lib/evidencestore/chain/
   ```

   `restore` has put `copy.key` in place itself. If you rebuild `data_dir` without `restore`, copy `copy.key` into `data_dir` too. Without a mirror of the root keys, put the root keys back into `roots_dir`.

   With `tsa.url` set to `"local"`, the store also needs the folder `tsa-local` of the old `data_dir`, and neither the copy nor `keys.backup_dir` has it. If it is lost, name a real time-stamp service in `tsa.url`: without the folder the store does not start.

5. Start the store and [check it](#check-the-restored-store).

**On an office server** that you bring back from [its nightly copy](backup.md), `install.sh --restore` prints steps 3 to 5 with the paths and the keys of that server filled in. Run them as printed.

### Check the restored store

`restore` checks the links of the chain. It does not check the evidence log and the leaves against the chain. A chunk that was damaged in the copy does not decrypt and stops `restore`. But a file that was already damaged in `data_dir` before it was copied shows only at the first start.

**So do not throw away another copy of `data_dir` before the first start has passed.**

1. **Start the store.** The start checks every record that is in the chain and stops at one that differs ([A damaged record](#a-damaged-record)). It also checks that `keyring.dat` knows the key of every record. So a wrong `keyring.dat`, or one that is too old, stops the start and does not leave unreadable bodies behind. Records past the last signed head have no leaf yet, so there is nothing to check them against.

2. **Look at the status.**

   ```sh
   sudo -u evidencestore evidencestore status -config /etc/evidencestore/evidencestore.json
   ```

   `head_seq` is at least the head that `restore` named. There is no `orphan_roots` ([Orphan roots](keys.md#if-something-goes-wrong)) and no `log_failure`. In `sources`, `last_contact` moves on for every running collector.

3. **Verify a proof** of a record from before the loss with [`esverify`](bundles.md#check-a-bundle). With a witness, check it with the witness's heads too ([Check a proof against a witness](witnesses.md#check-a-proof-against-a-witness)).

4. **Look for refused collectors** in the log of the store. The next section says why there may be one.

### What a restore does not bring back

- **Records after the last pass of the copy.** They are lost with the disk. The collectors keep the signed promises for them as proof. The next record or heartbeat of each source shows the gap in the chain.
- **The place of a collector that came back from a copy too.** It has to be told, best before its first start: `escollect -restored` ([When the spool comes from an old copy](configuration.md#when-the-spool-comes-from-an-old-copy)). `install.sh --restore` does this for an office server.
- **A binding of a collector made after the last pass.** The restored store binds this source to the first installation that contacts it. If this was the wrong one, the right one is refused. Accept it with `sources bind` ([Accept a reinstalled collector](configuration.md#accept-a-reinstalled-collector)).
- **Time-stamps and signatures of the witnesses after the last pass** ([Known limitations](limitations.md#damage-and-restore)).

Two effects you may see afterwards:

- A record may have reached the copy without its link in the chain. The restored store links it at the start, in links no longer than one tick by receive time, each with the receive time of the last record it links. The check of a promise reads time-stamps, not the times of links, and the store takes no time-stamp before these records are linked. So the check does not show this delay.
- For a [Pipelock](pipelock.md) source, the entry after a lost one is marked as not intact: its link to the entry before is broken.

### A restored store writes a new copy

A restored store does not go on writing where the old copy ends. An interrupted pass can leave links in the copy whose leaves never arrived, or leaves without links, and `restore` has cut them off. New bytes would land on that dead end.

So the store writes the whole copy again as a new generation, under `gen/<number>/` in the same place. The earlier generations stay as they are. `restore` takes the newest generation that holds a signed head.

On its first pass after every start, the store also checks that the copy ends where `data_dir` does. If it does not, the store refuses to write on the copy. There are two causes:

- `data_dir` lost data that was already copied, for example because a disk reported a write that never happened;
- another store wrote this copy, or `copy.key` is not the key of this store.

## A damaged record

Every start compares each record that is in the chain with the digest in its leaf. A record can differ because someone changed it, or because a disk fault made it unreadable. The store then does not start. The error names the records with their position, source, number, receive time and what was found. It names up to 20 of them; `exclude` lists every one:

```
store: an evidence record is not the one its chain leaf holds: position 17 (app-1/2, received 2026-12-08T10:00:01Z): unreadable, crc mismatch; …
```

**First choice: a clean copy.** Keep this `data_dir` for the investigation. [Restore](#restore-the-store) from a copy that was taken before the damage, into an empty `data_dir`.

### Start without the damaged records

Do this only when there is no copy, or when the copy holds the same damage. The store then starts without those records, on your word.

1. Stop the store. `data_dir` is locked while it runs.

   ```sh
   sudo systemctl stop evidencestore
   ```

2. List the records. This changes nothing. Run it as the user of the store:

   ```sh
   sudo -u evidencestore evidencestore exclude -config /etc/evidencestore/evidencestore.json
   ```

   The last line names the positions, ready for the next command.

3. Exclude exactly these positions, and say who decides:

   ```sh
   sudo -u evidencestore evidencestore exclude -config /etc/evidencestore/evidencestore.json -positions 17,42,100-180 -by "J. Smith"
   ```

   The store opens once and writes an exclusion event (type 14) into the chain for each record: its position, the digest in its leaf, what was found on the disk, and the name from `-by`. Then it closes. The last line says `… evidence records are excluded`.

4. Start the store as usual. Later starts need no word.

   ```sh
   sudo systemctl start evidencestore
   ```

   If systemd says that the service started too often, run `sudo systemctl reset-failed evidencestore` first.

5. Check: `excluded` in `evidencestore status` lists the records, and the metric `evidencestore_excluded_records` counts them.

The store refuses a position whose record is whole. A damaged record that you leave out still stops the start.

### What an exclusion costs

- **The record is out of reach for good.** Its leaf and the exclusion event stay in the chain.
- **Bundles that need its body are refused** (status 409, with the name of the record): the bundle of the record itself, a window bundle with `-source -dek`, and a source bundle or a subject bundle with record keys over its receive time.
- **Bundles without bodies still verify** across it: a window bundle without `-source`, and a source bundle without `-dek`.
- **Its number stays taken.** If its collector still holds the record and sends it again, the store refuses it as a conflict and the collector stops. The same happens with a body under a destroyed key. The store neither compares the body nor takes it back.
- **It stays visible.** A window bundle over the start that excluded the record names it in the line of its source.

If a copy brings the record back intact later, the next start finds that it matches its leaf and serves it again.

### When only a copy helps

In these cases the start refuses, cuts nothing off, and `exclude` cannot help:

- records are missing from the end of the log: the chain has their leaves, and the log ends before them;
- a stretch is damaged, and no whole record of the chain follows it before the end of the last segment;
- the header of a segment is damaged;
- the damaged record has no leaf yet.

## Witness of the chain heads

Whoever holds `sign.key` can sign a second version of the chain. A witness is someone outside who keeps the signed heads of the chain and can show the difference. The store sends its heads to an S3 bucket or a directory (`witness.url`) that the store's administrator does not control. Full page: [Witnesses](witnesses.md#witness-of-the-chain-heads).

## Cosigning witnesses (C2SP)

A cosigning witness is a program that another organization runs. It signs a head only when the head extends the last one that it signed for this store, and its signature carries the time. `eswitness` is such a program and comes with evidencestore. Full page: [Witnesses](witnesses.md#cosigning-witnesses-c2sp).

## Collectors as witnesses

Every collector checks, with each answer of the store, that the chain still extends the head it saw last. This needs no setting. It helps when the store and the sources have different administrators. Full page: [Witnesses](witnesses.md#collectors-as-witnesses).

## If something goes wrong

The log of the store shows the errors of the copy as `replica`.

| What you see | Why | What to do |
|---|---|---|
| The store does not start: "s3 credentials not set (AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY)" | The service has no keys for S3 | Set them in the environment of the service |
| "copy.key is not confirmed in keys.backup_dir: nothing is copied until it is" | `keys.backup_dir` cannot be reached, or it holds another `copy.key` | Mount the disk. Compare the two files; the store never overwrites a different one |
| "is the disk mounted? the directory of a file:// URL is not created" | The directory of the copy is missing | Mount the disk, or create the directory |
| "the copy is not where data_dir left it: … another installation wrote this copy, or copy.key is not this store's" | The address belongs to another store, or `copy.key` is wrong | Point `replica.url` at a new location, or put the right `copy.key` back from `keys.backup_dir` |
| "the copy is not where data_dir left it: … data_dir lost data after it was copied …" | The disk lost data, or this store did not write the copy | Restore from the copy into an empty `data_dir`, or point `replica.url` at a new location. The old copy stays as evidence |
| "data_dir/… does not continue the one in the copy", or "… is shorter than what the copy holds" | Someone removed or replaced the journal of the witnesses or of the second time-stamp service. The evidence log and the chain are still copied | Point `replica.url` at a new location to copy the journal again |
| `restore`: "… is not empty — refusing to overwrite" | `data_dir` holds files of a store | Move the old `data_dir` aside and keep it |
| `restore`: "chunk does not open with this installation's copy key" | The wrong `copy.key`, or a damaged or moved chunk | Give the right key with `-copy-key` |
| `restore`: "… holds another copy key than the one that opens the copy" | `data_dir` already has a different `copy.key` | Remove that file from the new `data_dir` when you are sure that it is not needed |
| `restore`: "no signed head in the copy" | Wrong address, or no pass was ever finished | Check `-from` |
| `restore`: "every signed head is newer — copy is incomplete" | A part of the chain never reached the copy | Look for another copy |
| `restore`: "chain in the copy does not match its signed head — copy was altered" | Someone changed the copy | Keep it as evidence. Compare it with a [witness](witnesses.md) |
| Start: "chain covers evidence missing from the log" | The end of the log is lost | [Only a copy helps](#when-only-a-copy-helps) |
| `exclude`: "data_dir is used by another evidencestore process" | The store still runs | Stop it first |
| `exclude`: "nothing is excluded; name only positions the start lists" | A named record is whole, or it is not in the chain yet | Take the positions from the list |

Errors about `keyring.dat`, `sign.key` and the root keys are on the page [Keys and retention](keys.md#if-something-goes-wrong).

## Limits

- **The copy is behind by up to `replica.every`.** A lost disk loses what came after the last pass.
- **A running store does not check its log.** A record that was changed under it shows at the next start, or when someone checks a bundle of that record.
- **A bundle can be ahead of the copy.** A bundle given out for a link that the copy did not hold yet no longer agrees with the store after a restore ([Known limitations](limitations.md#damage-and-restore)).

## See also

- [Keys and retention](keys.md): the keys that a restore needs
- [Witnesses](witnesses.md): how to show that nobody rewrote the chain
- [Settings of the copy](configuration.md#keys-copy-witnesses-and-seal)
- [Monitoring](monitoring.md): alerts on the copy
