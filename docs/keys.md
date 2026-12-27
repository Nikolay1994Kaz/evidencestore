# Keys and retention

[← README](../README.md) · [All pages](README.md)

The store encrypts every record with keys of its own. This page is for the administrator of the store and for the person who decides how long records are kept. It says which keys exist and where they lie, what to do when one is lost or stolen, how to destroy the key of an old month, and how your organization can vouch for the key of the store.

## On this page

- [The keys](#the-keys)
- [Where the keys lie](#where-the-keys-lie)
- [Copies of the office server](#copies-of-the-office-server)
- [When a key or a disk is lost](#when-a-key-or-a-disk-is-lost)
- [When a key is stolen](#when-a-key-is-stolen)
- [How long a month is kept](#how-long-a-month-is-kept)
- [Destroying a month's key](#destroying-a-months-key)
- [What the chain keeps about a month key](#what-the-chain-keeps-about-a-month-key)
- [A seal on the store key](#a-seal-on-the-store-key)
- [If something goes wrong](#if-something-goes-wrong)
- [Limits](#limits)

## The keys

Each key opens the next one:

```mermaid
flowchart LR
  %% The empty node at the end keeps GitHub's buttons off the last box.
  R["Root key"] --> F["File key"] --> M["Month keys"] --> K["Record keys"] --> B["Bodies of the records"] ~~~ X[" "]
  style X fill:none,stroke:none
```

| Key | Where it is | What it does |
|---|---|---|
| Root key | A file `<32 hex digits>.root` in `roots_dir`, and the same file in `keys.roots_mirror_dir` | Opens the file key of `keyring.dat` |
| File key | Inside `keyring.dat`, wrapped by the root key | Encrypts `keyring.dat`. The store makes a new one for every write of the file |
| Month key | Inside `keyring.dat`, one for each source and month | Opens the record keys of this source and month |
| Record key | Next to its record in the evidence log, wrapped by the month key | Encrypts one record. `evidencestore proof … -dek` gives it to an auditor. It opens this one record and no other |
| Label key | Nowhere: the store derives it from the month key (HKDF) | Makes the subject labels of a source with `subject_field` ([One subject](bundles.md#one-subject)) |
| Signing key | `data_dir/chain/sign.key` | Signs the chain heads and the promises to the collectors. Its public half is the **store key** that auditors and collectors pin |
| Copy key | `data_dir/copy.key` | Encrypts the [remote copy](copy-and-witness.md#copy-and-restore) of the store |

The root key wraps only the 32 bytes of the file key. So the format leaves room for a root key in an HSM or a KMS. The store itself keeps root keys in files.

Other programs have keys of their own: the [gateway's receipt key](receipts.md#keys) and the [witness's key](witnesses.md#set-up-a-cosigning-witness).

## Where the keys lie

| Directory | Keys in it | Where to put it | Without it |
|---|---|---|---|
| `data_dir` | `keyring.dat`, `chain/sign.key`, `copy.key` | The disk of the store | Required |
| `roots_dir` | The root keys | Outside `data_dir`, and in no backup that holds `data_dir` | Required |
| `keys.backup_dir` | Copies of `keyring.dat`, `sign.key` and `copy.key` | Another disk | Losing `data_dir` loses the keys of every month. The store warns at start |
| `keys.roots_mirror_dir` | A second copy of the root keys | Another disk or another machine | Losing `roots_dir` makes every stored body unreadable for good |

**Never keep `keyring.dat` and a root key together.** Whoever has both opens every month in that file. The store refuses settings in which one directory would hold both `keyring.dat` (or its copy) and a root key, or in which one of these directories lies inside the other.

**Keep no other copy of the root keys.** Take no backup and no snapshot of `roots_dir` or of the mirror. An old root key together with an old `keyring.dat` still opens a destroyed month key. So a destruction is only as final as your control over those copies. The nightly copy of an office server is such a copy: [Copies of the office server](#copies-of-the-office-server).

### The copy in `keys.backup_dir`

- The store copies `keyring.dat` there after every change. It does not use a new month key until this copy has landed. So the loss of `data_dir` never loses a key that sealed a record.
- The copy is useless without the root key.
- Nothing goes to the remote copy before `copy.key` has landed there.
- At every start the store compares its `sign.key` and `copy.key` with the copies there. It never overwrites a different one. It reports the difference (`evidencestore_sign_key_backup_pending`, `evidencestore_copy_key_backup_pending`) until a person decides which one is right.
- The backup remembers the generation of `keyring.dat`. An older file, for example after a disk was rolled back, never overwrites a newer copy.

When the directory cannot be reached, a change of a key still takes effect. The operator gets an error which says that the copy is pending, and the store tries again every minute. Meanwhile `status` shows `keyring_backup_pending`, and the change is not in the chain yet: it enters the chain only after the copy has landed.

### The mirror of the root keys

- The store writes every root key to both directories and destroys it in both.
- When the copy of the current root key is missing in one of them, the store writes it again, at start and every minute. When one copy is damaged, the store reads the other.
- The store never creates the mirror directory, and `init` does not create it either: a missing directory looks like an unmounted disk. Create it yourself, on the mounted disk. The same is true for `keys.backup_dir`.
- A mirror that cannot be reached does not stop the store. But no destruction is final until both directories can be listed. `status` shows this as `roots_unreachable`.

## Copies of the office server

The [nightly copy of an office server](backup.md) holds everything that is on it. When the evidence store runs on that machine, one file has `keyring.dat`, the root keys, `sign.key` and `copy.key` together. This breaks the two rules above on purpose: this one file has to bring the whole server back.

- **Whoever opens such a copy can read every record the store could read that night.** Encrypt the copies (`--password-file`), and keep the password apart from them.
- **A destroyed month can still be read from the copies made before its destruction.** It is gone for good when these copies are gone too. The nightly run deletes them after as many nights as `keep` says, but only those of a machine with the same name: after a restore, delete the copies of the old server yourself. To have it at once, make a new copy (`sudo esbackup now`) and delete the older ones, wherever you have carried them.
- **When months have to disappear on an exact day**, put the store on [a machine of its own](install-linux.md#the-store-on-a-machine-of-its-own). The copy of the office server then has none of its keys.

## When a key or a disk is lost

**Do not run `init` again.** `init` refuses to run when `keys.backup_dir` already holds `keyring.dat`, `sign.key` or `copy.key`. That is what a store that lost `data_dir` looks like, and a new keyring would overwrite the keys of every month.

| What is lost | What happens | What to do |
|---|---|---|
| All of `data_dir` | The store does not start | With a remote copy: [restore the store](copy-and-witness.md#restore-the-store). The keys come back from `keys.backup_dir` |
| `keyring.dat` | The store does not start | Copy it from `keys.backup_dir` into `data_dir` |
| `sign.key` | The store does not start while the chain holds links, while `keys.backup_dir` holds a key, or while that directory cannot be read. The error names the file to copy | Copy it from `keys.backup_dir` into `data_dir/chain/` |
| `copy.key` | The store does not start while `keys.backup_dir` holds a copy key. It does not start either while the chain holds links and `replica.url` is set | Copy it from `keys.backup_dir` into `data_dir`. If it is lost there too, see below |
| `roots_dir`, and you have a mirror | The store reads the root key from the mirror | Create the directory. The store writes the current root key into it again |
| `roots_dir`, and you have no mirror | Nothing opens `keyring.dat`. Every stored body is unreadable for good. The chain and the proofs survive | Nothing brings the bodies back |
| The mirror directory | The store runs. Destructions are not final | Mount the disk or create the directory |
| `keys.backup_dir` | The store runs, but it does not use a new month key until the copy has landed. In the first minutes of a month the intake then waits. The collectors keep the lines | Mount the disk or create the directory |

**When `copy.key` is lost in both places**, the chunks already in the remote copy do not open any more. Start the store once without `replica.url`. It makes a new `copy.key` and backs it up. Then point `replica.url` at a new location.

**A new `sign.key`.** The store makes a new signing key only for an empty chain, and only when `keys.backup_dir` holds none. When the backup holds a different `sign.key`, a store with an empty chain does not start. A store with a chain starts and raises `evidencestore_sign_key_backup_pending`.

## When a key is stolen

| What a stranger has | What it gives them | What stands against it |
|---|---|---|
| A root key alone | Nothing | Keep `keyring.dat` and its copies away from them |
| `keyring.dat` alone, or its copy | Nothing | Keep the root keys away from them |
| A root key and a `keyring.dat` of the same time | Every month key in that file, and with it the bodies of those months in any copy of the evidence log. A later destruction does not take this back | Control over the copies of both |
| `sign.key` | They can sign a second version of the chain. The bodies stay closed | [Witnesses](witnesses.md), time-stamps, and the promises that the collectors hold |
| `copy.key` and the remote copy | Source names, record numbers and receive times. The bodies stay closed | Access rights on the copy |
| A nightly copy of an office server with the store on it, and its password if it has one | All the keys above as they were that night, and every record the store could read then | The password, kept apart from the copies |
| A record key from a bundle | The body of that one record | Give a bundle with `-dek` only to its auditor |

The store has no command that replaces `sign.key`, and none that replaces the root key on request. A store with another signing key is a new store with a new chain. The root key changes each time the store destroys a month key.

## How long a month is kept

`retention_months` in the [settings of the source](configuration.md#sources) says how many full months the store keeps a month after its end. Months are counted in UTC. Without this setting no month of the source is ever due.

**Nothing is destroyed by itself when this time is over.** The store shows the month in `keys due` and in the metric `evidencestore_keys_due`. People ask for the destruction, and the store waits before it acts.

A month key has a name, its scope: `<source>/<YYYY-MM>`, for example `app-1/2026-06`. It goes through these states:

| State | New records | Old bodies | What comes next |
|---|---|---|---|
| `active` | The store takes them | Open | The store deactivates the key a few minutes after the month ends |
| `deactivated` | Refused | Open | A person may ask for its destruction |
| `pending-destruction` | Refused | Closed | The wait. One person can cancel it |
| `destroyed` | Refused | Closed for good, in every copy | The destruction is final when `keys list` shows `effective_at` |

Once a destruction is final, nobody can read the bodies of that month in any copy. The proofs that the records existed still verify. The subject labels of the month go with the key: no one can compute them any more, the store included.

## Destroying a month's key

The commands go to the running store over its admin socket. Run them on the store's host, as the user of the store. `-config` names the settings file; without it the program takes `evidencestore.json` in the current directory. The place of the file depends on the installation: [Where the files are](configuration.md#where-the-files-are).

1. **See which months are past their time.**

   ```sh
   evidencestore keys due -config evidencestore.json
   ```

   The answer is `null` when no month is due. `keys list` shows every month key and its state:

   ```sh
   evidencestore keys list -config evidencestore.json
   ```

2. **Ask for the destruction.** Name the scope, two different people and the wait:

   ```sh
   evidencestore keys schedule -config evidencestore.json -scope app-1/2026-06 -approve ivanov -approve petrova -wait 240h
   ```

   The answer shows the state `pending-destruction` and, in `destroy_after`, the time when the wait ends. From this moment the store opens no body of the month.

3. **Change your mind, if you must.** While the key waits, one name brings it back to `deactivated`, with its bodies and labels:

   ```sh
   evidencestore keys cancel -config evidencestore.json -scope app-1/2026-06 -approve ivanov
   ```

4. **Let the store act.** When the wait is over, the store destroys the key by itself, within a minute. To do it at once:

   ```sh
   evidencestore keys complete -config evidencestore.json
   ```

5. **Check that the destruction is final.** In `keys list` the key has the state `destroyed` and a time in `effective_at`. Without `effective_at` an old root key still exists: look at `orphan_roots` and `roots_unreachable` in `evidencestore status`.

### The rules of a request

- Only a `deactivated` key can be destroyed. The store deactivates every past month by itself.
- `-approve` needs two different names, at most eight. The chain records them with the request. The store does not check who they are ([Limits](#limits)).
- `-wait` is at least `keys.min_wait` (`168h` by default) and at most ten years. Without `-wait`, the store takes `keys.min_wait`. Write the time in hours: there is no unit for days. Outside a demo stand, `keys.min_wait` is one hour or more.

### How the wait is measured

The wait starts at a time-stamp of the [time-stamp service](configuration.md#chain-and-time-stamps), which the store takes with the request. It ends by the clock of the store and by a fresh time-stamp, whichever is earlier. So a host clock that is behind at the request, or that is moved forward later, does not shorten the wait. The time-stamp enters the chain before the receipt of the destruction.

When the time-stamp service cannot be reached, the store refuses the request, and a destruction that is due waits.

### How a key is destroyed

The store makes a new root key, writes `keyring.dat` without the destroyed key under it, and waits for the copy in `keys.backup_dir`. Then it destroys the old root key in `roots_dir` and in the mirror. No older copy of `keyring.dat` opens after that. For this reason the destruction needs both directories of the root keys.

### Close the current month

```sh
evidencestore keys deactivate -config evidencestore.json -scope app-1/2026-07 -force
```

This closes the key of the current month too. The store then takes no record from this source until the month ends.

## What the chain keeps about a month key

Every change of the state of a month key is a receipt in the chain: deactivated, awaiting destruction, a cancelled destruction, destroyed. One more, `destroyed-effective`, says that the destruction is final: no old root key is left. The receipt enters the chain when the change has reached `keys.backup_dir`. The next time-stamp certifies it.

- **What closes a month.** Only awaiting destruction (until it is cancelled) and destroyed close a month. A deactivated key still opens bodies.
- **Where to see the receipt.** A bundle over that time carries it (`evidencestore proof -window -from … -to …`). `esverify` lists it with its link and its operation.
- **What it is good for.** Someone can take the evidence of a month out of a bundle. While the month key lives, a fresh bundle tells such a bundle from a closed month. Once the key is destroyed, the receipt is what is left ([Months whose key is closed](bundles.md#months-whose-key-is-closed)). The receipt is the store's own statement, and a bundle does not carry the time when it was issued.

While a key awaits destruction, the store derives no labels from it. But the key is still in `keyring.dat` and in the backup. A cancelled destruction brings back the same labels, as it brings back the bodies.

## A seal on the store key

An auditor checks the chain heads with the store key (`esverify -store-key`) and normally takes it from the operator of the store. Nothing in the key says whose it is, and nothing tells the auditor when it is stolen. Your organization can vouch for the key with its own X.509 certificate: a seal, or the signature certificate of a legal entity, from a CA that the auditor trusts. Under eIDAS this is a qualified seal.

### Put a seal on the key

1. Print the statement. It has two lines: `evidencestore store key`, and the key as `init` printed it.

   ```sh
   evidencestore seal-statement -config evidencestore.json -out statement.txt
   ```

2. Seal the statement with your organization's certificate, the text inside (CMS SignedData, attached). Use your own signing client or OpenSSL:

   ```sh
   openssl cms -sign -nodetach -binary -md sha256 -in statement.txt \
     -signer seal.crt -inkey seal.key -certfile ca-chain.pem \
     -outform DER -out seal.p7s
   ```

   RSA and ECDSA with SHA-2 are supported.

3. Name the seal in the settings of the store and start the store again. The file may be DER or PEM.

   ```json
   "seal": {"file": "seal.p7s"}
   ```

4. Check. The log of the store has the line `seal: the store key is sealed` with the owner's name, and then `seal: time-stamped`. In `evidencestore status`, the section `seal` shows the owner (`by`) and the time of the time-stamp (`stamped`; the year 0001 means that there is none yet).

At start the store checks that the seal is intact and that it names the store's own key. Otherwise the store does not start. Then it takes a time-stamp over the seal from `tsa.url`. From then on every bundle carries the seal and this time-stamp.

The time-stamp lies in `data_dir/seal.tsr`. It does not go to the remote copy. When the file is lost, the store takes a new time-stamp, with a later time.

### Check a seal

The auditor needs the root certificate of the CA (and its intermediate certificates) and the name of the owner:

```sh
esverify -proof proof.json -tsa-trust tsa-root.crt \
  -seal-trust ca-root.crt -seal-subject "O=Example Bank" -seal-subject OU=BIN123456789012
```

| Flag | What it does |
|---|---|
| `-seal-trust CA[,CA]` | Checks the seal: its signature, the chain of its certificate at the time of the time-stamp over the seal, and that the statement names the key that signs the heads. Without this flag, the report only says that the bundle carries a seal |
| `-seal-subject ATTR=VALUE` | Names the owner. Repeat it for more attributes. Every one must be in the subject of the seal's certificate, exactly as written. Under eIDAS, for example `organizationIdentifier=VATBE-0123456789`. An attribute may also be given by its OID |
| `-store-key` | With it, the key in the seal and this key must agree, and the report names the owner of the seal. Without it, `esverify` takes the key from the seal, and `-seal-subject` is required |

**Which attribute to name.** Under a national CA many organizations hold certificates, and the seal of any of them would otherwise vouch for a key. Name something that the CA checks and that no other holder shares, such as the registration number of the organization.

**A revoked seal certificate.** Give the CRL of its CA with `-tsa-crl`, or a list with `-tsa-revoked`. `esverify` judges the certificate as it judges one of a time-stamp service ([Revoked certificates of a time-stamp service](revoked-tsa.md)):

- Revoked without a compromise: a seal made before the revocation stands.
- Revoked for a compromise, or with no reason: the seal stands only if the time-stamp over it is earlier than the cutoff. The revocation of the certificate behind that time-stamp must be checked too, so give its CRL as well. The reason: whoever holds the key of the seal can date a seal as they like.

## If something goes wrong

| What you see | Why | What to do |
|---|---|---|
| `init`: "this store lost data_dir? restore keyring.dat, sign.key and copy.key from there instead of init" | `keys.backup_dir` holds the keys of a store | [Put the keys back](#when-a-key-or-a-disk-is-lost). For a new store, take another, empty `keys.backup_dir` |
| Start: "first run: `evidencestore init`; after losing data_dir: put keyring.dat, sign.key and copy.key back from keys.backup_dir" | `data_dir` has no `keyring.dat` | On a new store run `init`. Otherwise put the three files back |
| `init`, or the log of the store: "is the disk mounted? the store does not create this directory" | `keys.backup_dir` or the mirror is missing | Mount the disk, or create the directory |
| Start: "… is missing, while keys.backup_dir holds the signing key: copy … there" | `sign.key` is gone from `data_dir/chain/` | Copy the file that the error names |
| Start: "keys.backup_dir holds another signing key: … not overwritten, check which one is right" | `keys.backup_dir` belongs to another store, or `sign.key` was replaced | Find out which key signed this chain. Do not delete either key |
| Start: "keyring does not match key events in the chain" | `keyring.dat` is older than the chain, or belongs to another store | Take the newest `keyring.dat` from `keys.backup_dir` |
| Start: "evidence at position … is sealed with key …, unknown to keyring.dat" | A wrong `keyring.dat`, or one from a backup older than this record | The same |
| "refusing to overwrite the backup with an older file" | The backup holds a newer `keyring.dat` than `data_dir`, for example after a disk was rolled back | Compare the two files. Put the newer one into `data_dir` |
| `keys schedule`: "a destruction request needs TSA time" | The time-stamp service did not answer | Try again when it answers |
| The log: "key destruction waits for TSA time" | The same, at the end of the wait | Nothing. The store tries again every minute |
| `keys schedule`: "wait … is shorter than minimum …" | `-wait` is under `keys.min_wait` | Give a longer wait |
| `keys schedule`: "… is active, schedule needs deactivated" | The month has not ended | Wait for its end, or [close the current month](#close-the-current-month) |
| `keys deactivate`: "closing the current month stops intake from the source until the month ends; use force" | The scope is the current month | Add `-force` if you mean it |
| `status`: `keyring_backup_pending` is `true` | `keys.backup_dir` did not take the last copy | Check the disk. The store tries again every minute |
| `status`: `orphan_roots` is not empty | The store found root keys that `keyring.dat` does not know | See below |
| `status`: `roots_unreachable` is set | `roots_dir` or the mirror cannot be listed | Mount the disk |
| Start: "seal.file … vouches for another key than this store's" | The seal was made for another store | Seal the statement that `seal-statement` prints on this host |

**Orphan roots.** They appear after a crash in the middle of a destruction, or after `keyring.dat` was restored from a backup older than the last destruction. In the second case an orphan can still open an old `keyring.dat` from the dead machine. So the store does not report a destruction as final while orphans exist. Remove them with this command, but only when no other store uses the same `roots_dir`:

```sh
evidencestore keys destroy-orphan-roots -config evidencestore.json
```

## Limits

- **The names of the approvers are recorded, not checked.** Whoever reaches the admin socket can give both names. The wait applies all the same ([Known limitations](limitations.md#keys)).
- **Root keys are files.** The administrator of the store's host can read them. The store overwrites a destroyed root key with zeros and deletes the file, but on an SSD and on a copy-on-write file system old bytes may survive. The cryptography is not certified ([What is proven, and what is not](what-is-proven.md)).
- **The seal and GOST.** GOST (ГОСТ) signatures are not supported. This leaves out the certificates that the НУЦ РК of Kazakhstan issues to legal entities: since 30 April 2024 they are ГОСТ 34.10-2015 only ([Known limitations](limitations.md#the-seal-on-the-store-key)).
- **A seal says whose the key is, and no more.** It does not stop the organization from sealing a second key. A store whose key changed signs a new chain from link 1. A witness that knows the old key sees this, and so does an auditor who pinned it.

## See also

- [Copy and restore](copy-and-witness.md): the encrypted copy, and how the keys come back
- [Witnesses](witnesses.md): what stands against a stolen signing key
- [Settings of the store](configuration.md#keys-copy-witnesses-and-seal)
- [Proof bundles](bundles.md#months-whose-key-is-closed): what an auditor sees of a destroyed month
