# Configuration

[← README](../README.md) · [All pages](README.md)

This page lists every setting of the store (`evidencestore`) and of the collector (`escollect`). It is a reference for the administrator who runs them. To set up the hosts, start with [Installing](install.md): the installers write these files for you.

The other programs have their settings on their own pages: [the gateway](gateway-settings.md), [the MCP server](mcp-server.md), [the approval page](approvals.md), [the manager's page](manager-page.md) and [the witness](witnesses.md#set-up-a-cosigning-witness).

## On this page

- [Rules for both files](#rules-for-both-files): [where the files are](#where-the-files-are)
- [Store](#store): [example](#example-of-the-stores-file), [main settings](#main-settings), [certificates](#certificates), [chain and time-stamps](#chain-and-time-stamps), [when the intake accepts records](#when-the-intake-accepts-records), [a second time-stamp service](#a-second-time-stamp-service), [keys, copy, witnesses and seal](#keys-copy-witnesses-and-seal), [sources](#sources), [whose a line is](#whose-a-line-is), [values the store refuses](#values-the-store-refuses), [files in `data_dir`](#files-in-data_dir)
- [Collector](#collector): [example](#example-of-the-collectors-file), [settings](#settings-of-the-collector), [inputs](#inputs), [several sources in one process](#several-sources-in-one-process), [a renewed certificate](#a-renewed-certificate-of-the-collector), [delivery and promises](#delivery-and-promises), [one installation for each source](#one-installation-for-each-source), [a spool from an old copy](#when-the-spool-comes-from-an-old-copy), [heartbeat](#heartbeat), [how log files are followed](#how-log-files-are-followed), [files in `spool_dir`](#files-in-spool_dir)
- [The 1C event log](#the-1c-event-log)
- [Check that it works](#check-that-it-works)
- [If something goes wrong](#if-something-goes-wrong)
- [Upgrading](#upgrading)

## Rules for both files

- The files are JSON in UTF-8. A key that the program does not know stops the start, so a typing error shows at once.
- A relative path counts from the directory of the settings file.
- A duration is a string: `"30s"`, `"10m"`, `"168h"`. There is no unit for days: seven days are `"168h"`.
- Zero, or a setting that is absent, means the default.
- A risky value stops the program at start. The program never replaces it silently.
- The program reads the file at start. Restart it after a change. Only the certificates are read again while it runs.

### Where the files are

The place depends on how the program was installed. `NAME` is the name of a source or of a database.

| Program, and how it was installed | Service | Settings file | Data |
|---|---|---|---|
| Store, by hand with the unit in [`configs/systemd`](../configs/systemd) | `evidencestore` | `/etc/evidencestore/evidencestore.json` | `/var/lib/evidencestore`, `/var/lib/evidencestore-roots` |
| Store, with `install-store.sh` | `esstore` | `/etc/evidencestore/store/evidencestore.json` | `/var/lib/evidencestore/store/data`, `/var/lib/evidencestore/store/roots` |
| Store in Docker | `store` in its `compose.yaml` | `config/evidencestore.json` next to `compose.yaml` | `data` and `roots` next to `compose.yaml` |
| Collector on Linux, by hand with the unit in `configs/systemd` | `escollect@NAME` | `/etc/escollect/NAME.json` | `/var/lib/escollect/NAME` |
| Collectors, with `install-store.sh` | `escollect` for the receipts, `escollect-db-NAME` for a database | `/etc/evidencestore/escollect/receipts.json`, `/etc/evidencestore/escollect/db-NAME.json` | `/var/lib/evidencestore/escollect` |
| Collector in Docker | `collector` in its `compose.yaml` | `collector.json` next to `compose.yaml` | The volume `spool` |
| Collector on Windows, by hand | `escollect-NAME` | `C:\ProgramData\escollect\NAME\collector.json` | `spool` next to the settings file |
| Collector on Windows, with `install-store.ps1` (all the receipts of an office server) | `escollect-office` | `C:\ProgramData\evidencestore\escollect\office\collector.json` | `spool` next to the settings file |
| Collector on Windows, with `install-server.ps1 -Collector` (one bundle of a store in Docker) | `escollect-NAME` | `C:\ProgramData\evidencestore\escollect\NAME\collector.json` | `spool` next to the settings file |

The commands on these pages name the file `evidencestore.json`. Put the path of your file in its place, and run the command as the user of the service. On Linux this user has the name of the service, and every collector runs as `escollect`:

```sh
sudo -u esstore evidencestore status -config /etc/evidencestore/store/evidencestore.json
```

With the `compose.yaml` of [Install in Docker](install-docker.md) the command finds the file itself: `docker compose exec store evidencestore status`.

## Store

### Example of the store's file

This file is enough for a store with two sources. A longer one is in [`configs/evidencestore.example.json`](../configs/evidencestore.example.json).

```json
{
  "data_dir": "/var/lib/evidencestore",
  "roots_dir": "/var/lib/evidencestore-roots",
  "listen": ":8443",
  "metrics_listen": "127.0.0.1:9464",
  "tls": {
    "cert": "server.crt",
    "key": "server.key",
    "client_ca": "collectors-ca.crt"
  },
  "tsa": {
    "url": "http://timestamp.digicert.com",
    "trust": [
      "tsa/digicert/DigiCertTrustedRootG4.crt",
      "tsa/digicert/DigiCertTrustedG4TimeStampingRSA4096SHA2562025CA1.crt"
    ]
  },
  "keys": {
    "backup_dir": "/mnt/backup/evidencestore-keyring",
    "roots_mirror_dir": "/mnt/roots-mirror/evidencestore"
  },
  "sources": [
    {"name": "app-1", "content_type": "syslog", "retention_months": 36, "expect_every": "10m"},
    {"name": "pg-shop", "content_type": "receipt/v2", "subject_field": "action",
     "gateway_key": "0000000000000000000000000000000000000000000000000000000000000000"}
  ]
}
```

Put the public key of your gateway in place of the zeros: `esgate -pubkey` or `esmcp -pubkey` prints it.

The first start has three steps:

1. Mount the disks of `keys.backup_dir` and `keys.roots_mirror_dir`, and create both directories. The store does not create them: a missing one looks like an unmounted disk.
2. Create the keys, once:

   ```sh
   evidencestore init -config evidencestore.json
   ```

   The program prints the directory and the store's public key. Give this key to every collector and to every auditor.

   ```
   evidencestore initialised in /var/lib/evidencestore
   store public key (pin it at auditors and collectors):
   <the key, 43 characters>
   ```

3. Start the store:

   ```sh
   evidencestore serve -config evidencestore.json
   ```

### Main settings

| Setting | Type | Default | What it does |
|---|---|---|---|
| `data_dir` | path | required | Directory of the evidence log, the chain and the month keys (`keyring.dat`). One process uses it at a time |
| `roots_dir` | path | required | Directory of the root keys that open `keyring.dat`. Keep it outside `data_dir` and out of the backup that holds `data_dir` ([Keys and retention](keys.md)) |
| `listen` | host:port | required | Address where the collectors deliver their records |
| `admin_socket` | path | `data_dir/admin.sock` | Unix socket for the operator's commands (`status`, `proof`, `keys` and others). Only the store's user can open it. The path has 107 bytes at most |
| `metrics_listen` | host:port | no page | Address of the `/metrics` page ([Monitoring](monitoring.md)). Keep it on this machine, for example `127.0.0.1:9464` |
| `tls` | section | required | [Certificates](#certificates) |
| `chain`, `tsa` | sections | | [Chain and time-stamps](#chain-and-time-stamps) |
| `keys`, `replica`, `witness`, `seal` | sections | | [Keys, copy, witnesses and seal](#keys-copy-witnesses-and-seal) |
| `sources` | list | empty | [Sources](#sources): the systems whose records the store takes |
| `demo` | true or false | `false` | Allows a `keys.min_wait` under one hour, for a demo stand that must destroy a key within minutes. Never set it in production: it leaves seconds to cancel a destruction |

### Certificates

| Setting | Type | Default | What it does |
|---|---|---|---|
| `tls.cert` | path | required | The certificate that the store shows to the collectors (PEM) |
| `tls.key` | path | required | Its private key (PEM) |
| `tls.client_ca` | path | required | The CA that issued the collectors' certificates (PEM). The store reads it at start only |

The intake speaks TLS 1.3 and asks every collector for its certificate.

A renewed certificate needs no restart. At a new connection, at most every 10 seconds, the store reads `tls.cert` and `tls.key` again. It takes a changed pair when the pair parses and the key matches the certificate. Otherwise it keeps the previous pair and writes the reason to its log.

### Chain and time-stamps

| Setting | Type | Default | What it does |
|---|---|---|---|
| `chain.tick` | duration | `1s` | How often new records become a link of the chain. From 10 milliseconds to 2.5 seconds |
| `chain.promise_mmd` | duration | `1m` | The longest time from the receipt of a record to its place in the chain. The store signs this promise for every record. From 55 seconds plus two ticks to one minute |
| `tsa.url` | URL | none | The time-stamp service (RFC 3161). `"local"` is a built-in demo service: its keys lie in `data_dir/tsa-local`, so its time-stamps prove nothing to an outsider |
| `tsa.every` | duration | `10m` | How often the store asks for a time-stamp over the chain head |
| `tsa.trust` | list of paths | required for a real service | The certificates of the time-stamp service. The store checks every time-stamp with them before it enters the chain |
| `tsa.archive.url` | URL | none | [A second time-stamp service](#a-second-time-stamp-service) of another operator, `http://` or `https://` |
| `tsa.archive.trust` | list of paths | required with `tsa.archive.url` | The certificates of the second service |

**Which service to take.** Any RFC 3161 service works when `tsa.trust` lists its certificates. The repository has the certificates of two: the public service of DigiCert (`http://timestamp.digicert.com`, files in [`configs/tsa/digicert`](../configs/tsa/digicert)) and the national service of Kazakhstan (`http://tsp.pki.gov.kz`, files in [`configs/tsa/nca-kz`](../configs/tsa/nca-kz)).

**Without a `tsa` section** the store starts with a warning. Its proofs then carry no time-stamp. `esverify` rejects such proofs unless you pass `-allow-no-tsa`, and a [bundle over a window of time](bundles.md#a-window-of-time) cannot be built at all.

### When the intake accepts records

The auditor's program checks the receive time of every record against the time-stamps around it. So the store keeps each receive time between the time-stamps, whatever the clock of the host does:

- The store knows the time of the time-stamp service within a window. It counts the window from its last time-stamp with the monotonic clock of the host.
- A receive time is the host clock, held inside this window. It never moves ahead faster than the monotonic clock, so the store follows a clock that steps forward gradually.
- A host clock that runs ahead, lags or steps therefore does not make a record unverifiable.

The intake accepts records only while this window is narrow enough:

| When | What the store does |
|---|---|
| At a start | It asks for a time-stamp at once. The first one only sets the window: whatever entered the chain while that request was under way carries the raw host clock. The store takes a second time-stamp right after it and then opens the intake |
| While the intake waits | It answers `503`, and the collectors keep the lines in their spool. It asks the service again every 10 seconds, and less often after several failures in a row, down to every 2 minutes |
| While it works | It takes a time-stamp every `tsa.every`, and at least once an hour even when nothing new entered the chain |
| The last time-stamp is about three days old (about 75 hours, less if the service answered slowly) | It closes the intake and answers `503` until it has a new time-stamp |

So a time-stamp service that you cannot reach for about three days closes the intake.

### A second time-stamp service

The certificate of a time-stamp service can be revoked because its key was stolen. Its time-stamps then prove nothing by themselves. A second service of another operator shows that they existed earlier: see [Revoked time-stamp certificates](revoked-tsa.md).

```json
"tsa": {
  "url": "http://timestamp.digicert.com",
  "trust": ["digicert-root.crt", "digicert-ca.crt"],
  "archive": {"url": "https://tsa.example/tsr", "trust": ["second-root.crt", "second-ca.crt"]}
}
```

- **What it does.** Every `tsa.every` the second service time-stamps the chain head on its own. These time-stamps go into the bundles.
- **It does not take turns with the first.** Receive times follow the clock of the first service. A check against another clock could fail an honest record over a fraction of a second.
- **Choose a service whose CA publishes revocation lists (CRLs).** Its time-stamp is a proof only when the auditor can check its own certificate too. Give the auditor the CRLs of its CA, and keep those CRLs while its certificate is valid.
- **What the auditor needs.** The root certificate only. The store checks each time-stamp with `tsa.archive.trust` before it keeps it. When the time-stamp does not carry the certificate of the service, or those of its CAs below the root, the store keeps them from `tsa.archive.trust` beside it, and the bundles carry them too.
- **Changing the second service takes nothing back.** Time-stamps that the store has kept go into the bundles also after `tsa.archive` names another service or is removed. A bundle carries the earliest time-stamp of each signing key, and the auditor trusts the one they choose.
- **It must be another service.** An `url` with the same host, port, path and query as `tsa.url` stops the start. A service that signs with the key of `tsa.url` is the same service under another address: the store does not keep its time-stamps, and the error shows in `evidencestore status` and in the metrics.

### Keys, copy, witnesses and seal

| Setting | Type | Default | What it does |
|---|---|---|---|
| `keys.min_wait` | duration | `168h` | The shortest wait between a request to destroy a month key and its destruction. One hour or more ([Destroying a month's key](keys.md#destroying-a-months-key)) |
| `keys.backup_dir` | path | none | Directory for the copies of `keyring.dat`, `sign.key` and `copy.key`, on another disk. Without it the store warns at start, and losing `data_dir` loses the keys of every month |
| `keys.roots_mirror_dir` | path | none | A second directory of the root keys, on another disk or machine. Without it, losing `roots_dir` makes every stored body unreadable |
| `replica.url` | URL | none | Where the encrypted copy of the store goes: `s3://bucket/prefix?endpoint=…&region=…` or `file:///path`. It needs `keys.backup_dir` ([Copy and restore](copy-and-witness.md#copy-and-restore)) |
| `replica.every` | duration | `1m` | How often the copy catches up. A lost disk loses what came after the last pass |
| `witness.url` | URL | none | Where the signed chain heads go: `s3://…` or `file:///…`, another place than `replica.url` ([Witnesses](witnesses.md#witness-of-the-chain-heads)) |
| `witness.every` | duration | `1m` | How often the current head goes to the witnesses |
| `witness.cosigners` | list, up to 8 | empty | [Cosigning witnesses](witnesses.md#cosigning-witnesses-c2sp), with or without `witness.url` |
| `witness.cosigners[].url` | URL | required | The address of the witness, `http://` or `https://`, without a query. The store posts to `<url>/add-checkpoint` |
| `witness.cosigners[].key` | text | required | The verifier key of the witness, as `eswitness vkey` prints it |
| `witness.cosigners[].old_keys` | list, up to 4 | empty | Former verifier keys of the same witness |
| `witness.cosigners[].ca` | path | the system's CAs | The CAs of the witness's HTTPS certificate (PEM) |
| `seal.file` | path | none | The seal of your organization on the store key, DER or PEM ([A seal on the store key](keys.md#a-seal-on-the-store-key)) |

The store does not create `keys.backup_dir`, `keys.roots_mirror_dir` or the directory of a `file://` address. Create them yourself on the mounted disk.

The keys for S3 are not in the file. The copy takes them from `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`, the witness only from `ES_WITNESS_ACCESS_KEY_ID` and `ES_WITNESS_SECRET_ACCESS_KEY`.

### Sources

Every system whose records the store takes is a source. The store knows it by name.

| Setting | Type | Default | What it does |
|---|---|---|---|
| `name` | text | required | Name of the source. It must equal the CommonName of the collector's certificate. Unique, without `/`, 255 bytes at most |
| `content_type` | text | required | What the lines are ([below](#content-types)). 255 bytes at most |
| `cert_sha256` | 64 hex characters | none | SHA-256 fingerprint of the one certificate the source may use. Without it, every certificate with that name from `tls.client_ca` is good |
| `subject_field` | text | none | The field that says whose a line is ([Whose a line is](#whose-a-line-is)). 64 bytes at most |
| `retention_months` | number | `0`: forever | For how many full months the store keeps a month after its end. Then it names the month's key as due for destruction, and people decide ([Keys and retention](keys.md#destroying-a-months-key)) |
| `expect_every` | duration | `0`: off | The source writes at least this often. A longer silence becomes an event in the chain and a metric |
| `expect_contact` | duration | `2m` | The collector contacts the store at least this often. A longer absence becomes the event "collector lost" ([Heartbeat](#heartbeat)). One minute or more |
| `gateway_key` | 64 hex characters | none | The public key of the gateway (Ed25519) that signs the lines |
| `gateway_keys` | list | none | Several keys of the gateway, in place of `gateway_key`: each 64 hex characters or `{"key": …, "not_before": …, "not_after": …}` ([Keys of receipts](receipts.md#keys)) |
| `disabled` | true or false | `false` | The source is retired: the store refuses its records and keeps what it has |

The store takes the source from the certificate, never from the request. A collector therefore cannot write under another name.

#### Content types

| `content_type` | For | What the store checks at intake |
|---|---|---|
| any text, such as `syslog` | Ordinary logs | Nothing. The text only describes the records |
| `receipt/v2` | [Receipts](receipts.md) of `esgate`, `esmcp`, `esundo`, `esapprove`, `esreceipt` | The signature of every receipt and its link to the one before. `gateway_key` or `gateway_keys` is required |
| `pipelock/recorder` | [Journals of the Pipelock gateway](pipelock.md) | The hashes and links of the entries. With `gateway_key`, also the signatures of the checkpoints |

`receipt/v1` was the receipt format up to v0.7.2. A source with it is refused at start: the store no longer checks it, and a `data_dir` that holds such receipts does not carry over.

### Whose a line is

One system can write about many people. A source can name the field that says whose a line is:

```json
{"name": "crm", "content_type": "crm/json", "subject_field": "client"}
```

The field is a top-level field of a JSON line. The store labels each record at intake. `evidencestore proof -subject` then opens the records of one subject and no others ([One subject](bundles.md#one-subject)).

- Records taken in before you set the field carry no label, and they stay that way.
- A record keeps the field it was labelled by. After a change, `-subject` follows the new field, and records under the old one stay closed. Pick the field once.
- A retired source keeps its field, together with `"disabled": true`. Without the field the store cannot name the labels of the source's records.
- A source of gateway receipts (`receipt/v2`) takes `action` or no field.
- A source with `pipelock/recorder` takes no field: the store's verdicts show the session of every record in the open.
- The labels come from the month keys: each month of the source derives a label key of its own. The labels of a client live and die with the month ([Keys and retention](keys.md)).
- A source without `subject_field` writes its records without labels.

### Values the store refuses

The store checks its file at start and names every problem at once.

| Setting | Refused |
|---|---|
| any period | A negative value |
| `listen` | An empty value: the intake would open on every interface at a random port |
| `metrics_listen` | An address that is not host:port |
| `admin_socket` | A path over 107 bytes |
| `data_dir`, `roots_dir`, `keys.backup_dir`, `keys.roots_mirror_dir` | A directory with keys and a directory with roots that are the same or lie one inside the other: whoever copies both opens every key |
| `chain.tick` | Under 10 milliseconds or above 2.5 seconds |
| `chain.promise_mmd` | Under 55 seconds plus two ticks: an honest store could miss it, since a receive time lags real time by up to 55 seconds. Above one minute: a record held back past the time-stamp that closes its window would still meet it |
| `tsa.trust` | Empty with a real `tsa.url` |
| `tsa.archive` | An `url` that is not `http://` or `https://` with a host, or that names the same service as `tsa.url` (the same host in any case of letters, port, path and query). A missing `tsa.url` or `tsa.archive.trust` |
| `keys.min_wait` | Under one hour without `"demo": true` |
| `replica.url` | Without `keys.backup_dir` |
| `witness.url` | The same as `replica.url` |
| `witness.cosigners` | More than 8 witnesses, or a witness listed twice. An `url` that is not `http://` or `https://` with a host, or that has a query. A `key` that is not a verifier key. More than 4 `old_keys`, or an old key that is not a verifier key or repeats a key already listed |
| `sources` | A `name` that is empty, listed twice, over 255 bytes or has a `/`. A `content_type` that is empty or over 255 bytes, or `receipt/v1`. An `expect_contact` under a minute. A fingerprint or key that is not 64 hex characters. `receipt/v2` without a key. `gateway_key` together with `gateway_keys` |

### Files in `data_dir`

| File | What it is |
|---|---|
| `evidence/` | The evidence log: the records, encrypted |
| `chain/` | The chain, its leaves and `sign.key`, the key that signs the chain heads |
| `keyring.dat` | The month keys, encrypted under a root key |
| `copy.key` | The key of the remote copy |
| `tree.hashes` | Hashes of the tree over the chain links, see below |
| `cosign/cosignatures.jsonl` | Signatures of the cosigning witnesses |
| `tsa/archive.jsonl` | Time-stamps of the second time-stamp service |
| `seal.tsr` | The time-stamp over the seal |
| `LOCK` | The lock of the running process |
| `admin.sock` | The socket for the operator's commands |

**One process for each `data_dir`.** `serve`, `init` and `restore` take the lock `data_dir/LOCK` before they write anything.

**`tree.hashes`** holds the hashes from which the store builds the bundles and the proofs for the collectors: about 64 bytes for each link. With a link every second, a year of chain makes the file about 2 GB.

- The file is derived from the chain. Every start reads it once, checks each hash against the chain, and rewrites the file from the first hash that does not match. The start scans every leaf of the chain anyway.
- The store signs a root taken from this file only after it has checked the root against the tree in its memory.
- If writing the file fails while the store runs, the store refuses bundles until a restart. The log says so.

## Collector

### Example of the collector's file

```json
{
  "server": "https://store.office.example:8443",
  "ca": "server-ca.crt",
  "cert": "app-1.crt",
  "key": "app-1.key",
  "store_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
  "spool_dir": "/var/lib/escollect/app-1",
  "file": "/var/log/app/app.log"
}
```

Put the key that `evidencestore init` printed in place of the letters `A`. A longer example is in [`configs/collector.example.json`](../configs/collector.example.json).

```sh
escollect -config app-1.json
```

**The first start needs the store**: the collector asks it for the last record number of this source. If the store does not answer, or says that it is busy (`429`, `5xx`), the collector waits and asks again, after a second at first and then less often, up to once a minute.

- What is written while it waits is not lost: where the collector begins is decided when it starts, not when the store answers. A file that is cut or deleted meanwhile leaves a gap in the numbers.
- If `spool_dir` cannot be written meanwhile, for example because the disk is full, the log says `look at the log files while waiting for the store`. New log files are then remembered only until the collector stops. Make room before you restart it.
- An error that does not pass by itself, such as a wrong key, a certificate that does not fit, `403` or `404`, stops the source at once.
- `escollect -once` does not wait. It ends with the error, and the next run begins at the same place.

After the first start the collector starts and reads also while the store is down.

### Settings of the collector

| Setting | Type | Default | What it does |
|---|---|---|---|
| `server` | URL | required | Address of the store. Only `https://` |
| `ca` | path | required | The CA that issued the store's certificate (PEM). The collector reads it at start only |
| `cert`, `key` | paths | required | The collector's certificate and its key (PEM). The CommonName is the name of the source in the store |
| `store_key` | text | required | The store's public key, as `evidencestore init` prints it. The collector checks the store's promises and chain heads with it |
| `spool_dir` | path | required | Directory of the spool and of the collector's own state. Each source has its own |
| `file`, `glob`, `postgres`, `onec` | see [Inputs](#inputs) | exactly one | What the collector reads |
| `from_start` | true or false | `false` | For `file` and `glob`: the first start reads the whole log. Without it, the first start begins at the end of the log |
| `batch` | number | `256` | Records in one delivery, from 1 to 512 |
| `flush_every` | duration | `1s` | Pause between two passes over the log |
| `heartbeat_every` | duration | `30s` | [Heartbeat](#heartbeat): how often the collector contacts the store when it has nothing to send |
| `checkpoint_every` | duration | `10m` | How often the collector saves the store's last chain head as a witness. One second or more ([Collectors as witnesses](witnesses.md#collectors-as-witnesses)) |
| `metrics_listen` | host:port | no page | Address of the `/metrics` page ([Monitoring](monitoring.md#the-collector)), for example `127.0.0.1:9465` |
| `log` | path | standard error | Log file, appended to. A Windows service without it writes `escollect.log` next to its settings |
| `sources` | list | none | [Several sources in one process](#several-sources-in-one-process) |

The collector connects to the store directly. It ignores `HTTPS_PROXY`.

The program has these flags:

| Flag | What it does |
|---|---|
| `-config FILE` | The settings file. `collector.json` by default |
| `-once` | Reads and sends what is there, prints how far it got, and exits |
| `-promises` | Lists the numbers of the records for which it holds a signed promise of the store |
| `-setup-sql` | Prints the SQL that prepares the database for a `postgres` source |
| `-version` | Prints the version |

### Inputs

| Input | What it reads | More |
|---|---|---|
| `"file": "/var/log/app/app.log"` | One log file, also through its rotations | [How log files are followed](#how-log-files-are-followed) |
| `"glob": "/var/log/app/app-*.log"` | Every file of one directory that matches the mask. Wildcards stand in the file name only | [How log files are followed](#how-log-files-are-followed) |
| `"postgres": {…}` | The log of a PostgreSQL database, by logical replication. Not on Windows | [The collector's postgres input](postgres-collector.md) |
| `"onec": {…}` | The event log of a 1C:Enterprise infobase | [The 1C event log](#the-1c-event-log) |

### Several sources in one process

One `escollect` can run several sources. The settings at the top hold for all of them:

```json
{
  "server": "https://store.office.example:8443",
  "ca": "server-ca.crt",
  "store_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
  "metrics_listen": "127.0.0.1:9465",
  "log": "/var/log/escollect/escollect.log",
  "sources": [
    {"cert": "app-1.crt", "key": "app-1.key", "spool_dir": "spool-app-1", "file": "/var/log/app/app.log"},
    {"cert": "gate.crt", "key": "gate.key", "spool_dir": "spool-gate",
     "glob": "/var/lib/esgate/receipts/gate.jsonl*", "from_start": true}
  ]
}
```

- Each source has its own `cert`, `key`, `spool_dir` and input.
- A setting at the top is the default for every source, and a source may set its own value.
- `metrics_listen` and `log` are the exception: one process serves one page and writes one log. Sources that name different ones are refused.
- The sources work independently. When one stops with an error, the others go on.

A file without `sources` is one source.

### A renewed certificate of the collector

A renewed certificate needs no restart. The collector reads `cert` and `key` again when it opens a connection, at most every 10 seconds, and uses a changed pair from its next new connection. An open connection keeps its certificate until it closes. The store closes a connection that is idle for 2 minutes.

- The new certificate must name the same source. The collector refuses one with another CommonName, writes the reason to its log and goes on with the previous one: another source takes a restart.
- A source with `cert_sha256` accepts only that certificate. Put the new fingerprint into the store's file and restart the store. Until then the store refuses the collector, and the lines wait in the spool.

### Delivery and promises

Lines wait in a spool on the disk (`spool_dir`), each with its place in the file. A crash therefore never changes the number of a line.

A record counts as delivered only when the store answers with a signed promise. The promise must verify with `store_key` and must name that very record. The collector keeps the promises, because they are evidence against a store that breaks them:

| What the collector sees | What it does | File in `spool_dir` |
|---|---|---|
| A good promise | The record is delivered | `promises.jsonl`, one line for each record |
| No promise, or one that does not verify or names another record | The record stays in the spool and is sent again | `promises-rejected.jsonl` |
| A receive time more than a minute later than the store's answer, by the collector's clock | An error in the log. The record counts as delivered, since the store has it | `promises-ahead.jsonl` |
| A deadline more than a minute after the receive time | An error in the log. The record counts as delivered | `promises-deadline.jsonl` |

- **A receive time that is too late.** The store's receive time never runs ahead of real time. A later one means that the store shifts receive times forward, which could move a record out of the window it arrived in.
- **A deadline that is too far.** It would let a record that was held back past the time-stamp that closes its window still meet its promise. `esverify -promise` holds a record to a minute after its receive time in any case.

Keep the clocks of the collectors within a minute of real time (NTP).

To give a promise to an auditor, list the records that have one:

```sh
escollect -config app-1.json -promises
```

Take the line with the record's `seq` from `promises.jsonl` and save it as a file. `esverify -promise FILE` checks it together with the bundle of that record.

### One installation for each source

The store checks that one installation of the collector, and only one, writes a source.

**Record numbers.** The collector stops when the store already holds the numbers it would give out. This happens when `spool_dir` was restored from an old copy (a VM snapshot, a backup) and [the collector was not told](#when-the-spool-comes-from-an-old-copy), or when a copy of the same installation runs next to it. The store checks too: it compares every record sent again under a taken number with the one it accepted.

- With another body the store refuses the batch (`409`, `"code": "seq_conflict"`) and writes a conflict event into the chain.
- The store also refuses a repeated record that it cannot compare, because the key of its month waits for destruction or is destroyed. After a cancelled destruction the store takes the record. The store names the reason, and the collector writes it to its log.

**Epoch.** Every installation has a random id, its epoch. It lies in `spool_dir/epoch.json`, and the collector sends it with every request. The store binds a source to the first installation it hears from and writes this into the chain. It refuses every other installation that uses the certificate of the source (`409`, `"code": "epoch_mismatch"`), already at start, before the collector reads a line.

A copy of an installation (a VM snapshot, a copied `spool_dir`) has the same epoch. The check of the record numbers catches it.

#### Accept a reinstalled collector

You need this when `spool_dir` was lost or emptied.

1. Start the new collector. The store refuses it, and the message names the epoch and the command.
2. Check that the new installation is yours. If nobody reinstalled the collector, somebody else has its certificate.
3. On the store's host, as the store's user:

   ```sh
   evidencestore sources bind -config evidencestore.json -source app-1 -epoch <epoch from the message>
   ```

4. Start the collector again. From now on the store refuses the previous installation.

#### When the spool is lost

If `spool_dir/spool/` is gone while `state.json` or `files.json` is still there, the collector refuses to start. Restore `spool_dir` from a backup.

Without a backup, empty `spool_dir` and [bind the new installation](#accept-a-reinstalled-collector). The collector then goes on from the store's last number and skips the lines that were not delivered. With `from_start` it sends the whole log again under new numbers, and the store holds duplicates.

Emptying `spool_dir` also removes the collector's journal of chain heads and its conflict file ([Collectors as witnesses](witnesses.md#collectors-as-witnesses)). Move them aside first if you keep them as evidence.

#### When the spool comes from an old copy

A machine was brought back from last night's copy. Its collector knows the place it had reached that night. The lost one went on, and the store has its records. The collector must neither use their numbers again nor send the log a second time. And a line that a program has written here since then must not get a number that the store has for another line: it would look delivered and be lost.

[`install.sh --restore`](backup.md) does these steps for an office server. For a collector you installed by hand:

1. Put `spool_dir` and the log files of the copy back, with their times (`cp -a`, `rsync -a`, `tar`; a snapshot of a machine keeps them). Do not start the collector, nor the program that writes the log.
2. Tell the collector, once, as its user. `-copied` is when the copy was finished, by the clock of the lost machine:

   ```sh
   escollect -config app-1.json -restored -copied 2026-12-27T03:00:00Z
   ```

   It finds the files it was reading by their names and contents, reads what is in them and was not read yet, and makes a new epoch. Then it prints the command for the store's host. With several sources, it does this for each, and one that cannot go on does not hold the others.
3. If the program writes [receipts](receipts.md), tell its journal too, before it starts: [After a restore from a copy](receipts.md#after-a-restore-from-a-copy).
4. On the store's host, run the `sources bind` command it printed. From then on the store refuses the lost machine, should somebody switch it on again.
5. Start the program and the collector.

At its first contact the collector asks the store for the last number it has, and goes on after it. It always leaves one number out: how many lines the lost machine wrote and did not send, nobody knows, and the gap in the chain says so. Until the store answers and accepts it, the collector waits and tries again.

**When the program or the collector has worked here already** (a machine that was put back from a snapshot starts everything by itself), the steps are the same: stop the collector and run the command. It sees by the times of the files that they were written after the copy. It sends such lines under new numbers, after the gap, and says how many there are. Those of them that were in the copy already may reach the store twice. That is why `-copied` has to be the time of the copy, and not of the restore: with a later time the collector takes the new lines for old ones.

**When the log is lost for good**, the command refuses, because it cannot tell a lost log from a disk that is not connected yet. Until it goes through, this source stands still (`the source stands still` in the log), and the others work. Put the log back and run the command again, or add `-logs-lost`: the collector goes on without the old log and reads the new one from its start.

The same command run once more changes nothing.

`-with-store` is for a store that was restored from the same copy: the epoch stays, and there is nothing to run on its host.

### Heartbeat

With nothing to send, the collector contacts the store every `heartbeat_every` and names the last record number it gave out.

- A gap at the end of the numbers (a file that vanished before the collector read it to its end) reaches the chain with the heartbeat, and not only with the next record.
- The heartbeat comes from the same loop that reads the log. A collector that hangs goes quiet like one that was killed.
- A refusal of the epoch stops the collector also when it has nothing to send. After `sources bind` the previous installation stops within one heartbeat.

The store remembers the last request of each source that it let through. A refused installation does not count. When it has not heard from a collector for longer than the source's `expect_contact`:

1. It writes "collector lost" into the chain, with the time of the last contact, and raises `evidencestore_source_contact_lost`.
2. When the collector is back, it writes the time without contact into the chain.

`evidencestore status` shows `last_contact` and `contact_lost` for each source. The time counts from the store's own start, so a store that was down does not report its collectors as lost. An open episode survives a restart.

A quiet log with a live collector is not a lost collector. It is silence, and `expect_every` watches it. The collector reads the lines written while it was away when it is back, and their receive times lie after the window. Lines that were deleted meanwhile are lost, and the window shows when that could happen.

### How log files are followed

The collector keeps a registry of the files it reads. It knows a file by its inode, so a new name does not confuse it. For each file it remembers the place it has read to, the first line and the birth time. The registry goes to the disk before the first line of a file, so it survives a crash.

**While a file grows.** The collector opens every file at the path, or under the mask, as soon as it sees it, and reads it while it grows. Files are read independently: lines of different files mix in the numbering, lines of one file keep their order.

**When a file is rotated, moved or deleted.** The collector reads on through the open file until it has been quiet for 10 seconds, since applications write into a rotated file until they open their log again. Then it takes a last line without a newline and closes the file. A second rotation during this wait, or two applications writing under one mask, lose nothing.

**After a restart.** The collector finds a rotated file by its inode in the same directory, under any name, and recognises it by its birth time.

**What costs a number.** Each of these leaves a gap of one record number, which the store writes into the chain, so the loss is visible:

| What happened | What the collector does |
|---|---|
| A file was truncated or replaced in place | Reads the new content from the start |
| A known file is gone after a restart | Goes on without it |
| A file lost its tail: the system went down before the last lines reached the disk | Goes on from the last place where the file still matches what was read |

The last case needs a word. The file begins the same, but it no longer holds what the collector read from it. It may be shorter, or the application may have written new lines in place of the lost ones. The collector finds the last matching place by fingerprints of what it read, kept in `files.json`, and checks them when it opens a file after a start. The lines after that place reach the store a second time: a batch or two, not the whole file. Nothing written after the loss is skipped. A file that shrank to less than 512 bytes, or one whose entry has no fingerprints yet (an earlier version wrote it), is read from the start.

**When the collector cannot read.**

- While the store is unreachable, the collector reads on at the pace of `flush_every`. Only the sending slows down.
- A file it cannot open (for example the rights after `logrotate create`) is still in the registry. The collector reads it as soon as it can, wherever the file has moved in its directory. If the file disappears first, its loss is a gap.
- A directory it cannot list (rights, no free file descriptors, an error of the file system) does not count as empty. The collector concludes nothing from that pass and reads on in the files it has open.
- A missing log file, a mask without files, a file it cannot open and a directory it cannot list each give a line in the log once a minute.

**With `glob`.** Wildcards stand in the file name only: the collector lists that one directory and looks for rotated files in it. It remembers how far it has read every file under the mask, so it also reads a file whose modification time lies in the past (a clock that stepped back). It closes a finished file after a minute of quiet when a newer one exists, and opens it again if it grows.

**Limits.** After a restart the collector does not find a rotated file that was compressed or moved to another directory (`compress` without `delaycompress`, or `olddir` in logrotate). The part it had not read becomes a gap. More is in [Known limitations](limitations.md#the-collector).

**Together with the gateway.** `esgate` reads `state.json` and `files.json` of the collector of its receipts. It deletes a rotated receipts file once the store has all of it ([Gateway receipts](gateway-receipts.md)). The collector needs no setting for this.

### Files in `spool_dir`

| File | What it holds |
|---|---|
| `spool/` | The records that wait for the store |
| `state.json` | The last record number that the store has acknowledged |
| `files.json` | The registry of the log files. For `postgres` and `onec` it is `input.json` |
| `start-files.json`, `start.json` | The log files as the first start found them, and the settings it began with |
| `epoch.json` | The id of this installation |
| `promises.jsonl` and `promises-*.jsonl` | The store's promises ([Delivery and promises](#delivery-and-promises)) |
| `checkpoint.json`, `checkpoints.jsonl`, `checkpoints-conflict.jsonl` | The store's chain heads ([Collectors as witnesses](witnesses.md#collectors-as-witnesses)) |
| `onec.json` | The state of the `onec` input |

Protect this directory like the key of the certificate: it holds records that were not sent yet, and its `epoch.json` together with the certificate makes a second collector look like this one.

A `spool_dir` that was started with files does not open with another input, and the other way round. Give a changed input a new directory.

## The 1C event log

The `onec` input reads the event log of a 1C:Enterprise infobase, on Linux, Windows and macOS. It reads the text format (`1CV8LOG(ver 2.0)`): the dictionary `1Cv8.lgf` and the records `*.lgp` in the directory `1Cv8Log` next to the infobase.

```json
{
  "server": "https://store.office.example:8443",
  "ca": "server-ca.crt",
  "cert": "1c-trade.crt",
  "key": "1c-trade.key",
  "store_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
  "spool_dir": "spool-1c",
  "onec": {"dir": "/srv/1c/trade/1Cv8Log", "zone": "Asia/Almaty", "agent_user": "esmcp"}
}
```

| Setting in `onec` | Type | Default | What it does |
|---|---|---|---|
| `dir` | path | required | The directory `1Cv8Log` of the infobase |
| `zone` | text | the collector's own zone | The time zone in which 1C writes the log, such as `Asia/Almaty`. 1C writes local time without a zone. Without this setting the collector warns at start |
| `from_start` | true or false | `false` | The first start delivers the whole log. Without it, the first start begins at the end of the newest file |
| `agent_user` | text | none | The 1C user of the agents' MCP server: its name or UUID. Only its action events give a record the label `action` |
| `action_event` | text | `Улики.Действие` | The event with which the 1C extension marks an agent's action |
| `hold_for` | duration | `1h` | How long an open transaction may be without records before it goes as unfinished |
| `state_dir` | path | `spool_dir` | Directory of `onec.json`. Two `onec` sources cannot share one |

### What a record holds

Each record of the log becomes one record in the store, in JSON:

| Fields | What they hold |
|---|---|
| `type`, `log` | The kind of the record (`1c-event` for an ordinary one) and the id of the log |
| `time`, `local_time` | The time in UTC, and the time as 1C wrote it |
| `event`, `level` | The event and its level |
| `user`, `user_id`, `computer`, `application`, `server`, `connection`, `session` | Who, and from where |
| `comment`, `metadata`, `metadata_id`, `data`, `data_presentation` | The comment and the object. A reference in `data` becomes the UUID of the object |
| `transaction` | The id of the transaction and its outcome |
| `action`, `claimed_action` | The id of an agent's action ([below](#actions-of-an-agent)) |
| `file`, `offset` | The place of the record in the log |
| `raw` | The record as the collector read it |

### Transactions

The input holds the records of a transaction until the transaction ends, and delivers them together. Each carries `transaction.outcome`:

| Outcome | Meaning |
|---|---|
| `committed`, `rolled_back` | The commit or rollback record says so. The status letter that 1C rewrites in place at the end of a transaction says nothing |
| `unfinished` | No record of the transaction for `hold_for` of log time: its session died, and its end will not come. The hour that repeats when clocks go back does not count. A transaction that is open when 1C moves on to the next file of its period also goes this way, and its end then comes in the next file with its own outcome |
| `open` | More than 20,000 records or 64 MiB of open transactions were held, so the records go early. Their end comes later with its own outcome |

### Actions of an agent

The 1C extension of the agents' MCP server writes an event for each action, with an `action_id` in its JSON comment. All records of that transaction then carry the id as `action`. This holds also for the part that comes after the switch to the next file, after `hold_for` or after a restart.

Any 1C user can write an event with that name. The collector therefore gives the label only when all of this is true:

- the event comes from the 1C user in `agent_user`;
- it comes through the HTTP service (application `HTTPServiceConnection`);
- its `phase` is one that the extension writes: `start`, `end`, `fenced`, or `unknown` when the code of the configuration ended the action's transaction before its end.

An action event from anyone else gives no label. Its id goes as `claimed_action` into the records of that transaction, and the collector logs a warning. Without `agent_user` no record gets the label, and the collector says so at start. Records of a transaction that went early as `open` before its action event have no label. They share `transaction.id` with the rest.

Set `"subject_field": "action"` on this source in the store, as on a source of [gateway receipts](receipts.md). `evidencestore proof -subject` then opens the log records of one agent action together with the receipts of that action. The label is what the log says. What ties the action to the agent is the gateway's signed receipt.

### Changes in the log

- **First start.** Without `from_start` the input begins at the end of the newest file and says so with a `1c-start` record. Transactions that are open at that moment still come whole. If the store does not answer yet, the input keeps this place in `onec.json` and goes on from it later.
- **A digest of what was read** lies in `onec.json`. With it the input notices a log that changed:

  | What changed | When the input sees it |
  |---|---|
  | The file was cut, or the last record read was rewritten | At the next read |
  | Any other rewrite before the read position | When 1C moves on to the next file, or at the start of a collector that was down |

  Either costs one record number. The input then reads the file again from its start, and the store holds the rewritten file next to what it had. If the file still does not match after that, the input does not read it a third time: one more number, and it goes on with the next file.
- **A file that is gone** while 1C writes a newer one costs one record number too.

### Names that are not in the dictionary yet

A record of a new event waits until 1C adds the event to the dictionary: one wait of up to 10 seconds for everything that was in the file when it began. When 1C has already moved on to the next file, the record does not wait. It goes with the number of the event (`#12`) in place of its name. If it belongs to a transaction, `onec.json` keeps that, so a restart reads it the same way.

`escollect -once` does not wait either. It stops before such a record of a transaction while the file is fresh, and the next run takes it. Once the file has not changed for 10 seconds, the record goes with the number. Other such records go with the number at once.

The input skips garbage in `1Cv8.lgf`, or a line of it that a crash cut off, with a warning. A dictionary that was rewritten, and not only added to, is read again from its start.

### Records that are not ordinary

The input marks what it cannot read as an ordinary record. It does not drop it.

| What the log holds | What goes to the store |
|---|---|
| Bytes that are not a record, or a record that a crash cut off in the middle | A `1c-unparsed` record. If the cut is inside a quoted string, the input first gives 1C 10 seconds to finish it |
| A value longer than 64 MiB (a 1C record is never that long) | A `1c-skipped` record with `offset`, `length` and `sha256` |
| A record too long for one record of the store | The record without `raw`, `comment` and `data`, with `raw_parts`. Its text follows in that many `1c-part` records, in `text`, or in `text_base64` for a piece that is not valid UTF-8 |
| A record that is not valid UTF-8 | The record with `raw_base64` in place of `raw` |
| An event about the log itself (`_$InfoBase$_.EventLogSettingsUpdate`, `_$InfoBase$_.EventLogReduce`) | The record with a `note`. The collector also logs a warning |
| A file `1Cv8.lgd` in the directory: the SQLite format, which the input does not read | Nothing. The collector warns at start |

What the input does not see is in [Known limitations](limitations.md#the-1c-event-log). How to set up 1C itself is in [1C:Enterprise](1c.md).

## Check that it works

**The store.** Run on its host, as its user:

```sh
evidencestore status -config evidencestore.json
```

A good answer has your source in `sources` with a growing `records`, a fresh `last_contact` and no `contact_lost`. `last_stamp` is no older than an hour. [Monitoring](monitoring.md#what-status-shows) explains the fields.

**The collector.** Its log has no lines with `level=ERROR`, and the metric `escollect_spool_pending_records` is 0 or falls ([Monitoring](monitoring.md#the-collector)). To try a new file by hand, stop the service first: two collectors must not use one `spool_dir`. Then run the collector once, as its user:

```sh
escollect -config app-1.json -once
```

```
read 128 new records, delivered up to seq 128, pending 0
```

`pending 0` means that the store has acknowledged everything.

## If something goes wrong

**The store does not start or does not take records:**

| What you see | Cause | What to do |
|---|---|---|
| `unknown field "…"` | A key is misspelt or stands in the wrong section | Correct the file |
| `duration must be a string like "10m"` | A duration without quotes | Write it as a string |
| `is the disk mounted? the store does not create this directory` | `keys.backup_dir` or `keys.roots_mirror_dir` is missing | Mount the disk, or create the directory at the first installation |
| `data_dir is used by another evidencestore process` | A store already runs on this `data_dir` | Stop it, or leave it running |
| `keys.backup_dir already holds keyring.dat, sign.key or copy.key` at `init` | A store that lost `data_dir` looks like this | Do not run `init`. Put the keys back ([When a key or a disk is lost](keys.md#when-a-key-or-a-disk-is-lost)) |
| `intake waits for a fresh TSA time-stamp` in the log, `503` for the collectors | The time-stamp service did not answer | Check that the host reaches `tsa.url`. Nothing is lost: the collectors keep the lines |
| `no TSA configured (tsa.url)` | There is no `tsa` section | Add one: without it the proofs carry no time |

**The collector does not deliver:**

| What you see in its log | Cause | What to do |
|---|---|---|
| `store unreachable at start; records wait in the spool`, or `send` with `retry_in` | The store is down, or the network or a certificate fails: the line names the reason | Repair it. The lines wait in the spool, and the collector tries again after a second and then less often, up to once a minute |
| `waiting for the store`, `this source has not begun yet, and it begins when the store answers` | The first start of this source, and the store does not answer: the line names the reason | Start the store, or correct `server`. The collector goes on by itself, and what was written meanwhile is sent |
| `store: unknown source` | The CommonName of the certificate is not in `sources` | Add the source to the store's file and restart the store |
| `certificate of "…" is not the pinned one` | `cert_sha256` names another certificate | Put the new fingerprint into the store's file and restart the store |
| `store presents another public key than the pinned one` | `store_key` is wrong, or another server answers in the store's place | Compare it with `public_key` in `evidencestore status` on the store's host |
| `the store binds the source to another collector installation` | The collector was reinstalled, or somebody else uses its certificate | [Accept a reinstalled collector](#accept-a-reinstalled-collector) |
| `the store holds seqs this collector never issued` | `spool_dir` is an old copy, or a second collector runs with this certificate | Stop the second one. For an old copy: [When the spool comes from an old copy](#when-the-spool-comes-from-an-old-copy). The steps are right also when the program has written since |
| `waiting for the store`, `the server was restored from a copy, and this collector goes on when the store says …` | The machine came back from a copy, and the store has not accepted it yet | Run the `sources bind` command that the restore printed, on the store's host. The collector goes on by itself |
| `the source stands still`, `… until escollect -restored goes through` | The machine came back from a copy, and the log this source was reading is not here | Put the log back, or add `-logs-lost`: [When the spool comes from an old copy](#when-the-spool-comes-from-an-old-copy) |
| `the store refused a resend under a taken seq` | The same causes, or the key of the month is closed | The line names the reason |
| `the spool is empty, but state.json or files.json (input.json) is there` | The spool was lost | [When the spool is lost](#when-the-spool-is-lost) |
| `log file does not exist (yet)`, `no log files match the glob (yet)` | A wrong path, or the application has not written yet | Check the path and the rights of the collector's user |
| `the "postgres" input is not available on windows` | This input works on Linux | Run the collector of this source on Linux |

More symptoms are in [Troubleshooting](troubleshooting.md).

## Upgrading

Upgrade the store before the collectors, and use the `esverify` of the same release as the store. Read what each release between yours and the new one changed: after some changes a `data_dir` does not carry over, and after some the older release no longer starts on it. Full page: [Upgrading](upgrade.md).

## See also

- [Keys and retention](keys.md): which keys exist and what to do when one is lost
- [Copy, restore and a damaged record](copy-and-witness.md)
- [Witnesses](witnesses.md)
- [Monitoring](monitoring.md)
- [Command line](cli.md)
