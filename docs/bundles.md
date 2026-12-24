# Proof bundles

[← README](../README.md) · [All pages](README.md)

A proof bundle is a JSON file that shows what the store received and when. The operator of the store makes it. An auditor checks it with `esverify` on another computer and needs no access to the store. This page is for both of them: which bundle to ask for, how to make it, how to check it and how to read the answer.

What a verified bundle is worth, and what it leaves open, is on [What is proven, and what is not](what-is-proven.md).

**On this page**

To make a bundle and to check one:

- [Which bundle to ask for](#which-bundle-to-ask-for)
- [Make a bundle](#make-a-bundle): [one record](#one-record), [a window of time](#a-window-of-time), [flags of `evidencestore proof`](#flags-of-evidencestore-proof)
- [Hand it over](#hand-it-over): [what the auditor needs](#what-the-auditor-needs), [keys in a bundle](#keys-in-a-bundle)
- [Check a bundle](#check-a-bundle): [the collector's promise](#the-collectors-promise), [your own window](#your-own-window), [the bodies as files](#the-bodies-as-files), [flags of `esverify`](#flags-of-esverify)
- [Read the answer](#read-the-answer): [one record](#the-report-on-one-record), [a window](#the-report-on-a-window), [the checks](#the-checks), [the notes](#the-notes), [JSON](#the-report-as-json)
- [If something goes wrong](#if-something-goes-wrong)

To know what a bundle holds and why the answer can be trusted:

- [What opens, and what stays closed](#what-opens-and-what-stays-closed): [months whose key is closed](#months-whose-key-is-closed), [size](#size)
- [Bundles over a window of time](#bundles-over-a-window-of-time): [one source](#one-source), [every source](#every-source)
- [One subject](#one-subject)
- [How the checks work](#how-the-checks-work)
- [Versions](#versions)
- [Revoked TSA certificates](#revoked-tsa-certificates)
- [Limits](#limits)

## Which bundle to ask for

| Your question | Bundle | Does it show that nothing is left out? |
|---|---|---|
| Is this record genuine, and when did the store receive it? | One record | No. It says nothing about the records you were not given |
| What did this system write between FROM and TO? | One source | Yes, for this source |
| What is written about this client, or about this action? | [One subject](#one-subject) of a source | Yes, for the source. Which records are the subject's rests on the labels that the store set when it received them |
| What did all systems write between FROM and TO? | Every source | Yes, for the whole chain |

- **For an auditor from outside** take one record, one source or one subject. The other sources stay closed.
- **For an investigation inside the organization** take every source. This bundle shows the names, record numbers, receive times and digests of all sources.
- **For an action that several sources know**, such as a change that an agent made in PostgreSQL, take one bundle by subject from each source. `esverify -linked` checks them together ([A deal](receipts.md#a-deal)).

FROM and TO are times of the store: a window holds what the store *received* between them. The time written in a line does not count.

The messages of the programs call these bundles a *single-record bundle*, a *one-source bundle* (also with a subject) and a *window bundle* (every source).

## Make a bundle

You need the running store and the rights of its user, because `evidencestore proof` asks the store over its [admin socket](configuration.md#main-settings).

| Your store | How to call the program |
|---|---|
| A service on a Linux host | `sudo -u evidencestore evidencestore proof -config /etc/evidencestore/evidencestore.json …` |
| In Docker | `docker compose exec -T store evidencestore proof …` |

The examples below give only the part that differs.

### One record

1. Take the name of the source and the number of the record. The collector numbers the records of its source from 1. `escollect -config app-1.json -promises` on the collector's host lists the numbers that the store has signed for.

2. Take a time-stamp, if the record is younger than the last one:

   ```sh
   evidencestore stamp -config evidencestore.json
   ```

   The store answers with the number of the chain head under the new time-stamp, such as `{"stamped_head": 8}`. Or wait: the store takes a time-stamp every `tsa.every` (10 minutes by default) while records arrive. Before that `esverify` does not accept the bundle.

3. Ask for the bundle:

   ```sh
   evidencestore proof -config evidencestore.json -source web1 -seq 17 -dek -out proof.json
   ```

   The program names the file and its size: `written proof.json (… bytes)`. With `-dek` the bundle carries the key of this one record, so the auditor can read its body. Without `-dek` the body stays closed.

### A window of time

1. Choose FROM and TO, with a time zone: `2026-10-01T00:00:00Z` or `2026-10-01T05:00:00+05:00` (RFC 3339). Both ends belong to the window.

2. Wait until time-stamps close the window, or take them yourself:

   | Bundle | Ready | To have it at once |
   |---|---|---|
   | Every source | After the first time-stamp taken more than two minutes after TO | More than two minutes after TO, run `evidencestore stamp` once |
   | One source, one subject | One time-stamp later | More than two minutes after TO, run `evidencestore stamp` twice |

   The store takes a time-stamp every `tsa.every` while records arrive, and at least once an hour. Making a bundle never takes one.

3. Ask for the bundle. One source:

   ```sh
   evidencestore proof -config evidencestore.json -source web1 \
     -from 2026-10-01T00:00:00Z -to 2026-10-02T00:00:00Z -dek -out web1.json
   ```

   One subject of a source. It takes no `-dek`: the bundle carries the keys of this subject's records and no others.

   ```sh
   evidencestore proof -config evidencestore.json -source crm -subject c-104233 \
     -from 2026-10-01T00:00:00Z -to 2026-10-02T00:00:00Z -out c-104233.json
   ```

   Every source. To open the bodies of one of them, add `-source web1 -dek`.

   ```sh
   evidencestore proof -config evidencestore.json -window \
     -from 2026-10-01T00:00:00Z -to 2026-10-02T00:00:00Z -out window.json
   ```

If the store refuses, look up its message in [If something goes wrong](#if-something-goes-wrong).

### Flags of `evidencestore proof`

| Flag | Value | Goes with | What it does |
|---|---|---|---|
| `-config` | file | any bundle | The settings of the store. Default: `evidencestore.json` |
| `-source` | name | any bundle | The source. With `-window` it names the source whose bodies open, and `-dek` must stand beside it |
| `-seq` | number | `-source` | One record: its number at the source |
| `-from`, `-to` | time | `-source` or `-window` | A window of time. Always both, never with `-seq` |
| `-window` | | `-from`, `-to` | Every source in the window, not one |
| `-subject` | text | `-source`, `-from`, `-to` | Opens only the records of this subject, the value of the source's [`subject_field`](configuration.md#whose-a-line-is). Not with `-window` or `-dek` |
| `-dek` | | one record, one source, or `-window -source` | Adds the keys of the records, so their bodies can be read |
| `-show-label` | | `-seq` | Issues the bundle also for a record with a subject label whose month key is destroyed or awaits destruction. The label is then shown ([Labels and erasure](#labels-and-erasure)) |
| `-to-head` | number | any bundle | Makes the bundle reach at least this chain head, one that a [witness](witnesses.md) holds |
| `-out` | file | any bundle | Writes the bundle to this file, which only its owner can read. Without the flag the bundle goes to the standard output |

## Hand it over

### What the auditor needs

| What | Where it comes from |
|---|---|
| The bundle | From you, by any way: a changed bundle does not verify. If it carries record keys, it is as secret as the bodies that they open |
| The public key of the store, 43 characters | From you, by another way than the bundle, best long before a dispute. `evidencestore init` prints it, and `evidencestore status` shows it as `public_key`. With a [seal on the store key](keys.md#a-seal-on-the-store-key) the auditor needs the root certificate of the seal's CA and the name of your organization instead |
| The certificates of the time-stamp service (TSA) | From the service itself. The repository has those of DigiCert and of the national service of Kazakhstan in [`configs/tsa`](../configs/tsa). `evidencestore tsa-root` writes the certificate of the built-in demo service |
| `esverify` of the same release as the store, or the [page for the browser](check-in-browser.md) | From the [releases](https://github.com/Nikolay1994Kaz/evidencestore/releases) |

Four more questions need something that does not come from the store:

| Question | What the auditor takes | Flag of `esverify` |
|---|---|---|
| Did the store keep its promise for this record? | The promise, from the collector's `spool_dir` ([below](#the-collectors-promise)) | `-promise` |
| Was the chain rewritten later? | The signed heads that a [witness](witnesses.md) holds, or the key of a cosigning witness from its operator | `-heads`, `-witness-key` |
| Did the gateway itself sign its receipts? | The public key of the [gateway](receipts.md#keys) | `-gateway-key` |
| Was the certificate of the time-stamp service revoked? | The revocation lists of its CAs, or a list of your own ([Revoked TSA certificates](revoked-tsa.md)) | `-tsa-crl`, `-tsa-revoked` |

### Keys in a bundle

The store seals every record with a key of its own. A bundle opens a body only when it carries the key of that record. [What opens](#what-opens-and-what-stays-closed) lists whose keys each bundle carries.

- Without the keys everything can be checked but the bodies.
- The key of a record opens this one record and no other.
- Whoever has the file can read these bodies. The store cannot take the keys back, also not when it destroys the key of the month later.

## Check a bundle

You can check a bundle [in the browser](check-in-browser.md), without a command line. The page does not take every flag below. On the command line:

1. Put the bundle, the store key and the certificates of the time-stamp service into one directory.

2. Run `esverify`. Here `store.pub` holds the public key of the store:

   ```sh
   esverify -proof proof.json -store-key store.pub \
     -tsa-trust DigiCertTrustedRootG4.crt,DigiCertTrustedG4TimeStampingRSA4096SHA2562025CA1.crt
   ```

3. Look at the first line, `VERIFIED` or `NOT VERIFIED`. The last line repeats it. A script reads the exit code: `0` verified, `1` not verified, `2` a wrong call or a file that cannot be read ([Exit codes](what-is-proven.md#exit-codes-of-esverify)).

4. Compare the source, the number and the window in the report with what you asked for. `esverify` does not know which record you meant, and a genuine bundle of another record verifies too.

The call is the same for every kind of bundle: `esverify` sees the kind in the file.

### The collector's promise

For every record the store signs a promise: this record will be in the chain within a minute of its receive time. The collector keeps the promises. With a promise you can show that the store replaced a record after it received it, or held it back.

1. On the collector's host, take the line of the record from `promises.jsonl` in `spool_dir`. The file holds one JSON object a line, and `esverify` takes one object:

   ```sh
   grep '"seq":17,' promises.jsonl | tail -n 1 > promise.json
   ```

2. Check it together with the bundle of this one record:

   ```sh
   esverify -proof proof.json -store-key store.pub -tsa-trust tsa-root.crt -promise promise.json
   ```

The report gets one more line, `the promise given at intake is kept: the same record, in the chain in time`. A broken promise makes the answer `NOT VERIFIED`. What is compared: [The check of a promise](#the-check-of-a-promise).

### Your own window

```sh
esverify -proof web1.json -store-key store.pub -tsa-trust tsa-root.crt \
  -from 2026-10-01T00:00:00Z -to 2026-10-02T00:00:00Z
```

Name the window you asked about with `-from` and `-to`. Without them `esverify` takes the window named in the bundle, which nobody signed, and the report says so.

`esverify` refuses a window that the time-stamps of the bundle do not cover. It also refuses a bundle with bodies when your window is wider than the bundle's and holds records that came without their evidence. Ask the store for a bundle over your window then.

### The bodies as files

The report shows a body with its control characters escaped. To get the exact bytes that the source sent, write them to files. `esverify` writes them only when the bundle verifies, and only the owner of the files can read them.

| Bundle | Flag | What it writes |
|---|---|---|
| One record | `-body FILE` | The body |
| A window | `-bodies DIR` | One file for each open record of your window, `<source>-<number>`. A character of the name other than a letter, a digit, `.`, `-` or `_` becomes `_` |

What `-bodies` answers when it cannot write everything:

| The window holds | Message | Exit code |
|---|---|---|
| No record, or none under the subject's label, or only months that the bundle names no label for | `no bodies to write: …` | `0`, so a script can go from window to window |
| Records, but no body opens | `error: -bodies: …` with the reason | `2` |
| Records of which some open and others do not | `3 bodies written to DIR`, then what is missing and why | `0` |

A bundle of every source names the source of its keys only in a mark that nobody signed (`keys_for`). It therefore counts as empty only when no source has a record in the window. When only the source of the keys has none, the message says so and the code is `2`.

### Flags of `esverify`

In the column "Bundle", *window* means one source, one subject or every source. A *deal* is the check with `-linked`.

| Flag | Value | Bundle | What it does |
|---|---|---|---|
| `-proof` | file | any | The bundle. Required |
| `-store-key` | key or file | any | The public key of the store (base64), or a file with it. Required unless you give `-seal-trust` |
| `-tsa-trust` | files | any | Certificates of the time-stamp service, DER or PEM, separated by commas: the root, and the certificates below it that the time-stamps do not carry. Required |
| `-from`, `-to` | time | window | [Your own window](#your-own-window) |
| `-body`, `-bodies` | file, directory | one record, window | [The bodies as files](#the-bodies-as-files) |
| `-promise` | file | one record | [The collector's promise](#the-collectors-promise) |
| `-gateway-key` | key or file | one record, one source, deal | The public key of the gateway: 64 hex characters, a file with them, or a file with a list of keys and their periods, as in [`gateway_keys`](receipts.md#keys). Checks the gateway's signatures yourself. Repeat the flag for every key of the gateway |
| `-linked` | file | deal | The bundle by subject of a record that the receipts in `-proof` name in another source. Repeat it for each one ([A deal](receipts.md#a-deal)) |
| `-heads` | directory | any | Signed chain heads that you took from a witness yourself, all versions. How to collect them: [Witnesses](witnesses.md#witness-of-the-chain-heads) |
| `-witness-key` | key or file | any | The key of a cosigning witness, as `eswitness vkey` prints it. Take it from the operator of the witness. Repeat the flag for more witnesses: each of them must have cosigned a head at or after the record, or the end of the window |
| `-seal-trust` | files | any | Certificates of the CA behind the [seal on the store key](keys.md#a-seal-on-the-store-key) |
| `-seal-subject` | `ATTR=VALUE` | any | An attribute that the certificate of the seal must hold, exactly: `-seal-subject "O=Example Bank"`. Repeat it for more. Required with `-seal-trust` when there is no `-store-key` |
| `-tsa-crl`, `-tsa-revoked` | files | any | Revocation lists (CRLs) of the CAs of the time-stamp service, and your own lists of revoked certificates. Repeat the flag or separate the files with commas ([Revoked TSA certificates](revoked-tsa.md)) |
| `-allow-no-tsa` | | one record | Accepts a bundle without a time-stamp after the record. Then only the signature of the store vouches for the time |
| `-json` | | any | [The report as JSON](#the-report-as-json) |
| `-version` | | | Prints the version and the commit of the build |

`esverify` treats these as a wrong call, exit code `2`:

- a flag that belongs to the other kind of bundle;
- a value that is a key and also the name of a file in the directory: give the key itself, or the file as `./NAME`;
- `-witness-key` with the store's own key, or one witness key under two names.

## Read the answer

An answer, shortened:

```text
VERIFIED
  ✔ the links are chained by hash with no gaps — 5 links
  ✔ the head is signed with the store key — head 8
  ✔ a TSA time-stamp over the chain after the record (not later than T2)
Body:
Nov 24 09:14:37 web-1 sshd[840]: Accepted password for root from 203.0.113.7 port 40112
```

The same bundle with one byte changed:

```text
  ✘ the chain leaf describes this very record — the digest in the leaf does not match the record bytes
NOT VERIFIED
```

One failed check is enough for `NOT VERIFIED`. After the dash the line says what did not match. All times are in UTC.

### The report on one record

| Line | What it means |
|---|---|
| `Record: source …, number …, type "…"` | Which record this is. The type is the `content_type` of the source |
| `Received by the store: … (by its clock)` | The receive time that the store wrote into the record |
| `Digest: …` | The digest (SHA-256) of the sealed record. The chain holds the same digest |
| `Entered the chain between T1 = … and T2 = … (TSA time-stamps)` | The two time-stamps around the record: it entered the chain after T1, and it existed at T2 |
| `Gateway journal entry: seq …, session …, hash …` | For a record of a gateway: its entry in the gateway's own journal |
| `Covered by gateway checkpoint seq …` | For a [Pipelock](pipelock.md) journal: the signed checkpoint after the entry |
| `Checks:` | One line for each check, `✔` passed or `✘` failed ([below](#the-checks)) |
| `Body:` | The body, when the bundle carries its key. Of a body that is not text you see the size only |
| `What this bundle does not prove:` | The limits of this bundle and of this check ([below](#the-notes)) |

### The report on a window

| Line | What it means |
|---|---|
| `Window (receive time): … – … (asked by the auditor)` | The window you gave. `(named in the bundle)` means that you gave none |
| `Every record … is in this bundle: …` | The statement of completeness. The bundle goes from time-stamp to time-stamp, so it holds more records than the window: `records 1–320 (320, 75 received in the window)`. When the bundle does not verify, the line starts with `Stretch:` or `Records in the bundle:` and states nothing |
| `Source: "…"` | One source: its name in quotes. Compare it with the source you meant, letter by letter |
| `The source tails name no source "…" …` | One source: the store has never written a record under this name, or somebody changed the name in the bundle ([One source](#one-source)) |
| `Subject: "…" (field "…", label …): …` | One subject: how many records of the window are the subject's, how many of them are open, how many others stay closed, and in which months nothing of the subject opens |
| `Subject: "…" (…) is named by the bundle, and no open body ties the label to it: …` | One subject: no body opens, so nothing shows that the label is this subject's |
| `Bodies opened: …` | How many bodies `-bodies DIR` writes |

A bundle of every source also has a line for each source. It starts with the record numbers, `records 5–90 (86 in the stretch, 40 received in the window)`, or with `no records`. Then follows what the store noted about the source:

| Text in the line | What it means |
|---|---|
| `gap …` | These numbers are missing, and the store recorded the gap |
| `silent at …` | The source wrote nothing for longer than its `expect_every` |
| `collector lost contact at …`, `collector back at …` | The collector did not contact the store for longer than `expect_contact`, and came back |
| `… seq conflicts` | A record came under a number that was already taken, with another body |
| `… gateway entries, … broken` | Records of a gateway, and how many of them the store found broken at intake |
| `record … excluded by the store (on disk it is not the one its leaf holds)` | The operator started the store without this damaged record ([A damaged record](copy-and-witness.md#a-damaged-record)) |

Numbers that are missing without a recorded gap stand in the notes: `numbers … are not in the stretch, and no gap is recorded for them in it`. These records entered the chain outside the window, or the store lost them. Ask for their own bundles.

The report of a deal is on [Gateway receipts](receipts.md#a-deal).

### The checks

| Line in the report | What a ✔ means |
|---|---|
| **Any bundle** | |
| `the links are chained by hash with no gaps` | Every link of the chain refers to the one before it |
| `the head is signed with the store key` | The chain head at the end of the bundle has the signature of the key you gave |
| **One record** | |
| `the record parses`, `the chain leaf describes this very record` | The chain names the source, number, receive time and digest of these very bytes |
| `the record is in a chain link (Merkle path)` | The entry of the record lies in the link that the report names |
| `a TSA time-stamp over the chain after the record (not later than T2)` | The time-stamp service certified the chain with the record in it |
| `a TSA time-stamp in the chain before the record (not earlier than T1)` | The token of T1 lies in the chain before the record |
| `the receive time lies between the TSA time-stamps` | The clock of the store fits T1 and T2 |
| `the body opens with the record key in the bundle, …` | The body is the one that the digest covers |
| **Every source** | |
| `the bundle holds every leaf of the chain in the stretch, in order (Merkle roots)` | No record between the two time-stamps is left out, added or moved |
| `a TSA time-stamp certifies the head the stretch starts after (T1)`, `a TSA time-stamp in the stretch after the window (T2)`, `every TSA time-stamp in the stretch verifies` | The time-stamps at the edges and between them are genuine |
| `every record leaf parses, and every record number appears once` | No number was used twice |
| `every receive time lies between the time-stamps around its record` | The clock of the store fits the time-stamps, record by record |
| **One source, one subject** | |
| `the lower tails are the only leaf …`, `the upper tails are the only leaf …` | The two edges of the source's own chain |
| `the records are the whole chain of the source between the tails` | No record of this source is left out |
| `every receive time lies between the time-stamps of the edges` | The clock of the store fits the edges |
| `record keys come only with the records under the label, and every open body names the subject` | One subject: nobody else's record is open |
| **Any window** | |
| `the bundle starts at the beginning of the chain`, `the stretch starts at the beginning of the chain` | There is no time-stamp before the window, so the bundle starts at the first link |
| `the time-stamps bracket the window` | The window lies inside what the time-stamps cover |
| `the records attached …` | The bodies belong to these records and open with their keys |
| **Records of a gateway** | |
| `the gateway verdict …`, `the store's verdicts on gateway journal records …`, `the entry is intact …`, `the body is that very gateway …`, `the gateway receipts chain by hash, …` | [The checks of esverify](receipts.md#the-checks-of-esverify) for receipts, [Gateway journals](pipelock.md#what-a-bundle-proves) for Pipelock |
| **With a flag** | |
| `… signed with the pinned gateway key` | `-gateway-key`: you checked the gateway's signature yourself |
| `the promise given at intake is kept: …` | `-promise`: the store kept its promise |
| `the chain in the bundle agrees with the heads the witness saw` | `-heads`: this part of the chain was not rewritten after the witness received the head |
| `every witness given with -witness-key cosigned a head at or after this point, …` | `-witness-key`: the same, shown by a cosignature |
| `no time-stamp rests on a revoked TSA certificate, …` | `-tsa-crl`, `-tsa-revoked`: see [Revoked TSA certificates](revoked-tsa.md) |
| `the store key is sealed with an X.509 certificate of its owner` | `-seal-trust`: the key belongs to the organization you named |

A file that is not a bundle, or a bundle of another version, fails the check `the bundle parses`, `the window bundle parses` or `the source bundle parses`.

### The notes

Under `What this bundle does not prove:` the report lists the limits that apply to this bundle. The frequent ones:

| Note | What it means for you |
|---|---|
| `what is proven is that these bytes came from the source and have not changed, not that their content is true` | It stands in every report on one record. The store records a lie as faithfully as a truth |
| `… only a TSA time-stamp stands against its owner rewriting the whole chain` | You gave no witness. Ask for its heads or its key, if you do not trust the owner of the store |
| `body not opened: the bundle carries no record key: …` | The bundle was asked for without `-dek`, the key of the month is closed, or the key was removed or held back |
| `the revocation of the TSA certificates was not checked: …` | You gave no revocation lists |
| `the bundle carries … witness cosignatures, not checked: …` | With the key of the witness, taken from its operator, you can check them |
| `the witness holds two versions of the chain, …`, `a collector refused … heads signed with the store key …` | The store signed a second history: a rewrite, or a store that lost data without a copy. Ask its operator, also when the bundle verifies |

### The report as JSON

`esverify -json` prints the same report as one JSON object, with the same exit codes. Every report has `valid`, `checks` (a list of `Name`, `OK` and `Detail`) and `notes`. The reports on a record and on a window add `lower` (T1), `upper` (T2) and the numbers of the lines above. `kind` is `"window"` for every source, `"source"` for one source or one subject and `"deal"` for a deal. A report on one record has no `kind`.

In a report on one subject, the object `subject` splits the records of the window: `records` + `unbound` + `others_closed` = `records_in_window`.

| Key in `subject` | What it counts |
|---|---|
| `records`, `opened` | The subject's records: under its label, in months where one of its bodies opens. How many of them are open |
| `keyless`, `withheld` | Records under the label without a key, and records that stay closed because the store found them broken at intake |
| `unbound`, `unbound_months` | Records under the label in months where no body of the subject opens |
| `others_closed` | All others: `others` (another label), `unlabeled` (no label), `no_label` (in months that the bundle names no label for, `no_label_months`) |
| `unconfirmed_months` | Every month of the window in which no body of the subject opens |

## If something goes wrong

**The store refuses to make a bundle.** The program prints `error: …` and ends with code 1:

| Message | Cause | What to do |
|---|---|---|
| `admin socket … (is the server running?)` | The store does not run, or you are not its user | Start the store. Run the command as its user |
| `store: no such record: …` | The source has no record with this number, or the name is wrong | Check both. `evidencestore status` lists the sources |
| `no time-stamp after …, 2m0s past the window …` | No time-stamp closes the window yet | Wait, or run `evidencestore stamp` when TO is more than two minutes ago. For one source run it twice |
| `the window is closed by the time-stamp of …, and a one-source bundle ends at the source tails of the time-stamp after it, not taken yet` | The second time-stamp is missing | Run `evidencestore stamp` once more |
| `… more than 250000 in one bundle: ask for shorter windows` | The window is too long | Split it |
| `source … has no subject_field in the configuration …` | `-subject` needs the field in the settings | Set it: records received from then on get a label. A retired source keeps the field, with `"disabled": true` |
| `the record carries a subject label, and its month key is destroyed or awaits destruction …` | The header would show the label | [Labels and erasure](#labels-and-erasure). `-show-label` issues it |
| `the evidence record is excluded: …` | The record on the disk is damaged, and the operator excluded it | A bundle over the window without `-dek` still proves the chain over it ([A damaged record](copy-and-witness.md#a-damaged-record)) |
| `a month key was closed while the bundle was being issued …` | A key changed several times meanwhile | Ask again |
| `the store has no TSA, and a window is bounded by time-stamps` | There is no `tsa` in the settings | Add a [time-stamp service](configuration.md#chain-and-time-stamps) |
| `… ask for a window bundle (proof -window)` | The records come from a release that did not write what a bundle of one source needs | Take a bundle of every source, or a later window |

**`esverify` says NOT VERIFIED:**

| Text after the ✘ | Cause | What to do |
|---|---|---|
| `the bundle has none: only the store's signature vouches for the time and integrity …` | No time-stamp lies after the record yet | Ask for the bundle again after the next time-stamp. `evidencestore stamp` takes one at once |
| `the checkpoint is of log "…", the pinned key's log is "…"` | The key you gave is not the key of this store | Get the right key from the owner of the store, by another way than the bundle |
| `… records received in the window come without their evidence: ask for a bundle over this window` | Your window is wider than the bundle's, or evidence was taken out | Ask for a bundle over your window |
| `the window ends at …, but the bundle is complete only up to 2m0s before time-stamp T2 …` | Your window goes past what the time-stamps cover | Ask for a bundle over your window |
| `… does not refer to the record before it: a record of … between them is left out` | The bundle is not complete | Ask for it again. If the new one says the same, ask the operator why |
| `the bundle ends at link …, before head …` | The witness knows a later head than the bundle | `evidencestore proof -to-head` with the number of that head |
| `the digest in the promise does not match the record in the chain: the store replaced the record after intake` | The store changed the record | This is what the promise is for. Keep both files |
| `bundle version …, supported …` | The bundle is of another release | Use the `esverify` of that release ([Versions](#versions)) |

## What opens, and what stays closed

The time-stamps rarely fall on the edges of your window. A bundle runs from one time-stamp to another, so it holds more records than you asked about. To show that nothing is left out, the *leaves* of these records are enough. A leaf is the entry of a record in the chain: its number, receive time and digest.

| Bundle | Bodies that open | What it shows without a body | What it shows of the rest of the store |
|---|---|---|---|
| One record | This one, with `-dek` | The header: source, number, receive time, type, subject label | The pace of the store: how many leaves each link holds and when the link was made. No other source and no other record is named |
| One source | Its records received in the window, with `-dek` | Its other records between the edges, as leaves | The pace, the number of the other sources, and hashes of their names, so somebody can test a guessed name. Not their record numbers, nor which of them wrote what |
| One subject | The subject's records received in the window | The source's other records of the window: number, receive time, length and label. Records outside the window, as leaves | The same as for one source |
| Every source | Those of one source received in the window, with `-source S -dek` | Names, record numbers, receive times and digests of every source | Everything about the chain between the two time-stamps |

- Records outside the window never come with a body.
- A leaf of a gateway comes with the store's verdict. For Pipelock it names the session, the type of the entry and its hash. For receipts see [What the store checks at intake](receipts.md#what-the-store-checks-at-intake).
- **One record cannot be taken out unseen.** In a month for which the bundle carries evidence, every record of the window must come with its own. `esverify` refuses the bundle otherwise. The one exception is a record that is alone in its month in the window: it then looks like a month without evidence, and the report names the month.

### Months whose key is closed

The records of a source for one month share a month key. When this key is destroyed or awaits its destruction, no body of the month can be opened ([Keys and retention](keys.md#destroying-a-months-key)). The store then sends all records of the month as leaves. Their headers, and the subject labels in them, are not shown.

**A closed month and a stripped month look the same.** Somebody could take all evidence of a month out of a bundle, and the marks `with_keys` and `keys_for` in it are not signed. So the report names every month without evidence and says that it cannot tell which case this is. To find out:

1. Ask the store for the same bundle again. While the key of the month lives, a fresh bundle carries the evidence.
2. If the key was destroyed, look at the store's receipt for it. Every change of a month key is a leaf in the chain, under the time-stamps. Ask for a bundle of every source over the time when the key was closed (`evidencestore proof -window -from … -to …`). `esverify` lists each receipt with its link and its operation:

| Receipt | Does it close the month? |
|---|---|
| `deactivated` | No. The store deactivates every past month a few minutes after it ends, and the key lives |
| `pending-destruction` | Yes, until a later `deactivated` with the operation `cancel-destroy` |
| `destroyed`, `destroyed-effective` | Yes, for good |

A receipt is the store's own statement. It enters the chain when the change has reached the backup of the keys. A bundle does not carry the time when it was issued, so a receipt does not show that the month was already closed when an older bundle was made.

When a bundle of every source sends a month as leaves, the report also says what the receipts inside this same bundle show about the month.

**Evidence without its key** is another case. In a bundle with keys it means that somebody removed the key, or that the store held it back.

**A wider window of your own.** `esverify` accepts a month as leaves only inside the bundle's own window, because the store never attaches evidence outside it. If your window reaches further, for instance into another month, ask for a bundle over your window, whatever the state of the keys.

**A key that is closed while the store makes the bundle.** At the end the store looks again at every month it sent with evidence. If one was closed meanwhile, it makes the bundle again with this month as leaves, so the headers do not leak. When the keys keep changing, it answers `409`: ask again.

### Size

| Bundle | What it costs |
|---|---|
| One record | About 70 bytes for each record that the store took in, from any source, since T1. With one record a second and a time-stamp every 10 minutes the bundle has up to about 165 KB, with 100 records a second about 4 MB. While the time-stamp service cannot be reached, it grows by everything taken in since the last time-stamp |
| A window | The leaves or paths of all records between the time-stamps, and with bodies the sealed records of the window. A subject's bundle carries the sealed records of *all* subjects of the source in the window ([Benchmarks](benchmarks.md#proof-bundles)) |

One bundle over a window spans 250,000 leaves of the chain at most. For a longer time, ask window by window.

## Bundles over a window of time

A bundle of one record says nothing about the records you were not given. A bundle over a window of time answers "everything received between FROM and TO", and it also proves that nothing is left out.

Two time-stamps bound it:

| Edge | Which time-stamp |
|---|---|
| T1 | The last one taken more than a second before FROM. If there is none, the bundle starts at the beginning of the chain |
| T2 | The first one taken more than two minutes after TO |

```mermaid
flowchart LR
  T1["time-stamp T1"] --> F["FROM"] --> E["TO"] --> T2["time-stamp T2:<br/>a bundle of every source ends"] --> T3["next time-stamp:<br/>a bundle of one source ends"]
  %% The empty node at the end keeps GitHub's buttons off the last box.
  T3 ~~~ Z[" "]
  style Z fill:none,stroke:none
```

**Why two minutes.** A time-stamp certifies the chain up to the moment when the store asked for it. A record that enters the chain while the request is under way is certified only by the next time-stamp. The store uses no answer that took longer than 30 seconds, and a receive time lags real time by 55 seconds at most. So the receive time of such a record is later than two minutes before the time-stamp, and the record lies outside the window.

**A record that was held back.** A dishonest store can hold a record back and put it into the chain after T2. The bundle over the window then does not have it. The bundle of that one record verifies, but together with the collector's promise `esverify` shows the missed deadline.

### One source

Every leaf of a source carries the hash of the source's previous leaf. So the records of a source are a chain of their own inside the chain of the store. Right before it asks for a time-stamp, the store writes the *source tails*: the hash of the last leaf of every source, alone in one link. The time-stamp certifies this link.

The bundle goes from tails to tails:

- **The lower edge** is the tails under T1.
- **The upper edge** is the tails under the first time-stamp after T2. The bundle also carries the token of T2, which lies in the chain before these tails. Whatever follows this token entered the chain after its time. The time-stamp over the upper tails alone would not show that: somebody can take a time-stamp over old tails at any time and add it to the chain. This is why the bundle is ready one time-stamp later than a bundle of every source.

Between the edges it holds every record of the source with its path in the Merkle tree. In these paths the leaves of other sources are only hashes. `esverify` checks that each record refers to the one before it, from the lower tails to the upper ones. A record that is left out breaks the reference of the next one, or leaves the chain short of the upper tails. The receive times are checked against the time-stamps of the edges.

**An edge that was moved.** Each edge has a time-stamp of its own. To move one, the owner of the store has to rewrite the chain after it and to take new time-stamps. A [witness](witnesses.md) catches such a rewrite. Without a witness, a rewrite made within about an hour of the window looks like an honest bundle: T2 alone does not show it.

**The tails are the store's own statements.** The store wrote them when it took the time-stamps. If it understated them, it lied at that moment, and a bundle of every source or the bundle of the hidden record shows the lie. In the tails each source stands under a hash of its name. The rest of the entry, with the kind of the source, is sealed with a salt that only the store can compute, and the bundle opens the entry of its own source only.

**Compare the name of the source.** The bundle names its source itself. A name that the tails do not list proves nothing: such a bundle verifies and holds no records. The source may have none yet. Or somebody took a genuine bundle, changed the name to a similar one and removed the records. The report then says that the source tails name no such source, and `-json` has `"source_named": false`.

**A journal of a gateway** (`receipt/v2`, `pipelock/recorder`). The bundle also carries the store's verdict on every record from intake, with or without bodies. The report names the records that were found broken and does not open them: the bundle of that one record shows what is wrong. The tails say that this source is a gateway journal. So the bundle does not verify without a verdict for every record. It does not verify either when the kind of the source changed between the edges, because somebody changed its `content_type`.

### Every source

This bundle carries every leaf of the chain between the two time-stamps. `esverify`:

- computes the Merkle root of every link again from its leaves, and checks that the leaves go on right after the lower head. A record left out, added or moved breaks a root;
- verifies every time-stamp in between;
- compares each receive time with the time-stamps around its link. It must be:
  - not later than the first time-stamp over the link (one second of play);
  - not more than a minute earlier than the latest time-stamp whose token lies before the link. The latest is the one with the latest time, not the one that stands last: a copy of an old token can be added anywhere later in the chain;
  - later than two minutes before every time-stamp that certifies a head before the record.

Records after the head that T2 certifies are not in the report, and no body can be attached to them, because nothing in the bundle certifies them. Their receive times are checked all the same: they must be later than two minutes before T2. This catches a store that delays its request to push records of the window behind the certified head.

Bodies come for one source only, with `-source S -dek`. The rules for its records are the same as in a bundle of one source.

## One subject

One source is one system, and one system can write about many people. An AI agent serves thousands of clients through one log. With a bundle by subject you open the records about one of them and keep the others closed.

**Before you can use it**, name the field that says whose a line is, in the store's settings of this source: [`subject_field`](configuration.md#whose-a-line-is). The store then labels every record when it receives it. The label is a pseudonym of the value of that field, and the name of the field stands beside it. Records received earlier have no label, and no bundle by subject opens them.

**What the bundle carries.** The subject's records of the window with their keys, and all other records of the window sealed, without keys. Records outside the window come as leaves. For a month whose key is destroyed or awaits destruction the bundle names no label, and the records come as leaves too.

**What `esverify` checks** beyond the checks of a bundle of one source:

- In a month that the bundle names a label for, every record of the window comes with its evidence. In a month without a label no record does. If only the label or only the evidence was taken out, the bundle does not verify.
- The records under the label were labelled by the field that the bundle names.
- Every open body names the subject in that field.
- No record under another label comes with a key.

**What `-bodies` writes.** Only the open bodies. When no record of the window is under the label, it says so and the code is `0`. This does not show that the subject has no records. When records are under the label and none opens, the code is `2`. When some open, it writes them and names every month of the window where none opens. The report counts the rest.

### How a value is compared

The label follows the value of this one field. A line that names somebody else there is not under the label, whatever else it says.

| Case | How it counts |
|---|---|
| `C-1` and `c-1`, `1` and `1.0` | Two subjects: the value is compared as it is written |
| `104233` and `"104233"` | One subject: a number and a string with the same characters |
| `"c\u002d1"` and `"c-1"` | One subject: escapes of a string are decoded first |
| A string that is not valid UTF-8 or holds half of a surrogate pair (`"\ud800"`) | No label: a JSON parser would turn different values into the same character. `-subject` with such a value is refused |
| A value longer than 256 bytes | No label. `-subject` with such a value is refused |
| An empty value, a value that is not a string or a number, the field missing or given twice, a line that is not a whole JSON object | No label |

The report counts the records of the window without a label. At intake the metric `evidencestore_records_without_subject_total` counts them ([Monitoring](monitoring.md)).

### What a bundle by subject does not show

- **That the store labelled honestly.** The store sets the label when it receives the record. Later it cannot change it, because the label lies under the digest in the chain. But a store that is dishonest at intake can file a line under another label or under none. The chain stays whole, the promise stays valid and the bundle verifies. A line that is not delivered at all is another case: it leaves a gap in the numbers.
- **Anything about a month in which no body of the subject opens.** Only an open body ties the label of its month to the subject: a body opened in September says nothing about the label of October. The labels in the bundle are not signed. For such a month it can name any label, and the subject's records then count among the others. An honest bundle of a subject without records in that month looks the same. So the report, its `Subject:` line and `-bodies` name every such month.
- **Which label is the subject's, when no body opens at all.** Ask for a window that opens one of the subject's records in those months, or compare the labels with a bundle that does. If the bundle names no label, there is nothing to compare, and no window opens a month whose key is closed. A wider window is also not always possible, because of the limit of 250,000 leaves.
- **The body of a record that comes without its key.** The key was removed from this bundle, or the store held it back. The report counts such records, and `-bodies` names them.

### What it shows of the others

The label is an HMAC under a label key, and the label key of a month comes from the month key of the source (HKDF). The auditor cannot compute a label; the store can. A plain hash would not do, because a client number is short enough to try all of them.

A client keeps one label within a month of a source. So the records of one client can be linked within that month, in one bundle and between bundles, without knowing who it is. They cannot be linked across months, because every month has labels of its own. A bundle over the border of a month names one label for each month.

### Labels and erasure

- Bodies are erased by source and month, not by subject.
- Once a month key is destroyed, nobody can compute a label of that month any more, the store included. While the key awaits destruction, the store does not compute labels either. The key is then still in `keyring.dat` and its backup, and a cancelled destruction brings back the same labels and the bodies.
- The bundle names no label for such a month and sends its records without label and length. The report counts them as records whose owner cannot be told.
- A label that you handed out earlier stays the pseudonym of that client in that month. It would match the client's records wherever their headers are shown. So no bundle shows them by default: a window sends the month as leaves, and `proof -source S -seq N` refuses a labelled record of such a month and says why.
- If you need the header all the same, for a dispute over the collector's promise, add `-show-label`. Whoever holds the label then sees that this record is the client's. A record without a label is issued as before, because its header names nobody.
- That the key is gone is the word of the store. The claim is not signed, so somebody can also take a month's label out of a bundle together with all its evidence. How to tell the two apart: [Months whose key is closed](#months-whose-key-is-closed).

## How the checks work

This part is for a developer or an auditor who wants to know why the answer holds.

### The signed head

Every bundle ends in a chain head that the store signs when it serves the bundle. The head is a checkpoint: the number of links and the root of a Merkle tree (RFC 6962) over all of them. The bundle carries the links it needs. For the links before them it carries the frontier of the tree, at most one hash for each bit of the link number. So `esverify` can compute the root at every link of the bundle. It compares these roots with the signed head, with the heads under the time-stamps (each covers a number of links and their root) and with the heads of a witness.

### Leaves and time-stamps

A bundle of one record carries every leaf from the head that T1 certifies up to the link of the record. Only the time-stamps stand there whole, and every other leaf is a hash. So the store cannot leave out a time-stamp in between, and the bundle names no other source.

- The leaves start at the head that T1 certifies, not at the token of T1. The store chooses T1, and it could put a copy of an old token anywhere later in the chain. It cannot put a token before the head that the token certifies.
- In the Merkle tree of a link each leaf goes in with a flag: time-stamp or not. A leaf shown as a hash counts as "not a time-stamp". A time-stamp hidden as a hash therefore breaks the root of its link. A time-stamp that the store wrote into the chain without the flag breaks the root wherever it is shown whole, so it can neither close a window nor serve as T1.

### Receive times

The auditor holds the store's clock against the time-stamps, so the store keeps its receive times to the clock of the time-stamp service ([When the intake accepts records](configuration.md#when-the-intake-accepts-records)). Three rules make the bundles of an honest store verify:

- **A token waits for the records before it.** It enters the chain, alone in its link, after every record received before the service answered. New records wait for that moment before they are taken in. If one of the earlier records is still being written after five seconds, because a disk hangs, the store drops the answer and takes the next time-stamp on schedule.
- **The clock follows the last time-stamp** and the monotonic clock of the host. That clock stands still while the host sleeps or its virtual machine is paused. After a pause the receive times lag by its length until the next time-stamp. The store asks for one as soon as the host's clock jumps ahead of its estimate.
- **An answer from beyond the store's estimate** is not used as a time-stamp. The store pauses the intake until the records it has received are in the chain (the collectors get `503` and try again), sets its estimate to the time of the answer, and takes a new time-stamp. A record that is still being written after five seconds keeps the intake paused until it lands. The store then uses the answer it has and does not ask again.

For a bundle of one record `esverify` allows a receive time up to one second later than T2 and up to one minute earlier than T1.

### The check of a promise

`esverify -promise` compares the promise with the record in the chain: the same source, number, position and digest, signed with the key of the store. Then it checks the time by time-stamps alone, not by the word of the store: no time-stamp taken more than a minute after the receive time may lie before the record in the chain.

- **The minute holds whatever deadline the promise names.** A store promises between 55 seconds plus two ticks of the chain and one minute, and the collector checks that it is not more than a minute. So the check is a few seconds looser than the promise at most. A shorter deadline could not be checked fairly, because a receive time lags real time by up to 55 seconds.
- **A record held back past T2 always fails**, because T2 is taken more than two minutes after the end of the window.
- **An honest store passes, however slow it is.** The times of the links play no part. A time-stamp waits for the records received before it, or is dropped.

## Versions

Use the `esverify` of the same release as the store.

| Bundle | Version | Made by | Checked by |
|---|---|---|---|
| One record | 4 | v0.4.0 and later | `esverify` of v0.4.0 and later. A record with a subject label needs v0.5.0 or later |
| One source, one subject, every source | 5 | v0.5.0 and later | `esverify` of v0.5.0 and later |
| One source, every source | 3 | v0.4.0 | `esverify` of v0.4.0 |
| Any | lower | v0.3.1 and earlier | `esverify` of that release |

`esverify` refuses another version, names it and points to the release that reads it. Version 4 of a bundle over a window came from a build that was never released, and no released `esverify` reads it.

The store, too, refuses a `data_dir` that such a build or a release up to v0.3.1 wrote, and names the reason. Keep that directory with the programs that wrote it, and start a new one. Which `data_dir` carries over to which release: [Upgrading](upgrade.md).

## Revoked TSA certificates

The certificate of a time-stamp service can be revoked after it signed your time-stamps, for example because its key was stolen. `esverify` checks this only against revocation lists that you bring (`-tsa-crl`, `-tsa-revoked`). A time-stamp under a stolen key counts only when a second time-stamp service or a witness shows that it existed before the revocation.

Full page: [Revoked TSA certificates](revoked-tsa.md).

## Limits

- A bundle proves what the store received, not that it is true, and not what the source never wrote.
- The window is measured by the receive time, which is the word of the store. The collector notices only a shift of more than a minute, by a clock that may run a minute ahead itself. So a record of the last two minutes can move into the next window unseen.
- Nothing compares the collectors' promises by itself. A record that was held back shows only when somebody checks its promise.
- `esverify` cannot know which source, record or window you meant. Compare the report with your question.
- A one-source bundle rests on tails that the store wrote itself, and without a witness a rewrite within about an hour of the window is not seen.
- One bundle spans 250,000 leaves at most. The evidence of every record in the window travels whole, also in a bundle by subject. For the whole history of a client, go window by window.
- Making many bundles of one record slows the intake: each is built while the chain is locked. Make them off-peak, or take a bundle over a window. More in [Known limitations](limitations.md).

## See also

- [What is proven, and what is not](what-is-proven.md)
- [Checking a proof in the browser](check-in-browser.md)
- [Gateway receipts](receipts.md)
- [Witnesses](witnesses.md)
- [Keys and retention](keys.md)
