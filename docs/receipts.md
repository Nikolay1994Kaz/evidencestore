# Gateway receipts

[← README](../README.md) · [All pages](README.md)

A gateway is what an AI agent acts through: an MCP server, a purchase platform, a proxy in front of an API. It writes one signed line, a receipt, for every step of every action. This page is the reference of that line. It is for a developer who writes receipts from a program of their own, or who checks them.

The content type of receipts in the store is `receipt/v2`. The store checks at intake that each line is the gateway's and that none is missing from its chain. A [bundle](bundles.md) over one action shows the same to anyone who holds the gateway's public key. The signature is a standard one, a JWS, so any JOSE library can check a receipt without this project's code.

`esgate`, `esmcp`, `esapprove` and `esundo` write their receipts in this format. What they put into them is on their own pages: [the gateway of models](gateway-receipts.md), [the MCP server](mcp-server.md#receipts-the-key-and-the-chain-head), [approvals](approvals.md#decisions-as-evidence). The flight recorder of Pipelock keeps its own format and is checked by its own rules: [Gateway journals](pipelock.md).

**On this page**

- [The line](#the-line): [rules for the JSON](#rules-for-the-json), [the signature](#the-signature), [the chain](#the-chain), [when to write a receipt](#when-to-write-a-receipt)
- [Writing receipts: esreceipt](#writing-receipts-esreceipt): [commands and flags](#commands-and-flags), [the head of the chain](#the-head-of-the-chain), [what `sign` does with a damaged file](#what-sign-does-with-a-damaged-or-foreign-file), [after a restore from a copy](#after-a-restore-from-a-copy)
- [Checking a receipt with a JOSE library](#checking-a-receipt-with-a-jose-library)
- [Settings](#settings) of the store and the collector
- [Keys](#keys): [change a key](#change-a-key), [revoke a key](#revoke-a-key), [the auditor's keys](#the-auditors-keys)
- [What the store checks at intake](#what-the-store-checks-at-intake)
- [What a bundle proves](#what-a-bundle-proves): [one receipt](#one-receipt), [one action](#one-action), [a deal](#a-deal), [the checks](#the-checks-of-esverify), [what is not proven](#what-is-not-proven)
- [If something goes wrong](#if-something-goes-wrong)
- [Limits](#limits)

## The line

A receipts file holds one JSON object on each line.

| Field | Required | Value | Meaning |
|---|---|---|---|
| `v` | yes | `2` | The version of the format |
| `gateway` | yes | 1 to 128 of `A–Z a–z 0–9 . _ : -` | The gateway instance that writes the chain. It stays readable in the store's verdicts, so put no personal data in it |
| `seq` | yes | a whole number from 1 to 2^53 − 1 | One more than the gateway's previous receipt |
| `prev` | yes | `"genesis"` or 64 lowercase hex characters | SHA-256 of the gateway's previous line, as written, without the newline |
| `time` | yes | RFC 3339 | The gateway's clock. It proves nothing: the time when the store received the line does |
| `action` | yes | text of 1 to 256 bytes | The action the step belongs to: a purchase, a change to a database. The store labels the line by it |
| `step` | yes | 1 to 64 of `A–Z a–z 0–9 . _ : -` | What happened: `mandate`, `cart`, `intent`, `outcome` … |
| `refs` | no | up to 64 objects `{"source": S, "subject": V}` | Where the same action is recorded in another source of the store: under subject V of source S. Such a subject is the transaction id of a database or the reference of a payment network. S has 1 to 255 bytes, without `/` and NUL. V has 1 to 256 bytes |
| `approval` | no | `{"format": F, "credential": C}` | Who allowed the action, exactly as the gateway received it: a customer's mandate, an operator's confirmation. The store does not parse it. F has 1 to 64 of `A–Z a–z 0–9 . _ : -`. C is a text that is not empty |
| `body` | no | any JSON | What the gateway knows about the step |
| `jws` | yes | `<protected header>..<signature>` | [The signature](#the-signature). It is the last field of the line |

`esmcp` puts the [decision of a person](approvals.md) into `approval`, as `esapprove` signed it, with the format `receipt.v2`.

A receipt, with the long values cut:

```json
{"v":2,"gateway":"shop-agent-1","seq":7,"prev":"5f0c…e1","time":"2026-11-23T12:00:03.1Z","action":"p-1002","step":"cart","body":{"merchant":"sport.example","total":54990,"currency":"KZT"},"jws":"eyJhbGciOiJFZDI1NTE5Iiwia2lkIjoi…In0..mK3x…Bw"}
```

### Rules for the JSON

A line that breaks one of these rules is not a receipt:

- The line is one JSON object in valid UTF-8, with nothing after it. A half of a surrogate pair is not escaped alone (`\ud800` without its pair).
- At the top level, in `refs` and in `approval` there is no other field and no key twice. `step` and `STEP` count as one key: some parsers take the one, some the other. `body` is free.
- `seq` has no sign, no exponent and no leading zeros.
- The line fits in one record of the store: 1 MiB minus 1 KiB, which is 1,047,552 bytes. The collector cuts a longer line into pieces, and no piece is a receipt. Keep a large payload elsewhere and put its SHA-256 into `body`.

### The signature

The signature is a JWS with detached content (RFC 7515, Appendix F). It covers the very bytes of the line, so no canonical form of JSON is needed. The gateway may order the keys and escape the text as its JSON library does.

```text
{"v":2, … ,"body":{…}}                 B: the object without jws
{"v":2, … ,"body":{…},"jws":"P..S"}    the line in the file
P.BASE64URL(B).S                       the same receipt as a compact JWS
```

To sign a line:

1. Write the object without the field `jws`. Its bytes, up to and including the last `}`, are B.
2. Encode the protected header (below) in base64url. This is P.
3. Sign `P`, a dot and `BASE64URL(B)` with the Ed25519 key of the gateway. A JOSE library signs the same text for the payload B. The signature in base64url is S.
4. Write B without its last `}`, then `,"jws":"P..S"}`, then a newline.

To check a line:

1. Cut the tail `,"jws":"P..S"}` off and put `}` back. This is B.
2. Check the compact JWS `P.BASE64URL(B).S` with the key that the header names.

The protected header holds these three members and no other:

```json
{"alg":"Ed25519","kid":"<key id>","typ":"vnd.evidencestore.receipt+jws"}
```

| Member | Value | Meaning |
|---|---|---|
| `alg` | `Ed25519` (RFC 9864) or `EdDSA` (RFC 8037) | The algorithm. `EdDSA` is the older name of the same one, for the libraries that still write it |
| `kid` | the JWK thumbprint of the public key (RFC 7638) | The key that signed the receipt. `esreceipt pubkey -jwk` prints it. A source can list several [keys](#keys) |
| `typ` | `vnd.evidencestore.receipt+jws` | Keeps the signature of a receipt apart from everything else that the gateway signs with this key. A JWS with another `typ` is not a receipt |

**Why no other member.** A key inside the signature (`jwk`, `jku`, `x5c`) would invite a verifier to check the signature with the signer's own key. `crit` and `b64` change what counts as signed. With any of them the line is not a receipt.

**base64url is strict.** There is no padding, and the unused bits of the last character are zero. Otherwise one signature could be spelled in several ways, and one receipt would have several hashes. The whole tail with the signature has at most 16 KiB.

### The chain

- The first receipt of a gateway has `"seq": 1` and `"prev": "genesis"`. Every next one has the next `seq` and the hash of the line before it.
- A gateway that restarts goes on from its last line. If it starts over from `genesis`, the store shows a break, because receipts may have been lost in between.
- Several gateway instances can write into one source. Each has a chain of its own under its own `gateway` name.

`esgate` keeps one more file beside the head, `….talks`: [the conversations that stay with the office's own model](gateway-settings.md#the-file-of-conversations). It is not part of the chain.

### When to write a receipt

Write the receipt before the step takes effect when the step is a promise. An intent goes to the disk (fsync) before the `COMMIT` of the database, and the outcome in a receipt after it. A receipt that is written after a dispute began is also received after it began, and the time-stamps show that.

## Writing receipts: esreceipt

`esreceipt` makes the key, signs the steps and checks the file. It is for scripts and for a gateway that is not written in Go.

1. **Make a key** in a folder that only the system user of the gateway can read:

   ```sh
   esreceipt keygen -key gateway.key
   ```

   It prints the public key, 64 hex characters. This is the value for `gateway_key` in the [settings](#settings).

2. **Sign a step.** Each line of the input is one step, and `sign` adds a receipt for it to the file. It prints nothing when all went well:

   ```sh
   echo '{"action":"p-1002","step":"cart","body":{"total":54990}}' |
     esreceipt sign -key gateway.key -gateway shop-agent-1 -file /var/log/shop-agent/receipts.jsonl
   ```

3. **Check the file** with the public key from step 1:

   ```sh
   esreceipt verify -gateway-key <64 hex> -file /var/log/shop-agent/receipts.jsonl
   ```

   It names every line that is not intact and ends with a count:

   ```text
   1 receipt of 1 gateway, 0 not intact
   ```

4. **List the key at the store** and point a collector at the file: [Settings](#settings).

**The input of `sign`.** One JSON object a line, with `action` and `step`, and if needed `time`, `refs`, `approval` and `body`, as in [the line](#the-line). Without `time` the receipt gets the time of signing. `sign` sets the number, the link and the signature. An unknown field is an error, and blank lines are skipped. `sign` stops at the first step that it cannot write. The receipts before it are signed and stand in the file, so do not send their steps again.

**A gateway written in Go** uses `gateway.AppendHead` of this repository in the same way. The package is internal: only code inside this repository can import it.

**Who can read the key.** Keep it readable only by the gateway's own system user. Whoever can read it signs receipts in the gateway's name. That includes an agent that has a shell on the gateway's host under the same user. On Windows a key that is open to other users of the machine is not read at all.

### Commands and flags

| Command | What it does |
|---|---|
| `esreceipt keygen -key FILE` | Makes a key and prints its public key. The file is PKCS#8 PEM with the mode 0600; on Windows it is open to its creator, SYSTEM and administrators only. A file that exists is never overwritten |
| `esreceipt pubkey -key FILE [-jwk]` | Prints the public key: 64 hex characters, or with `-jwk` a JSON Web Key with its `kid` |
| `esreceipt sign -key FILE -gateway NAME -file RECEIPTS [-head FILE]` | Signs the steps from its input and adds them to the file. It goes on from the gateway's last receipt and holds the lock of the chain while it writes. Each receipt is on the disk (fsync) before the next |
| `esreceipt verify -gateway-key KEY -file RECEIPTS` | Checks every line by the rules of the store: format, signature, chain |
| `esreceipt restored -key FILE -gateway NAME -file RECEIPTS -copied TIME [-head FILE]` | Once, on a machine that came back from a copy, before the gateway starts: [After a restore from a copy](#after-a-restore-from-a-copy) |
| `esreceipt jws -file RECEIPTS` | Prints every receipt as a compact JWS, one a line. A line that is not a signed receipt is skipped with a message |
| `esreceipt version` | Prints the version |

| Flag | Value | Command | What it does |
|---|---|---|---|
| `-key` | file | `keygen`, `pubkey`, `sign`, `restored` | The private key of the gateway. Required |
| `-gateway` | name | `sign`, `restored` | The name for the field `gateway`. Required |
| `-file` | file | `sign`, `verify`, `jws`, `restored` | The receipts file. Required. `sign` creates it if it is not there |
| `-head` | file | `sign`, `restored` | Where [the head of the chain](#the-head-of-the-chain) lies. By default next to the key |
| `-copied` | time | `restored` | When the copy was made: `2026-12-27T03:00:00Z`. Required |
| `-gateway-key` | key or file | `verify` | The public key of the gateway: 64 hex characters, a file with them, or a file with a list as in [`gateway_keys`](#keys). Repeat the flag for more keys. Required |
| `-jwk` | | `pubkey` | The key as a JSON Web Key |

`verify` does not compare the periods of the keys, and says so. A period is compared with the time when the store received a receipt, and only a bundle shows that time.

| Exit code | Meaning |
|---|---|
| 0 | Done. For `verify`: every line is intact. A restore from a copy, named by the gateway itself, is printed as a `note` and counts as intact |
| 1 | `verify` found a line that is not intact. `jws` skipped a line. `sign` refused the head or could not write a step; the error says how many receipts were written before it |
| 2 | A wrong call: a flag is missing or unknown, or a key or the file cannot be read |

### The head of the chain

Where the chain stands is the gateway's own state, like its key. So the gateway keeps it next to the key, not next to the receipts. The head is a file with the `seq`, the hash and the place of the gateway's last receipt. The lock of the chain is a file next to it.

| File | Default name |
|---|---|
| The head | `<key>.head-<16 hex>`: one for each receipts file and gateway name |
| The lock | `<head>.lock` |

**What it is good for.** Whoever writes to the receipts file without the key cannot touch the head. If they cut the file back, rotate it or plant a copy of an earlier receipt, the chain does not fork. The next receipt goes on from the head, and the collector names the receipts that are missing from the file.

**Where it must not lie.** That holds only while the head lies where the writer of the receipts folder cannot write. So a head in the folder of the receipts file is refused: by `sign`, by `esmcp` at its start and by `esundo apply`. If the key lies next to the receipts, name another place with `-head`.

**When the gateway dies in the middle.** The head is replaced as a whole, twice for every receipt. Before the line it names the receipt that is about to be written: its `seq`, hash, length, place and file. After the line it stands on that receipt. If the gateway dies between the two, the next receipt looks for the line:

| The line | What the next receipt does |
|---|---|
| Is in the file | Goes on from it |
| Is not in the file | Takes its `seq` |
| The file was rotated in the meantime | Goes on from it. If the line never landed, the store names the gap |

`esmcp` keeps more in its head: the actions that were cut off in the middle, and what every agent has spent ([MCP server](mcp-server.md#receipts-the-key-and-the-chain-head)). It therefore writes such a line once more. After a rotation the new file may hold a repeat of it, never a second receipt with its `seq`.

**Rotation.** A writer that waited for the lock while the file was rotated writes into the new file, with the next `seq`.

**No head.** This is the first receipt, or a head lost with the state of the gateway. The gateway then takes its receipt with the highest `seq` near the end of the file.

**Size.** The head must be a regular file of at most 8 MiB. Otherwise it is refused, and the gateway does not write. Versions up to 0.8.0 read at most 4 KiB, so they refuse a head that holds the state of `esmcp`. To go back to one of them, delete that head.

### What `sign` does with a damaged or foreign file

Nothing that someone writes into the file without the key stops the gateway or forks its chain.

| What is in the file | What `sign` does |
|---|---|
| A line that is not a receipt of this gateway signed with this key, such as a forgery | Passes it by with a warning. The store then flags only the forgery |
| A copy of an earlier receipt of the gateway | Does not go on from it, and warns |
| A line longer than any receipt | Passes it by |
| Lines that claim to be the gateway's, and none is signed with the given key | Warns that the key may be the wrong one. It goes on from its head, or starts a new chain. A wrong key shows in the store's verdict on every receipt that it signs |
| A last line without a newline: its writer died in the middle of it | Closes the line with a newline and warns. The piece stays in the file as a broken line, which the store names. The chain goes on from the receipt before it |
| A last line that is a whole receipt of the gateway and lacks only the newline | Closes the line. The chain goes on from this receipt |
| Bytes that landed between the look at the file and the write. The lock is advisory, so another program can ignore it | The receipt is glued to these bytes. `sign` writes it once more on a line of its own, and warns |
| The holes of a sparse file | Steps over them |
| A symbolic link at the path, or something that is not a regular file | Refuses. A link could send the receipts elsewhere while `sign` reports them as written |

### After a restore from a copy

The machine of the gateway died, and another one takes its place from last night's copy. The copy ends at some receipt, say `seq` 5712. The lost gateway wrote on and sent its receipts to the store. If the new one went on from 5713, the store would hold two different receipts under one number, and that is what a forgery looks like.

So tell the chain once, before the gateway starts:

```sh
esreceipt restored -key gateway.key -gateway shop-agent -file /var/log/shop-agent/receipts.jsonl -copied 2026-12-27T03:00:00Z
```

```text
gateway "shop-agent" goes on from the copy of 2026-12-27T03:00:00Z, which ends at its seq 5712: seq 1798363200000001 in /var/log/shop-agent/receipts.jsonl says so
```

It writes one receipt, signed like any other:

```json
{"v":2,"gateway":"shop-agent","seq":1798363200000001,"time":"…","action":"restored","step":"restored","body":{"restored":{"copied":"2026-12-27T03:00:00Z","last_seq":5712}},"prev":"<the hash of receipt 5712>","jws":"…"}
```

- **The numbers go on from the clock.** This one is the second of the restore (Unix time), times a million, plus one. The lost gateway never came near it, and neither did a machine restored from the same copy earlier. So no two of them use the same number. From this receipt on, the chain counts by one as before. The number fits into 2^53, so every JSON reader keeps it whole.
- **The clock has to be right.** A clock that is behind the time of the copy is refused.
- **The store marks the place.** Its verdict on this receipt is `broken`, because receipts of the lost gateway may lie between, and some may never have arrived. The text next to the verdict says what happened. It is no forgery, so the store counts it in `evidencestore_gateway_restored_total` and not among the problems.
- **It explains only what is newer than the copy.** If receipts that were in the copy are missing before it, that is a break like any other: the text names them, `esreceipt verify` ends with the code 1, and the store counts a problem.
- **`esverify` accepts the receipt** and says that the restore is the word of the gateway. Whoever holds the key could write such a receipt to hide others, so ask who restored the machine, and when. When its body is closed in the bundle, the restore is only the word of the store, and `esverify` says that instead.
- **The command can be repeated.** A second run with the same `-copied` writes nothing, also after the gateway has written more. Another `-copied` is another restore and gets a receipt of its own.
- **For a gateway of your own** use this command too, whatever your gateway is written in. The action and the step `restored` are kept for it.
- **What the gateway counted stays.** The head of the chain from the copy keeps the state of the gateway: the actions without an outcome and the limits of the last hour, also when the receipts file was rotated before the copy.
- **`esmcp` forgets every request for approval** when it reads this receipt. The lost server may have made an allowed change already ([Approvals](approvals.md#after-a-restore-from-a-copy)).

[`install.sh --restore`](backup.md) runs the command for every journal of an office server. The collector has to be told as well, and before this command: [When the spool comes from an old copy](configuration.md#when-the-spool-comes-from-an-old-copy).

## Checking a receipt with a JOSE library

You need the receipts file and the public key of the gateway as a JSON Web Key.

1. Print every receipt of the file as an ordinary compact JWS: header, payload and signature.

   ```sh
   esreceipt jws -file /var/log/shop-agent/receipts.jsonl
   ```

2. Print the public key as a JSON Web Key:

   ```sh
   esreceipt pubkey -key gateway.key -jwk
   ```

   It has this form:

   ```json
   {"kty":"OKP","crv":"Ed25519","x":"…","kid":"…"}
   ```

3. Check the signature with your library, here `jose` for Node.js:

   ```js
   import { compactVerify, importJWK } from 'jose'
   const { payload, protectedHeader } = await compactVerify(token, await importJWK(jwk, 'Ed25519'))
   ```

   `token` is one line from step 1, `jwk` is the key from step 2. The payload is the line of the receipt without the field `jws`, byte for byte.

Without `esreceipt`, build the compact JWS from the line yourself: [The signature](#the-signature).

**What a library does not check.** It checks the signature and nothing else of what `esverify` checks:

- that `typ` is a receipt's and the header holds nothing more;
- that the key is the gateway's, and was in its period when the store received the receipt;
- the chain;
- that the line is in the store.

**A library that knows only the older name.** Some libraries know this algorithm only as `EdDSA` and refuse `Ed25519` in the header, as PyJWT 2.15 does. A gateway that is written with such a library signs with `"alg":"EdDSA"`. The store takes both.

## Settings

The source of the receipts in the settings of the store:

```json
{"name": "shop-agent", "content_type": "receipt/v2", "gateway_key": "<64 hex>", "subject_field": "action", "retention_months": 24}
```

| Setting | Type | Default | What it does |
|---|---|---|---|
| `content_type` | text | required | `receipt/v2`: the store checks every line as a receipt |
| `gateway_key` | 64 hex characters | none | One key without a period |
| `gateway_keys` | list | none | Several keys, with periods: [Keys](#keys) |
| `subject_field` | text | none | `action` or nothing. With `action`, `evidencestore proof -subject` opens the receipts of one action and no others ([One subject](bundles.md#one-subject)) |

One of `gateway_key` and `gateway_keys` is required, not both. A receipt whose signature nobody checked proves nothing. The other settings of a source, and what became of the earlier type `receipt/v1`: [Configuration](configuration.md#sources).

**The collector.** Point the `file` or `glob` of a [collector](configuration.md#inputs) at the file that the gateway writes.

**The collector's PostgreSQL input** reads the same files. Its settings are `files`, `gateway_keys` and `source` in the section [`postgres.receipts`](postgres-collector.md#the-section-receipts). A transaction whose id a signed intent names is an action of the gateway. The collector keeps it whole, with its row images for an [undo](undo.md). It keeps any other transaction as a fingerprint. `esmcp` and `esundo` write such intents before their `COMMIT`.

## Keys

A source can list several keys of a gateway. A key can have a period in which it speaks for the gateway:

```json
{"name": "shop-agent", "content_type": "receipt/v2", "subject_field": "action", "retention_months": 24,
 "gateway_keys": [
   "<64 hex, the previous key>",
   "<64 hex, the current key>",
   {"key": "<64 hex, a key stolen on 1 December>", "not_after": "2026-12-01T09:30:00Z"}
 ]}
```

An entry is the 64 hex characters alone, or an object:

| Field | Type | Default | Meaning |
|---|---|---|---|
| `key` | 64 hex characters | required | The public key |
| `not_before` | RFC 3339 | none | The key speaks for the gateway from this moment |
| `not_after` | RFC 3339 | none | The key speaks for the gateway up to this moment, not including it |

The store does not start with a key that is listed twice, with a `not_after` that is not later than `not_before`, or with another field in an entry.

**The time that counts.** A receipt names its key in `kid`. The store checks the receipt with that key and compares the period of the key with the time when **the store received** the receipt. The `time` inside a receipt is written by whoever signs it, so the holder of a stolen key would write any.

### Change a key

1. Make the new key. The command prints its public key:

   ```sh
   esreceipt keygen -key gateway-new.key
   ```

2. Add the public key to `gateway_keys` of the source in the store. If a collector reads the receipts for PostgreSQL, add it to the `gateway_keys` of that collector too. **Keep the old key in both lists, without `not_after`.** Then restart the store and the collector.

3. Add the key wherever else it is listed: in the settings of the [manager's page](manager-page.md), of [`esapprove`](approvals.md#settings-of-esapprove), or of `esmcp` when the key is that of `esapprove`.

4. Put the new key at the path of the old one, and restart the gateway:

   ```sh
   mv gateway-new.key gateway.key
   ```

The chain goes on. The gateway continues from the head that it keeps next to the key, and says that the key changed. `esreceipt sign`, for example, writes `note: gateway "shop-agent-1" signs with a new key (…), and its chain goes on from seq …`.

**Why the old key stays in the lists.** The receipts it signed are still checked with it, however late they reach the store.

**The chain retires the old key.** It does so at the gateway's first receipt under the new key that the store accepts. After it, a receipt of that gateway under the old key gets the verdict `invalid` (`the gateway moved on from key …`). The collector does not take its intents either, and raises [`forged-receipt`](postgres-collector.md#alerts). Receipts that the old key signed before the change stand in the file before that receipt, so they reach the store and the collector first.

**Three things to avoid:**

- **Going back to an old key.** A gateway cannot return to a key that it moved on from. Give it a new one.
- **A key at another path.** It has another default head. Name the previous head with `-head`, or with `head` in the settings of `esgate`, `esmcp` and `esundo`. Otherwise the gateway starts a new chain, and the store calls its first receipt broken.
- **Signing before the key is listed.** The store takes such a receipt in with the verdict `invalid`, and that verdict stays.

**What the chain does not cover:**

- The collector keeps the retired key in its state. When it restarts and reads the file from the start, an honest intent under the old key, written before the change, decides nothing either. A transaction of that time that the collector has not read yet goes in as a fingerprint.
- Someone who can write the file could take out the gateway's first receipt under the new key before the store and the collector read it. Then they never learn of the change, and the old key stays in force. The gap raises `receipts-gap`. Treat this as a stolen key: it takes a revocation.

### Revoke a key

Revoke a key that may be stolen. Do not do it for a routine change.

1. Give the stolen key a `not_after` in `gateway_keys` of the source in the store: the moment from which the key is not trusted. List the new key of the gateway in the same edit, and restart the store.
2. Remove the stolen key from `gateway_keys` of a collector that reads the receipts for PostgreSQL, list the new one there, and restart the collector.
3. Give the gateway its new key, as in [Change a key](#change-a-key).

**In the store.** A receipt that comes in from `not_after` on under that key gets the verdict `invalid` with the reason. It does not enter the gateway's chain and is not opened in bundles, like one that a stranger signed.

**The price.** This also hits a receipt that the gateway signed before `not_after` and that reaches the store after it. The next receipt of the gateway, which links to it, is then broken. The store cannot tell a late honest receipt from the thief's.

**What came before.** Verdicts that are already in the chain keep what they said. Moving `not_after` back does not judge again what the store has received. An auditor does that with a [key list of their own](#the-auditors-keys).

**Why the collector needs its own edit.** The collector knows no periods: it takes an intent signed with any key on its list. While the revoked key is there, its holder decides which transaction counts as an agent's action. Once the key is off the list, its intents decide nothing, and every new line under it raises `forged-receipt`. That also holds for an honest intent under this key that the collector has not read yet. Its transaction goes in as a fingerprint, like one without an intent.

### The auditor's keys

The auditor gives the gateway's keys to `esverify` with `-gateway-key KEY`, repeated for every key. One file with the same list as `gateway_keys`, periods included, does it too.

`esverify` checks each open receipt with the key that the receipt names. It compares the period of that key with the receive time in the bundle. Suppose the auditor knows that a key was stolen earlier than the settings of the store say. With their own list the receipts received after that moment fail, whatever the verdict of the store was.

Neither the store nor a bundle shows whose keys these are, and which periods are true. The settings are the word of the store's operator. The auditor brings their own.

## What the store checks at intake

The store checks every line:

1. the [format](#the-line);
2. the signature, with the key that the receipt names among the keys of the source;
3. the period of that key at the time when the line was received;
4. the link to the receipt of the same gateway that the store received before it.

Nothing is rejected. The store keeps the line as received and writes a verdict into its chain next to it:

| Field of the verdict | What it holds |
|---|---|
| `writer`, `seq` | The gateway and the number of the receipt |
| `hash`, `prev_hash` | The hash of the line, and its `prev` |
| `link` | How the receipt follows the one before it (the next table) |
| `kid` | The key that the receipt names |
| `signature` | `valid` or `invalid`. Invalid means: the signature does not verify, the source does not list the key, the key is outside its period, or the gateway has moved on from it |
| `problem` | What is wrong. A receipt without a problem has no such field |

| `link` | Meaning |
|---|---|
| `genesis` | The first receipt of a chain |
| `linked` | It follows the gateway's receipt before it |
| `first-seen` | The chain began before the first receipt of it that the store received |
| `broken` | It does not follow the receipt before it. Receipts are missing, reordered or replaced, or the gateway started a new chain. A gateway that [came back from a copy](#after-a-restore-from-a-copy) says so in a receipt of its own, and `problem` then holds that text |
| `stale` | It is not newer than the gateway's last receipt: a copy of an earlier line, or a second branch of the chain |

**What the verdict does not show.** The action, the step and the body are not in it. So a bundle for one action keeps the others closed.

**What enters the gateway's chain.** A line that the gateway did not sign, or signed with a key outside its period, does not enter it. A `stale` one does not either. The next real receipt links past both. So a forged line or a copy, which anyone who can write the file can add without the key, does not make the next real receipt broken. After a real break the chain goes on from the broken receipt: one lost receipt is one break.

**Where you see a problem.** Every line that is not intact counts in the metric `evidencestore_gateway_problems_total` ([Monitoring](monitoring.md)) and goes to the store's log as `gateway journal: entry is not intact`. A restore from a copy has a line and a metric of its own: `the server of a gateway was restored from a copy` and `evidencestore_gateway_restored_total`.

## What a bundle proves

`esverify` works without the store, so whoever receives the bundle checks the receipts again. How to ask for a bundle and check it: [Proof bundles](bundles.md).

### One receipt

`evidencestore proof -source S -seq N -dek` gives the bundle of one record with its body. It shows:

- that the body is the very line that the verdict describes: the hash is recomputed;
- that the line is a receipt by the rules above, read without the store;
- with `esverify -gateway-key`, that the gateway signed it.

Without `-dek` the body stays closed, and only the store's verdict speaks for the receipt. A receipt that the store did not find intact, a repeat included, does not pass. The report says what is wrong with it.

### One action

`evidencestore proof -source S -subject ACTION -from FROM -to TO` opens the receipts of that action and keeps the others closed. It shows:

- with `esverify -gateway-key`, that the gateway signed every open receipt;
- that the chain holds across the whole window. Two neighbouring receipts of a gateway link by hash exactly as their verdicts say. So the signed `prev` of the next receipt names a closed one between two open ones. It was neither left out nor swapped, whatever it says.

| Receipt of the action | In the bundle |
|---|---|
| Intact | Open and checked |
| Found broken by the store at intake | Not opened. The report names it, and a bundle of that one record shows what is wrong |
| The gateway [came back from a copy](#after-a-restore-from-a-copy) | Open and checked: the receipt has to say what the verdict says. The report names the copy, and that this is the word of the gateway |
| A repeat (`stale`) with the gateway's signature | Open and checked like the rest, and the report names it. A copy does not keep the bundle of its action from being whole. A [deal](#a-deal) counts a receipt once, by its hash |

### A deal

A deal is one action that is known in several sources. Its receipts name, in `refs`, the subjects that it has there, such as the transaction id of a database. You take a bundle of the receipts and a bundle of every subject they name, and check them together.

Both sources need a `subject_field`: `action` for the receipts, and the field with the other number, such as `xid`, for the [log of the database](postgres-collector.md).

1. Ask for the receipts of the action:

   ```sh
   evidencestore proof -config C -source agent-mcp -subject ACTION -from FROM -to TO -out receipts.json
   ```

2. Ask for a bundle of every subject that the receipts name, **over the same window**:

   ```sh
   evidencestore proof -config C -source pg-agent -subject XID -from FROM -to TO -out tx.json
   ```

3. Check them together. Repeat `-linked` for every bundle from step 2:

   ```sh
   esverify -proof receipts.json -linked tx.json -store-key KEY -tsa-trust ROOT -gateway-key <64 hex>
   ```

   If a bundle is missing, the report names the subject and the command that asks for it. `-bodies DIR` writes the bodies of all the bundles to files.

The report of the deal comes first. The reports of the single bundles follow:

```text
VERIFIED

Deal: action "ACTION" of gateway "GATEWAY", N receipts open
  named by receipts […]: "pg-agent" "XID" — linked bundle 1: N records, N open

Checks:
  ✔ every bundle of the deal verifies on its own — 2 bundles
  ✔ every receipt of the action in the window is open, and they are of one gateway — …
  ✔ every record the receipts name is in a linked bundle over the same window, all of it open, and every linked bundle is named — …

What the deal does not prove:
  …

VERIFIED

=== the receipts bundle (-proof) ===
…
=== linked bundle 1 (tx.json) ===
…
```

A deal verifies when all of this holds:

- every bundle passes by its own rules;
- every receipt of the action in the window is open, and all are of one gateway;
- every subject that the receipts name is in a linked bundle over the same window, with all its records open;
- the receipts name every linked bundle;
- every month of the window has an open body of the subject, in every bundle.

**Why every month needs an open body.** Only an open body ties the label of that month to the subject. The labels carry no signature. Whoever holds the bundles could otherwise name a made-up label for one month and take off the keys of its records. For an action across the end of a month, ask for a window that holds records of it in both months, or for one inside a single month.

**Labels do not match between sources**, by design. The open receipt is the link.

**A forged line under the label of the action** does not hold the deal back. The store found that the gateway key did not sign it, so it is not a receipt of the action. The report names it. The label follows the body, and anyone can write a body.

### The checks of esverify

For one receipt:

| Line of the report | What it means |
|---|---|
| `the gateway verdict describes this record` | The verdict speaks of this source, this number and this place in the chain |
| `the gateway verdict is in the chain (Merkle path)` | The store wrote the verdict into its chain |
| `the entry is intact in the gateway chain (checked by the store at intake)` | The store found nothing wrong with the receipt. If it did, the line names the link, the signature and the problem |
| `the body is that very gateway receipt (hash recomputed)` | The hash, the gateway, `seq`, `prev` and the key of the open body are those of the verdict |
| `the gateway receipt is well-formed (parsed offline)` | The line follows the format |
| `the gateway receipt is signed with the pinned gateway key` | With `-gateway-key`: the signature is good, and the key was in its period |

For the receipts of a source over a window:

| Line of the report | What it means |
|---|---|
| `the store's verdicts on gateway journal records are in the chain next to them` | Every record has its verdict, and the verdict is in the chain |
| `the gateway receipts chain by hash, and every open one is that very receipt` | The links fit the verdicts, and the open bodies are the receipts of the verdicts. With `-gateway-key` their signatures are checked too; the line ends with the counts |

### What is not proven

- **That a receipt is true.** The signature shows who wrote it, the holder of the gateway key, and that it is unchanged since. A false step that the gateway signed is recorded faithfully.
- **That every step was written.** A step that the gateway never wrote is not in the store, and nothing in a bundle shows that it is missing.
- **Whose key it is.** Establish that yourself. A key that the gateway's operator hands you proves nothing against that operator.
- **Which receipts are the action's.** That rests on the label that the store set at intake from `action`, as for [any subject](bundles.md#one-subject).
- **The other sources that a receipt names.** `refs` are the gateway's word. A deal checks that the records they name are there and all open, not that the gateway named the right ones.
- **What lies outside the window.** An action that runs over the edges of the window shows only its part.

## If something goes wrong

| What you see | Cause | What to do |
|---|---|---|
| `sign`: `is it the gateway's key? A new chain is started` | Lines of the file claim this gateway, and none is signed with this key | Check `-key` and `-gateway`. If they are right, someone without the key wrote those lines |
| `sign` or `esmcp`: `the head of the gateway's chain … lies in the directory of the receipts file …` | The key lies in the folder of the receipts, and so does the head | Name another place: `-head`, or `head` in the settings |
| `the receipts file … is a symbolic link: give the path of the file itself` | There is a link at the path | Give the path of the file |
| `the receipt is … bytes, longer than a store record (…)` | `body` is too large | Keep the payload elsewhere and put its SHA-256 into `body` |
| `step: … (fields: action, step, time, refs, approval, body)` | A step in the input has another field or a wrong type | Correct the step. The receipts before it are already written |
| The store's log: `the receipt names key …, which is not among the gateway keys` | The source does not list the key | Add the key to `gateway_keys` and restart the store. The verdicts already given stay |
| The store's log: `the gateway started a new chain at seq 1 after seq …` | The gateway lost its head, or its key moved to another path | Name the previous head |
| The store's log: `prev does not match the previous receipt of this gateway …` | Receipts between the two did not reach the store | Look for them in the receipts files and their rotated copies. Someone may have cut the file |
| `sources[…] …: content_type "receipt/v2" needs gateway_key (or gateway_keys)` | The source has no key | Add the public key. `esreceipt pubkey`, `esgate -pubkey` or `esmcp -pubkey` prints it |
| A JOSE library refuses the algorithm `Ed25519` | It knows only the older name | Sign with `"alg":"EdDSA"` ([more](#checking-a-receipt-with-a-jose-library)) |

## Limits

- **Keys and their periods are settings.** A new key and a revocation take a change of the source's settings and a restart of the store. Nothing signed says that the gateway changed its key: the operator of the store lists the keys, and the auditor brings a list of their own.
- **One algorithm.** Receipts are signed with Ed25519. The header names the algorithm, so another one, such as ML-DSA (RFC 9964), would be a new value of `alg` and not a new format. It is not built.
- **The bundle grows with the whole source**, not with the action, as every bundle over a window does ([What opens, and what stays closed](bundles.md#what-opens-and-what-stays-closed)).
- **A receipt is one record.** Anything bigger goes elsewhere, with its hash in `body`.

## See also

- [Proof bundles](bundles.md): ask for one, check it, read the report
- [What is proven, and what is not](what-is-proven.md)
- [Purchases made by AI agents](purchases.md): the receipts of a purchase platform, from the mandate to the delivery
- [The collector's PostgreSQL input](postgres-collector.md): what it does with signed intents
- [Gateway journals (Pipelock)](pipelock.md)
