# Revoked TSA certificates

[← README](../README.md) · [All pages](README.md)

The certificate of a time-stamp service (TSA) can be revoked after it signed your time-stamps: the service closed, it changed its key, or its key was stolen. The auditor learns here how `esverify` checks this. The administrator of the store learns what to prepare, so that the [proof bundles](bundles.md) survive a stolen key.

**On this page**

- [What a revocation does to time-stamps](#what-a-revocation-does-to-time-stamps)
- [Check the revocation](#check-the-revocation)
- [The files you bring](#the-files-you-bring): [CRLs](#crls--tsa-crl), [your own list](#your-own-list--tsa-revoked)
- [Read the answer](#read-the-answer)
- [Prepare the store for a stolen key](#prepare-the-store-for-a-stolen-key)
- [When a time-stamp is saved](#when-a-time-stamp-is-saved)
- [How a certificate is judged](#how-a-certificate-is-judged)
- [The seal on the store key](#the-seal-on-the-store-key)
- [Limits](#limits)

## What a revocation does to time-stamps

`esverify` follows RFC 3161, section 4. The reason in the revocation decides:

| Reason | What it means for the time-stamps |
|---|---|
| `unspecified`, `affiliationChanged`, `superseded`, `cessationOfOperation` | The key was not compromised. Time-stamps made before the revocation stay good. One made at that moment or later fails |
| `keyCompromise`, `cACompromise`, `certificateHold`, `privilegeWithdrawn`, `aACompromise`, or no reason at all | Whoever holds the key can write any time into a time-stamp, so its time proves nothing. It counts only if the bundle shows that it existed before the *cutoff* |

The cutoff is the date of the revocation, or the `invalidityDate` of the entry if that is earlier.

## Check the revocation

`esverify` works offline and fetches nothing. It knows only the revocations that you bring. Without them the report says that the revocation was not checked.

1. Right before the check, fetch the revocation list (CRL) of every CA that issued a certificate in the chain of the time-stamps. A certificate names the address of the list in its field "CRL Distribution Points". For a certificate that has expired you also need a CRL from before that day.

2. If the store has a second time-stamp service, fetch the CRLs of its CAs too.

3. Give all of them to `esverify`:

   ```sh
   esverify -proof proof.json -store-key store.pub -tsa-trust tsa-root.crt,second-root.crt \
     -tsa-crl tsa-ca.crl,tsa-root.crl,second-ca.crl
   ```

4. Read the line about the revocation and the notes at the end ([Read the answer](#read-the-answer)).

Pass every CRL of a CA that you have, old ones too. A CA may drop a certificate from its lists once it has expired, and an entry in an old list still counts.

## The files you bring

### CRLs: `-tsa-crl`

| What | Rule |
|---|---|
| Format | DER, or PEM blocks. One CRL in a file, or several |
| More files | Repeat the flag, or separate the names with commas. An empty name is an error |
| Which lists | Full CRLs, signed by the CA that issued the certificate |

`esverify` refuses a file that it could read wrongly, with exit code `2`:

| Refused | What to do |
|---|---|
| Text beside a PEM block, as `openssl crl -text` writes it. Only white space may stand around the blocks: a block with a damaged first or last line would look like such text and be skipped unseen | `openssl crl -in FILE -out CLEAN` writes the block alone |
| A PEM block that is damaged, or that is not a CRL | Fetch the file again |
| A delta CRL, an indirect CRL, a CRL of attribute certificates only | Pass the full CRL that the CA signed itself |
| A CRL with an extension given twice, or with a critical extension that `esverify` cannot process | Pass another CRL of that CA, or use your own list |

### Your own list: `-tsa-revoked`

Write a list of your own for a service that publishes no CRL, for a compromise that you learned of elsewhere, and for the cases that the check does not see by itself ([Limits](#limits)). You can repeat the flag or separate the names with commas.

```json
[
  {
    "cert_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
    "revoked": "2026-11-01T00:00:00Z",
    "reason": "keyCompromise",
    "invalidity": "2026-10-20T00:00:00Z"
  }
]
```

| Field | Type | Required | What it is |
|---|---|---|---|
| `cert_sha256` | 64 hex characters | yes | SHA-256 of the certificate in DER: `openssl x509 -in tsa.crt -outform DER \| sha256sum` |
| `revoked` | time, RFC 3339 | yes | When it was revoked |
| `reason` | text | no | A name from the [table of reasons](#what-a-revocation-does-to-time-stamps). Without it the certificate counts as compromised |
| `invalidity` | time, RFC 3339 | no | When the key was probably stolen, if that is earlier |

The list is read strictly: one JSON list in a file, no unknown field, no field twice in one entry. Several entries for one certificate all count.

## Read the answer

The report has one line for the revocation: `no time-stamp rests on a revoked TSA certificate, or each such one is shown to exist before the revocation`.

| Text after it, or in the notes | What it means | What to do |
|---|---|---|
| `… time-stamps, none found revoked; checked against …` | Every certificate was checked | Nothing |
| `… none found revoked among the certificates checked; the revocation of … certificates was not checked (see the notes)` | For some certificates no list tells the status | The notes name each one and the reason |
| `the revocation of the TSA certificates was not checked: …` | You brought neither a CRL nor a list | [Check the revocation](#check-the-revocation) |
| `… no CRL of its issuer was given (-tsa-crl)` | The CRL of this CA is missing | Fetch it |
| `… the certificate expired on …, before that CRL …` | A CA may drop an expired certificate from its lists | Add a CRL from before that day |
| `… is past its next update (…)` | The CRL is old. It is used, but a later revocation is not in it | Fetch a fresh one |
| `CRL … names the issuer …, but is not signed with its key (…): not used` | Another key signed this CRL ([below](#how-a-certificate-is-judged)) | Look for the CRL under the key in the chain |
| `… lists certificate … as revoked, but is not signed with the key of its issuer …` | The same, and the CRL lists the certificate | If you trust that CRL, list the certificate with `-tsa-revoked` |
| `… points to delta CRLs …` | A revocation published only in a delta is not seen | Ask the CA for a full CRL |
| `… is of no CA in the chains of the time-stamps checked in this bundle: not used` | The CRL belongs to another CA | Look for the right one |
| `… rests on certificate …, and … shows it existed before …` | The certificate is compromised, and somebody else shows that the time-stamp is older | Nothing: the time-stamp counts |
| `… its time proves nothing, and nothing in the bundle shows it existed before …` | The check fails | Give the root of the second service or the key of a witness, if the store has one. Otherwise nothing saves this time-stamp |
| `… would show it, but the revocation of its own certificate was not checked …` | The proof of the second service lacks its own check | Pass the CRLs of its CA |
| `witness … cosigned head … past the end of the bundle: ask for one up to it …` | The cosignature lies later in the chain | Ask for `evidencestore proof … -to-head N` with that number |

## Prepare the store for a stolen key

A time-stamp under a stolen key counts only if somebody else certified the chain after it and before the cutoff. Set this up while everything is well. There are two ways, and you can use both:

| | A second time-stamp service | A cosigning witness |
|---|---|---|
| Setting of the store | [`tsa.archive`](configuration.md#a-second-time-stamp-service) | [`witness.cosigners`](witnesses.md#cosigning-witnesses-c2sp) |
| What it certifies | The chain head, every `tsa.every` and on its own. If the store has a copy, the head that the copy holds | The head of the link of every time-stamp |
| What a bundle carries | For each time-stamp in it, the first later token of each key of the second services | For one record: the cosignature that fixes the record, and the one over the link of the T2 token |
| What the auditor needs | Its root in `-tsa-trust`, and the CRLs of its CAs | Its key in `-witness-key`, taken from its operator. No CRL |

- **It must belong to another operator**, so that one theft does not take both keys.
- **Keep the CRLs of the CAs of both services** as long as you keep the proofs. The bundles do not carry them. Once a certificate has expired, only a CRL from before that day tells its status. A cosigning witness needs none.
- **The tokens of the second service** lie in `data_dir/tsa/archive.jsonl`. They go to the copy and come back with `restore`. They stay in use when `tsa.archive` names another service or is removed: when you no longer trust the second service and replace it, the token of the next one is the proof.
- **They move no time.** T1, T2 and the receive times follow the clock of the store's own service. The second one only vouches for its time-stamps once it is compromised.
- **Some time-stamps stay without a proof**: those made shortly before the cutoff, with no later time-stamp of the second service and no cosignature in between. A bundle that rests on one of them fails.

**What else is in the bundle.** With either of them, the bundle of one record carries the leaf of the T2 token too. When the head that the second service certified lies past the end of the bundle, a proof of a few hashes comes with it. The bundle also carries the certificates below the root that the tokens of the second service lack. Bundles of older releases, and bundles over tokens that an older release kept, do not: the auditor then gives those certificates in `-tsa-trust`.

## When a time-stamp is saved

ETSI EN 319 102-1 calls it a proof of existence. `esverify` accepts a time-stamp under a compromised certificate when all of this holds:

1. Another time-stamp, or the cosignature of a witness that you gave with `-witness-key`, certifies a head that already holds its token.
2. That proof is dated before the cutoff.
3. If the proof is a time-stamp, the revocation of its own certificates was checked, and it is not under suspicion itself.

**A proof with a slow clock.** Nobody can certify a head with a token before the token was made. So a proof that is dated before the time-stamp it vouches for counts from the time of that time-stamp. A time-stamp dated after the cutoff is saved by nothing.

**A time-stamp with several chains**, because two roots certified its CA, is judged by the best of them. A chain with a certificate that was revoked without a compromise before the time-stamp is left out. The time-stamp fails only when every chain is left out.

## How a certificate is judged

This is the check of RFC 5280 (6.3), the one that `openssl verify -crl_check_all` makes. It judges a certificate, not a key.

| Certificate | Checked against |
|---|---|
| Every certificate in the chain of a time-stamp, but the root | The CRLs of its issuer, the next certificate in the chain, and your own lists |
| The root | Your own lists only |

**An entry always counts**, whatever the scope or the age of the CRL, if the key of the issuer signed it. An entry can only add suspicion. The one exception is a certificate on hold (`certificateHold`): a later CRL that can tell its status and does not list it any more releases it. If the later CRL lists it with another reason, the hold became permanent, and the date of the hold stands.

**That a certificate is not revoked** is told by the latest CRL that can tell it. Such a CRL:

- is signed by a certificate of the issuer that may sign CRLs (`cRLSign`). When the chains in the bundle hold several certificates of the same issuer key, any of them will do;
- covers the certificate, if it names an issuing distribution point;
- was issued before the certificate expired, or keeps expired ones (`expiredCertsOnCRL`);
- is dated no more than an hour after the time of the check, by the clock of your computer.

If there is none, the report says that the certificate was not checked, and why.

**A CRL under another key.** A CRL can name the issuer and be signed with another key. The CA may have changed its key, or another CA has the same name. `esverify` does not build a path for that key and does not use the entries. When such a CRL lists the certificate and is newer than the one that tells its status, the certificate counts as not checked, and the report says so.

## The seal on the store key

The certificate of a [seal on the store key](keys.md#a-seal-on-the-store-key) is judged in the same pass and by the same rules. Give the CRL of its CA with `-tsa-crl` too. The time-stamp over the seal is one more time-stamp of the bundle. After a revocation for compromise the seal stands only if this time-stamp is earlier than the cutoff and does not itself rest on a suspected certificate.

## Limits

- **The same key under another certificate is not seen.** Services and CAs often renew a certificate on the same key, and a CA can be certified by two roots. When one certificate is revoked, a time-stamp under the other one passes, and it also counts as a proof for others. If you know that a key is compromised, list *every* certificate of it with `-tsa-revoked`.
- **A CRL that the CA signs with another key** than the one in the chain is not used. A revocation that is published only there is not seen.
- **No reason counts as a compromise**, for the certificate of a CA too. Some tools leave the reason out: `openssl ca -revoke` writes none unless you tell it. Ask the CA to give the reason.
- **Without a second service or a witness** every bundle that rests on a compromised certificate fails.
- **A second service or a witness whose clock is behind** lets a forged time-stamp pass that was made after the cutoff but within that lag. Keep their clocks right.
- **Whether the date of a revocation is honest** is the word of the CA.
- **Only CRLs and your own lists** are read, no OCSP. The CRLs do not become a part of the bundle.
- **The journal of the second service** keeps a token of a few kilobytes every `tsa.every`: 100–300 MB a year at ten minutes. The store reads it through at every start.

## See also

- [Proof bundles](bundles.md)
- [A second time-stamp service](configuration.md#a-second-time-stamp-service) in the settings of the store
- [Witnesses](witnesses.md)
- [Keys and retention](keys.md)
