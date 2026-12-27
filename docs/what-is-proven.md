# What is proven, and what is not

[← README](../README.md) · [All pages](README.md)

This page says what a [proof bundle](bundles.md) proves when `esverify` answers `VERIFIED`, what each flag adds, and what no bundle proves. It is for everybody who has to rely on a proof: an auditor, a security officer, a lawyer, the other side of a dispute.

If you do not use a terminal, check the same bundle on [one page in the browser](check-in-browser.md). The limits of the product as a whole are in [Known limitations](limitations.md).

**On this page**

- [What every bundle proves](#what-every-bundle-proves)
- [What a bundle proves with something more](#what-a-bundle-proves-with-something-more): [about one record](#about-one-record), [about completeness](#about-completeness), [about the store itself](#about-the-store-itself)
- [What is not proven](#what-is-not-proven)
- [When the store's own administrator is dishonest](#when-the-stores-own-administrator-is-dishonest)
- [Exit codes of `esverify`](#exit-codes-of-esverify)

## What every bundle proves

You need the bundle, the public key of the store and the certificates of the time-stamp service. No access to the store is needed.

| Claim | Proven by | Not proven when |
|---|---|---|
| The store received these exact bytes from this source | The digest of the record lies in a chain whose head the store signed with its key | You got the key together with the bundle. Anybody can set up a store and prove with it what they wrote there. Get the key another way, or let a [seal](#about-the-store-itself) vouch for it |
| The bytes have not been altered since | The digest, and the time-stamp T2 over the chain with the record in it | There is no T2 (see below) |
| The record entered the chain between the time-stamps T1 and T2 | T1 lies in the chain before the record, and T2 covers the chain after it. An outside service signed both | There is no time-stamp before the record: then only T2 bounds the time. Or the certificate of the service was [revoked](revoked-tsa.md) because its key was stolen |

**T2 is required.** A bundle without a time-stamp after the record carries the signature of the store only, and whoever holds `sign.key` can make up a record with any date. `esverify` rejects such a bundle unless you pass `-allow-no-tsa`.

**The answer cannot be forged by a record.** `esverify` prints the verdict first and last and escapes the control characters in a body. So a body cannot paint a false verdict on your screen.

## What a bundle proves with something more

### About one record

| Claim | Proven by | Not proven when |
|---|---|---|
| This is the body as the store received it | The key of the record in the bundle (`evidencestore proof -dek`). `esverify -body FILE` writes the body byte for byte, so the original log can be rebuilt. The key is bound to the digest of the record: the store cannot show two auditors two different bodies | The bundle carries no key, or the [month key is closed](bundles.md#months-whose-key-is-closed). The proof of receipt and time stands without the body |
| The store kept its promise for this record | `-promise` with the promise that the collector keeps. The store signed for this very record at intake, and no time-stamp taken more than a minute after its receive time lies before the record in the chain | You do not check it. Nothing compares the promises by itself |
| The gateway wrote this entry ([Pipelock](pipelock.md)) | The body is the gateway's own entry, and a checkpoint that the gateway signed covers it. A bundle of a gateway record without this part does not verify | Nobody checked the signature. The store does it at intake when `gateway_key` is set, you do it with `-gateway-key` |
| The gateway signed this [receipt](receipts.md) | The body is the very receipt that the store's verdict describes. The gateway signed it with the key it names, and the store received it in the period of that key. The store checks this at intake, you check it with `-gateway-key` (repeat it for every key of the gateway, or give a file with the keys and their periods) | Somebody else holds the key of the gateway. And in any case a receipt proves who wrote it, not that it is true |

### About completeness

| Claim | Proven by | Not proven when |
|---|---|---|
| These are all records that the store put into its chain from this source, or from every source, in this window | A [bundle over a window of time](bundles.md#bundles-over-a-window-of-time): `evidencestore proof -source S -from FROM -to TO`, or `-window` for every source | The store held a record back until after the window. It then missed the deadline that it promised the collector, and `esverify -promise` shows that |
| These are the records of one subject, and no record of the source is left out | The same with `-subject V`, when the source has a `subject_field` | *Which* records are the subject's rests on the label that the store set at intake ([One subject](bundles.md#one-subject)) |
| No receipt between two open ones was left out or swapped | In a window every open receipt is checked, and the neighbours of one gateway refer to each other by hash, as their verdicts say | The gateway never wrote a receipt for a step. Then there is nothing to find |
| All records of an action that several sources know are here | `-linked BUNDLE` for a [deal](receipts.md#a-deal): every receipt of the action in the window is open. Every subject that the receipts name in another source, such as a transaction of a database, is in a linked bundle over the same window with all its records open | The gateway named the wrong subject: that is its signed word |

Only the records of your window open. The window goes by the receive time of the store. The collector compares that time with its own clock to within a minute, and its clock may run a minute ahead. So the claim holds for records that the collector delivered more than two minutes before the end of the window.

### About the store itself

| Claim | Proven by | Not proven when |
|---|---|---|
| This part of the chain agrees with what a witness saw | `-heads DIR` with every head that a [witness](witnesses.md#witness-of-the-chain-heads) holds for it: the witness of the store, or the journal of a collector. The report also names two versions of a head elsewhere in the chain, and heads that a collector refused | The administrator of the store can reach the witness too, or rewrote the chain before the witness received a head after the record |
| A witness signed a head at or after the record, at the time its cosignature names | `-witness-key VKEY` for each [cosigning witness](witnesses.md#cosigning-witnesses-c2sp) that you name. A witness cosigns only heads that extend every head it cosigned before, so a later rewrite of this part contradicts it | The same. The time is the clock of the witness |
| The key belongs to the organization you name | `-seal-trust CA -seal-subject ATTR=VALUE` in place of `-store-key`: the organization [sealed the key](keys.md#a-seal-on-the-store-key) with its X.509 certificate under that CA (a seal, or the signature certificate of a legal entity). The certificate was in force when the seal was time-stamped. You need the root of the CA and the name of the organization, and no key from the operator of the store | The organization sealed a second key too: the seal does not exclude that |
| No time-stamp rests on a stolen key | `-tsa-crl`, `-tsa-revoked` ([Revoked TSA certificates](revoked-tsa.md)) | You bring no revocation lists. The report then says that the revocation was not checked |

## What is not proven

| No bundle proves | Why, and what helps |
|---|---|
| That the content is true | A source that lies is recorded faithfully |
| Anything before the record reached the store | The store knows a record from the moment it receives it |
| Anything about records that the source never wrote | There is nothing to receive |

| This bundle does not prove | What to do |
|---|---|
| A bundle of one record: that you were given every record | Ask for a bundle over a window of time. It proves the whole window, by the receive time of the store and not by the time written in the lines |
| A bundle of one source: that the source tails are true. They are the store's own statements, written when it took the time-stamps | A tail that was understated shows in a bundle of every source, or in the bundle of the hidden record |
| A bundle over a window: that it was built from the chain as it was then. A rewrite after the lower time-stamp needs new time-stamps after it, so a T2 more than an hour after the window is a sign of one: the store takes a time-stamp at least once an hour | Only a witness catches a rewrite made sooner: `-witness-key` or `-heads`. For `-heads`, put the version list of S3 or the head journal of a collector beside the heads. `esverify` then takes, for each witness, the head that it received first ([Witnesses](witnesses.md#witness-of-the-chain-heads)) |
| A bundle that names a [restore from a copy](receipts.md#after-a-restore-from-a-copy): that the server was really lost. The gateway says so under its own signature, and whoever holds its key could write the same to hide receipts. When the body of that receipt is closed in the bundle, only the store says so | Ask who restored the server, and when. Receipts that reached the store before the failure are still there: take a window that covers them |

## When the store's own administrator is dishonest

Root on the store's host can delete or rewrite the files of the store. Whoever holds `sign.key` can sign a second version of the chain. Nothing can prevent this. It leaves traces, and they help only somebody who looks at them:

| Trace | Who sees it |
|---|---|
| The rewritten chain has only fresh time-stamps | You, in the report: T2 lies long after the record |
| The collectors hold signed promises for the original records | Whoever checks one with `esverify -promise`: it shows a record that was replaced. Nothing compares the promises by itself |
| The new heads do not extend the head that a collector holds | The collector. It writes an error to its log and keeps both heads. It also writes an error when for a while no head extends the one it holds |
| A witness, or a remote copy that this administrator cannot reach, still holds the original signed heads | Whoever compares a bundle with them: `esverify -heads`, `esverify -witness-key` |

- Give the store, its remote copy and the sources to different administrators where you can.
- If one administrator has everything, only the time-stamps and a witness outside their reach stand against them.
- The cryptography is not certified: AES-256-GCM from the standard library of Go, with the root keys in files. The design keeps a place to plug in an HSM.

## Exit codes of `esverify`

| Code | Meaning | When |
|---|---|---|
| `0` | Verified | Every check passed |
| `1` | Not verified | A check failed. A file that is not a bundle and a broken promise count here too |
| `2` | No answer, or no body | A wrong call: a flag that is missing, that belongs to the other kind of bundle, or a bad `-from` or `-to` |
| | | A file that cannot be read: the bundle, a key, a certificate, a revocation list, a promise, the directory with heads |
| | | `-body` for a bundle without the key of the record. `-bodies` for a bundle that opens no body, though the window holds the records you asked for |

With `-body` and `-bodies` the bundle is checked first, and nothing is written unless it verifies. A window without records is an answer, not an error: `-bodies` says so and the code is `0`. The same holds when no record is under the label of the subject, or when all records lie in months that the bundle names no label for. More on both flags: [The bodies as files](bundles.md#the-bodies-as-files).

## See also

- [Proof bundles](bundles.md): how to make one, check it and read the answer
- [Checking a proof in the browser](check-in-browser.md)
- [Witnesses](witnesses.md)
- [Known limitations](limitations.md)
