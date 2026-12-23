# Checking a proof in the browser

[← README](../README.md)

`esverify` is a program for a terminal, and a proof often goes to someone who does not use one: a lawyer, an auditor, the other side of a dispute. `esverify.html` is for them: one file that opens with a double click. Put the proof on the page, and it says in words whether the proof holds, what the record is and when it was taken in, in Russian or English.

The check is `esverify` itself, built for the browser and packed into the page: the same program, with the same rules and the same answer. The page only hands it the files and retells its report, which can be opened below the result word for word. It loads nothing and sends nothing: it works from the disk without the internet, and the browser is told to refuse the page any connection.

## What you need

1. **The page**, `esverify.html`, from a [release](https://github.com/Nikolay1994Kaz/evidencestore/releases) of the project (from the next one on; until then `go run ./scripts/verifypage -o esverify.html` in a clone builds it). Check it as any file of a release: `sha256sum -c SHA256SUMS --ignore-missing`, or `gh attestation verify esverify.html --repo Nikolay1994Kaz/evidencestore`. Do not take the page from whoever gives you the proof: a false page says whatever its maker likes.
2. **The proof**, `proof.json`, from whoever proves. With the record's key in it (`evidencestore proof -dek`) the page shows the text of the record; without it, that the closed record is in the store.
3. **The store's public key**: the file `store.pub`, or its 43 characters. It has to reach you another way than the proof — in a contract, on the organization's website, by phone. Anyone can set up a store of their own and prove with it whatever they wrote there; the key says whose store this is.
4. **The root of the time-stamp authority.** Those of DigiCert and of the NCA of Kazakhstan are in the page. For another authority, add its root certificate, taken from the authority.

Several proofs can be checked at once. Bundles over a window of time, of one source or of all, are checked as well: the page says how many records the window holds and shows the open ones.

## What it says

- **Проверку прошло / The proof holds.** Every check passed. Below it: the record, the time bounds the time-stamp authority certified, the key it was checked with, each check, and what the proof does not show.
- **Проверку не прошло / The proof does not hold.** At least one check failed; the page names it. Do not take the file as a proof.
- **Служба времени незнакома / An unknown time-stamp authority.** Everything else agrees, but the time-stamps are by an authority whose root the page does not have. Add the root if you trust that authority yourself.
- **Проверить не вышло / It could not be checked.** For instance, the key is not a key.

## Limits

- What a proof shows and what it does not is the same as for `esverify`: [What is proven, and what is not](what-is-proven.md).
- The page does not take everything `esverify` does. Heads of a witness (`-heads`, `-witness-key`), a seal of the store key (`-seal-trust`), revocation lists (`-tsa-crl`), the collector's promise (`-promise`), a gateway key of your own (`-gateway-key`), your own window (`-from`, `-to`) and deals (`-linked`) are for the program. The page names what stayed unchecked.
- It needs a browser of 2023 or newer. It was run in Chrome and in WebKit, the engine of Safari; Firefox has not been tried.
- Everything happens in the browser's memory. A proof of one record takes a fraction of a second; a window of 30,000 records, a file of 45 MB, took about ten seconds, during which the page does not answer.
