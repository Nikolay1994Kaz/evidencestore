# Checking a proof in the browser

[← README](../README.md) · [All pages](README.md)

`esverify.html` is one file that checks a [proof bundle](bundles.md) without a terminal. It is for the person who receives a proof: a lawyer, an auditor, the other side of a dispute. You open it with a double click and drop the proof on it. The page then says in words whether the proof holds, what the record is and when the store took it in. It speaks English and Russian.

The page holds the program `esverify` itself, built for the browser, with the same rules and the same answer. It works from the disk without the internet. It loads nothing and sends nothing, and it tells the browser to refuse it any connection.

**On this page**

- [What you need](#what-you-need)
- [Check a proof](#check-a-proof)
- [What it says](#what-it-says)
- [If something goes wrong](#if-something-goes-wrong)
- [Limits](#limits)

## What you need

| | What | Where to take it |
|---|---|---|
| 1 | The page, `esverify.html` | From a [release](https://github.com/Nikolay1994Kaz/evidencestore/releases) of the project, v0.10.0 or later. Do not take it from whoever gives you the proof: a false page says whatever its maker likes |
| 2 | The proof, usually `proof.json` | From whoever proves something to you. If it carries the key of the record (`evidencestore proof -dek`), the page shows the text of the record. Without the key it shows that the closed record is in the store |
| 3 | The public key of the store: the file `store.pub`, or its 43 characters | Another way than the proof: in a contract, on the organization's website, by phone. Anybody can set up a store and prove with it what they wrote there. The key says whose store this is |
| 4 | The root certificate of the time-stamp authority | Usually nothing to do: the roots of DigiCert and of the NCA of Kazakhstan are in the page. For another authority take its root certificate from the authority itself |

## Check a proof

1. Download `esverify.html` and `SHA256SUMS` from the release and check that the page is genuine:

   ```sh
   sha256sum -c SHA256SUMS --ignore-missing
   ```

   The answer is `esverify.html: OK`. On Windows, run `Get-FileHash esverify.html` in PowerShell and compare the sum with the line in `SHA256SUMS`. With the GitHub command line there is a second way, `gh attestation verify esverify.html --repo Nikolay1994Kaz/evidencestore`.

2. Open the page with a double click. A button at the top changes the language.

3. Drop the proof and the file with the key on the page, or take them with **Choose files**. You can also paste the 43 characters of the key into the field. The names of the files do not matter: the page looks at what is in them. You can give it several proofs at once.

4. For another time-stamp authority, drop its root certificate too (PEM or DER).

5. Wait for the answer. The check starts by itself when the proof and the key are there. Until then the page says what is missing.

6. Compare what the page shows with what you expect: the source, the number of the record, and under **Whose store** the key. The proof speaks of the store with this key and of no other.

7. If you need the result for your files, open **The report of esverify** and press **Save the report**. **Clear all** empties the page for the next proof.

## What it says

| Answer | In Russian | What it means |
|---|---|---|
| **The proof holds** | Проверку прошло | Every check passed |
| **The proof does not hold** | Проверку не прошло | At least one check failed, and the page names it. Do not take the file as a proof |
| **An unknown time-stamp authority** | Служба времени незнакома | Everything else agrees, but the time-stamps come from an authority whose root the page does not have. If you trust this authority yourself, add its root certificate, taken from the authority and not from the letter with the proof |
| **It could not be checked** | Проверить не вышло | The program stopped before the check, for instance at a certificate that it cannot read. The page shows its message |

Under the answer stand:

| Part | What it shows |
|---|---|
| **When it was taken in** | The two time-stamps around the record |
| **The record** | The text of the record, when the proof opens it. **Save as it is** writes the exact bytes to a file |
| **The window**, **The records**, **Sources** | For a [window of time](bundles.md#bundles-over-a-window-of-time), one source or all: from when to when, how many records the store took in, the first 200 open ones, and the sources. **Save all records** writes the open ones to a file |
| **Whose store** | The key that the proof was checked with |
| **What was checked** | Every check, passed or not |
| **What this does not prove** | The limits of this proof, and what stayed unchecked |
| **The report of esverify** | The report of the program, word for word |

For a window the page also says that the bundle itself names the window. Check that it is the window you asked about.

## If something goes wrong

| What you see | Cause | What to do |
|---|---|---|
| `Still missing: …` | The proof or the key is not there yet | Add it |
| `this is not a key: it has 43 Latin letters, digits, “+” and “/”` | The text in the field is not a whole key. No check starts | Copy the key again, without spaces or missing characters |
| `The file “…” is not one the page knows …` | The page takes proof bundles, the key of the store and certificates only | Look for the right file |
| `The signature is not by this key …` | The proof comes from another store, or this is not its key | Ask the organization for its key, by another way than the proof |
| `The record is not the one in the store's chain …` | The record was changed after intake, or the file is damaged | Ask for the proof again |
| `This browser is too old for the page …` | The page needs WebAssembly and `DecompressionStream` | Use a browser of 2023 or newer |
| `The check did not start in this browser: …` | The browser did not run the program | Update the browser, or use the program [`esverify`](bundles.md#check-a-bundle) |

## Limits

- What a proof shows and what it does not is the same as for `esverify`: [What is proven, and what is not](what-is-proven.md).
- Some checks need the program [`esverify`](bundles.md#flags-of-esverify). The page says what stayed unchecked:

  | Not on the page | Flag of `esverify` |
  |---|---|
  | Heads and cosignatures of a witness | `-heads`, `-witness-key` |
  | A seal on the store key | `-seal-trust` |
  | Revocation lists | `-tsa-crl`, `-tsa-revoked` |
  | The collector's promise | `-promise` |
  | A gateway key of your own | `-gateway-key` |
  | Your own window | `-from`, `-to` |
  | A deal, an action in several sources | `-linked` |

- The page needs a browser of 2023 or newer. It was checked in Chrome and in WebKit, the engine of Safari, and not in Firefox ([How it was tested](testing.md)).
- Everything happens in the memory of the browser. A proof of one record takes a fraction of a second. A large window takes seconds, and the page does not answer meanwhile.

To build the page from the source: `go run ./scripts/verifypage -o esverify.html` in a clone.

## See also

- [What is proven, and what is not](what-is-proven.md)
- [Proof bundles](bundles.md)
- [Revoked TSA certificates](revoked-tsa.md)
