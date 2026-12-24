# Evidence for purchases made by AI agents

[← README](../README.md) · [All pages](README.md)

An agent that buys for a customer leaves a question for any later dispute. What did the customer allow, what did the agent do, and do the two match? This page is for a platform whose agents buy for customers, and for the side that receives the proof.

Whoever answers that question, the agent platform or the merchant, is a party to the dispute. A log that it could have edited convinces no one. So the platform signs every step of a purchase and sends it, as it happens, to a store under another administrator. Later it hands over one purchase as a [bundle](bundles.md). The other side verifies the bundle offline: the exact steps, that the platform signed each of them, when the store received them, and that none of the steps of that source was left out.

Nothing in the store is specific to purchases. Every step is a [gateway receipt](receipts.md) of the platform. This page adds three things: a convention for what those receipts say, the setting that makes one purchase a subject of the source, and a script that prints a verified bundle as the story of that purchase.

**On this page**

- [What the platform writes](#what-the-platform-writes)
- [Settings](#settings)
- [One purchase as a bundle](#one-purchase-as-a-bundle): [the report script](#the-report-script), [the mandate](#the-signature-of-the-mandate)
- [What a purchase bundle proves, and what it does not](#what-a-purchase-bundle-proves-and-what-it-does-not)
- [Limits](#limits)
- [Try it](#try-it)

## What the platform writes

The platform writes one receipt for every step and signs it with its gateway key, for example with [`esreceipt sign`](receipts.md#writing-receipts-esreceipt). `action` is the purchase, `step` names the step, and `body` carries the fields below. The store does not check these fields. The [report script](#the-report-script) reads them.

| `step` | Written when | `body` |
|---|---|---|
| `mandate` | The customer's instruction reaches the agent | `customer`, `instruction`, `scope` (`price_cap`, `currency`, `merchants`, `expires`). The signed mandate goes into `approval` |
| `agent_verified` | The merchant has checked who the agent is | `agent_id`, `key_id`, `checked_by`, `result` |
| `cart` | The agent has fixed what it buys | `merchant`, `items` (`sku`, `name`, `qty`, `price`), `total`, `currency` |
| `notification` | The customer is told and can still cancel | `channel`, `cancel_until` |
| `cancel` | The customer or the agent calls the purchase off | `by`, `channel` |
| `payment` | The payment is made | `amount`, `currency`, `method`, `token_ref`, `authentication`, `network_ref`. `refs` names the payment as the network's source would label it |
| `delivery` | The goods or the service arrive | `carrier`, `tracking`, `status` |

Rules for the platform:

- **One spelling of the purchase id.** `action` is a text of at most 256 bytes, spelled the same way in every receipt of the purchase. Values are compared as written, so `P-1002` and `p-1002` are two purchases.
- **Write the receipt when the step happens.** A receipt that is written after the dispute began is also received after it began, and the time-stamps show that. `time` in a receipt is the platform's clock and proves nothing. A bundle proves when the store received the receipt.
- **Signed objects go in as received.** The mandate credential, for example an AP2 mandate, goes into `approval` with its format: `{"format": "jws", "credential": "…"}`. The agent's signed request and the merchant's signed cart go into `body` as they came, in base64 if they are not text. The store gives a record back byte for byte, so anyone can check those signatures later with the signer's key.
- **Keep large things elsewhere.** A receipt is a record of at most 1 MiB minus 1 KiB. Write the SHA-256 of a page snapshot or a receipt image into `body`.
- **No card numbers.** Write the token reference and the network's reference of the payment.

## Settings

1. Make the gateway key of the platform. The command prints the public key:

   ```sh
   esreceipt keygen -key platform.key
   ```

2. Add the source to the settings of the [store](configuration.md#sources). It names the platform's public key and labels by `action`:

   ```json
   {"name": "shop-agent", "content_type": "receipt/v2", "gateway_key": "<64 hex, printed by esreceipt keygen>", "subject_field": "action", "retention_months": 24}
   ```

3. Let the [collector](configuration.md#collector) follow the file to which the platform writes its receipts.

Full examples: [`configs/evidencestore.purchases.example.json`](../configs/evidencestore.purchases.example.json) and [`configs/collector.purchases.example.json`](../configs/collector.purchases.example.json).

**What a bundle opens.** With `action` as the subject, a bundle opens one purchase, not everything about one customer.

**How long to keep the receipts.** Set `retention_months` to at least the time in which a purchase can still be disputed under the rules of your payment methods. Once the key of a month is [destroyed](keys.md#destroying-a-months-key), its bodies are gone in every copy.

## One purchase as a bundle

1. **Ask the store for the purchase.** `FROM` and `TO` are the store's receive time in RFC 3339. They must cover the purchase from its mandate to its last step:

   ```sh
   evidencestore proof -config store.json -source shop-agent -subject p-1002 -from FROM -to TO -out p-1002.json
   ```

   The window is closed by a time-stamp taken more than two minutes after `TO`, and the bundle is ready one time-stamp later ([Make a bundle](bundles.md#a-window-of-time)).

2. **Check it**, on any machine and without the store:

   ```sh
   esverify -proof p-1002.json -store-key store.pub -tsa-trust tsa-root.crt -gateway-key platform.pub -bodies p-1002/
   ```

   `-bodies` writes every receipt of the purchase to a file. The report of `esverify` is explained in [Read the answer](bundles.md#read-the-answer).

3. **Print it as a story**, with every step compared with the mandate:

   ```sh
   python3 scripts/purchase-report.py -proof p-1002.json -store-key store.pub -tsa-trust tsa-root.crt -purchase p-1002 -gateway-key platform.pub -mandate-key customer.pub
   ```

### The report script

[`scripts/purchase-report.py`](../scripts/purchase-report.py) runs `esverify` itself and prints the purchase only when the bundle verifies. The report then goes through the mandate, who the agent was, the cart, the notice and the time left to cancel, the payment and the delivery. At the end it compares the steps with each other:

```text
PURCHASE "p-1002" — source "shop-agent", field "action"
…
The steps compared with each other (record numbers give the order the receipts were written in):
  ✔ the mandate's signature verifies under the key you gave
  ✔ the cart total is within the signed mandate's price cap (…)
  ✔ the amount paid equals the cart total (…)
  …

The steps agree with each other.
```

`✔` means that it agrees, `✘` that it does not, and `?` that nothing can be said.

| Step | What is compared |
|---|---|
| Mandate | One is recorded. With `-mandate-key`: [its signature](#the-signature-of-the-mandate), whether it names this purchase, and whether the receipt says what was signed |
| Agent | The check of its identity is recorded as `ok` |
| Cart | Its merchant is one that the mandate allows. Its total is within the price cap, in the same currency. The store received it before the mandate expired. The items add up to the total |
| Notification | It lies before the payment |
| Cancellation | None is recorded, or it lies before or after the payment |
| Payment | The amount and the currency are those of the cart |
| Delivery | One is recorded |

With several receipts of one step the report compares the first mandate, the last cart before the payment and the first payment, and says so.

Two headings warn you:

- `NOT THE PLATFORM'S`: the store found lines under the label of this purchase broken at intake. Such is a line that somebody without the platform's key added to its log. Their bodies are not opened, and the report does not rely on them.
- `INCOMPLETE`: the report may miss lines of the purchase, for example because their keys are not in the bundle. It names the reason.

| Flag | What it does |
|---|---|
| `-proof`, `-store-key`, `-tsa-trust` | As for `esverify`. Required |
| `-purchase` | The purchase you asked about. A bundle about another one is refused with `NOT YOUR PURCHASE` |
| `-gateway-key` | The platform's public key, 64 hex characters or a file. `esverify` then checks the signature of every open receipt. Without it the report says that only the store checked them, at intake |
| `-mandate-key` | The public key (PEM) of whoever signed the mandate |
| `-esverify` | The path to `esverify`. By default it is taken from `PATH` |
| `--` | What follows goes to `esverify`, for example `-from`, `-to`, `-witness-key`, `-tsa-crl` |

| Exit code | Meaning |
|---|---|
| 0 | The bundle verifies and the report is printed. Steps that disagree are in the report |
| 1 | The bundle does not verify, or it is about another purchase |
| 2 | A wrong call, a bundle that is not for one subject, or bodies that did not open |

The script needs Python 3, and `openssl` for `-mandate-key`.

### The signature of the mandate

The store checks the platform's signature on every receipt. It does not check the signatures inside a receipt. The script checks one form of the mandate: a compact JWS (RFC 7515) signed with ES256. Its claims repeat the purchase (`purchase_id`), `customer`, `instruction` and `scope` of the receipt.

- **With `-mandate-key`** the cart is compared with what was signed, not with what the receipt next to it says: the price cap, the merchants, the expiry. The report also says when the receipt differs from what was signed, and when the signed mandate names another purchase.
- **Without the key**, or when the algorithm is another one, the report says that the signature was not checked. The mandate is then the platform's word.
- **With the key, but without a compact JWS in the receipt**, the report counts that as a disagreement.

## What a purchase bundle proves, and what it does not

Proven, by `esverify` and without trusting the store or the platform:

- every receipt of the window under the purchase's label, byte for byte, and that the store received each one between two time-stamps of a time-stamp service;
- with `-gateway-key`, that the platform signed every one of them;
- that no receipt of the source in the window is left out of the bundle. A cancellation, a second cart or a failed check cannot be dropped from the answer. A bundle with one of the purchase's receipts removed does not verify, and the signed `prev` of the next receipt names a closed one between two open ones;
- that nothing about other purchases is opened. Their receipts travel encrypted and without keys.

Not proven:

- **That a receipt is true, or that every step was written.** The platform writes and signs the receipts. A step it never wrote is not in the store, and nothing in a bundle shows that it is missing.
- **That every receipt of the purchase is under its label.** The store sets the label when it receives a receipt, from its `action`. A receipt that names another purchase is not in this bundle. What a store that is dishonest at intake could do: [One subject](bundles.md#one-subject).
- **Whose keys these are.** The platform's gateway key and the customer's key are for you to establish. A key that the platform hands you proves nothing against the platform.
- **Any signature inside a receipt but the mandate's**, and the mandate's only as a compact JWS with ES256. AP2 v0.2 carries its checkout and payment mandates as chains of SD-JWTs (RFC 9901 and the draft Delegate SD-JWT, which still changes). The script does not parse them, and it does not check the agent's signature. The store keeps them byte for byte, so you can check them yourself, also later, from the bodies that `esverify -bodies` writes.
- **Who pays.** A bundle is evidence of what was recorded and when. Whether it settles a dispute is decided by the rules of the payment method and by whoever applies them.

## Limits

- **The bundle grows with the whole source, not with the purchase.** It carries every record that the source wrote in the window; those of other purchases are encrypted. One bundle spans at most 250,000 leaves of the chain. Ask for a narrow window, and for a purchase that runs for days, window by window.
- **The other purchases stay closed, not invisible.** Of each of their receipts the bundle shows the number, the receive time, the length, a label and the store's verdict on it. The verdict shows the platform's chain, not the purchase. So within a month the receipts of one unnamed purchase can be told from another's.
- **Erasure is by source and month.** One customer's receipts cannot be destroyed apart from the rest of the month ([Keys and retention](keys.md)).
- **One source, one bundle.** A purchase may be recorded by two sources: the agent platform, and the merchant or the payment network. Then it takes a bundle from each, because labels of different sources do not match.

**Two sources as one deal.** The platform's payment receipt names the network's reference in `refs`. When the other source is in the same store and labels its records by that reference (`subject_field`), `esverify -linked` checks both bundles together, over one window. Every receipt of the purchase must be open. Every reference that the receipts name must be in a linked bundle, with all its records open. The steps: [A deal](receipts.md#a-deal). The script reads the platform's bundle only.

## Try it

The demo builds everything, runs offline and takes about three minutes. It needs bash, python3, `openssl` and Go:

```sh
scripts/demo-purchase.sh
```

With installed binaries it does not need Go:

```sh
ES_BIN=/usr/local/bin scripts/demo-purchase.sh
```

What it plays:

1. An agent makes three purchases through one platform, each under a mandate signed with its customer's key. The platform signs a receipt for every step.
2. Someone who can write the platform's log but has no key adds a cancellation of the second purchase.
3. The script asks the store for the bundle of the second purchase and verifies it with the platform's key. The receipts of the other two stay closed, and the added line is not opened.
4. It prints the report, with the mandate checked under the customer's public key. Under another customer's key the signature does not verify.
5. It changes one byte of the cart and, in another copy, takes the notification out of the bundle. Neither copy verifies.

`WORK` names a working directory, `PORT` another port for the store (by default 18447).

## See also

- [Gateway receipts](receipts.md): the format, the keys, a deal of several sources
- [Proof bundles](bundles.md): windows of time, one subject, what a bundle shows of the others
- [Keys and retention](keys.md)
- [What is proven, and what is not](what-is-proven.md)
