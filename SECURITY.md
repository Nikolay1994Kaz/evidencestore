# Security policy

## Reporting a vulnerability

Report it privately, through GitHub: the repository's **Security** tab → **Report a vulnerability**. Please do not open a public issue or pull request for it.

A useful report names the version or commit, what an attacker needs (which keys, which host, which files or network position), the steps or a test that shows the effect, and what `esverify` or the store reports while it happens.

## What counts

What the store and `esverify` promise, and what they do not, is in [What is proven, and what is not](docs/what-is-proven.md) and in [Known limitations](docs/limitations.md). A vulnerability is a way around those promises, for example:

- a forged, rewritten or truncated chain, or a bundle that leaves something out, that `esverify` reports as VERIFIED;
- a time-stamp of a TSA key revoked for compromise that counts without a proof that it existed earlier;
- confirmed evidence lost or changed without the store or `esverify` showing it;
- a receipt not signed with the gateway's key that the store or `esverify` takes as signed;
- within the trust boundary of [PostgreSQL and an MCP server](docs/postgres.md#the-trust-boundary): a transaction on the named tables that gets past the store, kept neither whole nor as a fingerprint, another transaction taken as the gateway's action, or an action of `esmcp` committed over its limits;
- for [1C:Enterprise](docs/1c.md): an action of `esmcp` that 1C commits over its limits, or an outcome in its receipts that says other than what 1C did;
- for [the gateway in front of the model API](docs/llm-gateway.md): a request forwarded without its receipt on disk, or a receipt under another sender than the personal token names;
- a destroyed month key, or a body sealed under it, recovered without a copy of the old root key;
- input that crashes or stalls the store, a collector, a witness, `esverify`, `esreceipt`, `esmcp`, `esundo`, `esgate` or `esview`.

A limit already described in [docs/limitations.md](docs/limitations.md), [docs/postgres.md](docs/postgres.md#limits), [docs/1c.md](docs/1c.md#what-is-not-there-yet) or [docs/llm-gateway.md](docs/llm-gateway.md#limits) is not a vulnerability, unless the report shows it reaches further than described there.

## Supported versions

Fixes go to `master` and the next release. Older releases are not patched: upgrade to the latest one ([docs/configuration.md](docs/configuration.md) says what each upgrade changes).

## Checking a release

Every release carries `SHA256SUMS` and a build provenance attestation made by the release workflow:

```
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify evidencestore-linux-amd64 --repo Nikolay1994Kaz/evidencestore
```
