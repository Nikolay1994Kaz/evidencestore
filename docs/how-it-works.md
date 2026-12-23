# How it works

[← README](../README.md)

```mermaid
flowchart LR
  C["log file + escollect<br/>(source host)"] -- "every line, mTLS" --> S["evidencestore<br/>encrypts, fsyncs, chains by hash"]
  S -. "signed promise" .-> C
  T["RFC 3161 TSA"] -- "time-stamps" --> S
  S -- "signed chain heads" --> W["witnesses<br/>eswitness · S3 Object Lock · collectors"]
  S -- "proof bundle" --> A["auditor: esverify, offline"]
```

1. **Collect.** `escollect` tails the log, reads a PostgreSQL database's log by logical replication or the event log of a 1C:Enterprise base, numbers every record and keeps it in a spool on disk until the store has signed for it.
2. **Accept.** The store takes each line over mutual TLS, encrypts it as a record with its own key, writes it to disk and answers only after `fsync`, with a signed promise the collector keeps.
3. **Chain.** Records are chained by hash. A chain head is a signed checkpoint: the number of links and the root of a Merkle tree over all of them.
4. **Time-stamp.** An external RFC 3161 authority time-stamps the head; a second one, of another operator, can vouch for the first should its key ever be compromised ([Revoked TSA certificates](bundles.md#revoked-tsa-certificates)).
5. **Witness.** Whoever holds the store's signing key could sign a second version of the chain, so the heads also go where that administrator cannot reach: to cosigning witnesses, to an S3 bucket with Object Lock and to every collector ([Copy, restore and the witness](copy-and-witness.md)).
6. **Prove.** For one record, or for a window of time, the store builds a proof bundle, and an auditor checks it offline, without access to the store and without trusting it.
7. **Forget.** The records of a source for a month share that month's key; destroying it makes those bodies unreadable in every copy, while the chain and the proofs stay intact ([Keys and retention](keys.md)).

## Components

| Binary | Role |
|---|---|
| `evidencestore` | the store: `init`, `serve`, `restore`, `dev-pki` (demo certificates), `dev-setup` (a demo store in one directory: certificates, both configs, `init`), `seal-statement` (the statement an organization seals for [the store key](keys.md#a-seal-on-the-store-key)), `docker init` and `docker add-source` (behind [the installation in Docker](install.md#in-docker)), plus operator commands over a local admin socket (`status`, `statement`, `stamp`, `proof`, `tsa-root`, `keys …`, `sources bind`) |
| `escollect` | collector next to the source: tails a log file (or a set of files by glob), reads PostgreSQL's log by logical replication or the event log of a 1C:Enterprise base, numbers the records, spools them on disk, delivers them over mTLS, keeps the store's signed promises; one process can run several sources; runs on Linux, Windows and macOS |
| `eswitness` | a witness that cosigns the store's chain heads (C2SP tlog-witness), run by someone other than the store's administrator: `init`, `serve`, `vkey` (the key auditors pass to `esverify -witness-key`) |
| `esverify` | auditor's tool: verifies a proof bundle offline and prints what is and is not proven; exit code 0 means verified, 1 not verified, 2 a bad call or an unreadable file ([exit codes in full](what-is-proven.md#exit-codes-of-esverify)) |
| `esreceipt` | for a gateway that writes [signed receipts](receipts.md) of its agent's actions: `keygen`, `pubkey` (the public key, also as a JSON Web Key), `sign` (steps on stdin into the receipts file), `verify` (a receipts file, by the store's rules), `jws` (every receipt as a compact JWS) |
| `esmcp` | an MCP server for an AI agent on PostgreSQL: runs the agent's SQL in its own transaction, under limits, and writes a signed intent before it and the outcome after ([PostgreSQL and an MCP server](postgres.md)); with `"system": "1c"` the same for 1C:Enterprise, through an HTTP service of a configuration extension ([1C:Enterprise](1c.md)); with `"system": "http"`, the records of a CRM, a tracker or any system with an HTTP API that a file describes ([A system with an HTTP API](http.md)) |
| `esundo` | the operator's undo of an agent's transaction from the rows the store holds: `check` (the plan, compared with the database) and `apply` |
| `esgate` | a gateway in front of the model APIs: forwards the requests of Claude Code, Codex and other clients of the OpenAI API unchanged and writes signed receipts of who asked what and what came back; on a route with `private`, sends a request with something private in it to a local model; `users` (the users file: `add`, `renew`, `revoke`, `issue`, `list`), `cert` (a server certificate for an office without a CA) ([A gateway in front of the model API](llm-gateway.md)) |
| `esapprove` | a web page where a person allows or denies a large change an agent asks for: it reads the receipts of `esmcp`, shows the exact SQL and signs the decision, which `esmcp` checks; the agent's call waits for it ([Approval by a person](postgres.md#approval-by-a-person)) |
| `esview` | a web page and a JSON API for a manager: who asked the models what and what came back, read from the receipts files of `esgate`, and what agents did in the databases, read from the receipts of `esmcp` and `esundo`; each receipt checked with its writer's public key, each manager shown their departments ([For a manager](llm-gateway.md#for-a-manager)) |

`evidencestore version`, `escollect -version`, `eswitness version`, `esverify -version`, `esreceipt version`, `esmcp -version`, `esundo version`, `esgate -version`, `esapprove -version` and `esview -version` print the version and the commit a binary was built from.
