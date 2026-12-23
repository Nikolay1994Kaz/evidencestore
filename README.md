<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.svg">
    <img src="docs/assets/logo-light.svg" alt="evidencestore" width="500">
  </picture>
</p>

<p align="center">
  <a href="https://github.com/Nikolay1994Kaz/evidencestore/actions/workflows/ci.yml"><img src="https://github.com/Nikolay1994Kaz/evidencestore/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/Nikolay1994Kaz/evidencestore/releases"><img src="https://img.shields.io/github/v/release/Nikolay1994Kaz/evidencestore" alt="Release"></a>
  <a href="go.mod"><img src="https://img.shields.io/github/go-mod/go-version/Nikolay1994Kaz/evidencestore" alt="Go version"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/Nikolay1994Kaz/evidencestore" alt="License"></a>
</p>

<p align="center"><b>Logs that cannot be cleaned up: every line kept on another machine, with a proof anyone can check offline.</b></p>

Whoever controls a machine controls its log: an intruder deletes their lines from `auth.log`, an administrator or an AI agent edits away what it did. evidencestore keeps every line where they cannot reach it, and for any line gives a proof bundle that `esverify` checks offline, without trusting the store.

```sh
docker run --rm ghcr.io/nikolay1994kaz/evidencestore
```

About a second once the image is pulled: inside the container a collector sends three lines of `auth.log` to a store, an intruder deletes one of them from the file, and the store gives it back with a proof. What it prints, abridged:

```
== an intruder removes the line with their address from auth.log
== the store gives record 2 as a proof bundle, and esverify checks it offline
VERIFIED
  ✔ the links are chained by hash with no gaps — 5 links
  ✔ the head is signed with the store key — head 8
  ✔ a TSA time-stamp over the chain after the record (not later than T2)
Body:
Nov 24 09:14:37 web-1 sshd[840]: Accepted password for root from 203.0.113.7 port 40112

== one byte of the bundle changed: esverify refuses it
  ✘ the chain leaf describes this very record — the digest in the leaf does not match the record bytes
NOT VERIFIED
```

The same store stands behind what people and AI agents in an office do with AI: a gateway records who asked the models what, an MCP server bounds and records what an agent changes in PostgreSQL, 1C:Enterprise or a system with an HTTP API such as a CRM, and a manager sees both on one page ([For an office](#for-an-office)).

**[Quick start](docs/quick-start.md)** · **[For an office](#for-an-office)** · **[For yourself](#for-yourself)** · **[Install](#install)** · **[What is proven](#what-is-proven-and-what-is-not)** · **[How it works](docs/how-it-works.md)** · **[Releases](https://github.com/Nikolay1994Kaz/evidencestore/releases)**

## Why

A log is evidence only while nobody who could have done the thing can edit it. On an ordinary server that is never true: root can rewrite `auth.log`, the administrator of the log server can rewrite its copy, and nobody outside can tell. evidencestore is for the moments when the log has to stand up against the people who had access:

- **After a break-in.** The intruder with root cleaned `auth.log` and the shell history. Every line was already in the store before they deleted it, and the time-stamps show when it arrived.
- **Administrators and contractors with full rights.** Someone with root edits the log to hide a mistake, or worse. The store sits on another machine, and witnesses catch even its own administrator rewriting history.
- **AI agents with access to your systems.** The gateway between the agent and your tools records every step out of the agent's reach ([Gateway receipts](docs/receipts.md)); on PostgreSQL, an agent's transaction can be undone from what the store holds ([PostgreSQL](docs/postgres.md)); in 1C:Enterprise, the event log keeps each action of the agent with the objects as they were before it ([1C:Enterprise](docs/1c.md)); and a gateway in front of the model API records what each employee asked the models ([A gateway in front of the model API](docs/llm-gateway.md)).
- **An audit or a dispute.** Hand the auditor or the other side a bundle for one line or a whole day. They check it offline with an open-source tool, without access to your systems and without trusting you.
- **Data you must delete.** After the retention period, destroy a month's key: the lines are gone from every copy, while the proof that they existed and never changed stays.

**Why not the SIEM or a log server?** They keep a copy, but whoever runs them can change it, and nothing in that copy proves to an outsider that it is complete and unchanged. evidencestore sits next to them: it takes the same stream and adds the proof.

## For an office

One server in the office, Windows or Linux, stands between the employees' AI clients and what they reach. Each part writes signed, chained receipts to files on that server; the manager's page reads them, and a collector hands them to the store.

| Part | What it does | Where it stands |
|---|---|---|
| `esgate`, a gateway in front of the model APIs | Claude Code, Codex and other clients of the OpenAI API go through it with their own logins and subscriptions. Every request and its answer, with the commands the model asked to run, is recorded under the sender's personal token. | Some thirty tasks of Claude Code and Codex against the real APIs in [a trial of a whole office](docs/testing.md#a-whole-office-on-one-machine); load against a stand-in for them; the Windows services in CI |
| Private requests, on a route of the gateway | A request that holds a key or a password, an IIN, a card number, an IBAN, a document marking or a word of the company goes to the office's own model instead of the cloud, and its receipt keeps the kind of what was found, not the value. | A prototype: patterns and checksums, no understanding of the text. Nothing is refused for its content |
| `esmcp` for PostgreSQL | An MCP server between an agent and a database: limits on rows and pace, schema changes refused, a signed intent before each change and its outcome after. An operator undoes an agent's transaction with `esundo` from the rows the store holds. | Live tests against PostgreSQL 16 and 17; a trial of the whole chain in Docker, and [of a whole office](docs/testing.md#a-whole-office-on-one-machine) |
| `esmcp` for 1C:Enterprise | The same receipts, limits and tokens for a 1C base, through an HTTP service of a small configuration extension. | The training version of the platform only; no undo yet |
| `esmcp` for a system with an HTTP API | A CRM, orders, an issue tracker: a file says which fields an agent sees and which it may change, and the record is read before and after each change. Ready files for amoCRM, Bitrix24, МойСклад, Kaspi, Ozon, Jira and Yandex Tracker. | New in v0.10.0. Tried on a live Jira Cloud, the other systems on stand-ins only; it changes records and does not create them |
| `esapprove`, approval by a person | A change of an agent larger than its rule lets it make alone is rolled back and put before a person, who sees the exact SQL and allows or denies it; the agent's call waits for the decision and goes on by itself. The decision is signed, good for one run and 15 minutes, and nobody decides for their own agent. | New in v0.10.0. Tried with Claude Code on PostgreSQL 16, the training 1C and stand-ins of the HTTP systems, and with Codex on a stand-in for the model; on Windows it is installed in CI, and no change was approved there yet |
| `esview`, the manager's page | Who asked the models what and where each request went; an agent's task folded into one row with its steps; what agents did in the databases, with the limit that stopped an action and the undo that reverted it. Each manager sees their departments, and who looked at what is logged. | The list in memory or in Postgres; run next to PostgreSQL, the training 1C and the HTTP systems |

On Windows, in PowerShell as administrator, in the folder with the programs:

```powershell
.\esgate-windows-amd64.exe cert -name gate.office.example   # only for an office without a CA of its own
.\install-server.ps1 -TlsCert gate.crt -TlsKey gate.key -Manager director   # -LocalModel http://127.0.0.1:4000 for private requests
.\install-mcp.ps1 -Name pg-shop -Settings pg-shop.json                      # for each database or 1C base agents work in
.\setup-client.ps1 -Gateway https://gate.office.example:8443 -Token estk_… -CaCert office-ca.crt   # on each employee's machine
```

Or without PowerShell on the employee's machine: `esgate users add … -setup ivanov.essetup -gateway https://gate.office.example:8443 -ca office-ca.crt` writes the person's file, and a double click on `essetup.exe` next to it sets the machine up ([On the developers' machines](docs/llm-gateway.md#on-the-developers-machines)).

The first three run on the server: the gateway, the page and the MCP server become Windows services, and the script prints the first manager's token. The last points Claude Code and Codex on an employee's machine at the gateway with that person's token from `esgate users add`. All of it, and the same on Linux and in Docker: [A gateway in front of the model API](docs/llm-gateway.md), [PostgreSQL and an MCP server](docs/postgres.md), [1C:Enterprise](docs/1c.md).

On a Linux server, as root, `./install-server.sh --name gate.office.example --manager director` and `./install-mcp.sh --name pg-shop --settings pg-shop.json` do the same with systemd services; the script makes the certificate itself, or takes one from Let's Encrypt. `./install-chat.sh` adds a chat in the browser for the employees, Open WebUI through the gateway, and `sudo ./essetup` sets up an employee's Linux machine ([On Linux](docs/llm-gateway.md#on-linux)).

What it does not do: it sees only the clients pointed at it, not the ChatGPT or Claude websites; a token names whoever holds it; the page shows receipts, and only the store proves that the server's own administrator did not rewrite them. The rest: [Limits](docs/llm-gateway.md#limits).

## For yourself

`esme` is the same journal for one person at their own computer, in one command. It keeps what your Claude Code and Codex did there — the questions, the answers, the commands and who allowed them — and copies of the files they are about to change: `esme undo` brings back what a command deleted or overwrote, a plain `rm` included. Nothing leaves the computer. [A journal for yourself](docs/esme.md).

## Features

- **Deleted lines come back.** The store keeps every line byte for byte on another machine, and a verified bundle gives it back exactly as the source sent it.
- **Proof, not trust.** One changed byte fails the check. The auditor needs the bundle, the store's public key and the root of the time-stamp authority, and no access to the store. Someone who does not use a terminal drops the same files on [one page in the browser](docs/check-in-browser.md), which works offline.
- **Nothing left out.** A bundle over a window of time proves that it holds every line the store received in that window ([Bundles](docs/bundles.md)).
- **The store's own administrator is checked too.** Signed chain heads go to witnesses out of that administrator's reach, and a rewritten history contradicts what they hold ([Witnesses](docs/copy-and-witness.md)).
- **Time from a third party.** RFC 3161 time-stamps from before and after every line, from any service: DigiCert, the NCA of Kazakhstan.
- **Forgetting on schedule.** Destroying a month's key makes that month's lines unreadable in every copy, while the proofs that they existed stay valid ([Keys and retention](docs/keys.md)).
- **Undo for an AI agent on PostgreSQL.** The agent works through an MCP server with limits; the collector reads the database's own log, keeps the agent's transactions whole, and an operator undoes one in two commands ([PostgreSQL](docs/postgres.md)).
- **An AI agent in a CRM or a tracker.** For a system with an HTTP API there is no transaction to roll back, so the server reads the record, writes what was there and what will be there, sends the change once and reads the record again; an answer that was lost is «unknown», not a guess, and a person is called ([A system with an HTTP API](docs/http.md)).
- **An AI agent in 1C:Enterprise.** The same MCP server, receipts and limits for a 1C base, through an HTTP service of a configuration extension; the collector reads the base's event log, and the records of one action come out together with its receipts ([1C:Enterprise](docs/1c.md)).
- **What employees ask the models.** A gateway in front of the model APIs records every request of Claude Code, Codex and other clients of the OpenAI API, and its answer, under the sender's personal token; a request with something private in it can go to a local model instead of the cloud ([A gateway in front of the model API](docs/llm-gateway.md)).
- **One page for a manager.** Requests to the models and agents' actions in the databases, live, by department, each receipt checked against its signature and its chain ([For a manager](docs/llm-gateway.md#for-a-manager)).
- **Any line-based log.** System and application logs, a copy of the SIEM stream, the journal of an AI agent gateway such as [Pipelock](docs/pipelock.md), a PostgreSQL database by logical replication, the event log of a 1C:Enterprise base.

## Install

In Docker, on the store's host:

```sh
curl -fsSLO https://raw.githubusercontent.com/Nikolay1994Kaz/evidencestore/v0.10.0/deploy/docker/store/compose.yaml
ES_HOST=logs.example.com docker compose up -d
docker compose exec -T store add-collector web1 > web1.tgz
```

Then on each host with a log, with its bundle copied there: `tar -xzf web1.tgz && cd web1 && docker compose up -d`. The details: [In Docker](docs/install.md#in-docker).

- **On hosts with systemd**: [Installing on hosts](docs/install.md).
- **Binaries**: [Releases](https://github.com/Nikolay1994Kaz/evidencestore/releases), for Linux (amd64, arm64); with the office server's archive (the programs and the installers, [On Linux](docs/llm-gateway.md#on-linux)); for Windows (amd64) the collector, the gateway `esgate`, the manager's page `esview`, the approvals page `esapprove`, the MCP server `esmcp`, the program for an employee's machine `essetup`, `esreceipt`, `esverify` and the installers ([On Windows](docs/llm-gateway.md#in-one-run)); for macOS `esverify` and `esreceipt`; for all three `esme`, the [journal for yourself](docs/esme.md), and for any browser `esverify.html`, the [page that checks a proof](docs/check-in-browser.md). Check them with `sha256sum -c SHA256SUMS --ignore-missing` and `gh attestation verify FILE --repo Nikolay1994Kaz/evidencestore`.
- **With Go** 1.26.12 or newer: `go install github.com/Nikolay1994Kaz/evidencestore/cmd/...@latest` for the latest release, `…@master` for what is on master. For Windows from another system: `scripts/release.sh dist` in a clone builds every program and copies the two scripts from [`deploy/windows/`](deploy/windows) next to them.

## Run it yourself

The store on a log of your own, on one machine and without Docker, from `evidencestore dev-setup` to `VERIFIED`: [Quick start, step 2](docs/quick-start.md#step-2-the-store-on-a-log-of-your-own).

## What is proven, and what is not

| Who could cheat | What shows it | What the auditor brings |
|---|---|---|
| Someone on the source host edits or deletes log lines | the store holds every line as it received it, byte for byte, and TSA time-stamps from before and after bound when it entered the chain | the bundle, the store key, the TSA root |
| Someone changes a record inside the store | the record no longer matches its leaf, its Merkle path or the signed head | the same |
| The store leaves a record out of its answer | a bundle over a window of time holds every record the store put into its chain in that window; a record held back past the window misses the deadline the store promised the collector | `-from` and `-to`, the collector's promise with `-promise` |
| The store's administrator rewrites the chain and signs it again | the new chain has only fresh time-stamps and contradicts the heads that witnesses and collectors hold | `-witness-key` or `-heads` |
| The TSA's key is stolen and its certificate revoked | a second TSA or a witness shows that the time-stamp existed before the revocation | `-tsa-crl`, the root of the second TSA or `-witness-key` |
| The operator hands the auditor a store key that is not the organization's | a seal of the organization's X.509 certificate on the store key | `-seal-trust` and `-seal-subject` |

Not proven:

- that the content is true: a lying source is recorded faithfully;
- anything before a line reached the store, or about lines the source never wrote;
- from a bundle for a single line, that you were given every line;
- by the store alone, that it was not rewritten: root on its host can do that, and only the traces it leaves against time-stamps, collectors and witnesses show it.

Every claim with its conditions, and the exit codes of `esverify`: [docs/what-is-proven.md](docs/what-is-proven.md).

## How it was tested

The test gate with the race detector and the Docker installation run on every push; 650 injected bugs each made a test fail on the code of v0.4.0, a set since grown to 3,811; randomized simulations of crashes, clocks, the collector and a dishonest store owner found no failure. Numbers, dates and commands: [docs/testing.md](docs/testing.md); every finding of the code review: [docs/dev/FINDINGS.md](docs/dev/FINDINGS.md), in Russian.

## Known limitations

About forty, each with its cause: [docs/limitations.md](docs/limitations.md). Before a pilot: what the store holds of an AI agent is only what the gateway wrote, so the gateway's key and its receipts must be out of the agent's reach ([the trust boundary](docs/postgres.md#the-trust-boundary)); the gateway in front of the model APIs refuses nothing for its content, and its check for private data is a prototype; the collector reads files, PostgreSQL and the 1C event log only; the two approvals of a key destruction are recorded but not enforced; indexes are kept in memory; the cryptography is not certified.

## Documentation

- [Quick start](docs/quick-start.md) · [How it works](docs/how-it-works.md) · [What is proven](docs/what-is-proven.md)
- [Installing](docs/install.md) (in Docker, on hosts) · [Configuration](docs/configuration.md) · [Monitoring](docs/monitoring.md)
- [Keys and retention](docs/keys.md) · [Copy, restore and the witness](docs/copy-and-witness.md) · [Bundles over a window of time](docs/bundles.md) · [Checking a proof in the browser](docs/check-in-browser.md)
- [Gateway receipts](docs/receipts.md) · [Pipelock](docs/pipelock.md) · [Purchases made by AI agents](docs/purchases.md) · [PostgreSQL and an MCP server](docs/postgres.md) · [1C:Enterprise](docs/1c.md) · [A system with an HTTP API](docs/http.md) · [A gateway in front of the model API](docs/llm-gateway.md) · [A journal for yourself](docs/esme.md)
- [Known limitations](docs/limitations.md) · [How it was tested](docs/testing.md) · [Development](docs/development.md) · [Release notes](docs/releases/) · [On master since v0.10.0](docs/releases/unreleased.md)

## License

Apache License 2.0, see [`LICENSE`](LICENSE).
