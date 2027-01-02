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

<p align="center"><b>Limits for AI agents in your company's systems, a record of what they did, and a proof anyone can check offline.</b></p>

AI agents now change real data: databases, 1C, the CRM, the issue tracker. evidencestore stands between them and what they touch.

- **Limit it.** Rules say who may change what, and how much. A large change waits until a person allows it.
- **Record it.** A request to a model and a change in a system each get a signed receipt, on the disk before the request leaves and before the change is made.
- **See it.** A manager opens one page: who asked the models what, which rows an agent changed, what was refused.
- **Take it back.** An operator undoes an agent's transaction in PostgreSQL with two commands.
- **Prove it.** The evidence store keeps the receipts, and any other log, on another machine. An auditor checks a proof without trusting you, the store or its administrator.

It runs on your own servers, and each part also works alone.

**[Quick start](docs/quick-start.md)** · **[Install](#install)** · **[How it works](docs/how-it-works.md)** · **[Documentation](docs/README.md)** · **[Benchmarks](docs/benchmarks.md)** · **[Releases](https://github.com/Nikolay1994Kaz/evidencestore/releases)**

```mermaid
flowchart LR
  P["Claude Code, Codex,<br/>the company's chat"]
  P -->|questions| G["<b>esgate</b><br/>the gateway"]
  P -->|changes| S["<b>esmcp</b><br/>rules, limits, approval"]
  G --> M["Models in the cloud,<br/>or your own"]
  L["Any other log"] --> E
  G & S -->|signed receipts| E[("<b>evidencestore</b><br/>on another machine")]
  G & S -->|signed receipts| V["<b>esview</b><br/>the manager's page"]
  S --> D["PostgreSQL, 1C,<br/>Jira, CRM, shops"]
  E -->|proof| A["<b>esverify</b><br/>the auditor"]
```

| A change of 20 rows waits for a person | Who changed what, under one task number |
|---|---|
| [![The page of approvals: an agent wants to lower the prices of 20 products; the SQL, the reason and the buttons Allow and Deny](docs/assets/approval.png)](docs/approvals.md) | [![The manager's page: the actions of an agent in Jira, Ozon and other systems for the task OPS-7, one of them stopped until a person allowed it](docs/assets/actions.png)](docs/manager-page.md) |

The manager's page is in Russian and in English, the page of approvals in Russian for now; the [documentation](docs/README.md) explains every word on them.

## Try it

A log line that an intruder deleted comes back, with a proof:

```sh
docker run --rm ghcr.io/nikolay1994kaz/evidencestore
```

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
NOT VERIFIED
```

The manager's page over the journal of a made-up office, in your browser: [the demo](docs/demo.md).

Other trials on your own machine, five to ten minutes each: [Claude Code behind the gateway](docs/llm-gateway.md#try-it-on-one-machine) · [an agent on PostgreSQL, with limits and an undo](docs/postgres.md#try-it-in-docker) · [the store on a log of yours](docs/quick-start.md#the-store-on-your-own-log).

## Why

- **The agent's own settings live on the agent's machine.** Whoever has the machine can change them. Here the rules, the keys and the password of the database are on a server the agent cannot reach.
- **A log is evidence only while nobody who could have done the thing can edit it.** Root rewrites `auth.log`, an agent cleans up after itself, the administrator of the log server corrects its copy. A SIEM keeps a copy too, but nothing in it proves to an outsider that it is complete and unchanged.
- **After a mistake the question is always the same:** what exactly changed, who asked for it, who allowed it, and can we put it back?

## What is in it

| Part | What it does | Tried on |
|---|---|---|
| [`esgate`](docs/llm-gateway.md), the gateway | Claude Code, Codex and clients of the OpenAI API go through it with their own logins. Each request is recorded under a personal token. [Rules](docs/rules.md) say which models a person may use, and for how many questions and [tokens a day](docs/rules.md#a-limit-in-tokens). [What is private](docs/private-requests.md) can go to a model of your own instead of the cloud, and so can the rest [while the cloud does not answer](docs/llm-gateway.md#when-the-cloud-does-not-answer) | The real APIs of Anthropic and OpenAI; load on a stand-in |
| [`esmcp`](docs/mcp-server.md) for [PostgreSQL](docs/postgres.md) | The agent's SQL runs within the [rules](docs/rules.md): which tables, how many rows, how often. A change over the limit is rolled back. The collector sees changes made past it, too | PostgreSQL 16 and 17, a cluster with failover |
| `esmcp` for [1C:Enterprise](docs/1c.md) | The same rules and receipts for a 1C base, through a small extension | The training version of the platform |
| `esmcp` for [systems with an HTTP API](docs/http.md) | Reads the record, changes it, reads it again. Ready descriptions for Jira, Yandex Tracker, amoCRM, Bitrix24, МойСклад, Kaspi and Ozon, and [your own](docs/http-description.md) | A live Jira Cloud; the others on stand-ins |
| [`esapprove`](docs/approvals.md), approvals | A person sees the exact change and allows or denies it. Nobody decides about their own agent | PostgreSQL, 1C, HTTP systems |
| [`esview`](docs/manager-page.md), the manager's page | Requests and actions live, by department. Each receipt is checked against its signature and its chain | The same |
| [`evidencestore`](docs/how-it-works.md), the store | Encrypts each record, chains it by hash, takes time-stamps from an outside service and sends its signed heads to [witnesses](docs/witnesses.md) | DigiCert, the NCA of Kazakhstan |
| [`esundo`](docs/undo.md), the undo | Puts back the rows that an agent's transaction changed, if nobody has changed them since | PostgreSQL 16 and 17 |
| [`esme`](docs/esme.md), a journal for yourself | The same for one person on their own computer: what your agents did, and an undo for the files they touched. Nothing leaves the computer | Linux, Windows, macOS |

## Install

**An office server.** One command asks what your office has, shows the plan and sets it up: the gateway, the servers before your databases, approvals, the manager's page and the store. On Linux:

```sh
curl -fLO https://github.com/Nikolay1994Kaz/evidencestore/releases/latest/download/evidencestore-office-linux-amd64.tar.gz
tar xzf evidencestore-office-linux-amd64.tar.gz && cd evidencestore-office
sudo ./install.sh
```

On Windows, unpack `evidencestore-office-windows-amd64.zip` and double-click `install.cmd`.

An employee's machine needs one file and one double click: [Employees' machines](docs/employees-machines.md).

**The store for logs**, in Docker:

```sh
curl -fsSLO https://raw.githubusercontent.com/Nikolay1994Kaz/evidencestore/v0.12.0/deploy/docker/store/compose.yaml
ES_HOST=logs.example.com docker compose up -d
docker compose exec -T store add-collector web1 > web1.tgz   # then, on the host web1: unpack it, docker compose up -d
```

| You want | Page |
|---|---|
| Every step, an answers file, certificates, updates | [Linux](docs/install-linux.md) · [Windows](docs/install-windows.md) · [Docker](docs/install-docker.md) · [by hand](docs/install-by-hand.md) |
| A copy of the office server every night, and a new server from it | [Back up the office server](docs/backup.md) |
| Single programs | [Releases](https://github.com/Nikolay1994Kaz/evidencestore/releases), with checksums and build attestations ([check a download](docs/install.md#check-a-download)) |
| To build it | Go 1.26.12 or newer: `go install github.com/Nikolay1994Kaz/evidencestore/cmd/...@latest` ([Development](docs/development.md)) |

## Run it yourself

The store on a log of your own, step by step and without Docker, up to `VERIFIED`: [Quick start](docs/quick-start.md#the-store-on-your-own-log).

## In numbers

Measured on one laptop with all parts and the databases on it; your servers will give other numbers. How, and what the numbers do not show: [Benchmarks](docs/benchmarks.md).

| What was measured | Result |
|---|---|
| What the gateway adds to a request of 10 KB | 16 ms |
| An agent changes one row in PostgreSQL | 23 ms, against 0.8 ms without the layer |
| Changes a second through one server | about 50 |
| Database changes the collector reads | 13,238 transactions a second |
| Ten hours without a stop: an application and 20 agents on a cluster | 40.7 million row changes in the database, the same 40.7 million in the store |
| The database's main server killed under load | agents go on after 22 s; nothing lost, nothing twice |

## What is proven, and what is not

| Who could cheat | What shows it |
|---|---|
| Someone on the source host edits or deletes log lines | The store holds every line as it received it, and time-stamps from before and after say when |
| Someone changes a record inside the store | The record no longer matches the signed chain |
| The store leaves a record out of its answer | A bundle over a window of time holds every record of that window |
| The store's administrator rewrites the chain and signs it again | The new chain contradicts the heads that witnesses and collectors hold |
| The key of a time-stamp service is stolen | A second service or a witness shows that the time-stamp is older than the theft |

**Not proven:** that the content is true; anything before a line reached the store; and, by the store alone, that its own root did not rewrite it. That takes a witness. Every claim with its conditions: [What is proven](docs/what-is-proven.md).

## How it was tested

- Every push runs the tests with the race detector, a live PostgreSQL, the installers on clean Linux and Windows machines, Docker, and the programs for Windows and macOS on those systems.
- More than 5,000 bugs were put into the code one at a time, to see that a test notices each.
- Simulations crash the store, turn its clock and let its owner cheat, and compare the result with a model.
- A whole office was played with real models, PostgreSQL, 1C and Jira, and a cluster was killed under load.

Dates, numbers, commands, and what is not tested: [How it was tested](docs/testing.md).

## Known limitations

The ones to know before a pilot; [all of them](docs/limitations.md):

- It sees only what goes through it. A program that is not pointed at the gateway is not recorded; [the browser extension](docs/browser.md) covers the AI sites.
- The gateway refuses nothing for its content. The check for private data goes by patterns and words, not by meaning.
- A token names whoever holds it.
- The undo is for PostgreSQL only. In a system with an HTTP API an agent changes records that are there, and creates or deletes none.
- The store and the undo run on Linux. The cryptography is not certified.

## Documentation

| You are | Start with |
|---|---|
| New here | [Quick start](docs/quick-start.md), [How it works](docs/how-it-works.md) |
| The administrator | [Install](docs/install.md), [People and tokens](docs/people-and-tokens.md), [Rules](docs/rules.md), [Monitoring](docs/monitoring.md), [Graphs](docs/graphs.md), [Troubleshooting](docs/troubleshooting.md) |
| A manager | [The manager's page](docs/manager-page.md), [Approvals](docs/approvals.md) |
| An auditor | [What is proven](docs/what-is-proven.md), [Check a proof in the browser](docs/check-in-browser.md) |
| A developer | [Describe a system of your own](docs/http-description.md), [Gateway receipts](docs/receipts.md), [Development](docs/development.md) |

All pages: [the documentation index](docs/README.md). What is on master and not in a release yet: [unreleased](docs/releases/unreleased.md).

## Questions and changes

Ask or report in [Issues](https://github.com/Nikolay1994Kaz/evidencestore/issues). A vulnerability goes [the private way](SECURITY.md). How to propose a change: [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Apache License 2.0, see [`LICENSE`](LICENSE).
