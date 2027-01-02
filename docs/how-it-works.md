# How it works

[← README](../README.md) · [All pages](README.md)

evidencestore stands between AI agents and what they touch in a company: the models, the databases, 1C and systems such as a CRM. It limits what an agent may do, records what it did, and proves the record years later. This page explains the parts, the way of one action through them, and the words that all other pages use. Read it first.

## On this page

- [Three layers](#three-layers)
- [What goes between the parts](#what-goes-between-the-parts)
- [The life of one action](#the-life-of-one-action)
- [What each layer promises](#what-each-layer-promises)
- [What runs where](#what-runs-where)
- [The words of these pages](#the-words-of-these-pages)
- [Components](#components): every program and its commands
- [Where to go next](#where-to-go-next)

## Three layers

| Layer | The question it answers | What stands there |
|---|---|---|
| Models | Who asked a model what? Did private data leave the office? | [The gateway `esgate`](llm-gateway.md), between the programs of the employees and the APIs of the models |
| Company systems | What may an agent change, and how much? Who allowed it? | [The MCP server `esmcp`](mcp-server.md), in front of one [PostgreSQL database](postgres.md), one [1C base](1c.md) or one [system with an HTTP API](http.md) |
| Evidence | Can we prove later what happened, also against our own administrator? | The collector `escollect`, the store `evidencestore`, [witnesses](witnesses.md) and the verifier `esverify` |

Start with the layer that you need:

- **The first two layers write receipts**: signed lines in files on the office server. [The manager's page](manager-page.md) reads them and shows who asked what and what agents changed. This works without the third layer.
- **The third layer makes the receipts provable.** Without it, somebody with the rights and the key on the office server can rewrite the files, and nobody outside can tell. The store lies on another machine and keeps every line where they cannot reach it.
- **The third layer also works alone**, with any log that is written line by line: the logs of a system or an application, the journal of another agent gateway such as [Pipelock](pipelock.md), the changes in a PostgreSQL database, the [event log of 1C](configuration.md#the-1c-event-log).

## What goes between the parts

```mermaid
%%{init: {"flowchart": {"rankSpacing": 30, "nodeSpacing": 40}}}%%
flowchart TB
  P["Claude Code, Codex"]
  subgraph O["Office server"]
    G["<b>esgate</b><br/>questions to models"]
    S["<b>esmcp</b><br/>changes in systems"]
    H["<b>esapprove</b><br/>a person decides"]
    R[("receipts")]
    V["<b>esview</b><br/>manager's page"]
    C["<b>escollect</b><br/>the collector"]
  end
  P --> G & S
  G --> M["Models"]
  S --> D["PostgreSQL, 1C,<br/>HTTP systems"]
  S -.-> H
  G & S & H --> R
  R --> V & C
  D -.->|log of the database| C
  C -->|mutual TLS| E["<b>evidencestore</b><br/>on its own machine"]
  T["Time-stamp service"] --> E
  E --> A["<b>esverify</b><br/>checks a proof"]
  E --> W["<b>witnesses</b><br/>keep signed heads"]
```

Two more ways lead into the gateway. In [observation](observation.md) the programs talk to their models themselves and send the gateway their own log. A [browser extension](browser.md) reports what people send on AI sites. The [chat of the company](chat.md) goes through the gateway like any other program.

## The life of one action

Ivanov asks Claude Code to close the accounts in the shop's database that nobody has used for a year.

**While the agent works**

1. **The question.** Claude Code sends it to `esgate` with Ivanov's personal token. The gateway finds the person by the token, checks the [rules](rules.md) and looks for [private data](private-requests.md). It writes a signed receipt to the disk. Only then the request leaves for the model.
2. **The answer.** The gateway passes it on as it arrives. When the answer ends, breaks off or does not come, the gateway writes a second receipt that says which. In our case the model asks Claude Code to change rows in the database `pg-shop`.
3. **The call.** Claude Code calls `esmcp`. The server knows the agent by the token, and not by what the program says about itself. It looks for the rule: may this agent change this database, and how many rows?
4. **The intent.** The server opens a transaction and writes a signed receipt: the number of the action, the id of the transaction, the exact SQL and the reason that the agent gave. This is on the disk before the SQL runs.
5. **The change.** The SQL runs in that transaction. If it changes more rows than the rule allows, the server rolls it back. If the rule wants a person's decision, the server rolls it back too, and a person reads the exact SQL on [the approval page](approvals.md). The agent's call waits for the decision, and after a yes the server runs the change again.
6. **The outcome.** The server commits and writes a second receipt with the result. Then the agent gets its answer. The manager's page shows the question and the action seconds later.

**On the way to the store**

7. **Collect.** `escollect` reads the receipts files. For PostgreSQL it also reads the database's own log by logical replication. So it gets the rows before and after the change, and it sees a change that went past the server. It numbers every record and keeps it in a spool on the disk until the store has signed for it.
8. **Accept.** The store takes each record over mutual TLS, encrypts it with a key of its own and writes it to the disk. Only after `fsync` it answers, with a signed promise that the collector keeps.
9. **Chain.** The store chains the records by hash. The head of the chain is a signed checkpoint: the number of links and the root of a Merkle tree over all of them. A changed or missing record no longer fits a signed head.
10. **Time-stamp.** An outside service (RFC 3161) time-stamps the head. This proves that everything under the head existed at that time. A second service of another operator can vouch for the first one, should its key ever be stolen ([Revoked TSA certificates](revoked-tsa.md)).
11. **Witness.** Whoever holds the store's signing key could sign a second version of the chain. So the heads also go where the store's administrator cannot reach: to cosigning witnesses, to an S3 bucket with Object Lock and to every collector ([Witnesses](witnesses.md)).

**Later**

12. **Undo.** The change was wrong. The operator puts the rows back with [`esundo`](undo.md), from the rows that the store holds. This works for PostgreSQL only.
13. **Prove.** Years later somebody asks what happened. The store builds a [proof bundle](bundles.md): for one record, for one action or one employee, or for a window of time. An auditor checks it with `esverify` offline, without access to the store and without trusting it.
14. **Forget.** The records of a source for one month share the key of that month. When the retention is over, two people approve the destruction of the key. The bodies become unreadable in every copy, while the chain and the proofs stay ([Keys and retention](keys.md)).

A log without agents enters at step 7: the collector follows the file, and the store does the rest.

## What each layer promises

| Layer | You can rely on this | It does not do this |
|---|---|---|
| Models | A request is on record before it leaves. If the receipt cannot be written, the request does not leave. Every answer has its outcome on record. What goes to a model in the cloud is not changed ([Promises of the gateway](llm-gateway.md#what-it-promises)) | It sees only the programs that are pointed at it. It refuses nothing for its content. A token names whoever holds it |
| Company systems | The intent is on record before the change, and the outcome after it. A change over the limits is not committed. On PostgreSQL every other change to the watched tables reaches the store too, whoever made it, and can raise an alert ([Promises for PostgreSQL](postgres.md#what-it-promises)) | It cannot stop a change that goes past the server. For 1C and HTTP systems it has no undo |
| Evidence | A record that the store received cannot be changed or taken out without a trace, and its time comes from outside services ([What is proven](what-is-proven.md)) | It does not say that the content is true. It knows nothing about a line before it reached the store |

These promises rest on two conditions that you have to keep:

- **The agent cannot reach the keys.** The gateway and the servers run as users of their own, or on another machine. The agent's computer holds only its token. Only the gateway, the servers and the collector write to the folders of the receipts ([The trust boundary](postgres.md#the-trust-boundary)).
- **The store has another administrator than the systems it records.** Whoever is root on the store's machine can delete it whole. A [copy](copy-and-witness.md) and a [witness](witnesses.md) out of their reach stand against that.

## What runs where

| Machine | What runs there | Notes |
|---|---|---|
| Employee's machine | Claude Code, Codex, a browser. `essetup` points them at the office server once | No service of evidencestore runs there. [Employees' machines](employees-machines.md) |
| Office server, Linux or Windows | `esgate`, `esview`, one `esmcp` for each database or system, `esapprove`, and `escollect` for their receipts | The office's own model and the chat can stand here or on a machine of their own |
| A machine with a log to keep | `escollect`, next to the log | A PostgreSQL database is read over the network |
| The store's own machine, Linux | `evidencestore`. `esundo` runs where it can reach both the store and the database | For a trial, or in a small office, the store can stand on the office server. The proof is then worth less, because one administrator has both |
| Outside your reach | A witness: `eswitness` at a partner, or a locked bucket. The time-stamp service is a public one | Run by somebody who does not answer to the store's administrator |
| The auditor's machine | `esverify`, or [the page in the browser](check-in-browser.md) | Needs no network |

How to install each of them: [Installing](install.md).

## The words of these pages

| Word | What it means |
|---|---|
| Receipt | One signed line about one step: who, what, when, with which result. Each receipt names the one before it by hash, so a missing one shows. [The format](receipts.md) |
| Source | One stream of records in the store: a log file, the receipts of one gateway, the changes in one database. Each source has a certificate of its own |
| Record | One line of a source as the store received it, with its number |
| Collector | The program `escollect`. It reads a source, numbers the records, keeps them on its disk until they are delivered, and sends them to the store |
| Store | The program `evidencestore` and its data. It encrypts the records, chains them and gives out proofs |
| Promise | The store's signed answer to the collector: it has this record and will put it into the chain within a minute at most |
| Chain | The list of links in the store. Each link holds the hash of the one before it, so nothing can be changed in the middle. The store adds a link about once a second while records come |
| Head | The signed state of the chain: how many links it has, and the root of a Merkle tree over them. A head fixes every record under it |
| Time-stamp | The signature of an outside service that a head existed at a certain time |
| Witness | Somebody outside who keeps the heads and can show that the store later signed another history |
| Bundle | A file with a record, or with all records of a window, and all that is needed to check them |
| Store key | The public key of the store. Collectors and auditors know it in advance and check every signature with it |
| Month key | The key that opens the records of one source and one month. When it is destroyed, their bodies are gone for good |
| Rule | A line of the rules file: who may use which model or system, and how much. [Rules](rules.md) |
| Limit | A number in a rule: requests or tokens a day, rows in one action, rows in a window |
| Window | For a rule: the time over which the changed rows of an agent are added up. For a bundle: the stretch of time that it covers |
| Approval | The signed decision of a person about one large change. [Approvals](approvals.md) |
| Private request | A request in which the gateway found private data. On a route with a local model it stays in the office. [Private requests](private-requests.md) |
| Task number | The number of a task in the company's tracker, such as `PAY-142`, that a person typed to the agent. [Task numbers](task-numbers.md) |

## Components

Every program is one binary.

| Program | What it is for | Runs on | Page |
|---|---|---|---|
| `esgate` | The gateway in front of the APIs of the models. Passes the requests of Claude Code, Codex and other clients of the OpenAI API on, and writes signed receipts of who asked what and what came back. Sends private requests to a local model | Linux, Windows | [Gateway](llm-gateway.md) |
| `esmcp` | The MCP server between agents and one PostgreSQL database, one 1C base or one system with an HTTP API: rules, limits, a signed intent before each change and the outcome after it | Linux, Windows | [MCP server](mcp-server.md) |
| `esapprove` | The page where a person allows or denies a large change. It reads the receipts of `esmcp`, shows the exact SQL and signs the decision, which `esmcp` checks | Linux, Windows | [Approvals](approvals.md) |
| `esview` | The manager's page, with a JSON API: who asked the models what, and what agents did in the databases. It checks each receipt with the public key of its writer, and shows each manager their departments | Linux, Windows | [Manager's page](manager-page.md) |
| `esundo` | The operator's undo of an agent's transaction in PostgreSQL, from the rows that the store holds | Linux | [Undo](undo.md) |
| `essetup` | Sets up an employee's machine: Claude Code and Codex use the gateway with that person's token | Windows, Linux | [Employees' machines](employees-machines.md) |
| `escollect` | The collector. Follows log files, reads the log of PostgreSQL or the event log of 1C, and delivers the records. One process can serve several sources | Linux, Windows; macOS if you build it | [Configuration](configuration.md#collector) |
| `evidencestore` | The store | Linux | [Configuration](configuration.md#store) |
| `eswitness` | A witness that signs the heads of a store (C2SP tlog-witness). Somebody other than the store's administrator runs it | Linux | [Witnesses](witnesses.md#cosigning-witnesses-c2sp) |
| `esverify` | The auditor's tool: checks a bundle offline and prints what is proven and what is not | Linux, Windows, macOS | [Bundles](bundles.md) |
| `esreceipt` | Writes and checks receipts, for a gateway of your own | Linux, Windows, macOS | [Receipts](receipts.md) |
| `esme` | A journal of Claude Code and Codex for one person at their own computer, with an undo for files. It needs none of the other programs | Linux, Windows, macOS | [A journal for yourself](esme.md) |

The commands in short. The full list with all options is in [Command line](cli.md).

| Program | Commands |
|---|---|
| `evidencestore`, the server | `init` makes the keys, `serve` runs the store, `restore` brings it back from the copy, `exclude` leaves out a damaged record |
| `evidencestore`, for the operator of a running store | `status`, `statement`, `stamp`, `proof`, `tsa-root`, `keys …`, `sources bind`. They talk to the store over a local socket |
| `evidencestore`, setting up | `dev-setup` makes a demo store in one directory: certificates, both settings files and `init`. `dev-pki` makes demo certificates. `docker init` and `docker add-source` stand behind the [installation in Docker](install.md#in-docker), `host init` and `host add-source` behind the installer for Linux. `seal-statement` prints the text that your organization seals for [the store key](keys.md#a-seal-on-the-store-key) |
| `eswitness` | `init`, `serve`, and `vkey`: the key that auditors give to `esverify -witness-key` |
| `esverify` | Exit code 0 means verified, 1 not verified, 2 a wrong call or an unreadable file ([All exit codes](what-is-proven.md#exit-codes-of-esverify)) |
| `esreceipt` | `keygen`, `pubkey` (also as a JSON Web Key), `sign` (steps on standard input into the receipts file), `verify` (a receipts file, by the rules of the store), `jws` (every receipt as a compact JWS) |
| `esundo` | `check` makes the plan and compares it with the database, `apply` carries it out |
| `esgate` | Without a command it runs the gateway. `users` edits the list of people, `policy` shows what the rules allow a person, `cert` makes a server certificate for an office without a CA, `fingerprint` prepares the company's own lists for the private check, `browser` makes the key of the browser extension |
| `esme` | Without a command it opens the journal. `undo`, `status`, `off` |

Every program prints its version and the commit that it was built from:

```sh
evidencestore version
eswitness version
esreceipt version
esundo version
escollect -version
esverify -version
esmcp -version
esgate -version
esapprove -version
esview -version
essetup -version
esme -version
```

## Where to go next

- **You want to try it**: [Quick start](quick-start.md).
- **You install it for an office**: [Installing](install.md), then [People and tokens](people-and-tokens.md) and [Rules](rules.md).
- **You decide whether to trust it**: [What is proven, and what is not](what-is-proven.md), [Known limitations](limitations.md), [How it was tested](testing.md).
- **You connect a system of your own**: [Describe a system of your own](http-description.md), [Gateway receipts](receipts.md).
- **You check a proof**: [Proof bundles](bundles.md), or [the page in the browser](check-in-browser.md).
