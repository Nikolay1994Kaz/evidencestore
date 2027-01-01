# Documentation

[← README](../README.md)

Every page, by what you want to do. New here? Read [How it works](how-it-works.md) first: it explains the parts and the words that all other pages use.

**[Start](#start)** · **[Install and run](#install-and-run)** · **[The models](#what-people-ask-the-models)** · **[Agents in your systems](#agents-in-your-systems)** · **[Evidence](#evidence)** · **[Reference](#reference)** · **[Quality](#quality)** · **[The project](#the-project)**

## Start

| Page | What is in it |
|---|---|
| [The demo](demo.md) | The manager's page over the journal of a made-up office, in your browser |
| [Quick start](quick-start.md) | Five trials on your own machine, the first one in a minute |
| [How it works](how-it-works.md) | The three layers, the life of one action, what runs where, the glossary |
| [A journal for yourself](esme.md) | `esme`: what your own agents did on your computer, and an undo for files |

## Install and run

| Page | What is in it |
|---|---|
| [Install](install.md) | Which way to take, and what goes on which machine |
| [Install on Linux](install-linux.md) | The office server in one command: questions, an answers file, certificates, updates |
| [Install on Windows](install-windows.md) | The same on Windows |
| [Install in Docker](install-docker.md) | The store and its collectors, the gateway and the manager's page |
| [Install by hand](install-by-hand.md) | Each part without an installer, with systemd and as a Windows service |
| [Employees' machines](employees-machines.md) | `essetup`: Claude Code and Codex behind the gateway |
| [Many Windows machines](group-policy.md) | The same through a group policy |
| [People and tokens](people-and-tokens.md) | Who is on the list, what they may use, agents that work at night |
| [Back up the office server](backup.md) | A copy every night in one command, and a new server from it in another |
| [Upgrade](upgrade.md) | From one release to the next, and back |
| [Monitoring](monitoring.md) | What to watch, the metrics, ready alert rules |
| [Graphs](graphs.md) | The same numbers in Grafana, set up by the installer |
| [Troubleshooting](troubleshooting.md) | What you see, why, what to do |

## What people ask the models

| Page | What is in it |
|---|---|
| [The gateway](llm-gateway.md) | What it does and promises, and a trial on one machine |
| [Settings of the gateway](gateway-settings.md) | Every setting of `gate.json`, routes, limits, memory |
| [Private requests](private-requests.md) | What counts as private, and a model of your own for it |
| [The company's chat](chat.md) | Open WebUI behind the gateway: its assistant that works with your databases, sign-in with the company's account |
| [The browser](browser.md) | What people send on AI sites |
| [Observation](observation.md) | A journal without the gateway in the way |
| [Receipts of the gateway](gateway-receipts.md) | What is written about a request, and a bundle for one employee |
| [Task numbers](task-numbers.md) | Requests under the number of a task |

## Agents in your systems

| Page | What is in it |
|---|---|
| [The MCP server](mcp-server.md) | `esmcp`: over the network or next to the agent, how Claude Code and Codex connect, all settings |
| [Rules](rules.md) | Who may read and change what, how many rows, how often |
| [What agents read](reads.md) | A receipt for each read, and a limit on how much |
| [Approval by a person](approvals.md) | The page where a large change waits for a yes |
| [PostgreSQL](postgres.md) | What is promised, the trust boundary, a trial in Docker |
| [The collector's PostgreSQL input](postgres-collector.md) | Changes from the log of the database, and the alerts |
| [A PostgreSQL cluster](postgres-cluster.md) | Failover, switchover, Patroni |
| [Undo](undo.md) | `esundo`: takes back what an agent's transaction did |
| [Systems with an HTTP API](http.md) | Jira, trackers, CRMs, shops: the ready descriptions |
| [Describe a system of your own](http-description.md) | The file that says what an agent sees and may change |
| [1C:Enterprise](1c.md) | A 1C base, through a small extension |
| [The manager's page](manager-page.md) | Requests, actions, reads: who did what, live |

## Evidence

| Page | What is in it |
|---|---|
| [What is proven, and what is not](what-is-proven.md) | Every claim with its conditions, and the exit codes of `esverify` |
| [Proof bundles](bundles.md) | One record, a window of time, one person, one action |
| [Check a proof in the browser](check-in-browser.md) | For an auditor without a terminal |
| [Witnesses](witnesses.md) | Who keeps the store's administrator honest |
| [Copy, restore and the witness](copy-and-witness.md) | A copy of the store on another disk or in S3, and the way back |
| [Keys and retention](keys.md) | The keys, their copies, and forgetting on schedule |
| [Revoked TSA certificates](revoked-tsa.md) | When the key of a time-stamp service is stolen |
| [Gateway receipts](receipts.md) | The format of a receipt, for a gateway of your own |
| [Pipelock](pipelock.md) | The journal of another agent gateway |
| [Purchases by AI agents](purchases.md) | Evidence for a dispute about a purchase |

## Reference

| Page | What is in it |
|---|---|
| [Commands](cli.md) | Every program, its flags and exit codes |
| [Configuration](configuration.md) | Every setting of the store and the collector |
| [Settings of the gateway](gateway-settings.md) | Every setting of `gate.json` |
| [Settings of the MCP server](mcp-server.md#the-settings-file) | Every setting of `mcp.json` |
| [Rules](rules.md) | Every field of `rules.json` |

## Quality

| Page | What is in it |
|---|---|
| [Benchmarks](benchmarks.md) | What the layer costs, how much it carries, what happens in a failure |
| [How it was tested](testing.md) | The methods, what was checked on real systems, what is not tested |
| [Testing log](testing-log.md) | Every run by date, with what it found |
| [Known limitations](limitations.md) | What it does not do, or only in part |

## The project

| Page | What is in it |
|---|---|
| [Development](development.md) | Build, test, add a system description, propose a change |
| [Release notes](https://github.com/Nikolay1994Kaz/evidencestore/releases) | By version; what is on master only: [unreleased](releases/unreleased.md) |
| [Security policy](../SECURITY.md) | How to report a vulnerability |
| [Working notes](dev/) | In Russian: the [map of the code](dev/ARCHITECTURE.md), the [decisions](dev/DECISIONS.md) with their reasons, every [finding](dev/FINDINGS.md) |
