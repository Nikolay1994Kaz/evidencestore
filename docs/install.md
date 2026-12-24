# Install

[← README](../README.md) · [All pages](README.md)

This page helps you choose the way to install, and says where each part belongs.

## On this page

- [Choose your way](#choose-your-way)
- [What goes where](#what-goes-where)
- [Check a download](#check-a-download)
- [With the office server, in one run](#with-the-office-server-in-one-run)
- [A store host](#a-store-host)
- [A collector host](#a-collector-host)
- [A collector host on Windows](#a-collector-host-on-windows)
- [A witness host](#a-witness-host)
- [In Docker](#in-docker)
- [See also](#see-also)

## Choose your way

| You want | Way | Time |
|---|---|---|
| To see what a proof is | [Quick start](quick-start.md): one `docker run` | A minute |
| The AI of an office under control: a gateway, databases, approvals, a page for managers, the store | [Linux](install-linux.md) or [Windows](install-windows.md), one command that asks what you need | Half an hour |
| The logs of your hosts in a store nobody can rewrite quietly | [Docker](install-docker.md#the-store-and-its-collectors), or [by hand with systemd](install-by-hand.md) | An hour |
| A journal of your own agents on your own computer | [`esme`](esme.md): one program | A minute |
| Only to check a proof somebody gave you | [In the browser](check-in-browser.md), or `esverify` from a [release](https://github.com/Nikolay1994Kaz/evidencestore/releases/latest) | A minute |

Linux or Windows for the office server? Take Linux when you can choose. The chat, the evidence store and the undo of an agent's action run on Linux only. A Windows server takes the rest: the gateway, the manager's page, the servers before databases, 1C and other systems, and approvals. Its receipts can go to a store on a Linux machine.

## What goes where

```mermaid
flowchart LR
  subgraph machines ["Employees' machines"]
    A["Claude Code, Codex"]
  end
  subgraph office ["Office server"]
    G["esgate"]
    M["esmcp"]
    P["esapprove, esview"]
    C["escollect"]
  end
  subgraph other ["Another machine"]
    S[("evidencestore")]
  end
  A --> G --> L["Models: the cloud's<br/>or your own"]
  A --> M --> D[("Databases,<br/>1C, Jira")]
  G & M --> P
  G & M --> C --> S
  %% The empty node at the end keeps GitHub's buttons off the last box.
  D ~~~ Z[" "]
  style Z fill:none,stroke:none
```

| Machine | Programs | Who administers it |
|---|---|---|
| Employees' machines | `essetup` once, to set up Claude Code and Codex | The office |
| Office server | `esgate`, `esview`, `esmcp`, `esapprove`, `escollect` | The office |
| The store | `evidencestore` | Better somebody else than the office server's administrator |
| A witness | `eswitness` | Not the store's administrator |
| An auditor's computer | `esverify`, or a page in a browser | The auditor |

For a start everything but the witness stands on one server. The store on a machine of its own closes one hole: whoever is root on the office server can delete a store that is there. The proof then still shows every change, but there is nothing left to prove.

## Check a download

Every release has a file `SHA256SUMS` and an attestation: a statement signed by GitHub that a file was built by the project's CI from the source code of its tag.

```sh
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify evidencestore-office-linux-amd64.tar.gz --repo Nikolay1994Kaz/evidencestore
```

The first command shows that the file came whole. The second shows where it was built, and needs the [GitHub CLI](https://cli.github.com).

With Go 1.26.12 or newer you can build the programs yourself: `go install github.com/Nikolay1994Kaz/evidencestore/cmd/...@latest`, or `scripts/release.sh dist` in a clone, which builds every program for every system and puts the installers next to them.

## With the office server, in one run

`sudo ./install.sh` on Linux installs the store with everything else, and `install-store.sh` adds it to a server that is there: the store, the collectors of all receipts and, for PostgreSQL, the rows before and after each change with the undo.

Full page: [Install on Linux](install-linux.md#the-store-the-collectors-and-the-undo). The store on a machine of its own: [three steps](install-linux.md#the-store-on-a-machine-of-its-own).

## A store host

The store by hand, as a systemd service: the user, the folders, the certificates, `init`, the unit.

Full page: [Install by hand](install-by-hand.md#a-store-host).

## A collector host

One service for each source, or one for several. Full page: [Install by hand](install-by-hand.md#a-collector-host).

## A collector host on Windows

The collector reads logs on Windows too, as a Windows service under an account of its own. Full page: [Install by hand](install-by-hand.md#a-collector-host-on-windows).

## A witness host

Somebody other than the store's administrator runs it. Full page: [Install by hand](install-by-hand.md#a-witness-host).

## In Docker

The store on one host and a collector on each host with a log, from the image `ghcr.io/nikolay1994kaz/evidencestore`. Full page: [Install in Docker](install-docker.md#the-store-and-its-collectors).

## See also

- [Upgrade](upgrade.md): from one release to the next, and back.
- [Employees' machines](employees-machines.md) and [Group policy](group-policy.md).
- [Configuration](configuration.md) of the store and the collector, [Settings of the gateway](gateway-settings.md), [The server of an MCP](mcp-server.md).
- [Monitoring](monitoring.md) and [Troubleshooting](troubleshooting.md).
