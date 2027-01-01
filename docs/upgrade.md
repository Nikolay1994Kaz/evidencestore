# Upgrade

[← README](../README.md) · [All pages](README.md)

From one release to the next, and back. The settings, the keys, the people, the rules and the receipts stay where they are: an upgrade replaces the programs. What else changes between two releases is in [one table](#what-to-do-between-two-releases).

## On this page

- [Which version runs here](#which-version-runs-here)
- [Before you begin](#before-you-begin)
- [An office server](#an-office-server)
- [The store in Docker](#the-store-in-docker)
- [Installed by hand](#installed-by-hand)
- [The employees' machines](#the-employees-machines)
- [Check that it works](#check-that-it-works)
- [What to do between two releases](#what-to-do-between-two-releases)
- [Going back](#going-back)
- [What a release reads](#what-a-release-reads)

## Which version runs here

| Where | Command |
|---|---|
| An office server on Linux, or a store on a machine of its own | `sudo ./install.sh --status`: the line `programs`. Programs of different releases are listed apart |
| An office server on Windows | `.\install.cmd -Status`: the line `programs` |
| Any program | `esgate -version`, `esmcp -version`, `esverify -version` and so on; the store: `evidencestore version` |
| Docker | `docker compose exec store evidencestore version`, or the tag of the image |

The commit is in the same line. The number of a release is on the page of [releases](https://github.com/Nikolay1994Kaz/evidencestore/releases), with what is new in it.

## Before you begin

1. Read [the table](#what-to-do-between-two-releases) for every release between yours and the new one.
2. Copy the settings and the data, as closed as the originals: they hold keys. An office server on Linux with [a copy every night](backup.md) makes one now with `sudo esbackup now`. The others: stop the services and copy these folders.

   | | Linux | Windows |
   |---|---|---|
   | Office server | `/etc/evidencestore`, `/var/lib/evidencestore` | `C:\ProgramData\evidencestore` |
   | Store in Docker | the folder with `compose.yaml` | |

3. Download the new release and check it: [Linux](install-linux.md#step-1-download-and-check), [Windows](install-windows.md#step-1-download-and-check). Unpack it into a new folder, not over the old one.

**The order.** The store first, then the collectors, soon after it. Auditors use the `esverify` of the same release as the store. The gateway and the servers before databases do not depend on the version of the store.

**A mistake in a file stops the upgrade, not the office.** Before the first service is stopped, each running program checks its settings, the rules and the list of employees as a start would. If something would not be taken, the upgrade names it and ends there.

**What stops, and for how long.** An office with ten servers before databases and systems took half a minute in our runs, and each service was away for 0.2 to 1.8 seconds. The gateway first waits for the answers in progress, up to 30 seconds. A server before a database ends the calls in progress. What the collectors have not sent waits on the disk.

## An office server

On Linux, in the folder of the new release:

```sh
sudo ./install.sh --update
```

The same command on [the store's own machine](install-linux.md#the-store-on-a-machine-of-its-own) updates the store.

On Windows, in PowerShell as administrator, in the folder of the new release:

```powershell
.\install.cmd -Update
```

It prints one line for a step, and then the state of every service:

```text
[1 of 5] the gateway and the manager's page ... done
[2 of 5] desk ... done
[3 of 5] jira ... done
[4 of 5] pg-shop ... done
[5 of 5] the evidence store and the collectors ... done

ok   gateway          https://gate.office.example:8443      last request: just now
ok   manager's page   https://gate.office.example:8096
ok   approvals        https://gate.office.example:8097      last decision: none yet
…
```

A step that does not finish prints everything its installer said, with the reason at the end. On Linux a service that you turned off with `systemctl disable --now` stays off, and the last line names it.

The command takes an office that the separate installers of an earlier release installed as well. With an archive that has no `install.sh`, run the installers one by one without parameters: `install-server.sh`, then `install-mcp.sh --name NAME` for each server, then `install-chat.sh` (on Windows `install-server.ps1` and `install-mcp.ps1 -Name NAME`). Each replaces its programs and keeps the settings.

One program serves all the servers before databases on the machine. When a new version does not take the settings of one of them, the installer puts everything back and names what to correct.

## The store in Docker

`compose.yaml` names the image of its release. On the store's host, in its folder:

```sh
V=https://raw.githubusercontent.com/Nikolay1994Kaz/evidencestore/v0.12.0   # the new release
curl -fsSLo compose.yaml $V/deploy/docker/store/compose.yaml
docker compose up -d
```

Then on each host with a collector the same with the tag in its `compose.yaml`. The data and the keys lie next to the file and stay.

## Installed by hand

The installers leave alone what they did not set up, and an update of the office server passes it by. `--status` names such services in the line `by hand`:

```text
by hand      es-collector, es-store: set up without these installers and not touched by --update (docs/upgrade.md, Installed by hand)
```

1. Put the new programs next to the old ones and check the settings with them:

   ```sh
   ./esgate -config /etc/evidencestore/esgate/gate.json -check
   ./esview -config /etc/evidencestore/esview/view.json -check
   ./esmcp -config /etc/evidencestore/esmcp/pg-shop/mcp.json -check
   ```

   Exit code 0: the new version starts with them. Otherwise the message names the setting.
2. Stop the service, replace the program, start the service.
3. The store and the collectors have no `-check`: `evidencestore serve` and `escollect` refuse a wrong setting at the start, and the message is in their log.

## The employees' machines

Nothing has to change on them unless the table says so. `essetup` can be run again at any time with the same file: it writes the same settings. For [a group policy](group-policy.md) replace `essetup.exe` in the shared folder.

## Check that it works

1. `sudo ./install.sh --status`, or `.\install.cmd -Status`: every service is `ok`, and the version is the new one.
2. A request of one employee, and one call of an agent to a database: both are on [the manager's page](manager-page.md).
3. The store: `evidencestore status -config /etc/evidencestore/store/evidencestore.json` shows a new time-stamp within ten minutes, and no `log_failure` or `chain_failure`.

## What to do between two releases

| To | From the release before it |
|---|---|
| **v0.12.0** | 1. **The chat** stays on the version of Open WebUI that it has, and that version has known security holes: [make a copy of the server](backup.md), then `sudo ./install-chat.sh --image ghcr.io/open-webui/open-webui:v0.14.3`. People sign in once more. Then look once at Settings > Users in the chat: everybody with the role "admin" has to be somebody you know. 2. Run `esgate -config FILE -check`: it names the people whose token opens a page for people and also lies in the settings of an agent ([A manager and their agent](people-and-tokens.md#a-manager-and-their-agent)), and a public mail service taken for the company's domain. 3. If the chat's service on the users file had a database and rules under its own name, its calls now go under the people it names, by their rules ([The databases in the chat](chat.md#the-databases-in-the-chat)). 4. A store on a machine of its own goes first: an earlier one takes the mark of a restore for a broken chain. 5. Take [the alert rules](monitoring.md#alert-rules-for-prometheus) for Prometheus anew if you copied them. 6. The list of the manager's page in PostgreSQL moves to version 7 at its first start. 7. A store in Docker: the `compose.yaml` of v0.12.0 |
| **v0.11.0** | Nothing has to change. Things to know: errors of `execute` come without the values of rows ([What the answer to a change tells](reads.md#what-the-answer-to-a-change-tells)); a server before a database keeps a large state in a second file next to the head of its chain, `<head>.state` ([Receipts, the key and the chain head](mcp-server.md#receipts-the-key-and-the-chain-head)), and scripts that read the output of `keys due` find the fields `scope`, `state` and `due_since`. Installed by hand: take `RestartSec` and `StartLimitBurst` of the gateway, the pages and the servers before databases from [the new units](install-by-hand.md#the-gateway-as-a-systemd-service); the installers write them by themselves. A store in Docker: the `compose.yaml` of v0.11.0 |
| **v0.10.0** | 1. Where agents add rows to tables with `serial` columns, apply the output of `escollect -config FILE -setup-sql` once more: the roles of an earlier release have no right to the sequences, and the `INSERT` is refused. 2. A route of the gateway without a model of your own checks its requests for private data too. They leave as before, and the receipts no longer hold what is private in them; `"private": {"mark": false}` turns this off. 3. The list of the manager's page in PostgreSQL moves to version 6 at its first start: about two minutes for 500,000 requests. 4. A store in Docker: the `compose.yaml` of v0.10.0 |
| **v0.9.0** | 1. `esmcp` takes its limits from [the rules file](rules.md). `action_row_limit`, `window_rows`, `window`, `actions_per_minute` and `max_rows` in its settings are refused at the start, and the message names the rule to write. The installers move them by themselves when run again. 2. The list of the manager's page in PostgreSQL moves to version 4. 3. A store in Docker: the `compose.yaml` of v0.9.0 |
| **v0.8.0** | Receipts of gateways are `receipt/v2`. A source with `"content_type": "receipt/v1"` is refused at the start, and a `data_dir` that holds such receipts (PostgreSQL with `esmcp` and `esundo`, purchases through `esreceipt`) does not carry over: start a new one, with `receipt/v2` in those sources and new receipts files. Everything else carries over. A store in Docker: the `compose.yaml` of v0.8.0 |
| **v0.7.2** | Nothing |
| **v0.7.1** | A store in Docker from v0.7.0: `docker compose -p evidencestore down` once, then `docker compose up -d` with the new `compose.yaml`. The data stays next to it |
| **v0.7.0**, **v0.6.0** | Nothing. The store reads a `data_dir` of v0.5.0 as it is, and collectors of v0.5.0 work unchanged |
| **v0.5.0** | Nothing for a store of v0.4.0. New sources may name a [`subject_field`](configuration.md); once a record with such a label is written, v0.4.0 does not start on that `data_dir` |
| **v0.4.0** | A new installation: this release and all later ones read nothing that v0.3.1 or earlier wrote. See [From v0.3.1 or earlier](#from-v031-or-earlier) |

### From v0.3.1 or earlier

The trees of the chain and its heads are made another way since v0.4.0. The store refuses the older `data_dir` and says why. Set up a new one:

1. Let every collector deliver what it holds to the old store. Keep that store's directory with its programs: only they read it.
2. A new `data_dir`, new directories of the keys, and a new place for the copy and for the witness. The new chain starts at link 1, and in the old place its heads would read as a second version of the old chain.
3. Give each collector an empty `spool_dir` and the public key of the new store as `store_key`. Without `from_start` it reads from the end of its log; with it, the whole log goes to the new store once more.
4. `chain.promise_mmd` has to be from 55 seconds plus two ticks of the chain up to a minute, and `chain.tick` at most 2.5 seconds: the store refuses other values at the start.

## Going back

Stop the service, put the old program back, start the service. On an office server run the installers of the old release from its folder. What each part keeps in its files decides whether the old version can read them:

| Part | Back from v0.12.0 to v0.11.0 | To know |
|---|---|---|
| The gateway, the page of approvals, the collectors, the store | yes | The formats are the same. First take off the settings that v0.11.0 does not know: [From a later release to v0.11.0](#from-a-later-release-to-v0110). A store that holds the mark of a restore stays on v0.12.0: an earlier one takes it for a broken chain |
| A server before a database, 1C or an HTTP system | yes | v0.10.0 and earlier do not read `<head>.state`. They count the state anew from the receipts file, so the limits hold. The first call waits meanwhile: some minutes when the file has hundreds of megabytes. Actions in receipts files that were renamed are then not counted in the limits |
| The chat | yes | It stays on Open WebUI 0.14.3: the version before does not open its database any more. The installer of v0.11.0 works with it, and the page loads from any site again |
| The manager's page, list in memory | yes | |
| The manager's page, list in PostgreSQL | to the same version of the tables only | An older `esview` refuses tables of a newer version. The list is made from the receipts: name an empty database, and the page fills it again |

The way back over v0.9.0 takes the limits of `esmcp` from its settings again: keep the copy from [before you began](#before-you-begin).

### From a later release to v0.11.0

v0.11.0 refuses a setting that it does not know. Its installer stops the services first and only then finds the setting, and they stay down. So take off what v0.11.0 does not have, with the installers you have now. Then run the old ones:

| What the server has | Before you go back |
|---|---|
| The chat works with databases ([The databases in the chat](chat.md#the-databases-in-the-chat)) | `sudo ./install-chat.sh --no-database pg-shop`, with every database of the chat |
| The office's own model answers while the cloud is down | `sudo ./install-chat.sh --no-local-when-down`. Where the agents have it too: `sudo ./install-server.sh --no-local-when-down` |
| People sign in to the chat with the company's account | `sudo ./install-chat.sh --no-sso`. v0.11.0 has no such sign-in: it opens the passwords of the chat by itself, and says nothing |
| Graphs ([Graphs](graphs.md)) | Delete the line `"metrics_listen"` in `/etc/evidencestore/esmcp/*/mcp.json` and in `/etc/evidencestore/esapprove/approve.json` |
| The manager's page keeps its list in PostgreSQL | Name an empty database in its settings: the page fills it again |

The installers of the later releases ask the program they bring before they stop anything. If it does not know a setting, they say which one, and nothing is stopped.

## What a release reads

| Data | Written by | Read by |
|---|---|---|
| `data_dir` of the store | v0.4.0 and later | The same release and every later one. An older one, unless a newer one has written a record in a new format |
| Gateway receipts `receipt/v2` | v0.8.0 and later | v0.8.0 and later |
| Bundles of evidence | a store of any release | The `esverify` of the same release. A bundle of another version is refused with the version named ([Versions](bundles.md#versions)) |

The store never changes the records it has. A release that adds a format writes new records in it and reads the old ones as they are.

## See also

- [Release notes](https://github.com/Nikolay1994Kaz/evidencestore/releases): what is new in each release.
- [Install on Linux](install-linux.md), [on Windows](install-windows.md), [in Docker](install-docker.md).
- [Configuration](configuration.md): every setting of the store and the collector.
