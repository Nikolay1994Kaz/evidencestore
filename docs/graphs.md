# Graphs

[← README](../README.md) · [All pages](README.md)

This page is for the administrator of the office server. It says how to see the numbers of evidencestore as graphs in Grafana: how many requests and changes there are, how long the models answer, what the rules stopped, how much disk is left. The pages come ready, and every graph can be changed on the screen: its period, its breakdown, its query.

![The page Office: overview. In the tiles: all programs run, the cloud answers, three requests wait for a decision, 15 percent of the disk is free, no private data went to the cloud. Then 3,327 requests to the models, 70 percent of them answered by the office's own model, 8,364 changes made by agents and 4,126 stopped by the rules. Below are graphs of the requests and of the changes minute by minute, of the time people wait for an answer, and a table of the programs with their state. Two red bands, two minutes each, mark when the cloud did not answer](assets/graphs.png)

Twenty minutes of a working day played on a test stand. In the first red band one model of the cloud was overloaded, and the office's own model answered in its place. In the second the cloud could not be reached at all, and the own model answered everything.

## On this page

- [What the pages show](#what-the-pages-show)
- [Set the graphs up](#set-the-graphs-up)
- [Change what a graph shows](#change-what-a-graph-shows)
- [Let other people in](#let-other-people-in)
- [How to read the numbers](#how-to-read-the-numbers)
- [Add targets and settings of your own](#add-targets-and-settings-of-your-own)
- [When you have Prometheus or Grafana already](#when-you-have-prometheus-or-grafana-already)
- [On Windows](#on-windows)
- [Where everything is](#where-everything-is)
- [If something goes wrong](#if-something-goes-wrong)

## What the pages show

| Page | Questions it answers |
|---|---|
| Office: overview | Does every program run? Does the cloud answer? Does something wait for a person? Did private data leave? Is the disk filling up? |
| Requests to models | How many requests went to the cloud and how many to your own model? How long did people wait until the answer began, and until it ended? How long is [the queue to your own model](gateway-settings.md#the-queue-to-your-own-model)? How many tokens did it take? What private data went to the cloud, and what went as [labels](private-requests.md#labels-in-place-of-private-data)? Whom did the gateway refuse, and why? |
| Actions of agents | What did the agents change in each system, how many rows, and what did the rules stop? How long do requests wait for a person's decision? |
| Evidence store | Is the chain intact? When was the last time-stamp? Does every source send its records? |

**There are no names of people here.** The numbers name servers, routes and tools. Who asked what, and who changed what, is on [the manager's page](manager-page.md), where each manager sees their own departments. The graphs know no departments: whoever is let in sees the numbers of the whole office.

**The graphs prove nothing.** They are for the daily work. The evidence is the signed receipts and [the store](what-is-proven.md).

## Set the graphs up

You need the office server ([Install on Linux](install-linux.md)), Docker on it, about 1.5 GB of disk for two images and about 700 MB of memory.

Run the installer again and say yes to the graphs:

```sh
sudo ./install.sh
```

Or add a section to the answers file and run it with `--answers`:

```ini
[monitoring]
language = en
```

Or run the one script it calls:

```sh
sudo ./install-monitoring.sh --language en
```

At the end the installer prints the address and the password of the administrator, once:

```text
The graphs:        https://gate.office.example:8098   log: journalctl -u esgrafana
Sign in as:        admin, password (shown only now; change it after the first sign-in): …
```

Open the port 8098 in the firewall to the machines of those who look at the graphs, and to no others.

What the installer does:

1. It switches the page of numbers on in every program that has none, on 127.0.0.1 only, and restarts these programs. That takes about a second for each, and longer for a large store. A program that is stopped stays stopped.
2. It starts [VictoriaMetrics](https://victoriametrics.com), which reads these pages every 15 seconds and keeps the numbers for 90 days. It speaks the query language of Prometheus. It listens on 127.0.0.1 and asks for a password, so that no other program of the machine can read or change the numbers.
3. It starts [Grafana](https://grafana.com) over HTTPS with the certificate of the server, and gives it the four pages.

Nothing goes outside: Grafana sends no reports, asks for no updates and loads no extensions. Only the two images are downloaded, from Docker Hub. A machine without the internet can take them from a registry of your own (`--grafana-image`, `--metrics-image`) or from a file (`docker load`).

A server you add later with `install.sh` appears on the graphs by itself. After a server added with `install-mcp.sh`, run `sudo ./install-monitoring.sh`. `sudo ./install.sh --status` says whose numbers are missing:

```text
ok   graphs           https://gate.office.example:8098
ok   their numbers

graphs       10 of 10 programs give their numbers
```

## Change what a graph shows

- **The period** is at the top right: the last hour, a day, a month, or any dates. Drag across a graph to look closer.
- **The breakdown** is at the top left: one route of the gateway, one system, one source.
- **The step** is next to it: how much time one bar covers, from a minute to a week. "Auto" divides the period into about seventy bars.
- **One line only:** click its name under the graph. Ctrl and a click add another.
- **The query itself:** open the menu of a graph (three dots) and press Edit. Change it and see the result at once. A viewer can do this too: the change stays on their screen and is not saved.
- **A question of your own:** open Explore in the menu on the left and write a query. All the numbers are listed in [Monitoring](monitoring.md).

The ready pages cannot be overwritten, because an update brings new ones in their place. To keep a change, save the page as a copy. Your copies stay through updates.

Some queries to begin with:

| Question | Query |
|---|---|
| Which tools do agents call most? | `topk(5, sum by (system, tool) (increase(esmcp_calls_total[$__range])))` |
| How many requests an hour go to the cloud? | `sum(increase(esgate_requests_total{to="cloud"}[1h]))` |
| Is one system slower than it was? | `histogram_quantile(0.9, sum by (le) (rate(esmcp_call_seconds_bucket{system="jira"}[$__rate_interval])))` |
| How many changes did people deny this week? | `sum(increase(esapprove_decisions_total{decision="denied"}[7d]))` |

## Let other people in

In Grafana, under Administration > Users and access > Users, press New user.

| Role | What the person can do |
|---|---|
| Viewer | Look at every page and try queries without saving |
| Editor | Also make and save pages of their own |
| Admin | Also let people in. For the administrators of this server only |

**Nobody changes the numbers here,** the administrator included: the pages only ask for them. Grafana also has a way to its data source past the pages, and VictoriaMetrics takes and deletes numbers there. The installer closes it.

Take a person off the list when they leave. Their token of the office server has nothing to do with Grafana, and `esgate users revoke` does not close it.

## How to read the numbers

- **They are at most 15 seconds old** when the page asks for them. The page asks every 30 seconds; the choice is at the top right.
- **A bar** counts what came during one step from its left edge on. The last bar is not complete yet: it grows until its step ends. Bars begin and end at whole steps, so at the two ends of a period they may count a little more than the tile above them.
- **A stopped program is shown as stopped,** and its line has a gap for that time. The counters go on from zero after a start, and the graphs take that into account.
- **"Half" and "9 of 10"** on the graphs of time mean: half of the answers were faster than this, nine of ten were faster than this. The time is estimated from ranges, so read it as "about 5 seconds", not as "4.7 seconds".
- **The time of an answer** is measured from the request to the last word of the answer. A long answer takes long.
- **The time until an answer begins** is measured from the request to the first word, thought or call of a tool. People judge a model by it. When it grows and the length of the answers does not, the model is slow or busy.
- **The graph of the queue** is empty until you [set a limit](gateway-settings.md#the-queue-to-your-own-model) for the office's own model. The queue is then in the gateway. Without a limit the model server queues by itself, and the wait shows only as a late beginning of the answer.
- **`/otel` and `/browser`** among the routes are requests that went past the gateway: the [programs](observation.md) and the [browsers](browser.md) of the employees tell about them. They have no time of an answer.
- **The time of a call to a system** does not include the wait for a person's decision. That wait has a graph of its own.
- **Tokens** are those the model itself reported. An answer cut off in the middle has none.
- **No data** on a graph means that nothing of the kind has happened in this period, or that no program here counts it.
- **A dash (—)** in a tile means that there is no number: the program does not run, or VictoriaMetrics did not answer. When nothing happened, the tile says 0.

## Add targets and settings of your own

Two files are yours, and the installer never touches them.

**`/etc/evidencestore/monitoring/metrics/own.yml`**: more programs to read, in the format of `scrape_configs` of Prometheus. It is read again within half a minute after a change. For example, an [evidence store on a machine of its own](install-linux.md#the-store-on-a-machine-of-its-own): give it `"metrics_listen": "10.0.0.7:9464"` in its settings, let its firewall admit only the office server, and write here:

```yaml
- job_name: evidencestore-store
  static_configs:
    - targets: ["10.0.0.7:9464"]
      labels: {job: evidencestore}
```

**`/etc/evidencestore/monitoring/extra.env`**: settings of Grafana, one `NAME=value` a line, [under these names](https://grafana.com/docs/grafana/latest/setup-grafana/configure-grafana/). For example, a mail server for Grafana's own alerts. Then:

```sh
sudo systemctl restart esgrafana
```

People are told about an action that waits, and about private data in the cloud, by the programs themselves: [Tell people](monitoring.md#tell-people). Grafana is not needed for that.

## When you have Prometheus or Grafana already

```sh
sudo ./install-monitoring.sh --pages-only
```

This switches the pages of numbers on and writes the list of the programs, a file for each, to `/etc/evidencestore/monitoring/programs`. It installs nothing and needs no Docker. For Prometheus or VictoriaMetrics on the same machine, add under `scrape_configs`:

```yaml
- job_name: evidencestore
  file_sd_configs:
    - files: ["/etc/evidencestore/monitoring/programs/*.json"]
```

For Prometheus on another machine, give the programs an address of the internal network instead of 127.0.0.1 ([Switch the metrics on](monitoring.md#switch-the-metrics-on)).

In your Grafana, close the way past the pages too, with `data_source_proxy_whitelist = none.invalid:1` in the section `[security]`, if no other data source needs it. Otherwise a viewer can add numbers to VictoriaMetrics and delete them.

Import the files of the folder `monitoring/en` or `monitoring/ru` of the release: Dashboards > New > Import. Grafana asks which data source has the numbers: name your Prometheus or VictoriaMetrics. Prometheus must be 2.33 or later.

The counts of Prometheus are estimates, because it stretches a count to the edges of the period. So a tile may say 19 or 21 where VictoriaMetrics says 20.

## On Windows

The installer for Windows sets no graphs up. The gateway and the manager's page have their pages of numbers there, at `127.0.0.1:9466` and `127.0.0.1:9467`. For the servers and the page of approvals add `metrics_listen` to their settings ([Switch the metrics on](monitoring.md#switch-the-metrics-on)). Read them with a Prometheus you have, or with VictoriaMetrics, which has a build for Windows, and import the pages from the folder `monitoring` of the release's archive into your Grafana.

## Where everything is

| What | Where |
|---|---|
| Services | `esmetrics` (VictoriaMetrics) and `esgrafana` (Grafana), each a container of Docker under systemd |
| Settings | `/etc/evidencestore/monitoring` |
| The numbers | `/var/lib/evidencestore/monitoring/metrics` |
| People and pages of Grafana | `/var/lib/evidencestore/monitoring/grafana` |
| Logs | `journalctl -u esgrafana`, `journalctl -u esmetrics` |

Both containers run as the user `esmonitor`, without any rights of the system, with a disk they can only read, except for their folder with data. Grafana reads the certificate of the server. Neither sees receipts, keys, or the list of people.

**Copies.** The nightly [copy of the server](backup.md) takes the settings, the people and the pages of Grafana. It leaves the numbers out: on a server from a copy the graphs start anew.

**Space.** An office with ten servers for agents has about 1,500 series, which take about 7 MB a day, so about 0.6 GB in 90 days. When less than 1 GB is left on the disk, VictoriaMetrics stops writing: the last space is for the receipts.

**Settings of the installer:**

| Parameter | Setting in `[monitoring]` | What it is |
|---|---|---|
| `--language` | `language` | `en` or `ru`: the pages and Grafana itself |
| `--port` | `port` | The HTTPS port, 8098 by default, 1024 or higher |
| `--name` | `name` | How browsers call the page; the first name of the server by default |
| `--retention` | `days` | How many days the numbers are kept, 90 by default |
| `--new-password` | | A new password for the administrator |
| `--grafana-image`, `--metrics-image` | | Images from a registry of your own |
| `--pages-only` | | Only the pages of numbers, for a Prometheus of your own |
| `--remove` | | Deletes the two services. The numbers, the people and the settings stay |

## If something goes wrong

| What you see | Why | What to do |
|---|---|---|
| The password is lost | It was shown once | `sudo ./install-monitoring.sh --new-password` |
| `the port 8098 is taken` | Another program has it | `--port 8099`, or any that is free |
| `the image … is not pulled` | The machine does not reach Docker Hub | Take the image from a registry of your own, or load it with `docker load` |
| `refuses its settings with a page of numbers … older than this script` | The programs are of an earlier release | `sudo ./install.sh --update`, then the same command |
| `… is stopped, and its settings do not suit it` | The service is stopped, and there is a mistake in its settings | Nothing, if you do not need it. Otherwise correct the settings and run the same command |
| `… works on what it read earlier, and would not start again with its files as they are now` | There is a mistake in a settings file, in the rules or in the list of employees, made by hand while the program ran | Correct what the message names, then the same command. Nothing was stopped |
| The browser warns about the certificate | Its CA was made by the installer | The same as for the manager's page: [The server's certificate](install-linux.md#the-servers-certificate) |
| `the numbers of jira do not come` in the status | The server was added without `install.sh`, or its page was switched off by hand | `sudo ./install-monitoring.sh` |
| A page shows dashes (—) and "No data" everywhere | VictoriaMetrics does not run, or Grafana cannot reach it | `sudo ./install.sh --status`, then `journalctl -u esmetrics` |
| The tile "Programs" is red | One of them does not answer | The table at the bottom of the same page names it |

## See also

- [Monitoring](monitoring.md): every number and what it means, alert rules, logs
- [The manager's page](manager-page.md): who did what
- [Benchmarks](benchmarks.md): how much the programs take
