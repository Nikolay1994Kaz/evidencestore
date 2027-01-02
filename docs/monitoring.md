# Monitoring

[← README](../README.md) · [All pages](README.md)

This page is for the administrator who keeps evidencestore running. It says how to have people told when something needs them, which pages and logs the programs have, what to alert on, and what the numbers mean. The alert rules for Prometheus are ready to copy. The same numbers as graphs, set up by the installer: [Graphs](graphs.md).

## On this page

- [Tell people](#tell-people): a message to Telegram, Slack or your own address
- [What each program offers](#what-each-program-offers)
- [Switch the metrics on](#switch-the-metrics-on)
- [Alert rules for Prometheus](#alert-rules-for-prometheus)
- [The store](#the-store): [what to alert on](#what-to-alert-on), [when the store stops writing](#when-the-store-stops-writing), [what `status` shows](#what-status-shows), [its metrics](#metrics-of-the-store)
- [The collector](#the-collector)
- [The gateway for AI models](#the-gateway-for-ai-models)
- [The manager's page](#the-managers-page)
- [The servers before databases and systems](#the-servers-before-databases-and-systems)
- [The page of approvals and the witness](#the-page-of-approvals-and-the-witness)
- [Logs](#logs)
- [What is normal](#what-is-normal)
- [If something goes wrong](#if-something-goes-wrong)

## Tell people

Some things need a person soon: an action that waits for a decision, a change whose outcome is not known, a change of a database that came past the servers, private data that went to a cloud model, a cloud that does not answer. The programs write about them to a Telegram chat, to Slack or to an address of your own. Until you name one, nobody is told, and people learn of a request only from the agent and from the page of approvals. The status of the installer says so:

```text
alerts       nobody is told of an action in jira, pg-shop that waits for a person: docs/monitoring.md, Tell people
```

You name the target once, in the settings of the gateway. The installers give it to every server and collector that has none of its own.

1. Make a bot with @BotFather in Telegram and add it to the chat of the people who decide. In Slack, Mattermost or Rocket.Chat, make an incoming webhook.
2. Add the section `notify` to the settings of the gateway, `/etc/evidencestore/esgate/gate.json` or `C:\ProgramData\evidencestore\esgate\gate.json`, next to the other keys:

   ```json
   "notify": {
     "page": "https://gate.office.example:8096/",
     "to": [{"type": "telegram", "token": "123456:ABC-example", "chat": "-1001234567890"}]
   }
   ```

   For a webhook the target is `{"type": "slack", "url": "https://hooks.slack.com/services/T000/B000/example"}`, for an address of your own that takes JSON `{"type": "json", "url": "https://alerts.office.example/hook"}`. There may be several.
3. Send a test message:

   ```sh
   sudo -u esgate /usr/local/bin/esgate -config /etc/evidencestore/esgate/gate.json -notify-test
   ```

4. Restart the gateway and let the installer give the target to the others:

   ```sh
   sudo systemctl restart esgate
   sudo ./install.sh --update
   ```

On Windows the last two steps, in PowerShell as administrator:

```powershell
& "C:\Program Files\evidencestore\esgate.exe" -config C:\ProgramData\evidencestore\esgate\gate.json -notify-test
Restart-Service esgate
.\install.cmd -Update
```

The status then ends with `alerts       to telegram`. Who writes about what:

| What needs a person | Who writes | All its settings |
|---|---|---|
| Private data in a request to a cloud model | The gateway | [Alerts of the gateway](gateway-settings.md#alerts) |
| A model API that has not answered for a minute, and later that it answers again | The gateway | The same |
| In 1C or an HTTP system: an action that waits, an outcome that is not known, an agent stopped at a limit | The server before it | [Alerts of a server](http.md#alerts) |
| In PostgreSQL: the same, and a change past the server | The collector of the database's log | [Alerts of the collector](postgres-collector.md#alerts) |
| The nightly copy of the server could not be made | The copy itself, to the targets of the gateway | None of its own: [Is the last copy good](backup.md#is-the-last-copy-good) |

- **A database needs its collector.** The installer sets it up when the evidence store keeps the changes of the database (`keep_changes = yes`). On Windows it does not: there the collector is [set up by hand](postgres-collector.md). `--status` knows only the collectors the installer set up. One set up by hand tells people all the same, but its database is named there as silent.
- **A target of its own stays.** The installers add what is missing and do not touch a `notify` that is there. A new token of the bot therefore goes into each file that names it.

## What each program offers

| Program | Metrics page | Usual address | Health check |
|---|---|---|---|
| The store, `evidencestore` | yes | `127.0.0.1:9464` | `evidencestore status` |
| The collector, `escollect` | yes, one page for all its sources | `127.0.0.1:9465` | The store watches it: `evidencestore_source_contact_lost` |
| The gateway, `esgate` | yes | `127.0.0.1:9466` | `GET /healthz` on its main address |
| The manager's page, `esview` | yes | `127.0.0.1:9467` | Its metrics page |
| The approval page, `esapprove` | yes | `127.0.0.1:9468` | Its metrics page |
| The MCP server, `esmcp` | yes, when it runs over the network | `127.0.0.1:9471` and up, one for each server | `GET /healthz` on its main address |
| The witness, `eswitness` | no | | The store watches it: `evidencestore_cosigner_…` |

The metrics are at `/metrics` in the Prometheus text format. A program that is down shows no page at all.

`/healthz` answers `ok` and needs no token:

```sh
curl https://gate.office.example:8443/healthz
```

```
ok
```

## Switch the metrics on

Without `metrics_listen` a program has no metrics page. The installer of the office server sets it for the gateway and the manager's page.

**On Linux one command switches all of them on**, and with it come [graphs in Grafana](graphs.md):

```sh
sudo ./install-monitoring.sh                # the metrics pages, VictoriaMetrics and Grafana
sudo ./install-monitoring.sh --pages-only   # the pages and a list of them, for a Prometheus of your own
```

By hand, or on Windows:

1. Add the address to the settings file of the program. In a collector's file with a `sources` list it stands at the top, once for all sources:

   ```json
   "metrics_listen": "127.0.0.1:9464"
   ```

2. Restart the program.
3. Read the page on the same machine:

   ```sh
   curl -s http://127.0.0.1:9464/metrics | grep evidencestore_up
   ```

   ```
   # HELP evidencestore_up 1 while the store runs
   # TYPE evidencestore_up gauge
   evidencestore_up 1
   ```

4. Name the pages in `prometheus.yml`:

   ```yaml
   scrape_configs:
     - job_name: evidencestore
       static_configs:
         - targets: ["127.0.0.1:9464"]
     - job_name: escollect
       static_configs:
         - targets: ["127.0.0.1:9465"]
     - job_name: esgate
       static_configs:
         - targets: ["127.0.0.1:9466"]
     - job_name: esview
       static_configs:
         - targets: ["127.0.0.1:9467"]
     - job_name: esapprove
       static_configs:
         - targets: ["127.0.0.1:9468"]
     - job_name: esmcp
       static_configs:
         - targets: ["127.0.0.1:9471"]
           labels: {system: jira}
         - targets: ["127.0.0.1:9472"]
           labels: {system: pg-shop}
   ```

   The label `system` is the name of the server. The alert rules and [the ready pages of Grafana](graphs.md) use it to say which server is down.

**Who can read the pages.** They have no password and no TLS. Keep them on `127.0.0.1` when Prometheus runs on the same machine. Otherwise use an address of the internal network, and let the firewall admit only the Prometheus server. The pages name sources, routes, servers, tools, witnesses and the targets of alerts. They name no people and hold no text of a request.

**In Docker** the page has to listen on all addresses of the container: `"metrics_listen": "0.0.0.0:9464"`. Publish the port on the host only, with `"127.0.0.1:9464:9464"` under `ports` in `compose.yaml`.

**Counters** (`…_total`) count from the start of the program. Prometheus copes with a counter that starts again at zero.

## Alert rules for Prometheus

Save this as `evidencestore.rules.yml` and name it under `rule_files` in `prometheus.yml`. `promtool check rules evidencestore.rules.yml` checks the file.

Change it to fit your installation first:

- **Delete the rules for what you do not use.** `StoreNoTimestamp` fires all the time on a store without a `tsa` section, and `StoreCopyBehind` on a store without `replica.url`. The rest is quiet when the function is off.
- **Change the numbers when you changed the intervals.** The rules take the default ones: `tsa.every` 10 minutes, `replica.every` 1 minute. The limit of `StoreNoTimestamp` is one hour plus two `tsa.every`. The limit of `StoreCopyBehind` is three `replica.every`, for two more.

```yaml
groups:
  - name: evidencestore
    rules:
      - alert: StoreDown
        expr: up{job="evidencestore"} == 0
        for: 2m
        labels: {severity: critical}
        annotations: {summary: "The store does not run, or its metrics page cannot be reached"}
      - alert: StoreStoppedWriting
        expr: evidencestore_log_failed == 1
        labels: {severity: critical}
        annotations: {summary: "The store stopped after a write error and refuses records"}
      - alert: StoreIntakeErrors
        expr: rate(evidencestore_ingest_errors_total[5m]) > 0
        labels: {severity: warning}
        annotations: {summary: "Batches of the collectors fail at the store"}
      - alert: StoreClockWrong
        expr: increase(evidencestore_receive_clock_capped_total[1h]) > 0
        labels: {severity: warning}
        annotations: {summary: "The clock of the store's host is not the time of the time-stamp service"}
      - alert: StoreTimesAhead
        expr: evidencestore_receive_time_ahead_seconds > 60
        labels: {severity: warning}
        annotations: {summary: "The log holds receive times ahead of the host clock"}
      - alert: StoreNoTimestamp
        expr: time() - evidencestore_tsa_last_stamp_timestamp_seconds > 4800
        labels: {severity: critical}
        annotations: {summary: "No time-stamp for over an hour; after about three days without one the store takes no records"}
      - alert: StoreTimestampErrors
        expr: increase(evidencestore_tsa_errors_total[30m]) > 0
        labels: {severity: warning}
        annotations: {summary: "Requests to the time-stamp service fail"}
      - alert: StoreSecondTimestampErrors
        expr: increase(evidencestore_tsa_archive_errors_total[30m]) > 0
        labels: {severity: warning}
        annotations: {summary: "The second time-stamp service gives no valid time-stamp"}
      - alert: StoreKeysNotBackedUp
        expr: evidencestore_keyring_backup_pending == 1 or evidencestore_sign_key_backup_pending == 1 or evidencestore_copy_key_backup_pending == 1
        for: 10m
        labels: {severity: critical}
        annotations: {summary: "A key file does not reach keys.backup_dir"}
      - alert: StoreKeysDue
        expr: evidencestore_keys_due > 0
        labels: {severity: warning}
        annotations: {summary: "{{ $value }} month keys are past their retention"}
      - alert: StoreDestructionNotFinal
        expr: evidencestore_keyring_orphan_roots > 0 or evidencestore_keyring_roots_unreachable == 1
        labels: {severity: warning}
        annotations: {summary: "The destruction of a key is not final: orphan root keys, or a directory of root keys is out of reach"}
      - alert: StoreCopyBehind
        expr: time() - evidencestore_replica_last_success_timestamp_seconds > 180
        for: 2m
        labels: {severity: critical}
        annotations: {summary: "The copy of the store falls behind"}
      - alert: StoreCopyWithoutJournal
        expr: evidencestore_replica_cosign_journal_skipped == 1 or evidencestore_replica_archive_journal_skipped == 1
        labels: {severity: warning}
        annotations: {summary: "The copy goes on without new cosignatures or without new time-stamps of the second service"}
      - alert: StoreWitnessErrors
        expr: increase(evidencestore_witness_errors_total[10m]) > 0
        labels: {severity: warning}
        annotations: {summary: "Signed heads do not reach witness.url"}
      - alert: StoreCosignerRefused
        expr: evidencestore_cosigner_refused == 1
        labels: {severity: critical}
        annotations: {summary: "The witness {{ $labels.witness }} holds another history of this chain"}
      - alert: StoreCosignerLostState
        expr: evidencestore_cosigner_lost_state == 1
        labels: {severity: critical}
        annotations: {summary: "The witness {{ $labels.witness }} lost its state and needs a new key"}
      - alert: StoreCosignerQuiet
        expr: time() - evidencestore_cosigner_last_success_timestamp_seconds > 7200
        for: 5m
        labels: {severity: warning}
        annotations: {summary: "No cosignature of the witness {{ $labels.witness }} for two hours"}
      - alert: StoreCosignerErrors
        expr: increase(evidencestore_cosigner_errors_total[10m]) > 0
        labels: {severity: warning}
        annotations: {summary: "Heads do not reach the witness {{ $labels.witness }}, or its answer does not verify"}
      - alert: SourceSilent
        expr: evidencestore_source_silent == 1
        labels: {severity: warning}
        annotations: {summary: "The source {{ $labels.source }} is quiet for longer than its expect_every"}
      - alert: SourceContactLost
        expr: evidencestore_source_contact_lost == 1
        labels: {severity: critical}
        annotations: {summary: "The collector of {{ $labels.source }} does not contact the store"}
      - alert: SourceReceiptsBroken
        expr: increase(evidencestore_gateway_problems_total[1h]) > 0
        labels: {severity: critical}
        annotations: {summary: "A receipt of {{ $labels.source }} is broken, out of order or badly signed"}
      - alert: SourceRestoredFromCopy
        expr: increase(evidencestore_gateway_restored_total[1h]) > 0
        labels: {severity: warning}
        annotations: {summary: "The server that writes {{ $labels.source }} says that it was restored from a copy. Did you restore it?"}
      - alert: SourceWithoutSubject
        expr: increase(evidencestore_records_without_subject_total[1h]) > 0
        labels: {severity: warning}
        annotations: {summary: "Records of {{ $labels.source }} name no subject"}
      - alert: SourceSecondInstallation
        expr: increase(evidencestore_epoch_refused_total[1h]) > 0
        labels: {severity: critical}
        annotations: {summary: "Another installation of a collector uses the certificate of {{ $labels.source }}"}
      - alert: SourceConflict
        expr: increase(evidencestore_records_conflict_total[1h]) > 0
        labels: {severity: critical}
        annotations: {summary: "The store refused a record of {{ $labels.source }} that came again under a taken number"}

  - name: escollect
    rules:
      - alert: CollectorDown
        expr: up{job="escollect"} == 0
        for: 2m
        labels: {severity: critical}
        annotations: {summary: "The collector does not run, or its metrics page cannot be reached"}
      - alert: CollectorHangs
        expr: time() - escollect_loop_timestamp_seconds > 60
        labels: {severity: critical}
        annotations: {summary: "The loop of the collector of {{ $labels.source }} stopped"}
      - alert: CollectorWithoutStore
        expr: time() - escollect_store_last_contact_timestamp_seconds > 300
        for: 1m
        labels: {severity: critical}
        annotations: {summary: "The store has not answered the collector of {{ $labels.source }} for five minutes"}
      - alert: CollectorWithoutDatabase
        expr: escollect_postgres_connected == 0
        for: 5m
        labels: {severity: critical}
        annotations: {summary: "The stream from the database of {{ $labels.source }} is down"}
      - alert: DatabaseSlotGrows
        expr: escollect_postgres_slot_retained_bytes > 0.5 * escollect_postgres_slot_limit_bytes
        labels: {severity: critical}
        annotations: {summary: "The database of {{ $labels.source }} keeps over half of the log that it may keep for the slot"}
      - alert: DatabaseSlotLost
        expr: escollect_postgres_slot_lost == 1
        labels: {severity: critical}
        annotations: {summary: "The database of {{ $labels.source }} dropped the log of the slot"}
      - alert: CollectorAlertsNotDelivered
        expr: escollect_alerts_target_failing == 1
        for: 30m
        labels: {severity: warning}
        annotations: {summary: "{{ $labels.target }} does not take the alerts of the collector"}

  - name: esgate
    rules:
      - alert: GatewayDown
        expr: up{job="esgate"} == 0
        for: 1m
        labels: {severity: critical}
        annotations: {summary: "The gateway does not run, or its metrics page cannot be reached"}
      - alert: GatewayReceiptsNotWritten
        expr: increase(esgate_receipts_unwritten_total[10m]) > 0 or (esgate_receipts_unwritten_total > 0 unless esgate_receipts_unwritten_total offset 10m)
        labels: {severity: critical}
        annotations: {summary: "The gateway cannot write receipts ({{ $labels.step }})"}
      - alert: GatewayBusy
        expr: increase(esgate_refused_total{why="busy"}[10m]) > 0 or (esgate_refused_total{why="busy"} > 0 unless esgate_refused_total{why="busy"} offset 10m)
        labels: {severity: warning}
        annotations: {summary: "The gateway refuses requests over max_requests"}
      - alert: GatewayPersonBusy
        expr: increase(esgate_refused_total{why="person"}[10m]) > 0 or (esgate_refused_total{why="person"} > 0 unless esgate_refused_total{why="person"} offset 10m)
        labels: {severity: warning}
        annotations: {summary: "One person has more requests at once than max_requests_per_person"}
      - alert: OwnModelBusy
        expr: increase(esgate_refused_total{why="local-busy"}[10m]) > 0 or (esgate_refused_total{why="local-busy"} > 0 unless esgate_refused_total{why="local-busy"} offset 10m)
        labels: {severity: warning}
        annotations: {summary: "The office's own model is busy: requests to it are refused"}
      - alert: ModelApiFails
        expr: increase(esgate_upstream_failures_total[10m]) > 0 or (esgate_upstream_failures_total > 0 unless esgate_upstream_failures_total offset 10m)
        labels: {severity: warning}
        annotations: {summary: "The model API of the route {{ $labels.route }} does not answer"}
      - alert: ModelApiDown
        expr: esgate_cloud_down == 1
        for: 2m
        labels: {severity: critical}
        annotations: {summary: "The model API of the route {{ $labels.route }} has been down for minutes"}
      - alert: PrivateDataInCloud
        expr: increase(esgate_private_to_cloud_total[10m]) > 0 or (esgate_private_to_cloud_total > 0 unless esgate_private_to_cloud_total offset 10m)
        labels: {severity: critical}
        annotations: {summary: "Private data ({{ $labels.kind }}) went to a cloud model"}
      - alert: GatewayAlertsNotDelivered
        expr: esgate_alerts_target_failing == 1
        for: 30m
        labels: {severity: warning}
        annotations: {summary: "{{ $labels.target }} does not take the alerts of the gateway"}
      - alert: GatewayReceiptsPileUp
        expr: esgate_rotated_files > 5
        labels: {severity: warning}
        annotations: {summary: "{{ $value }} rotated receipts files wait on the disk of the gateway"}

  - name: esview
    rules:
      - alert: ManagersPageDown
        expr: up{job="esview"} == 0
        for: 5m
        labels: {severity: warning}
        annotations: {summary: "The manager's page does not run, or its metrics page cannot be reached"}
      - alert: ManagersPageListDown
        expr: esview_list_up == 0
        for: 5m
        labels: {severity: warning}
        annotations: {summary: "The list of the manager's page does not answer"}
      - alert: ManagersPageReadErrors
        expr: increase(esview_read_errors_total[10m]) > 0
        labels: {severity: warning}
        annotations: {summary: "The manager's page cannot read the receipts files or its database"}
      - alert: ReceiptsNotIntact
        expr: esview_receipts_not_intact > 0
        labels: {severity: critical}
        annotations: {summary: "{{ $value }} receipts of the gateway are not intact"}
      - alert: ServerReceiptsNotIntact
        expr: esview_action_receipts_not_intact > 0
        labels: {severity: critical}
        annotations: {summary: "{{ $value }} receipts of the server {{ $labels.server }} are not intact"}
      - alert: PeopleSilent
        expr: esview_people_silent > 0.3 * esview_people
        labels: {severity: warning}
        annotations: {summary: "Many people who may use the gateway send nothing"}
      - alert: ViewLogNotWritten
        expr: increase(esview_refused_total{why="view_log"}[10m]) > 0 or (esview_refused_total{why="view_log"} > 0 unless esview_refused_total{why="view_log"} offset 10m)
        labels: {severity: critical}
        annotations: {summary: "The view log cannot be written, and the manager's page shows nothing"}

  - name: esmcp
    rules:
      - alert: ServerDown
        expr: up{job="esmcp"} == 0
        for: 1m
        labels: {severity: critical}
        annotations: {summary: "The server before {{ $labels.system }} does not run, or its metrics page cannot be reached"}
      - alert: ServerReceiptsNotWritten
        expr: increase(esmcp_receipts_unwritten_total[10m]) > 0
        labels: {severity: critical}
        annotations: {summary: "Actions in {{ $labels.system }} have no outcome receipt: the disk or the receipts file fails"}
      - alert: ActionOutcomeUnknown
        expr: sum by (system) (increase(esmcp_actions_total{outcome=~"unknown|escaped"}[10m])) > 0 or sum by (system) (esmcp_actions_total{outcome=~"unknown|escaped"} unless esmcp_actions_total{outcome=~"unknown|escaped"} offset 10m) > 0
        labels: {severity: critical}
        annotations: {summary: "Nobody knows how an action in {{ $labels.system }} ended: a person has to look"}
      - alert: ServerBreaks
        expr: sum by (system) (increase(esmcp_calls_total{result="failed"}[10m])) > 0 or sum by (system) (esmcp_calls_total{result="failed"} unless esmcp_calls_total{result="failed"} offset 10m) > 0
        labels: {severity: warning}
        annotations: {summary: "Calls break inside the server before {{ $labels.system }}: read its log"}

  - name: esapprove
    rules:
      - alert: PageOfApprovalsDown
        expr: up{job="esapprove"} == 0
        for: 1m
        labels: {severity: critical}
        annotations: {summary: "The page of approvals does not run, or its metrics page cannot be reached"}
      - alert: RequestWaitsLong
        expr: esapprove_waiting_oldest_seconds > 3600
        labels: {severity: warning}
        annotations: {summary: "An agent has waited for a person's decision for over an hour"}
      - alert: PageReadErrors
        expr: increase(esapprove_read_errors_total[10m]) > 0
        labels: {severity: warning}
        annotations: {summary: "The page of approvals cannot read the receipts of a server: requests may be missing from it"}
      - alert: ApprovalsReceiptsNotIntact
        expr: esapprove_receipts_not_intact > 0
        labels: {severity: critical}
        annotations: {summary: "{{ $value }} receipts of the servers are not intact on the page of approvals"}

  - name: disk
    rules:
      - alert: DiskFillsUp
        expr: esgate_disk_free_bytes / esgate_disk_size_bytes < 0.1 or evidencestore_disk_free_bytes / evidencestore_disk_size_bytes < 0.1 or esmcp_disk_free_bytes / esmcp_disk_size_bytes < 0.1
        for: 5m
        labels: {severity: critical}
        annotations: {summary: "Less than 10 percent of the disk is free: on a full disk the gateway refuses requests, the servers make no changes and the store takes no records"}
```

**Why some rules have a second part.** The programs show their counters as zeros from the start, and `increase()` sees the first event. But if the event comes before Prometheus reads the page for the first time, the first number it sees is already 1. There is nothing to compare it with, and `increase()` stays silent. The part `… unless … offset 10m` catches this.

**`up` is a metric of Prometheus itself.** It is 0 when a page did not answer.

## The store

### What to alert on

**Writing and intake**

| Condition | What it means | What to do |
|---|---|---|
| `evidencestore_log_failed == 1` | The evidence log or the chain stopped after a write or fsync error. The store refuses records. `evidencestore_chain_failed` tells which of the two it was | [When the store stops writing](#when-the-store-stops-writing) |
| `rate(evidencestore_ingest_errors_total[5m]) > 0` | Batches of the collectors fail | Read the message `ingest` in the store's log. When the store refused the batch itself, the reason is in the collector's log |
| `evidencestore_excluded_records > 0` | Damaged records are left out on the operator's word. No alert is needed for a known case | [A damaged record](copy-and-witness.md#a-damaged-record) |

**Time**

| Condition | What it means | What to do |
|---|---|---|
| `time() - evidencestore_tsa_last_stamp_timestamp_seconds > 3600 + 2 × tsa.every` | No time-stamps arrive. The hour is there because the store asks only once an hour when nothing new is in the chain | Check that the host reaches `tsa.url`, and read `tsa stamp` in the log. After about three days without a time-stamp [the intake closes](configuration.md#when-the-intake-accepts-records) |
| `increase(evidencestore_tsa_errors_total[30m]) > 0` | Attempts fail. This shows sooner than the condition above | The same |
| `increase(evidencestore_tsa_archive_errors_total[30m]) > 0` | The [second time-stamp service](configuration.md#a-second-time-stamp-service) gave no valid time-stamp. Until it does, nothing vouches for the time-stamps after its last one, should the certificate of the first service be revoked for a stolen key | Read `last_error` under `tsa_archive` in the status. `evidencestore_tsa_archive_head` is the last head it time-stamped |
| `increase(evidencestore_receive_clock_capped_total[1h]) > 0` | The host clock runs ahead of the time-stamp service or lags behind it by about a minute. Or the monotonic clock stood still, because the host was suspended or the VM paused | Set the clock with NTP, and do not suspend the host. The store holds the receive times inside the window that it knows from the last time-stamp and the monotonic clock |
| `evidencestore_receive_time_ahead_seconds > 60` | The log holds receive times ahead of the host clock: the clock jumped earlier | Set the clock. New records get times that are ahead too, until the clock catches up |

**Keys**

| Condition | What it means | What to do |
|---|---|---|
| `evidencestore_keyring_backup_pending == 1` for 10 minutes | Changes of `keyring.dat` do not reach `keys.backup_dir`. The store issues no new month keys | Mount the disk, or free space on it. The store tries again every minute |
| `evidencestore_sign_key_backup_pending == 1` for 10 minutes | `sign.key` is not confirmed in `keys.backup_dir`: the directory is missing (an unmounted disk) or cannot be written, or another key lies there. After a loss of `data_dir` the store could not sign as itself | The log says which of these it is ([Keys](keys.md#if-something-goes-wrong)) |
| `evidencestore_copy_key_backup_pending == 1` for 10 minutes | The same for `copy.key`. The store copies nothing meanwhile: a copy whose key is lost with `data_dir` cannot be restored | The log says which of these it is |
| `evidencestore_keys_due > 0` | Months are past their retention and wait for a destruction request with two approvals | [Destroy the keys](keys.md#destroying-a-months-key) |
| `evidencestore_keyring_orphan_roots > 0` | There are root keys that `keyring.dat` does not know. No destruction of a key is final until they are gone | [Orphan roots](keys.md#if-something-goes-wrong) |
| `evidencestore_keyring_roots_unreachable == 1` | The directories of the root keys cannot be listed, for example because the disk of `keys.roots_mirror_dir` is away. No destruction is final meanwhile | Mount the disk |

**Copy and witnesses**

| Condition | What it means | What to do |
|---|---|---|
| `time() - evidencestore_replica_last_success_timestamp_seconds > 3 × replica.every` for `2 × replica.every` | The copy falls behind. The place of the copy does not answer, its `file://` directory is missing, or the store refuses to write on a copy that `data_dir` does not continue. After a start the metric is 0 until the first pass | Read `replica` in the log ([Copy and restore](copy-and-witness.md#if-something-goes-wrong)) |
| `evidencestore_replica_cosign_journal_skipped == 1` | `data_dir/cosign/cosignatures.jsonl` does not continue the one in the copy: somebody removed or replaced it while the store was stopped. The copy goes on without new cosignatures, and a loss of `data_dir` loses them | Point `replica.url` at a new location. The old copy stays as evidence |
| `evidencestore_replica_archive_journal_skipped == 1` | The same for `data_dir/tsa/archive.jsonl`, the time-stamps of the second service | The same |
| `increase(evidencestore_witness_errors_total[10m]) > 0` | Signed heads do not reach `witness.url`. They wait in memory. Heads that waited before a restart are not sent again | Read `witness` in the log ([Witnesses](witnesses.md#if-something-goes-wrong)) |
| `evidencestore_cosigner_refused == 1` | A cosigning witness refused a head: it holds another history of this chain. That is a rewrite, or a `data_dir` that lost heads which the witness had seen. The store offers that head and nothing after it | Somebody has to look into it: [A cosigning witness refuses the store](witnesses.md#a-cosigning-witness-refuses-the-store) |
| `evidencestore_cosigner_lost_state == 1` | The witness names an older head than it has cosigned. It lost its state, or came back from an older backup, and would sign a second history under the same key | Its operator starts it over with a new key. The new key goes into `witness.cosigners`, the old one into `old_keys` ([A witness never forgets](witnesses.md#a-witness-never-forgets)) |
| `time() - evidencestore_cosigner_last_success_timestamp_seconds > 7200` | No cosignature for two hours. The chain grows at least by the hourly time-stamp, so a witness that works signs at least once an hour. After a start the metric holds the time of the last cosignature in the journal, by the clock of the witness | Read `last_error` under `cosigners` in the status |
| `increase(evidencestore_cosigner_errors_total[10m]) > 0` | Heads do not reach the witness, or its answer did not verify. Heads wait in memory. The witness fixes a record only when it signs a head after it. `evidencestore_cosigner_head` is the last head it signed | The same |

**Sources**

| Condition | What it means | What to do |
|---|---|---|
| `evidencestore_source_contact_lost == 1` | The collector has not contacted the store, with a batch or a heartbeat, for longer than `expect_contact`: it stopped, crashed or hangs, its host is down, or the network is cut. The chain marks this window | Look at the collector's service and its log |
| `evidencestore_source_silent == 1` | The source has sent no record for longer than its `expect_every` | Look at the system that writes the log. The collector may be alive |
| `increase(evidencestore_gateway_problems_total[1h]) > 0` | A gateway journal entry or a receipt was broken, out of order or badly signed. For receipts: a line that is not signed with the gateway's key, a gap in its chain, or a line out of format | The log line "gateway journal: entry is not intact" names the source and the record. Look at who can write to the receipts file |
| `increase(evidencestore_gateway_restored_total[1h]) > 0` | A gateway says, under its own key, that its server was [restored from a copy](backup.md). Receipts written between the copy and the failure may be missing | Ask who restored the server and when. If nobody did, somebody has the key of the gateway and may be hiding receipts. The log line "the server of a gateway was restored from a copy" names the source and the receipts |
| `increase(evidencestore_records_without_subject_total[1h]) > 0` | Lines of a source with `subject_field` name no subject. They carry no label, and [bundles about one subject](bundles.md#one-subject) keep them closed | Check the name in `subject_field` |
| `increase(evidencestore_epoch_refused_total[1h]) > 0` | Another installation of a collector used the certificate of the source and was refused: an impostor, a reinstalled collector, or an office server [restored from a copy](backup.md) that the store has not accepted yet | [Accept it](configuration.md#accept-a-reinstalled-collector) only when you know that it is yours |
| `increase(evidencestore_records_conflict_total[1h]) > 0` | The store refused a record that came again under a taken number. Its body differs: the spool came from an old copy, or two collectors share one certificate. Or the body cannot be compared, because the key of the month waits for destruction or is destroyed | The reason is in the event in the chain and in the collector's log ([One installation for each source](configuration.md#one-installation-for-each-source)) |

### When the store stops writing

`evidencestore_log_failed` is 1. The store refuses records, and the collectors keep them in their spools. The store takes no time-stamp until it is restarted.

1. Read `log_failure` and `chain_failure` in `evidencestore status`. Look for a full or failing disk, also in the log of the system.
2. Free space or replace the disk.
3. Restart the store.

A batch whose fsync failed may still be on the disk, or only in the memory of the system. So at the restart the store writes the records that are not in the chain yet to the disk again, and puts them into the chain before it takes a new time-stamp. If this write fails, the store does not start.

### What `status` shows

Run it on the store's host, as the user of the store:

```sh
evidencestore status -config evidencestore.json
```

It prints JSON. In Docker this command is also the health check of the container.

| Field | What it says |
|---|---|
| `records` | How many records the store holds |
| `head_seq`, `head_hash` | The number of links in the chain, and the hash of the head |
| `leaves` | The number of leaves in the chain: records and events |
| `tsa_stamps`, `last_stamp`, `stamped_head` | How many time-stamps the chain holds, the time of the last one, and the head it covers |
| `public_key` | The store key that collectors and auditors pin |
| `log_vkey` | The same key in the format for cosigning witnesses of other projects |
| `sources` | The sources, see below |
| `log_failure`, `chain_failure` | Why the store stopped writing |
| `keyring_backup_pending`, `sign_key_backup_pending`, `copy_key_backup_pending` | `true` while the file is not confirmed in `keys.backup_dir` |
| `orphan_roots`, `roots_unreachable` | Root keys that `keyring.dat` does not know; why the root keys cannot be listed |
| `cosigners` | For each cosigning witness: `name`, `url`, `cosigned_head`, `last_cosigned_at`, `errors`, `refused`, `lost_state`, `last_error` |
| `tsa_archive` | The second time-stamp service: `url`, `head`, `last_at`, `errors`, `last_error` |
| `seal` | The seal of your organization on the store key: `by` and `stamped`, the time of the time-stamp over it |
| `excluded` | The records left out on the operator's word: `position`, `source`, `seq`, `received_at`, `found` (`changed` or `unreadable`), `detail` |

The fields from `log_failure` on are there only when they have something to say.

For each source:

| Field | What it says |
|---|---|
| `name` | The name of the source |
| `in_registry` | `false`: the store holds its records, but the settings do not name it any more |
| `disabled` | The settings switch it off |
| `records`, `max_seq` | How many records the store holds, and the highest number among them |
| `last_at`, `silent` | When the last record came; whether that is longer ago than `expect_every` |
| `last_contact`, `contact_lost` | When the collector last contacted the store since the store started; whether that is longer ago than `expect_contact` |
| `collector_epoch` | The installation of the collector that the source is bound to |

A time of `0001-01-01T00:00:00Z` means "never".

### Metrics of the store

Besides the ones above:

| Metric | Type | What it counts |
|---|---|---|
| `evidencestore_up` | gauge | 1 while the store runs |
| `evidencestore_disk_free_bytes`, `evidencestore_disk_size_bytes` | gauge | Free space on the disk of `data_dir`, and its size |
| `evidencestore_chain_head` | gauge | The number of the chain head |
| `evidencestore_log_commits_total` | counter | Batches written to the evidence log with fsync |
| `evidencestore_log_commit_seconds_total` | counter | Seconds spent on them. Divided by the number of batches, this is the time of one write |
| `evidencestore_replica_errors_total` | counter | Failed attempts to copy |
| `evidencestore_witness_last_success_timestamp_seconds` | gauge | When the last head reached `witness.url`; 0 if none since the start |
| `evidencestore_tsa_archive_last_success_timestamp_seconds` | gauge | When the second time-stamp service last gave a valid time-stamp; 0 if none since the start |

With the label `source`:

| Metric | Type | What it counts |
|---|---|---|
| `evidencestore_records` | gauge | Records of the source in the evidence log |
| `evidencestore_source_last_record_timestamp_seconds` | gauge | The receive time of its last record; 0 if none |
| `evidencestore_source_last_contact_timestamp_seconds` | gauge | When its collector last contacted the store; 0 if not since the start |
| `evidencestore_records_duplicate_total` | counter | Records that came again and were accepted before. This is normal after a broken connection |

The metrics of `tsa_archive` exist only with `tsa.archive`, and those of a `cosigner` only with `witness.cosigners`; their label is `witness`. `evidencestore_records_without_subject_total` exists for sources with `subject_field`, and `evidencestore_gateway_problems_total` and `evidencestore_gateway_restored_total` for sources whose lines the store checks at the intake.

## The collector

One page serves all sources of the process, and every value carries the label `source`.

| Condition | What it means | What to do |
|---|---|---|
| `time() - escollect_loop_timestamp_seconds > 60` | The loop of the collector stopped: the collector hangs | Read its log and restart it. The spool keeps what was read |
| `time() - escollect_store_last_contact_timestamp_seconds > 300` | The store has not answered for five minutes. Records wait in the spool (`escollect_spool_pending_records`) | Read the reason in the log ([The collector does not deliver](configuration.md#if-something-goes-wrong)) |
| `escollect_postgres_connected == 0` for 5 minutes | The stream from the database is down. The collector's own alert `db-down` tells people the same | Look at the database and at the message "the database connection is down" in the log |
| `escollect_postgres_slot_retained_bytes > 0.5 * escollect_postgres_slot_limit_bytes` | The database keeps more and more log for the slot of the collector. At the limit it drops this log, and records are lost. The alert `slot-lag` fires at half of `max_slot_wal_keep_size` and at 80 % | Find what holds the log: a collector that is down, or a long open transaction in the database ([The log the database keeps for the slot](postgres-collector.md#the-log-the-database-keeps-for-the-slot)) |
| `escollect_postgres_slot_lost == 1` | The database reports the slot as lost: it dropped the log. The changes of that time do not reach the store | Look for them in the database, and find out why the collector was away. The collector goes on from a new slot |
| `escollect_alerts_target_failing == 1` | A target of the alerts refuses them or cannot be reached. The alerts wait in its queue (`escollect_alerts_waiting`) | Check the address and the token of the target |

A collector that is down shows no page. The store then reports its source with `evidencestore_source_contact_lost` or `evidencestore_source_silent`.

The other metrics:

| Metric | Type | What it counts |
|---|---|---|
| `escollect_up` | gauge | 1 while the collector runs |
| `escollect_issued_seq` | gauge | The last record number that the collector gave out |
| `escollect_acked_seq` | gauge | The last number that the store acknowledged with a valid promise |
| `escollect_postgres_transactions_captured_total` | counter | Transactions put into the spool whole: the actions of agents, or all when `postgres.receipts` is not set |
| `escollect_postgres_row_changes_total` | counter | Row changes in these transactions |
| `escollect_postgres_transactions_fingerprinted_total` | counter | Transactions past the MCP server, kept as fingerprints |
| `escollect_postgres_fingerprint_packs_total` | counter | Records of such fingerprints put into the spool |
| `escollect_postgres_alerts_total` | counter | Alerts raised |
| `escollect_postgres_slot_checked_timestamp_seconds` | gauge | When the collector last asked the database about its slot |
| `escollect_postgres_slot_lag_bytes` | gauge | How far the position that the collector confirmed is behind the end of the database's log |
| `escollect_postgres_slot_limit_bytes` | gauge | `max_slot_wal_keep_size` of the database. Absent when it is unlimited |
| `escollect_postgres_slot_safe_bytes` | gauge | How much log the database can still write before the slot is in danger |

The values stand for the end of the last pass of the collector's loop. The metrics of the alerts exist only with `notify` in the settings; their second label is `target`.

## The gateway for AI models

The page of [`esgate`](llm-gateway.md) counts requests and refusals, not people and not texts.

| Condition | What it means | What to do |
|---|---|---|
| `increase(esgate_receipts_unwritten_total[10m]) > 0` | Receipts could not be written: a full or failing disk, or a chain head that cannot be saved. With `step="request"` the gateway refused the requests, and they did not leave. With `step="response"` answers came back without their receipt. It waits in memory (`esgate_response_receipts_owed`) until the file takes it | Free space on the disk, and read the reason in the log |
| `increase(esgate_refused_total{why="busy"}[10m]) > 0` | Requests came over `max_requests`. The clients repeat them. When it happens often, the limit is too low for the office, or the models answer slowly | Raise the limit when the memory allows it ([Limits on requests](gateway-settings.md#limits-on-requests)) |
| `increase(esgate_refused_total{why="person"}[10m]) > 0` | One person had more requests at once than `max_requests_per_person` | The log names the person. Raise the limit for heavy work, or ask why the places are held |
| `increase(esgate_refused_total{why="local-busy"}[10m]) > 0` | The office's own model got more requests than it answers, and some did not get [their turn](gateway-settings.md#the-queue-to-your-own-model). The clients repeat them. Once in a while this is what the queue is for. When it happens every day, the model is too slow for the office | Look at the graph «The queue to your own model» on the page [Requests to models](graphs.md#what-the-pages-show): how many wait, and at what hours. Take a faster model, or raise what the model server answers at once together with `max_local_requests` |
| `increase(esgate_upstream_failures_total[10m]) > 0` | A model API did not answer (label `route`): there was no connection, or it broke off before an answer | Check its address, the network and the API itself |
| `esgate_cloud_down == 1` for 2 minutes | The model API of a route cannot be reached, or one of its models refuses one request after another (label `route`; the log of the gateway names the model). With [`when_down`](llm-gateway.md#when-the-cloud-does-not-answer) the office's own model answers meanwhile, and without it people get errors | Check the network of the server, then the status page of the provider. See that the office's own model bears the load |
| `increase(esgate_private_to_cloud_total[10m]) > 0` | A request with private data went to a cloud model (label `kind`): on a route without a local model, past the gateway, or from the browser. A request whose connection broke off before an answer counts too, because it may have got there. A request with two kinds counts in both | The manager's page shows who sent it and what was found. `notify` in the settings of the gateway [tells a person by itself](gateway-settings.md#alerts) |
| `esgate_alerts_target_failing == 1` for 30 minutes | A target of `notify` refuses the alerts or cannot be reached (label `target`). `esgate_alerts_waiting` of them wait in the queue and go once it answers | `esgate -notify-test` sends a test message and names the target that does not take it |
| `esgate_rotated_files > 5` | Rotated receipts files pile up: the collector is stopped, the store cannot be reached, or `collector_spools` names no collector | Look at the collector. With a [rules file](rules.md) the files rotated today stay until midnight also when they were sent, so an office with many requests needs a higher number here |

A gateway that is down shows no page: watch `/healthz` on its main address too.

The other metrics:

| Metric | Type | What it counts |
|---|---|---|
| `esgate_up` | gauge | 1 while the gateway runs |
| `esgate_requests_total` | counter | Requests passed on to the models, by `route` and `to`: `cloud` or `local` |
| `esgate_answers_total` | counter | Answers of the models, by `route`, `to` and `status`: the HTTP status, such as 200 or 429 |
| `esgate_answer_seconds` | histogram | How long people waited for an answer, from the moment the request reached the gateway to the end of the answer, by `route` and `to`. The time that the gateway waited for a cloud that does not answer is in it. Only answers with the status 200, and none that came past the gateway: such a client tells about a whole turn of an agent |
| `esgate_first_token_seconds` | histogram | How long people waited until the answer began, by `route` and `to`: from the moment the request reached the gateway to the first word, thought or call of a tool. This is the time by which people judge a model; `esgate_answer_seconds` grows with the length of the answer too. The same answers, but only those that come as a stream |
| `esgate_local_in_flight`, `esgate_local_waiting` | gauge | Requests that the office's own model answers at the moment, and those that wait for [their turn](gateway-settings.md#the-queue-to-your-own-model), by `server`: its address. These two and the next two are there with `max_local_requests` only |
| `esgate_local_limit` | gauge | `max_local_requests`, by `server` |
| `esgate_local_wait_seconds` | histogram | How long a request waited for its turn, by `turn`: `private`, `question`, or `service` for what the chat asks for itself. A request that found a free place counts with its zero; one that got no turn is in `esgate_refused_total` |
| `esgate_tokens_total` | counter | Tokens of the answers, as the models counted them, by `route`, `to` and `kind`: `in` (read anew), `cache` (read from the model's cache or written to it), `out` (written). `in` and `cache` together are all that the model read. An answer that came without a count is [estimated](rules.md#a-limit-in-tokens) from the length of its text |
| `esgate_disk_free_bytes`, `esgate_disk_size_bytes` | gauge | Free space on the disk of the receipts, and its size |
| `esgate_cloud_down` | gauge | 1 while the model API of the route, or one model of it, is [down](llm-gateway.md#what-counts-as-no-answer), 0 while it is not, by `route`. Every route to a cloud has it, with `when_down` and without. A route to the office's own model has none. After refusals it falls to 0 by itself when nobody has asked for 5 minutes |
| `esgate_down_to_local_total` | counter | Requests that the office's own model answered because the cloud was down, by `route` and `why`: `unreachable`, `status 529` and the like, `overloaded`, or `sticky` for an agent's conversation that stays with that model. They count in `esgate_requests_total` too, as `to="local"` |
| `esgate_refused_total` | counter | Refused requests, by `why`, see below |
| `esgate_private_to_cloud_requests_total` | counter | Requests that went to a cloud model with something private in them, or may have gone: the connection broke off before an answer. Each counts once, however many kinds it holds |
| `esgate_private_labelled_total` | counter | Requests that went to a cloud model with [labels](private-requests.md#labels-in-place-of-private-data) in place of what is private, by `kind`. A request with two kinds counts in both. They are not in the two metrics of private data in the cloud |
| `esgate_settings_changes_total` | counter | [Changes of the rules and of the list of people](gateway-receipts.md#a-change-of-the-rules-or-of-the-people) that the gateway has recorded, by `what`: `rules` or `people`. An alert on `increase(esgate_settings_changes_total[5m]) > 0` tells the security officer of each one; who made it is on the [manager's page](manager-page.md#rules-and-people). The first record of each file counts too |
| `esgate_requests_vouched_total` | counter | Requests for people whom a service named, by `via`: the service, such as Open WebUI. They count in `esgate_requests_total` too |
| `esgate_requests_in_flight` | gauge | Requests that the gateway handles at the moment |
| `esgate_requests_limit`, `esgate_requests_limit_per_person` | gauge | `max_requests` and `max_requests_per_person` |

A route marked `local` counts as `to="local"`. So does a service request of Open WebUI that the gateway sent to the local model ([Chat](chat.md)).

| `why` | The gateway refused because |
|---|---|
| `path` | It has no such path or method |
| `sender` | The request has no name or token that the gateway accepts |
| `vouch` | A service that vouches for people named nobody whom the gateway lets in, or it came from another address |
| `busy`, `person` | The request was over `max_requests` or `max_requests_per_person` |
| `local-busy` | The office's own model is busy, and the request did not get [its turn](gateway-settings.md#the-queue-to-your-own-model): the wait would have been too long, or was |
| `body` | The body was too large or did not arrive |
| `receipt` | The receipt of the request could not be written |
| `rule`, `limit`, `tokens` | No [rule](rules.md) lets the person use the route, or the requests or the [tokens](rules.md#a-limit-in-tokens) of the day are used up. These three leave receipts |
| `no-tools` | A question to an [assistant of the chat](chat.md#when-a-system-is-missing) that has none of its systems: they are not open to the person, or their servers do not answer. It leaves a receipt |
| `private` | The request holds something that [no label can stand for](private-requests.md#what-no-label-can-stand-for), and the route has no model of the office's own. It leaves a receipt |

## The manager's page

| Condition | What it means | What to do |
|---|---|---|
| `esview_list_up == 0` for 5 minutes | The list does not answer: its database is down, and [the page](manager-page.md) answers `503` | Look at the database |
| `increase(esview_read_errors_total[10m]) > 0` | The receipts files or the database could not be read | The log of `esview` says why, once for each new reason |
| `esview_receipts_not_intact > 0` | The signature or the link of a receipt failed, or the list could not hold it | `GET /api/status` names these receipts |
| `esview_action_receipts_not_intact > 0` | The same for the receipts of a server that makes changes (label `server`) | `status` in the answer of `GET /api/actions` names them |
| `esview_people_silent > 0.3 * esview_people` | Of the people who may use the gateway, many have sent nothing for `silent_days`. The setup did not reach their machines, or an update of a program took it off | The page names them ([Who is silent](manager-page.md#who-is-silent)) |
| `increase(esview_refused_total{why="view_log"}[10m]) > 0` | The [view log](manager-page.md#who-looked-at-what) cannot be written. The page shows nothing until it can | Free space on the disk, and check the rights on the file |

The other metrics:

| Metric | Type | What it counts |
|---|---|---|
| `esview_up` | gauge | 1 while the page runs |
| `esview_api_requests_total` | counter | Requests to the API with a valid token, by `what`: `status`, `users`, `requests`, `actions` and so on |
| `esview_refused_total` | counter | Refusals, by `why`: `token` (no valid token), `busy` (over `max_requests`), `view_log`, `pass` (a sign-in link that was used or is over a minute old) |
| `esview_receipts` | gauge | Receipts of the gateway read from the files |
| `esview_requests` | gauge | Requests in the list |
| `esview_last_receipt_timestamp_seconds` | gauge | When the newest receipt was written; 0 before the first |

`esview_people` and `esview_people_silent` exist only when `gateway_service` is set. While `esview_list_up` is 0, the metrics of the list are absent.

**The numbers of this page count the receipts of the gateway.** The actions of agents are counted by [the servers themselves](#the-servers-before-databases-and-systems). Of the receipts of the servers it shows only how many are not intact: `esview_action_receipts_not_intact`, absent when the settings of the page name no `actions`. The header of the tab with the [actions of agents](manager-page.md#what-agents-did-in-the-databases) says the same. A file of theirs that cannot be read counts in `esview_read_errors_total`.

## The servers before databases and systems

Each [`esmcp`](mcp-server.md) that runs over the network has a page of its own, and every value on it carries the label `system`: the name of the server. A server that an agent starts by itself has none.

| Condition | What it means | What to do |
|---|---|---|
| `up{job="esmcp"} == 0` | The server does not run. Its agents get no answer | Its service and its log |
| `increase(esmcp_receipts_unwritten_total[10m]) > 0` | An action ended, and the receipt of its outcome could not be written: a full or failing disk. The server asks the system how the action ended before it makes the next one | Free space on the disk; the reason is in the log |
| `esmcp_actions_total{outcome="unknown"}` grows | The connection broke at the worst moment, and nobody knows whether the change was made | A person looks into the system: [An action cut off in the middle](mcp-server.md#an-action-cut-off-in-the-middle) |
| `esmcp_actions_total{outcome="escaped"}` grows | The agent's own SQL ended the transaction, so a part of the change was made past the limits | A person looks at the action on the manager's page and at the rows it changed |
| `esmcp_calls_total{result="failed"}` grows | A call broke inside the server | Read the log |

The other metrics:

| Metric | Type | What it counts |
|---|---|---|
| `esmcp_up` | gauge | 1 while the server runs. It does not mean that the database behind it answers |
| `esmcp_calls_total` | counter | Calls of the tools, by `tool` and `result`, see below |
| `esmcp_call_seconds` | histogram | How long a call took inside the server, by `tool`. The wait for a person's decision is not in it |
| `esmcp_calls_in_flight` | gauge | Calls the server handles at the moment |
| `esmcp_actions_total` | counter | Changes the agents asked for, by `tool`, `outcome` and `cause`, see below. A read counts here only when it was refused |
| `esmcp_rows_changed_total` | counter | Rows, or records, changed by the actions that were made, by `tool` |
| `esmcp_rows_read_total` | counter | Rows, or records, given to the agents, by `tool` |
| `esmcp_disk_free_bytes`, `esmcp_disk_size_bytes` | gauge | Free space on the disk of the receipts, and its size |

| `result` | The call |
|---|---|
| `ok` | Did what was asked |
| `error` | The agent got an error: a rule or a limit refused, or the system did |
| `cancelled` | The agent's program gave the call up |
| `failed` | The server itself broke inside the call |

| `outcome` | The change |
|---|---|
| `committed` | Was made |
| `refused` | Was stopped by the rules and undone. `cause` says by which: `needs-approval`, `row-limit`, `rate` and [others](receipts.md) |
| `failed` | Was not made: the system answered with an error |
| `unknown` | May have been made: see above |
| `escaped` | Was made, all of it or a part, before the server could check it: the agent's own SQL ended the transaction ([Receipts](receipts.md)) |

[Alerts of the server](mcp-server.md#rules-approvals-and-alerts) go to people through `notify`, without Prometheus.

## The page of approvals and the witness

[`esapprove`](approvals.md) shows how the requests wait. Who asked and who decided is on the page itself.

| Metric | Type | What it counts |
|---|---|---|
| `esapprove_up` | gauge | 1 while the page runs |
| `esapprove_waiting` | gauge | Requests nobody has decided on yet, by `server`: its name on the page |
| `esapprove_waiting_oldest_seconds` | gauge | How long the oldest of them waits; 0 when none does |
| `esapprove_decisions_total` | counter | Decisions of people, by `decision`: `allowed` or `denied` |
| `esapprove_decision_seconds` | histogram | How long a request had waited when a person decided |
| `esapprove_refused_total` | counter | Attempts the page refused, by `why`: `token` (no valid token), `not-person` (the token of an agent or a service), `own` (a change of the person's own agent), `resume` (the agents were stopped by somebody else, and the person does not see all departments) |
| `esapprove_agents_stopped` | gauge | 1 while [the agents are stopped](approvals.md#stop-all-agents) by a person |
| `esapprove_receipts_not_intact` | gauge | Receipts of the servers whose signature or link failed. More than 0 needs a person |
| `esapprove_read_errors_total` | counter | Failed attempts to read the receipts of a server. Its requests may be missing from the page meanwhile |

**The witness** ([`eswitness`](witnesses.md)) has no metrics page. The store reports a witness that does not answer. The operator of the witness watches the service and its log.

## Logs

The programs write one line for each event, with the time, a level (`INFO`, `WARN`, `ERROR`) and the message:

```
time=2026-12-08T10:00:01.000Z level=INFO msg="evidencestore listening" intake=[::]:8443 admin=/var/lib/evidencestore/admin.sock metrics=127.0.0.1:9464
```

| Where the program runs | Where its log is |
|---|---|
| systemd | The journal: `journalctl -u esgate`. An office server has the services `esgate`, `esview`, `esapprove`, `esmcp-NAME` for each company system, `eschat` for the chat, `esmetrics` and `esgrafana` for the graphs. The services of the store and of the collectors are in [Where the files are](configuration.md#where-the-files-are) |
| Docker | `docker compose logs store`, on the host of a collector `docker compose logs collector` |
| A Windows service | The file `<program>.log` next to its settings file, or the file that `log` names. When the service cannot open its log, the reason is in the Windows event log (Application), under the name of the program |
| By hand | Standard error |

`escollect`, `esgate`, `esmcp`, `esview` and `esapprove` have the setting `log`: a file to which they append. The store and `eswitness` always write to standard error.

The manager's page and the approval page have one more log, the view log (`view_log`): who looked at what. Without this setting the lines go into the log of the program.

### A service that was killed or keeps stopping

The system starts a service that was killed, or stopped with an error, again by itself:

| | Linux | Windows |
|---|---|---|
| The gateway, the pages, a server before a database or a system | after half a second | after 2 seconds; the second time within an hour after 10, then once a minute |
| The store, the witness, a collector | after 5 seconds | a collector after a minute |

People and agents wait for the first kind, and an agent whose call finds nobody there twice in a row may give up on its task. The second kind can wait: nothing is lost meanwhile. `sudo ./install.sh --status` shows how many times a service was started again, and the reason is in its log.

**When a service keeps stopping,** systemd gives up after 50 failures within 300 seconds (5 for the store and the collectors) and waits for a person. Repair the cause, then:

```sh
sudo systemctl reset-failed esgate
sudo systemctl start esgate
```

### Messages worth an alert

These are not in the metrics. If you collect the logs, set an alert on the texts. An alert on every line with `level=ERROR` is a good start.

| Program | Text in the log | What it means |
|---|---|---|
| Store | `tree of links: writing tree.hashes failed` | The store refuses bundles until a restart rebuilds this file |
| Store | `head for the collector` | Collectors get no head or no proof. The line comes once a minute at most |
| Collector | `the store's chain does not extend the head this collector holds` | The store signed a second history, or lost the end of its chain ([What to do](witnesses.md#a-collector-reports-a-difference)) |
| Collector | `the store has not shown a head of its chain that extends the one this collector holds` | The collector does not witness the chain meanwhile |
| Collector | `was not written to spool_dir` | A file with the head cannot be written. Records are still delivered |
| Gateway, MCP server, pages | `users list not reloaded` | The [users file](people-and-tokens.md) cannot be read. The previous list stays in use, and whoever was taken off it still gets in |
| Gateway, MCP server, pages | `users list not taken into use` | The new list fails the check of this service. Whoever it takes off does not get in; whoever it adds waits |
| Every program with a port | `their lines are not written` | More than 20 requests without a valid token, or connections that broke off before a request, came within a minute. `requests` is how many were left out. The lines next to it name an address: a program there has wrong settings, or somebody tries the port |
| Every program with a certificate | `TLS certificate not reloaded` | The renewed certificate does not fit its key or cannot be read. The previous one stays in use until it ends |
| MCP server | `receipt not written` | The receipt of an action could not be written. The server asks the system how the action ended before the next one |
| MCP server | `the outcome of an action in 1C is unknown`, `the outcome of a change is unknown`, `the system cannot tell its outcome` | A person has to look at the action ([An action cut off in the middle](mcp-server.md#an-action-cut-off-in-the-middle)) |
| MCP server | `the role of the MCP server is not its own` | The role of the server in PostgreSQL has extra rights. The server refuses every call until they are revoked |

## What is normal

| What you look at | Normal |
|---|---|
| Age of the last time-stamp | Up to `tsa.every` (10 minutes) while records come, up to an hour when nothing comes |
| `evidencestore_chain_head` | Grows by about one link every `chain.tick` (1 second) while records come |
| `escollect_spool_pending_records` | 0 or a few. It grows while the store is down and falls when it is back |
| Delay of the collector behind PostgreSQL | 0.1–0.3 seconds |
| `esgate_requests_in_flight` | Well below `esgate_requests_limit` |
| `esgate_cloud_down` | 0. A 1 for some seconds is a break in the network |
| `esgate_local_waiting` | 0 most of the time. If it does not come back to 0 in working hours, the office's own model is too slow for the office |
| `esgate_rotated_files` | A few. The gateway looks once a minute and deletes what the collectors have sent |
| `esview_receipts_not_intact`, `esview_action_receipts_not_intact`, `evidencestore_cosigner_refused`, `evidencestore_records_conflict_total` | 0 |

Sizes to plan the disk and the memory with:

| What | Size |
|---|---|
| Index of the store in memory | 16 bytes a record and 24 bytes a link of the chain. With a link every second that is about 0.75 GB a year |
| `data_dir/tree.hashes` | About 64 bytes a link. With a link every second that is about 2 GB a year |
| A receipt of an action, of a request to a model | About 1 KB, about 15 KB |
| Collector that reads PostgreSQL | 18 MB of memory at 100 transactions a second, 39 MB at 3,000 |
| Start of the store with 800,000 records | 6 seconds and 120 MB of memory |
| Start of the manager's page with 100,000 receipts | About 20 seconds, and the list fills meanwhile |

All measured numbers are in [Benchmarks](benchmarks.md).

## If something goes wrong

| What you see | Why | What to do |
|---|---|---|
| `curl` to the metrics page: connection refused | `metrics_listen` is not set, or the program was not restarted, or it does not run | Look at the settings, then at the log: the line `metrics` or `evidencestore listening` names the address |
| `curl` answers on the machine, Prometheus does not reach it | The page listens on `127.0.0.1` only, or the firewall blocks the port | Use an address of the internal network, and open the port for the Prometheus server |
| The program does not start: `metrics_listen: …` | The value is not `host:port`, or another program has the port | Correct it. Two programs on one machine need two ports |
| `escollect`: "metrics_listen differs between sources: one process serves one page, set it once at the top of the config" | Sources of one file name different addresses | Set it once at the top |
| A metric of this page is not there | Its function is not switched on, or the counter has had no event yet | See the notes under the tables |
| `StoreNoTimestamp` or `StoreCopyBehind` fires all the time | The store has no `tsa` section, or no `replica.url` | Delete the rule |

## See also

- [Graphs](graphs.md): the same numbers in Grafana
- [Troubleshooting](troubleshooting.md): from a symptom to its cause
- [Configuration of the store and the collector](configuration.md)
- [Settings of the gateway](gateway-settings.md#metrics-log-and-health)
- [Benchmarks](benchmarks.md): time, memory and disk
