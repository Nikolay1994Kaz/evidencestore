# Monitoring

[← README](../README.md)

Set `metrics_listen` (for example `127.0.0.1:9464`) to expose `/metrics` in the Prometheus text format. Worth an alert:

| Condition | Meaning |
|---|---|
| `evidencestore_log_failed == 1` | the evidence log or the chain stopped after a write or fsync error; intake is refused until a human looks (`evidencestore_chain_failed` tells which), and no time-stamp is taken until the store restarts: a batch whose fsync failed may still be on disk, and the restart writes the records not yet in the chain to disk again (a failed fsync leaves them only in the page cache) and puts them into the chain before any new time-stamp; if that write fails, the store does not start |
| `increase(evidencestore_receive_clock_capped_total[1h]) > 0` | the host clock runs ahead of TSA time, or lags behind it by about a minute, or the monotonic clock stood still (the host was suspended, the VM paused) until the next time-stamp; receive times are held inside the window known from the last time-stamp and the monotonic clock |
| `evidencestore_receive_time_ahead_seconds > 60` | the log holds receive times ahead of the host clock (an earlier clock jump) |
| `evidencestore_keyring_backup_pending == 1` for 10 minutes | `keyring.dat` changes are not reaching `keys.backup_dir`; new month keys are not issued |
| `evidencestore_sign_key_backup_pending == 1` for 10 minutes | `sign.key` is not confirmed in `keys.backup_dir`: the directory is missing (an unmounted disk?) or unwritable, or another key lies there (the log says which); after losing `data_dir` the store could not sign as itself |
| `evidencestore_copy_key_backup_pending == 1` for 10 minutes | `copy.key` is not confirmed in `keys.backup_dir`: the directory is missing or unwritable, or another key lies there (the log says which); nothing is copied meanwhile, since a copy whose key is lost with `data_dir` cannot be restored |
| `time() - evidencestore_tsa_last_stamp_timestamp_seconds > 3600 + 2 × tsa.every` | time-stamps are not landing (with nothing new in the chain the store stamps only once an hour; `increase(evidencestore_tsa_errors_total[30m]) > 0` shows failed attempts sooner) |
| `time() - evidencestore_replica_last_success_timestamp_seconds > 3 × replica.every` for `2 × replica.every` | the copy is falling behind (the gauge is 0 after a start until the first pass): the remote is down or its `file://` directory is missing, or the store refuses a copy that `data_dir` does not continue (see [Copy and restore](copy-and-witness.md#copy-and-restore)) |
| `increase(evidencestore_witness_errors_total[10m]) > 0` | signed heads do not reach `witness.url`; they wait in memory, and heads under time-stamps queued before a restart are not resent |
| `evidencestore_replica_cosign_journal_skipped == 1` | `data_dir/cosign/cosignatures.jsonl` does not continue the one in the copy (removed or replaced while the store was stopped): the copy goes on with the evidence log and the chain, but without new witness cosignatures, and a `data_dir` lost from now on loses them; point `replica.url` at a new location (the old copy stays as evidence) to copy the journal again |
| `evidencestore_replica_archive_journal_skipped == 1` | the same for `data_dir/tsa/archive.jsonl`, the time-stamps of the second TSA: the copy goes on without new ones; point `replica.url` at a new location to copy the journal again |
| `increase(evidencestore_tsa_archive_errors_total[30m]) > 0` | the second TSA (`tsa.archive`) gave no time-stamp that verified (`evidencestore status` shows `last_error`): until it does, time-stamps of the store's own TSA since its last one have nothing to vouch for them should its certificate be revoked for key compromise; `evidencestore_tsa_archive_head` is the last head it time-stamped |
| `evidencestore_cosigner_refused == 1` | a C2SP witness (label `witness`) refused a head: the consistency proof from the last head it cosigned does not verify, so it holds another history of this store's chain — a rewrite, or a `data_dir` that lost heads the witness had seen; the store keeps offering that head and nothing after it until someone looks into it (see [Cosigning witnesses](copy-and-witness.md#cosigning-witnesses-c2sp)) |
| `evidencestore_cosigner_lost_state == 1` | a C2SP witness names an older head than it has cosigned for this store: it lost its state (or was brought back from an older backup) and would cosign a second history under the same key; its operator has to start it over with a new key: the new verifier key goes into `witness.cosigners`, the old one into that entry's `old_keys` (see [Cosigning witnesses](copy-and-witness.md#cosigning-witnesses-c2sp)) |
| `time() - evidencestore_cosigner_last_success_timestamp_seconds > 7200` | no cosignature for two hours: the chain grows at least by the hourly time-stamp, so a witness that works cosigns at least once an hour (after a start the gauge holds the time its last cosignature in the journal carries, by the witness's clock) |
| `increase(evidencestore_cosigner_errors_total[10m]) > 0` | heads do not reach a C2SP witness, or its answer did not verify (`evidencestore status` shows `last_error`); heads wait in memory, and records are fixed by the witness only once it cosigns a head after them. `evidencestore_cosigner_head` is the last head it cosigned |
| `evidencestore_source_silent == 1` | a source has been quiet longer than its `expect_every` |
| `evidencestore_source_contact_lost == 1` | a source's collector has not contacted the store (a batch or a heartbeat) for longer than its `expect_contact`: stopped, crashed or hung, its host down, or the network cut; the chain marks the window |
| `increase(evidencestore_gateway_problems_total[1h]) > 0` | a gateway journal entry or a gateway receipt was broken, out of order or badly signed (for receipts: a line not signed with the gateway's key, a gap in its chain, a line out of format) |
| `increase(evidencestore_records_without_subject_total[1h]) > 0` | lines of a source with `subject_field` name no subject: they carry no label and stay closed in subject bundles; the field may be set to the wrong name |
| `increase(evidencestore_epoch_refused_total[1h]) > 0` | another collector installation used the source certificate and was refused: an impostor, or a reinstall waiting for `sources bind` |
| `increase(evidencestore_records_conflict_total[1h]) > 0` | a resend was refused: another body under a taken number (a spool restored from an old copy, or two collectors share one certificate), or a body that cannot be compared (month key pending destruction or destroyed); the reason is in the chain event and in the collector log |
| `evidencestore_keys_due > 0` | months past retention wait for a destruction request (two approvals) |
| `evidencestore_keyring_orphan_roots > 0` | key destruction is not final until orphan roots are dealt with |
| `evidencestore_keyring_roots_unreachable == 1` | the root directories cannot be listed (`keys.roots_mirror_dir` down?); key destruction is not final meanwhile |
| `rate(evidencestore_ingest_errors_total[5m]) > 0` | ingest requests are failing |

Also exported: records, duplicates and conflicts per source, evidence-log batches and their fsync time, the chain head, and the records excluded on the operator's word (`evidencestore_excluded_records`, [A damaged record](copy-and-witness.md#a-damaged-record)).

Not in the metrics, worth an alert on the logs. In the store's log: `tree of links: writing tree.hashes failed` (bundles are refused until a restart rebuilds that file) and `head for the collector` (collectors get no head or no proof; once a minute at most). In a collector's log: `the store's chain does not extend the head this collector holds` (the store signed a second history or lost the end of its chain), `the store has not shown a head of its chain that extends the one this collector holds` (the collector does not witness the chain meanwhile) and `was not written to spool_dir` (a head file cannot be written; records are still delivered). See [Collectors as witnesses](copy-and-witness.md#collectors-as-witnesses).

## The collector

`escollect` has a page of its own: `metrics_listen` at the top of its config (for example `127.0.0.1:9465`), one page for all its sources, and every value carries a `source` label. Worth an alert:

| Condition | Meaning |
|---|---|
| `time() - escollect_loop_timestamp_seconds > 60` | the collector's loop stopped going round: it hangs |
| `time() - escollect_store_last_contact_timestamp_seconds > 300` | the store has not answered for five minutes; records wait in the spool (`escollect_spool_pending_records`) |
| `escollect_postgres_connected == 0` for 5 minutes | the stream from the database is down; the alert `db-down` tells people the same |
| `escollect_postgres_slot_retained_bytes > 0.5 * escollect_postgres_slot_limit_bytes` | the database keeps more and more log for the slot (the alert `slot-lag` fires at half of `max_slot_wal_keep_size` and at 80 %); a long open transaction in the database holds it too. At the limit the database drops the slot's log, and records are lost |
| `escollect_postgres_slot_lost == 1` | the database reports the slot as lost |
| `escollect_alerts_target_failing == 1` | a target of the alerts refuses them or cannot be reached; they wait in its queue (`escollect_alerts_waiting`) |

Also exported: the last record number issued and the last one the store acknowledged, the transactions kept whole and as fingerprints, their row changes and the alerts raised since start, and the slot's lag behind the end of the database's log and its safe size. A collector that is down shows no page at all: the store tells that its source went quiet or lost contact (above).

## The gateway for AI models

`esgate` has a page of its own with `metrics_listen` in its settings (for example `127.0.0.1:9466`; [The gateway for AI models](llm-gateway.md)). Worth an alert:

| Condition | Meaning |
|---|---|
| `increase(esgate_receipts_unwritten_total[10m]) > 0` | receipts could not be written (a full or failing disk, a head that cannot be saved): with `step="request"` requests were refused and did not leave; with `step="response"` answers came back without their receipt, held in memory (`esgate_response_receipts_owed`) until the file takes them |
| `increase(esgate_refused_total{why="busy"}[10m]) > 0` | requests came over `max_requests`; the clients repeat them, but often means the limit is too low for the office, or the models answer slowly |
| `increase(esgate_refused_total{why="person"}[10m]) > 0` | one person had more requests at once than `max_requests_per_person`: a heavy user to give a higher limit, or someone holding places on purpose (the gateway's log names the person) |
| `increase(esgate_upstream_failures_total[10m]) > 0` | a model API did not answer (label `route`): its address, the network or the API itself |
| `increase(esgate_private_to_cloud_total[10m]) > 0` | a request went to a cloud model with private data in it (label `kind`): through a route without a local model, past the gateway or from the browser. Who and what is on the manager's page; `notify` in the gateway's settings tells a person by itself ([What went to the cloud all the same](llm-gateway.md#what-went-to-the-cloud-all-the-same)) |
| `esgate_alerts_target_failing == 1` for 30 minutes | a target of `notify` refuses the gateway's alerts or cannot be reached (label `target`); `esgate_alerts_waiting` of them wait in the queue and go once it answers |
| `esgate_rotated_files > 5` | rotated receipts files pile up: the collector is stopped, the store unreachable, or `collector_spools` names no collector |

Also exported: requests forwarded by route and by where they went (`to="cloud"` or `"local"`; a route marked `local` counts as `"local"`, and so does a service request of Open WebUI the gateway sent to the local model, [The cloud for the chat](llm-gateway.md#the-cloud-for-the-chat)), refusals by reason (`path`, `sender`, `vouch`, `body`, `receipt`, and under a [rules file](llm-gateway.md#rules) `rule` and `limit`), and requests in flight against `esgate_requests_limit`. A gateway that is down shows no page: watch `/healthz` on its main address.

## The manager's page

`esview` has a page of its own with `metrics_listen` (for example `127.0.0.1:9467`). Worth an alert:

| Condition | Meaning |
|---|---|
| `esview_list_up == 0` for 5 minutes | the list does not answer: its database is down, and the page answers `503` |
| `increase(esview_read_errors_total[10m]) > 0` | the receipts files or the database could not be read; `esview`'s log says why, once for each new reason |
| `esview_receipts_not_intact > 0` | receipts whose signature or link failed, or that the list could not hold: `/api/status` names them |
| `esview_people_silent > 0.3 * esview_people` | of the people who may use the gateway, many have sent nothing for `silent_days`: a setup that did not reach the machines, or one a program's update took off. The page names them ([Who is silent](llm-gateway.md#for-a-manager)) |
| `increase(esview_refused_total{why="view_log"}[10m]) > 0` | the view log cannot be written, and the page shows nothing until it can |

Also exported: API requests by what was asked, refusals for a missing token and over `max_requests`, the receipts read, the requests in the list and the time of the newest receipt. These count the gateway's receipts. The receipts of the MCP servers behind the tab of [agents' actions](llm-gateway.md#what-agents-did-in-the-databases) have no metrics yet: how many were read and how many are not intact is in the header of that tab and in `status` of `GET /api/actions`; a file that cannot be read counts in `esview_read_errors_total`.
