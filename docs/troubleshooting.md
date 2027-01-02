# Troubleshooting

[← README](../README.md) · [All pages](README.md)

The messages an administrator meets most often, with their cause and what to do. The page of each part has a longer list under "If something goes wrong"; the links are under each table.

**How to search.** Press Ctrl+F and type three or four words of the message, without names and numbers. In the tables `…` stands for a name, a path, a number or the rest of the message. The texts in «» are Russian: the page of approvals exists only in Russian, and the manager's page opens in Russian. If you read the manager's page in English, switch to «Русский» in its header to find a message here.

## On this page

- [Where to look first](#where-to-look-first)
- [An agent is refused in a database or a system](#an-agent-is-refused-in-a-database-or-a-system)
- [Claude Code or Codex does not get through](#claude-code-or-codex-does-not-get-through)
- [The chat does not answer](#the-chat-does-not-answer)
- [The manager's page is empty or does not open](#the-managers-page-is-empty-or-does-not-open)
- [An approval does not go on](#an-approval-does-not-go-on)
- [A gateway, a server or a page does not start](#a-gateway-a-server-or-a-page-does-not-start)
- [A change of a file does nothing](#a-change-of-a-file-does-nothing)
- [The collector lags or stops](#the-collector-lags-or-stops)
- [The store does not start or takes no records](#the-store-does-not-start-or-takes-no-records)
- [A certificate](#a-certificate)
- [Windows and the setup of a machine](#windows-and-the-setup-of-a-machine)
- [See also](#see-also)

## Where to look first

1. **Read the end of the log.** A person sees a short text. The reason is in the log of the program that refused.

   | Program | Log on Linux | Log on Windows, under `C:\ProgramData\evidencestore` |
   |---|---|---|
   | `esgate`, the gateway of models | `journalctl -u esgate -n 50` | `esgate\log\esgate.log` |
   | `esview`, the manager's page | `journalctl -u esview -n 50` | `esview\log\esview.log` |
   | `esmcp`, the server of the system `pg-shop` | `journalctl -u esmcp-pg-shop -n 50` | `esmcp\pg-shop\log\esmcp.log` |
   | `esapprove`, the page of approvals | `journalctl -u esapprove -n 50` | `esapprove\log\esapprove.log` |
   | `escollect`, a collector | `journalctl -u escollect -n 50`; for a database `-u escollect-db-NAME` | `escollect\NAME\log\escollect.log` |
   | `evidencestore`, the store | `journalctl -u esstore -n 50` | |
   | The chat | `journalctl -u eschat -n 50` | |

   The installers give these names. If you wrote the systemd units yourself, `systemctl list-units 'es*' 'evidence*'` shows yours. On Windows, a service that cannot open its log file writes to the Windows event log, under Application.

2. **Check the settings without a start.** The check reads the files as a start does and says what is wrong:

   ```sh
   sudo runuser -u esgate -- esgate -config /etc/evidencestore/esgate/gate.json -check
   ```

   `esmcp` and `esapprove` have the same flag, and `evidencestore status` asks a running store. Run the check as the user of the service: root can read files that the service cannot. `esview` has no such flag. At its start it logs `receipts read` with the number of files, receipts and requests.

3. **Ask the service itself.** This needs no token, and it tests the certificate and the firewall as well:

   ```sh
   curl https://gate.office.example:8443/healthz
   ```

   It prints `ok`. `esmcp` answers in the same way when it runs over the network.

4. **Ask the rules** what one person may do:

   ```sh
   sudo -u esgate esgate policy can -config /etc/evidencestore/esgate/gate.json -name ivanov
   ```

## An agent is refused in a database or a system

The agent shows these messages to its user. They come from [`esmcp`](mcp-server.md). A refusal changes nothing in the system, and the receipt of the call keeps the cause. The last row is not a refusal: there the change may have been made.

| What you see | Cause | What to do |
|---|---|---|
| `unauthorized: the Authorization header must carry the token of an agent of this server (Bearer)`, code `401` | The token is wrong, was renewed or has ended, or this server is not in the person's `access` | The log of `esmcp` says which, and names a person it knows. Then [Give access to one more system](people-and-tokens.md#give-access-to-one-more-system) |
| `refused: … has stopped all agents (… UTC)` | A person has pressed the button that stops them, on the page of approvals | That person, or one who sees all departments, lets them go on: [Stop all agents](approvals.md#stop-all-agents) |
| `this server could not read whether people have stopped the agents, so nothing was done: …` | The file of the decisions of `esapprove` cannot be read | The log of `esmcp` says why. The user of the server needs to read the file: [Set it up by hand](approvals.md#set-it-up-by-hand), step 4 |
| `refused: no rule of the rules file lets … use this server` | The person has access, but no [rule](rules.md) fits them | Add a rule with this `service`, or add the person to a group that has one |
| `refused: rule … lets … only read here, and … changes data` | The first rule that fits them has `"access": "read"` | Give `write` to those who need it. A narrower rule must stand above |
| `it would change … rows, and one action may change at most …` | The action is over `row_limit` of the rule | A person makes the change. Or raise the limit, or let the agent [ask a person](approvals.md) |
| `with its … rows the agent would have changed … rows in the last …, and the limit is …`; `… actions in the last minute, and the limit is …` | The agent has used up `window_rows` or `actions_per_minute` of its rule | Look at [what it did](manager-page.md#what-agents-did-in-the-databases). A loop is a reason to stop it, ordinary work a reason to raise the limit |
| `action … was cut off in the middle, and the outcome is not known yet …` | The server was killed or its machine vanished during an action of this agent, and the database has not ended that action yet. Until then it counts as the most it could have changed | Nothing: the server asks by itself, and the agent tries again in a minute. If it lasts longer than `statement_timeout` and a minute, look for a session of the server's role in `pg_stat_activity` ([When the server's machine vanishes](mcp-server.md#when-the-servers-machine-vanishes)) |
| `the reads of this agent gave … rows and … KB in the last …; the limit is …` | The agent has read as much as the rule allows in one window | [What happens at the limit](reads.md#what-happens-at-the-limit) |
| `the role of the MCP server is not its own: …` | The database role of `esmcp` can do more than it was granted. Every call is refused, reads too | Take away the right that the message names: [Rights added later](postgres-collector.md#rights-added-later). PostgreSQL gives `pg_terminate_backend` and `pg_cancel_backend` to every role; the script in the next row takes them away. No restart is needed |
| `permission denied for …` | The role has no right to this table, sequence or schema. Often the table is new, or the script came from an older version | Print the script and run it as a superuser of the database. With a collector on this database: `escollect -config FILE -setup-sql` ([When to run it again](postgres-collector.md#when-to-run-it-again)). Without one: `esmcp -config FILE -setup-sql -tables public.customers,public.orders` |
| `ECONNREFUSED`; `MCP server "…" is not connected` | The server was not there at the moment of the call: it was killed, or somebody restarted it. It is back within a second or two, but the agent may have given up already | Tell the agent to go on. Nothing it wrote is lost: with `actions` it finds out what went through and does the rest. If it happens again, see [why the service stops](monitoring.md#a-service-that-was-killed-or-keeps-stopping) |
| `it ran longer than … and was cancelled` | The statement is over `statement_timeout`, or it waited for a lock | Ask for less at a time, or raise `statement_timeout` |
| `the database is unreachable: …`; `… could not be reached, so nothing was sent` | The database, 1C or the system is down, or there is no way to it | Repair it. The server connects again by itself |
| `… did not accept the key of this server (401)`; `1C did not accept the server's user "…" (401)` | The key or the password is wrong or has ended | A system with an HTTP API: put the new key into its file, no restart is needed. 1C: correct `user` and `password` in the settings of `esmcp` and restart it |
| `the event log of the 1C base does not record the events of the agent's actions` | The level of the event log is too low. Actions are refused, reads go on | In the Designer of 1C: «Администрирование», «Настройка журнала регистрации», the level «Information» or more |
| `lost the connection to the database during COMMIT`; `the answer of … was lost or not clear`; `the answer of 1C was not clear` | The network failed after the change was sent. The change **may have been made** | A person looks at the record before anybody repeats the change: [PostgreSQL](mcp-server.md#an-action-cut-off-in-the-middle), [HTTP](http.md#outcomes), [1C](1c.md#outcomes) |

More messages: [the MCP server](mcp-server.md#if-something-goes-wrong), [a system with an HTTP API](http.md#if-something-goes-wrong), [1C](1c.md#if-something-goes-wrong), [the causes in the receipts](rules.md#causes-of-refusals).

## Claude Code or Codex does not get through

The client shows the answer of the [gateway](llm-gateway.md) with its code.

| What you see | Cause | What to do |
|---|---|---|
| `403`, `this gateway needs your personal token in the x-es-token header` | The client sends no token. A program that was open during the setup does not see it yet | Restart the computer. If that does not help, [set the machine up](employees-machines.md) again |
| `403`, `the token in the x-es-token header is not on the users list of this gateway` | The token was renewed or revoked | `esgate users renew -name ivanov -setup ivanov.essetup`, then run `essetup` with the new file |
| `403`, `the personal token of … ended at …` | Its term is over | The same, with a new term: `-expires 90d` |
| `403`, `… may not use this gateway` | There is no `llm` in the person's `access` | `esgate users access -name ivanov -access …`, with the whole list |
| `403`, `no rule lets … use /…`; `… has used the … requests a day that rule … allows on /…`, or `the … tokens a day` | The [rules](rules.md) do not open this route to the person, or the daily limit is used up | Change the rule, or wait: the limit starts again the next day |
| `404`, `this gateway has no route "…"; its routes are …` | The address in the client has no route in it, or another one | Take a route from the message: [Settings by hand](employees-machines.md#settings-by-hand) |
| `429`, `… has … requests to the models in flight, the limit for one person`; `503`, `the gateway is handling … requests at once, its limit` | All places of the person or of the gateway are taken | Wait: the places free up. If it repeats: [Limits on requests](gateway-settings.md#limits-on-requests) |
| `503`, `the office's own model is busy: …` | More requests came to it than it answers at once, and the turn of this one did not come | Wait a minute: the clients repeat it by themselves. If it repeats: [The queue to your own model](gateway-settings.md#the-queue-to-your-own-model) |
| `503`, `the gateway could not record the request and did not forward it` | The receipts file cannot be written: the disk is full, or the service has lost its rights | Free the disk at once. No request passes until the gateway can write |
| `502`, `the gateway could not reach the model API` | There is no way to the cloud, or the office's own model does not run | The log names the address after `the request did not get an answer from the model API`. So that people can work on, let the office's own model answer [while the cloud does not](llm-gateway.md#when-the-cloud-does-not-answer) |
| `502`, `the model API does not answer, and the gateway could not reach the office's own model either` | The cloud is down, and so is the model that answers in its place | Start the office's own model. The log names its address |
| Another model answers, weaker than usual, to the end of the conversation | The cloud did not answer for a while, or something private was in the conversation. The [manager's page](manager-page.md#where-a-request-went) names the reason | Start a new conversation |
| Everything works, and the questions are not on the manager's page | The background process of Codex has the old settings, or the organization sets Claude Code from claude.ai or the registry | `codex app-server daemon stop`, or put the same keys into [that policy](employees-machines.md#if-something-goes-wrong) |
| "Your organization doesn't allow this API key or provider" in the Claude app | The Code tab does not go through the gateway with an account | [The Claude app](employees-machines.md#the-claude-app) |
| Codex: `MCP tool call requires approval` | `codex exec` has nobody to ask | `default_tools_approval_mode = "approve"`: [Codex](mcp-server.md#codex) |

More messages: [employees' machines](employees-machines.md#if-something-goes-wrong), [people and tokens](people-and-tokens.md#if-something-goes-wrong), [requests that go to the office's own model](private-requests.md#if-something-goes-wrong).

## The chat does not answer

| What you see | Cause | What to do |
|---|---|---|
| `The cloud's limit for today is used up: …` | The daily limit of the rule | Ask the company's own model. The cloud opens again the next day |
| `This model is not open to you. Choose another model or ask your administrator.` | No [rule](rules.md) opens this route to the person or their group | Add the rule, if they should have it |
| `Your chat account has no access to the AI. Ask your administrator.` | The gateway does not let the person in. The usual reason in the log of `esgate` is `nobody on the users list has this email` | Give the person an email in the users file, or open the chat to [a whole domain](chat.md#people-without-an-entry-and-groups-of-open-webui) |
| `The chat cannot reach the AI right now. Tell your administrator.` | The model API or the office's own model does not answer | See `502` in the table above |
| Every question to one model ends with an error that names `stream_options` | The chat asks the model how many tokens the answer took, and this model API does not know that question | In the chat: Settings > Models > the model > Capabilities, turn "Usage" off. The gateway then estimates the tokens of its answers |

More messages: [the chat](chat.md#if-something-goes-wrong).

## The manager's page is empty or does not open

| What you see | Cause | What to do |
|---|---|---|
| «Токен не подошёл.» | The token is wrong, was renewed or has ended, or its owner has no `view` in `access` | [Let a manager see their department](people-and-tokens.md#let-a-manager-see-their-department) |
| «нет связи: the view log cannot be written, so nothing is shown …» | `esview` cannot write the journal of who looked at what, and shows nothing without it | Free the disk, or give the service its rights to `view_log` |
| No requests at all. The log says `receipts read` with `files=0`, or `reading the receipts` with an error | `receipts` in `view.json` fits no file, which is not an error for the program. Or `esview` may not read the files | Compare the path with `receipts` in `gate.json`, then the rights |
| A manager sees no requests, and the director sees them all | A manager sees the departments in their `sees`. People who are not on the users file are seen only by those with `"*"` | [Who sees what](manager-page.md#who-sees-what) |
| «Действий пока нет: серверы ещё ничего не записали или их файлы квитанций пусты.» | No agent has acted yet, or `actions` in `view.json` names other files | [Add the servers' receipts](manager-page.md#add-the-servers-receipts) |
| Old requests are gone after a restart | The list was in memory, and the gateway has deleted the old files | [The list in Postgres](manager-page.md#the-list-in-postgres) |
| «при чтении файлов не целы: …»; «⚠ Квитанция не цела: …» | Receipts do not fit the public key of the gateway, or a line was changed or taken out | Check `gateway_key` first. Then keep the files and compare them with the [store](bundles.md) |

More messages: [the manager's page](manager-page.md#if-something-goes-wrong).

## An approval does not go on

| What you see | Cause | What to do |
|---|---|---|
| `…, and this server has nowhere to ask for one: its config has no section approvals` | The rule has `approve_over`, and there is no page of approvals for this server | [Set it up with the installer](approvals.md#set-it-up-with-the-installer) |
| `nobody has decided on action … yet` | The call waited as long as it may. The request itself goes on waiting, for 24 hours | Decide on the page. Then the agent calls again in the same way |
| `… allowed action … more than 15 minutes ago, and an approval is not good for longer`; `the approval of action … is spent` | An approval is good for 15 minutes and for one run | The agent asks again |
| `… allowed action …, and it is their own agent's: another person must decide`; «Это изменение вашего агента: решить должен другой человек.» | Nobody approves the changes of their own agent | Give a second person the right to decide, or the agent a rule of its own: [A small company](approvals.md#a-small-company) |
| «больше не действует» on the page; `no change of this agent waits for a decision as action …` for a request that was there yesterday | The server came back from a copy and has forgotten the requests in it | The agent asks again. Before you allow it, look whether the change was made already: [After a restore from a copy](approvals.md#after-a-restore-from-a-copy) |
| «Токен не подошёл.» or «Это токен агента или службы. Решает только человек.» on the page of approvals | There is no `approve` in the person's `access`, or the token belongs to a script | A person with `approve` signs in: [Who may decide](approvals.md#who-may-decide) |
| «Такого запроса среди видимых вам нет.» | The department of the agent's owner is not in your `sees` | Add the department, or ask another person |
| «Агентов остановил другой человек: пустить их может он или тот, кто видит все отделы.» | Somebody else has stopped the agents, and you do not see all departments | That person lets them go on, or one with `"sees": ["*"]`: [Stop all agents](approvals.md#stop-all-agents) |
| `esapprove -check` says `nobody decides yet: a person needs … in access and departments (or "*") in sees` | No person on the users file may decide | [Who may decide](approvals.md#who-may-decide) |
| `nobody can decide on changes of … by …: … has approve, but …` | Somebody decides, but not about this agent. The line says why for each of them: it is their own agent, the token has ended, or its department is not in their `sees` | [A small company](approvals.md#a-small-company) |

More messages: [the refusals of approvals and their causes](approvals.md#refusals-and-their-causes).

## A gateway, a server or a page does not start

These lines are the last ones in the log. `esgate`, `esmcp`, `esapprove` and `esview` print them with `-check` too, except a port that is taken: it shows at the start only.

| What you see | Cause | What to do |
|---|---|---|
| `json: unknown field "…"` | A setting is misspelled or stands in the wrong section | Compare it with the table of settings: [gateway](gateway-settings.md), [`esmcp`](mcp-server.md#the-settings-file), [`esview`](manager-page.md#reference-settings), [`esapprove`](approvals.md#settings-of-esapprove) |
| `bind: address already in use` | Another program has the port, or the old one still runs | `ss -ltnp` shows who has it |
| `listen "…" without tls_cert and tls_key`; `listen … is not a loopback address: …` | The program does not listen on the network without encryption | Set `tls_cert` and `tls_key`, or listen on `127.0.0.1` |
| `listen "…" without users_file`; `policy without users_file` | On the network, and with rules, the gateway needs the list of people | Set `users_file` |
| `the head of the gateway's chain … lies in the directory of the receipts file`; `the head of the gateway's chain … cannot be written` | The head of the chain must lie apart from the receipts, in a folder that the service may write | Set `head` to such a file |
| `…: the limits are in the rules file now (policy)` | The settings of `esmcp` are from an older version | Move the limits into a rule, as the message shows |
| `rule …: approve_over needs the section approvals in the config of …` | The rule asks a person, and the server does not know where | [Set it up by hand](approvals.md#set-it-up-by-hand), or take `approve_over` out |
| `approvals: the key is this server's own` | `esapprove` and `esmcp` have the same key, so the server could approve for people | Make a key for `esapprove`: `esreceipt keygen` |

One more line does not stop `esmcp`, but it refuses every call: `no rule of the rules file is for this server`. Add a [rule](rules.md) with this `service`.

More messages: [the gateway](gateway-settings.md#if-something-goes-wrong), [the MCP server](mcp-server.md#if-something-goes-wrong).

## A change of a file does nothing

The programs read the rules, the users file and the certificate again by themselves. They do not take a version with an error. The previous one stays in use, and the log says so.

| What you see in the log | Cause | What to do |
|---|---|---|
| `rules not reloaded: the previous version stays in use` | The new rules file has an error, which the line names | Correct it. Next time check the new file first: [Change the file safely](rules.md#change-the-file-safely) |
| `users list not reloaded: the previous one stays in use, and whoever was taken off it still gets in` | The users file has an error. A person you removed **still has access** | Correct it at once. The commands `esgate users` do not write a file with an error |
| `TLS certificate not reloaded: the previous one stays in use` | The certificate or its key cannot be read, or they do not belong together | Put both files in place. The service takes them at a new connection |
| Nothing, and the change is in `gate.json`, `mcp.json`, `view.json` or `approve.json` | A service reads its own settings at the start only | Check them and restart the service |

## The collector lags or stops

While the store cannot be reached, the collector reads on and keeps the lines in its spool on the disk. It sends them when the store is back. Look at the free space of that disk.

| What you see in its log | Cause | What to do |
|---|---|---|
| `store unreachable at start; records wait in the spool`; `send` with `err`, `pending` and `retry_in` | The store is down, or the network or a certificate fails. `err` holds the reason, `pending` the records that wait | Repair it. The collector tries again by itself |
| `waiting for the store`, `this source has not begun yet, and it begins when the store answers` | The first start of this source, and the store does not answer. The end of the line holds the reason | Start the store, or correct its address. The collector goes on by itself and sends what was written meanwhile |
| `store: unknown source`; `certificate of "…" is not the pinned one` | The name in the collector's certificate is not in `sources` of the store, or `cert_sha256` names another certificate | Correct the settings of the store and restart it: [Sources](configuration.md#sources) |
| `log file does not exist (yet)`; `no log files match the glob (yet)`; `log file cannot be opened: …` | The path is wrong, the program has not written yet, or the user of the collector may not read the file | Check the path, then the rights |
| `collector: store presents another public key than the pinned one` | `store_key` is wrong, or another server answers in place of the store | Compare it with `public_key` in `evidencestore status` on the host of the store |
| `collector: the store binds the source to another collector installation` | The collector was installed again, or somebody else uses its certificate | If it was you: [Accept a reinstalled collector](configuration.md#accept-a-reinstalled-collector) |
| `collector: the store holds seqs this collector never issued`; `collector: the spool is empty, but state.json or files.json (input.json) is there` | `spool_dir` was lost or came back from an old copy, or a second collector uses this certificate | Stop the second one. Otherwise: [When the spool comes from an old copy](configuration.md#when-the-spool-comes-from-an-old-copy), also when the programs have written since, or [When the spool is lost](configuration.md#when-the-spool-is-lost) |
| `waiting for the store`, `the server was restored from a copy, and this collector goes on when the store says …` | The server was restored, and the store on the other machine has not accepted it yet | Run the `sources bind` commands from the list of the restore on the store's host. The collector goes on by itself |
| `the source stands still`, `… until escollect -restored goes through` | The server was restored, and the log that this source was reading is not on it. The other sources work | Bring the log back, or say that it is lost for good: the commands are in `/var/lib/evidencestore/backup/restored.txt` and in [When the spool comes from an old copy](configuration.md#when-the-spool-comes-from-an-old-copy) |
| `wal_level is …: logical decoding needs wal_level = logical (a restart)`; `publication … does not exist: run the script printed by escollect -setup-sql` | The PostgreSQL database is not prepared | [Prepare the database](postgres-collector.md#prepare-the-database) |
| `replication slot … is gone from the server`; `the server removed the log that replication slot … had not read yet` | Somebody dropped the slot, a new primary has none, or the collector was away for too long | The changes of that time are lost for the store. The collector marks the gap and goes on: [The log the database keeps for the slot](postgres-collector.md#the-log-the-database-keeps-for-the-slot) |

More messages: [the settings of the collector](configuration.md#if-something-goes-wrong), [the collector of a database](postgres-collector.md#if-something-goes-wrong). What each alert means: [Alerts](postgres-collector.md#alerts).

## The store does not start or takes no records

**Do not delete anything in `data_dir`, and do not run `init` a second time.** Most of these messages mean that a file is missing, and it is in `keys.backup_dir` or in the [copy](copy-and-witness.md).

| What you see | Cause | What to do |
|---|---|---|
| `store: data_dir is used by another evidencestore process` | The store runs already | Stop the first one, or leave it |
| ``… (first run: `evidencestore init`; after losing data_dir: put keyring.dat, sign.key and copy.key back from keys.backup_dir)`` | `data_dir` has no `keyring.dat` | For a new store run `init`. For a store that worked before: [When a key or a disk is lost](keys.md#when-a-key-or-a-disk-is-lost) |
| `… (is the disk mounted? the store does not create this directory)` | The disk of `keys.backup_dir` or of the mirror is not mounted | Mount it, and see that it is mounted at every start of the machine |
| `store: … is missing while the chain holds … links: put sign.key back from keys.backup_dir`; `store: keyring does not match key events in the chain` | A key file is gone, or it is older than the chain | Copy the newest file from `keys.backup_dir` |
| `store: an evidence record is not the one its chain leaf holds`; `store: chain covers evidence missing from the log` | A record on the disk was damaged or changed, or the end of the log is lost | [A damaged record](copy-and-witness.md#a-damaged-record) |
| `admin socket … (is the server running?)` from a command | The store does not run, or you are another user | Start it, and run the command as its user |
| `intake waits for a fresh TSA time-stamp`, and the collectors get `503` | The time-stamp service does not answer. The store waits for it at a start, and when the last time-stamp is about three days old | Check the way to `tsa.url`. The collectors keep the lines meanwhile |
| `keyring backup pending` | `keys.backup_dir` did not take the last copy of the keys | Check that disk today: new month keys are not used until the copy succeeds |

More messages: [the settings of the store](configuration.md#if-something-goes-wrong), [keys](keys.md#if-something-goes-wrong), [copy and restore](copy-and-witness.md#if-something-goes-wrong), [witnesses](witnesses.md#if-something-goes-wrong). A proof that does not verify: [Proof bundles](bundles.md#if-something-goes-wrong).

## A certificate

The programs show the text of the TLS library as it is. These are the most frequent ones.

| What you see | Cause | What to do |
|---|---|---|
| `warning: the gateway did not answer over TLS at …/healthz: …` from `essetup` | The text after the address says which: the next rows, a closed port, or a gateway that does not run | Correct that. The settings of the machine are written already |
| `x509: certificate signed by unknown authority` | This machine does not know the CA that issued the certificate | An employee's machine: make the file again with `-ca office-ca.crt`. A collector: its `ca` names the CA of the store, and `tls.client_ca` of the store names the CA of the collectors |
| `x509: certificate is valid for …, not …` | The server is called by a name or an address that its certificate does not have | Call it by a name from the message, or make a certificate with this name too |
| `x509: certificate has expired or is not yet valid` | The term is over, or the clock of a machine is wrong | Look at the clock first. Then renew the certificate |
| `UNSUPPORTED_CONSTRAINT_TYPE` in Claude Code | The CA is limited to IP addresses, and this client does not take such a CA | Use a CA that is limited to DNS names, and call the server by a name |
| `CRYPT_E_NO_REVOCATION_CHECK` from `curl.exe` | The certificate names no list of revoked certificates | `curl.exe --ssl-no-revoke`. Claude Code and Codex are not affected |

More: [a certificate the machines trust already](group-policy.md#a-certificate-the-machines-trust-already), [Open WebUI and a CA of your own](chat.md#open-webui-by-hand).

## Windows and the setup of a machine

| What you see | Cause | What to do |
|---|---|---|
| "Windows protected your PC" | The programs are not signed | Compare the SHA-256 of the file with `SHA256SUMS` of the release. Then More info, Run anyway |
| `open to other users of this machine: … can be read or changed by …` | Other users of the computer can reach a key or the list of tokens, so the program does not start | Run the two `icacls` commands that the message gives |
| `administrator rights were not given (…)`; on Linux `root rights were not given (…)` | Somebody answered No, or `sudo` failed | Start `essetup` again and answer Yes |
| `… is not a JSON object: the setup leaves it alone; fix or remove it and run the program again` | The settings file of Claude Code on this machine is damaged | Repair it, or remove it |
| Codex on Windows refuses every command: `blocked by policy` | No sandbox is set | `windows.sandbox = "unelevated"` in `config.toml` |
| `the head of the chain … could not be saved … Access is denied`, now and then, with several agents at once | v0.10.0 and older on Windows: one session reads the state of the server while another writes it | Repeat the call. The [next release](releases/unreleased.md) does not do it |

More messages: [employees' machines](employees-machines.md#if-something-goes-wrong), [a group policy](group-policy.md#if-something-goes-wrong).

## See also

- [Limitations](limitations.md): what the programs do not do, so that you do not take it for a fault
- [Monitoring](monitoring.md): how to learn about a fault before people call
- [Commands](cli.md): the flags and exit codes of every program
- [What is proven, and what is not](what-is-proven.md)
