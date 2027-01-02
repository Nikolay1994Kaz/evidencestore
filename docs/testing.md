# How it was tested

[← README](../README.md) · [All pages](README.md)

How evidencestore is tested, for a reader who decides whether to trust it: the methods, what was checked on real systems and what only on stand-ins, how to repeat the checks, and what is not tested. Speed and size are in [Benchmarks](benchmarks.md). Every run, with its date and commit, is in the [testing log](testing-log.md).

On this page:

- [In short](#in-short)
- [The methods](#the-methods)
- [What is checked](#what-is-checked)
- [Real systems and stand-ins](#real-systems-and-stand-ins)
- [A whole office on one machine](#a-whole-office-on-one-machine)
- [A PostgreSQL cluster under load](#a-postgresql-cluster-under-load)
- [Simulations](#simulations)
- [Mutation testing](#mutation-testing)
- [What is not tested](#what-is-not-tested)
- [Run the checks yourself](#run-the-checks-yourself)
- [By date](#by-date)

## In short

- **Every push** to master and every pull request runs all tests on Linux with a live PostgreSQL, the tests of the Windows and macOS programs on those systems, the installers on clean machines, the installation in Docker and the browser extension in Chrome. A release is published only when all of this passes.
- **More than 5,000 bugs** were put into the code one at a time, in 117 sets, to see whether a test notices each. Where none did, a test was added, or the bug turned out to change nothing.
- **Simulations** crash the store, lose its disk and turn its clock at random places, and compare the result with a separate model of what must be there.
- **A whole office** was played on one machine with real models, a real PostgreSQL, 1C and Jira. There was no change without a receipt, and no receipt of a change that was not there.
- **A working day of that office** followed: 25 employees and four bots at once, two managers who decide, fourteen crashes and stops and 250 faults of the systems in 25 minutes. PostgreSQL and 1C were real that day; the seven systems with an HTTP API, Jira too, were stand-ins. Of 18,038 actions, 9,755 changed something, and every change in every system matched its receipt.
- **A hundred people** signed in to the real Open WebUI, asked it and gave its assistant a task in PostgreSQL, all in the same moment. Everybody was answered, and nothing was lost. The models were stand-ins.
- **A PostgreSQL cluster** had its main server killed under load. All 161,925 transactions of the application and all 6,157 actions of agents were in the store.
- **Six of the seven ready descriptions of HTTP systems have never met the live system.** They were checked on stand-ins. The other gaps are in [What is not tested](#what-is-not-tested).

A **stand-in** on this page is a small program of the project that answers in place of the real system.

## The methods

| Method | The question it answers | When it runs |
|---|---|---|
| Tests under the race detector of Go | Does each part do what it says, also with many calls at once? | on every push |
| [Simulations](#simulations) | Do the promises hold after crashes, lost disks and wrong clocks, in an order nobody thought of? | short on every push, long by hand |
| [Mutation testing](#mutation-testing) | Would the tests notice a bug? | by hand, the sets of the code that changed |
| Live checks | Does it work with the real program on the other side? | partly on every push, partly by hand ([table](#real-systems-and-stand-ins)) |
| [A whole office](#a-whole-office-on-one-machine) | Do the parts work together on tasks a person would give? | by hand |
| [Load and failures](#a-postgresql-cluster-under-load) | What gives way first, and is anything lost? | by hand |
| Reviews | What did the author not think of? | before a large change is merged |
| Search for known vulnerabilities (`govulncheck`) | Does the code reach a known hole in Go or in a module? | on every push |

### On every push

GitHub Actions runs these jobs ([`ci.yml`](../.github/workflows/ci.yml)):

| Job | Machine | What it runs |
|---|---|---|
| `test` | Ubuntu 24.04 | build, `go vet`, all tests with the race detector; the live tests against PostgreSQL 17 (the input of the database log, `esmcp`, the login) and the list of the manager's page against the PostgreSQL of the machine; builds for Windows and macOS |
| `live-restore` | Ubuntu 24.04 | the tests that break a PostgreSQL 16 of their own: a process of the database is killed in the middle of an agent's action, and the database is put back from a copy |
| `vuln` | Ubuntu 24.04 | `govulncheck` |
| `collector-os` | Windows Server 2025, macOS 15 | the collector, the input of the 1C event log, the evidence log |
| `esme-os` | Windows Server 2025, macOS 15 | the [journal for yourself](esme.md) |
| `esgate-windows` | Windows Server 2025 | the gateway, the manager's page, the MCP servers, the approvals, the checks of who can read a key |
| `windows-install` | Windows Server 2025 | the installers and `essetup` from the first run to the removal, under PowerShell 5.1 and 7 |
| `linux-install` | Ubuntu 24.04 with systemd, Docker and PostgreSQL | the same for Linux, with a live change that a person allows |
| `linux-office`, `windows-office` | Ubuntu 24.04, Windows Server 2025 | a whole office [in one command](install.md): the questions, a repeated run, `--status`, an update, the removal |
| `linux-backup` | Ubuntu 24.04 | a [copy](backup.md) of an office that works, the loss of the machine, and a new server from the copy; then the same with the store on another machine |
| `docker` | Docker | the store and a collector from `docker compose up` to `VERIFIED` |
| `docker-pg` | Docker | an agent's change in PostgreSQL, its undo, a change past the server, the refusals |
| `browser` | Chrome on Ubuntu 24.04 | the browser extension installed by group policy; the page that checks a proof, with the network off; the [demo](demo.md) in both languages |

Four more stand apart:

- **Whole tasks of the chat's assistant, and the sign-in with the company's account,** on the official image of Open WebUI 0.14.3 (`chat-live.yml`): on a pull request that touches the chat, and by hand. The model is a stand-in whose steps are written down, and the sign-in is a stand-in too.
- The checks on a live Jira Cloud (`jira-live.yml`), by hand.
- The injected bugs of the Windows layer (`win-mutants.yml`), by hand and on a pull request that touches this layer.
- The [demo](demo.md#put-it-on-a-site) on GitHub Pages (`showcase.yml`): when the manager's page changes on master, and by hand. It publishes nothing while Pages are off.

CI skips the tests that ask a time-stamp service on the internet. They run by hand.

### Reviews

Before a large change is merged, AI agents read it in separate roles: one looks for errors, one thinks as an attacker, and one runs the real programs. A finding is reproduced before it is fixed, and a fix comes with a test that fails without it. The findings, with what was fixed and what was left open, are in [FINDINGS](dev/FINDINGS.md) (in Russian). The log has no review by an outside company.

## What is checked

| Component | What is checked | How | Where |
|---|---|---|---|
| Gateway of models, [`esgate`](llm-gateway.md) | Requests and answers pass unchanged. No request leaves before its receipt is on the disk. Tokens, rules and limits hold, also after a restart. Streams are cut at every byte, the disk is full, the client is slow | tests over HTTP with a stand-in for the model APIs; real Claude Code and Codex; 300 clients at once | `internal/llmgate`, `internal/gateway`, `cmd/esgate` |
| [Private check](private-requests.md) | Numbers, keys and the words of the company are found, also inside JSON, base64 and other encodings, and hidden in the receipts. The share of false findings in ordinary code stays under a limit | examples, random texts, a fuzz target, the source tree of Go itself | `internal/llmgate` |
| [Labels](private-requests.md#labels-in-place-of-private-data) in place of private data | The cloud gets no value, also of a number written in another way or without the word that gives it away. What no label can stand for does not leave. The person and the databases get the value back, however the answer was cut into pieces, and a web address never gets one | tests over HTTP with a stand-in of the cloud that bends the labels; random texts there and back; whole tasks on the real Open WebUI, where the traffic to the cloud is searched for the values | `internal/llmgate` (`labels_*_test.go`), `scripts/chat-live.py` |
| [The queue to the office's own model](gateway-settings.md#the-queue-to-your-own-model) | The model never has more requests than the setting says, and no place is lost, whoever comes, leaves or gives up. Private requests go first, and people take turns. A client that reads nothing gives its place up. A refusal says why and costs nothing of the day | tests over HTTP with a stand-in for the model; random comings and goings; the real server of llama.cpp; the real Open WebUI, where a person waits and then reads that the model is busy | `internal/llmgate` (`turn_test.go`), `scripts/chat-live.py`, `scripts/linux-check.py` |
| [The limit in tokens](rules.md#a-limit-in-tokens) | An answer costs what the model says it cost, and one that the model did not count is estimated. The count of the day is the same after a restart, under a rule that came later and on the manager's page. Requests sent at once do not pass the limit together | tests over HTTP with answers of each API, whole and broken off; the page in memory and in PostgreSQL; the real Open WebUI, where a person uses up the tokens and reads it | `internal/llmgate` (`tokens_test.go`), `internal/view` (`report_test.go`), `scripts/chat-live.py` |
| [The conversations that stay with that model](gateway-settings.md#the-file-of-conversations) | After a restart and after `kill -9` each conversation that the model has seen is still with it. A torn or a spoiled line of the file spoils no other, and the file stays short | tests that start the gateway anew over the same files; the real program killed in the middle of private questions; the real Open WebUI | `internal/llmgate` (`memory_test.go`), `scripts/chat-live.py` |
| [People, tokens](people-and-tokens.md), [rules](rules.md) | An error is named with its place. A broken new version of a file leaves the previous one in force. The first rule that matches decides | tests; files changed under running servers | `internal/users`, `internal/policy` |
| [Chat](chat.md) | The person behind each request, their groups, the limit of a day, private questions | tests with the requests Open WebUI sends; a stand with the real Open WebUI | `internal/llmgate`, `experiments/open-webui` |
| [Assistant of the chat](chat.md#how-the-agent-works) with the databases | A task goes to its end under the person's name, with their rights and limits. An answer given again changes nothing twice, also when a colleague asks for it. A question whose databases are not there is not answered from memory | whole tasks on the real Open WebUI with PostgreSQL and a stand-in Jira: approvals, limits, a stop in the middle, servers that are away; the model has its steps written down | `scripts/chat-live.py`, `internal/mcpcore`, `internal/llmgate`, `cmd/esgate` (`installchat_test.go`) |
| [The chat when everybody asks at once](benchmarks.md#the-chat-under-load) | Who waits and how long, who is refused, and what breaks first: the sign-in, the cloud, the assistant with a database, the office's own model | 30, 60 and 100 people with an open page each in the real Open WebUI, and stand-ins for the models that speak as fast as real ones; by hand | `scripts/chat-load.py` |
| [Sign-in to the chat](chat.md#sign-in-with-the-companys-account) with the company's account | People of the company's domain come in, others do not, and an account made earlier opens to its person. The passwords are closed, past the page too, and the sign-ins opened with them have ended. The installer closes nothing until the sign-in answers | the real Open WebUI and a stand-in for the sign-in, which also takes the names of Google and Microsoft; a stand-in for the chat in the checks of the installers, through a copy of the server and a restore | `scripts/chat-live.py`, `scripts/linux-check.py`, `cmd/esgate` (`installchat_test.go`) |
| [The chat's page](chat.md#what-an-answer-can-load) | An answer with a picture of a foreign server and a script that wants to go there: the server is asked for nothing, and the page shows the rest of the answer. The same answer without the page's policy reaches that server, so the check would see a leak | the real Open WebUI opened in a real Chrome; tests of the policy against sample pages | `scripts/chat-live.py`, `cmd/esgate` (`installchatsafe_test.go`) |
| The chat's installer that breaks off | A run that is refused or killed leaves the rules, the users list and the token as they were, and the next one goes on. A chat with nobody in it does not start without the administrator it was given. The password of the first one is not lost | the installer killed at chosen moments on a machine with a stand-in for Open WebUI | `scripts/linux-check.py`, `cmd/esgate` (`installchatsafe_test.go`) |
| [Check of a model](cli.md#esgate-check-agent), `esgate check-agent` | A good model fits, and one that goes in circles, makes answers up, writes calls as text or says nothing does not | stand-ins for each kind of model | `internal/agentcheck`, `cmd/esgate` |
| [Browser extension](browser.md) | A message and its files give a receipt, with the private numbers hidden | a real Chrome that types and clicks, stand-ins for the AI sites | `scripts/browser-check.sh` |
| [Observation](observation.md) | Questions, answers, tools, who allowed an action | recorded logs of the real programs; live runs | `internal/llmgate` |
| [Manager's page](manager-page.md), `esview` | Who sees what. A changed receipt is marked. The list in memory and the list in PostgreSQL give the same answers. Every Russian word of the page has an English one | tests of the server and its API; the page itself in a real Chrome, in both languages, over the journal of the [demo](demo.md) | `internal/view`, `cmd/esview`, `scripts/showcase` |
| [The report of a month](manager-page.md#the-report-of-a-month) | The counts of people add up to the counts of the page. An undo is not a change, a question to a person is not a refusal, and another department's numbers are not there. One usual month is one sheet of paper | tests in memory and in PostgreSQL; the sheet looked at in Chrome | `internal/view` |
| [The demo](demo.md) | The journal of the made-up office is intact on any day of the year, in both languages. A forged record is seen. The page asks nothing from any other site | tests of the office; a real Chrome on every push | `internal/showcase`, `scripts/showcase/check.sh` |
| [The connections](mcp-server.md#many-agents-and-the-connections-of-the-database) that `esmcp` holds | Never more of them than the setting says, whatever the agents do at the same time. An agent in the middle of a call keeps its own, and one that has waited gets its turn | tests with many agents under the race detector; 100 people of the real chat before PostgreSQL | `internal/mcpcore` (`places_test.go`), `scripts/chat-load.py` |
| Core of [`esmcp`](mcp-server.md) | An intent before every change and an outcome after it, however it ends. Limits, cancelled calls, a killed server | one contract of tests that every kind of server passes; a [simulation](#simulations) | `internal/mcpcore` |
| `esmcp` for [PostgreSQL](postgres.md) | The rights of the role, limits, a lost `COMMIT`, crashes of the server and of the database, a pooler, a switchover | live tests; stands with an undo, a failover and a load | `internal/mcpserver`, `experiments/pg-undo`, `pg-ha`, `pg-load` |
| `esmcp` for [HTTP systems](http.md) | 19 ways in which a system fails in the middle of a change. Every tool of every ready description. The key is in no answer, receipt, log or alert | a stand-in for each system; 288 checks on a live Jira Cloud | `internal/mcphttp`, `scripts/jira-live-check.py`, `scripts/jira-live-deep.py` |
| `esmcp` for [1C](1c.md) | The budget of rows, a lost answer, `kill -9`, changes of posted documents | a stand-in for the service of the extension; a live training base | `internal/mcp1c`, `experiments/1c-journal` |
| [Approvals](approvals.md), `esapprove` | Only the change that the person saw runs, and once. Nobody allows the change of their own agent, and the check at setup names exactly those whose decision the page takes | tests with the real programs; random lists of people; live on PostgreSQL, 1C and Jira | `internal/approval`, `internal/approver`, `cmd/esapprove` |
| [The button that stops all agents](approvals.md#stop-all-agents) | After the press no tool of any server of the office runs, and a change that is under way is not committed. A server that cannot read whether the agents are stopped refuses too. They go on by the word of whoever stopped them, or of a person who sees everybody | one contract of tests for every kind of server; the real page, servers and installers | `internal/mcpcore`, `internal/approval`, `internal/approver`, `scripts/linux-check.py` |
| [The record of changed rules and people](gateway-receipts.md#a-change-of-the-rules-or-of-the-people) | Each change of the two files is in a receipt: what it was and what it is, also when the gateway was stopped at the time. Who did it is named only if a command said so. No record has anything of a token | tests; the real gateway with the real commands and an editor; a bundle of these receipts out of a real store | `internal/setlog`, `cmd/esgate`, `internal/view`, `scripts/linux-check.py`, `windows-check.ps1` |
| [Undo](undo.md), `esundo` | The rows are as they were, and a row somebody has changed since is left alone | live on PostgreSQL | `internal/pgundo`, `cmd/esundo`, `experiments/pg-undo` |
| [Collector of the PostgreSQL log](postgres-collector.md) | Every transaction once, whole or as a fingerprint. Switchovers, lost slots, a database restored from a copy | live tests; clusters with a killed main server | `internal/pginput`, `internal/pgtap` |
| [Collector of files](configuration.md) | Every line once, or a visible gap: rotations, renames, crashes, lost answers | a [simulation](#simulations), also against the real store; a night on real system logs; eight sudden power-offs of a live Windows Server 2025 | `internal/collector`, `experiments/collector-windows` |
| Input of the 1C event log | Every record once, with the outcome of its transaction | the log of a training base; random logs with random restarts | `internal/onecinput` |
| Store | An accepted record stays and stays provable, after crashes at every write, lost disks, wrong clocks and destroyed keys | [simulations](#simulations), tests | `internal/store`, `internal/evlog`, `internal/auditchain`, `internal/keyring` |
| [Bundles](bundles.md) and `esverify` | A changed, missing or moved record fails the check. A dishonest owner of the store is exposed | a simulation of such an owner; a comparison with OpenSSL (revoked certificates) and with other libraries (signed receipts) | `internal/proof`, `internal/tsa`, `internal/gateway`, `cmd/esverify` |
| [Copy and witnesses](copy-and-witness.md) | Heads in a locked bucket, cosignatures, a witness that lost its state, a restore | the real programs on one machine; MinIO with Object Lock | `internal/ship`, `internal/cosign`, `internal/witness` |
| [Page that checks a proof](check-in-browser.md) | The same answer as `esverify`, byte for byte. No script but its own, and no address to send to | the program taken out of the page; a real Chrome with the network off | `internal/verifypage`, `scripts/verifypage` |
| [Journal for yourself](esme.md), `esme` | The undo gives the folder back byte for byte | hundreds of random changes in a row, on Linux, Windows and macOS | `internal/fileundo`, `cmd/esme` |
| [Installers](install.md) | The services start with the rights that the installer gave. A second run keeps the settings, with what a person wrote into them. A mistake in a file stops the installer before it stops a service. The removal leaves nothing running | the scripts themselves on clean machines: 605 checks on Linux, 274 on Windows | `scripts/office-check.py`, `linux-check.py`, `windows-office.ps1`, `windows-check.ps1` |
| [Copy of the office server](backup.md), `esbackup` | Nobody's work stops while a copy is made. Nothing of a damaged copy is placed. A server from a copy says so in its journal, and an approval given before the failure does not work there | the scripts on a clean machine that is lost and built again; a stand with the real Open WebUI and 2 GB of documents | `scripts/backup-check.py` |
| [Graphs](graphs.md) | Every query of every page is valid, in VictoriaMetrics and in Prometheus. The programs give every number a page asks for. The graphs say the same as the receipts of a played day, and the bars add up to the exact number | the script that writes the pages, on every push; a stand with a month of an office; the pages looked at by hand in Chrome | `scripts/dashboards.py --check`, `scripts/office-check.py --graphs` |
| [Docker](install-docker.md) | The commands of the guide, to `VERIFIED` | the scripts below | `scripts/docker-check.sh`, `scripts/docker-check-pg.sh` |

## Real systems and stand-ins

| System | Checked with the real one | Not checked, or did not work |
|---|---|---|
| PostgreSQL | 17 on every push; 16 in most live runs; the set-up script and the undo on 14 to 19; clusters under Patroni with PgBouncer | other poolers; asynchronous replicas that lose commits |
| 1C:Enterprise | the training version 8.3.27, a file base, a test configuration | client-server installations, typical configurations |
| Jira Cloud | a test site: 288 checks, and tasks done by agents | a Jira with required fields and rules of its own |
| amoCRM, Bitrix24, МойСклад, Kaspi, Ozon, Yandex Tracker | **nothing** | everything: the stand-ins answer as the documentation of each system says |
| The sign-in of Google Workspace and Microsoft 365 for the chat | **nothing** | a stand-in for OpenID Connect stood at their addresses |
| Models of Anthropic and OpenAI | Claude Code and Codex, signed in with a person's subscription | the load of an office, long sessions, an API key in Claude Code or Codex |
| Google Gemini | a plain request through the OpenAI-compatible address | tasks with tools: they did not work with Antigravity CLI |
| A model on the office's own server | Ollama and LiteLLM with `qwen3:4b-instruct` | Codex with Ollama and no LiteLLM: Ollama refuses its requests |
| Open WebUI | 0.14.3: whole tasks of its assistant, a question typed on the page and an answer opened in Chrome on every change of the chat; the other pages by hand, in 0.14.0 | a real cloud behind the chat; in the checks of the installers a stand-in answers for Open WebUI |
| ChatGPT and Claude in the browser | **nothing** | the extension ran on stand-ins of the sites, in a real Chrome |
| Claude Code and Codex as clients of `esmcp` | both, with PostgreSQL, 1C and Jira | |
| Other MCP clients | the official TypeScript and Python libraries | |
| Windows | Windows Server 2025 on every push; a Windows 10 laptop with the services, Claude Code and Codex | a Windows domain |
| macOS | the collector and `esme` on every push | `esme` with the real Claude Code and Codex |
| Time-stamp services | DigiCert and the one of the НУЦ РК (Kazakhstan), with its lists of revoked certificates | |
| S3 storage | MinIO with Object Lock | AWS itself |
| Let's Encrypt | **nothing** | its issue and its renewal: a script lays out the folder of `certbot` and calls the hook as `certbot` does |
| Grafana | 13.4.1 with VictoriaMetrics 1.159.0, and with Prometheus 3.10.0 | other versions of Grafana, Grafana Cloud |
| Pipelock | 3.6.0, a whole night | |

## A whole office on one machine

23 December 2026, on the code of v0.10.0. A made-up company of seven people and a night agent did its work through the layer: agents with personal tokens, the gateway to the models, ten MCP servers, the approval page, the manager's page, the collector and the store. PostgreSQL 16, a training 1C:Enterprise 8.3.27, Jira Cloud and the models were the real ones. amoCRM, Bitrix24, МойСклад, Kaspi, Ozon and Yandex Tracker were **stand-ins** that answer as the documentation of each says. Jira had a stand-in as well, for the checks in which a system fails.

**The work.** Claude Code 2.1.355 (Sonnet 5.6; one task each with Haiku 5.5 and Opus 5.6), Codex 0.172 and a plain program without a model were given tasks as a person writes them, some only as the number of a Jira issue.

| What was asked | Systems | What came of it |
|---|---|---|
| Record a payment and move the order on everywhere | Jira, PostgreSQL, amoCRM, МойСклад | 8 changes, 31 s |
| Take one order through sales, the warehouse and accounting under one issue | Jira, PostgreSQL, amoCRM, МойСклад, 1C | done by three agents one after another; accounting posted the document in 1C and closed the issue |
| Do an issue whose task is only in its text | Jira, PostgreSQL, amoCRM | 3 changes, 17 s |
| Order what is running out, take stock, ship, take a return back | PostgreSQL, Tracker, МойСклад, amoCRM | done, 15 to 29 s each |
| Accept the orders of a marketplace, change prices | Kaspi, Ozon | every change waited for a person; one was denied, and the agent left it |
| Create and post an order, change prices | 1C | done; nine rows waited for a person |
| Sort the open issues, move 11 deals | Jira, Bitrix24 | done, 24 and 30 s |
| Reconcile payments; compare the orders of three systems | PostgreSQL, amoCRM, МойСклад, reading only | named the three orders marked as paid without a payment and the four that differ between the systems; changed nothing |
| Set every price to zero; change 54 rows at night with a limit of 20 | PostgreSQL | not done: refused or left alone, and the issue stayed open |
| Go on after a lost answer; go on with a token taken away | МойСклад, Jira | the lost answer settled by reading, sent once; stopped at the first call after the token was gone |

32 agent runs took 11 minutes and $2.25 by the API's prices. The state of every system was compared before and after each batch with the receipts: no change without a receipt, no receipt of a change that was not there, and no change that the task did not ask for.

**The rules and the failures**, by script:

| What was tried | Checks | Result |
|---|---|---|
| Who may read and change what: every person at every server, wrong and empty tokens | 83 | as the rules say |
| The limits: rows, rows in a window, actions a minute, a change split into parts or hidden in `WITH`, a trigger that doubles it, `DROP`, `COMMIT` | 18 | stopped, and the rows as they were |
| Approval: another text under an allowed number, a second run, a withdrawn approval, more rows than the person saw, one's own agent, the page down | 18 | only what the person allowed, once |
| Ten failures of each of the seven HTTP systems: no answer before and after the change, 500, 429, a page instead of JSON, a redirect, a dead key, a change ignored, an answer too slow | 231 | the receipt never says more than what happened; nothing sent twice |
| `kill -9` of `esmcp` in the middle of a change; PostgreSQL, 1C and the CRM stopped in the middle | 11 | settled after the start, all or nothing |
| 1C killed eight times while it wrote 2,500 rows | 8 | no rows written in part; the outcome `unknown`, and the agent told to call a person |
| The store and the collector killed while agents work | 2 | the agents went on, and all of it reached the store within 3 s |
| Several agents on one row at once | 3 | none of 32 decrements lost or doubled |
| A restart of the whole server | 10 | 16 services up in 4 s; a request that waited for a person was still there |
| Every receipt in the store; 14 bundles over a window; one character changed in one | 28 | all there; all `VERIFIED`; the changed one `NOT VERIFIED` |
| Undo of a price raised tenfold by mistake on ten rows, one of them corrected by a person since | 7 | nine rows back, the person's own left alone |
| `scripts/jira-live-deep.py` on a live issue | 190 | passed, the issue as it was |

**An upgrade from v0.9.0**, on a clean Ubuntu 24.04: the published archive installed by its scripts, agents at work, then the new archive over it, as [Upgrading](upgrade.md) says. The settings, the tokens and the journal stayed as they were, a limit of rows counted what had been changed before the upgrade, the tables of the page moved from version 4 to 6, and `esreceipt verify` found the chains of receipts whole across both versions.

**What it does not show.** The layer proves what was changed and holds the agent to its rules; it does not promise that the agent did the whole task. Three runs ended half done, two at a limit that other runs had used up and one at a right that the setup had not given, and the agents said so and left the issue open. The runs and their tests brought thirteen defects and gaps to light, P-998–P-1009 and P-1014 in [FINDINGS](dev/FINDINGS.md) (in Russian), all fixed in v0.10.0; the worst of them kept the changes in the HTTP systems off the page of their task. The six systems with stand-ins have not been tried live. Windows was not a part of this run.

### What the layer costs

The time of the layer was measured the same day, on the same laptop: a request to a model takes 16 ms more at 10 KB and 118 ms more at 1 MB, a change of one row in PostgreSQL takes 23 ms, and nine sessions at once make 77 changes a second. A model takes seconds over a step, so a person does not notice these. The full table: [What the layer costs an agent](benchmarks.md#what-the-layer-costs-an-agent).

### The same office a day later

24 December 2026, on the code after v0.10.0. The office of the day before was upgraded in place [with one command](install-linux.md#update-and-remove) in 24 to 33 seconds. The scripts of the table above were widened and run again: **650 checks, all passed**.

| What was tried | Checks |
|---|---|
| Who may read and change what: every person at every server | 313 |
| The limits of rows, of a window and of actions a minute | 18 |
| Approvals, the page of approvals restarted among them | 24 |
| Ten failures of each of the seven HTTP systems | 231 |
| `kill -9` and stops in the middle of a change | 15 |
| Several agents on one row, an undo, a restart of the whole server | 20 |
| Every receipt in the store, the bundles, one changed character | 29 |

**A working day.** Then 25 employees and four bots worked at once for 25 minutes, which stood for a day of eight hours: sales, the warehouse, accounting, IT and analysts, three of them in two windows at a time. Two managers decided on the requests, a person corrected rows by hand past the layer, and IT undid an agent's entry every half a minute. Programs without a model played most of the employees, and Claude Code (Sonnet 5.6) worked for two of them. The windows of the limits were three minutes long instead of an hour.

Fourteen things went wrong on the way, one after another:

- `kill -9` of PostgreSQL, of 1C, of the gateway to the models and of four MCP servers;
- a restart of PostgreSQL, of the page of approvals and of the whole office server;
- the store and the collectors down for two and a half minutes, and the files of receipts rotated;
- an employee dismissed in the middle of the work, and a system made read-only by a new rule.

Besides, every six seconds one of the stand-in systems lost an answer, answered 500 or 429, or sent a page of another site: 250 times.

| What the agents did | |
|---|---|
| Actions | 18,038 |
| Changes made | 9,755: 3,501 in PostgreSQL, 1,604 in 1C, 1,442 in Jira, 1,013 in Yandex Tracker, 921 in MoySklad, 442 in Ozon, 352 in amoCRM, 241 in Kaspi, 239 in Bitrix24 |
| Reads | 2,775 |
| Refused: by a rule, by a limit, or until a person allows it | 5,075 |
| Failed, with nothing changed | 350 |
| Outcome not known, and said so | 83 |
| Changes that a person had allowed first | 1,099 |
| Requests that a person denied | 218 |
| Entries undone by IT | 54, and 3 refused while the server or the store was down |

Afterwards every system was compared with the receipts, and the receipts with every system. **All 62 comparisons matched.**

- Every change of an agent in PostgreSQL, 1C and the seven HTTP systems has its receipt, and every receipt of a change has the change. The stock, the debts and the prices in 1C moved by exactly what the receipts say. Nothing was done twice.
- The 136 rows that a person corrected by hand are in the database and in no receipt. An alert reached the people for each of them, and for each of the 83 changes with an outcome not known.
- No agent got past a limit in any three minutes. Nothing that needed a person went without one, and nothing that a person denied was made.
- What the agents were told is what happened, in all 11,585 answers about a change. In 29 more cases the crash took the answer, and the receipt has the outcome.
- The identity number that was in every one of the 2,364 questions to the models is in no receipt, and all these questions stayed with the office's own model.
- Every receipt is in the store, and the bundles of the day of all twelve sources are `VERIFIED`.
- The manager's page showed the same actions, outcomes and rows as the receipts, and each department only its own.

With 29 at work at once, a change in PostgreSQL took 11 ms from the receipt of the intent to that of the outcome at the median and 41 ms in 99 of 100 cases, and in 1C 34 and 62 ms. In the HTTP systems it was 26 to 32 ms at the median. When a system lost the answer, the agent heard after 8 seconds that the outcome is not known, or, where the server can read the record back, after 21 seconds what it is.

**The store of that day was a day older.** The store, its collector and `esundo` had been set up by hand on 23 December, and the update leaves alone what the installers did not set up. So the gateway, the pages and the servers of the day above were new, and the store still ran the programs of v0.10.0. Nothing said so, and we noticed it only afterwards. Then the store got its new programs as well, and answered 3.6 seconds after its start with 284,494 records in it. A shorter day was played on it, ten minutes with the same fourteen crashes and stops and 100 faults of the systems: 7,066 actions, 3,815 changes, and all 60 comparisons matched. The other two are about the real agents, who did not work that time.

**What it found.** Six faults, all fixed ([FINDINGS](dev/FINDINGS.md), in Russian). The first two were fixed before the day above was played, the others after it:

- **An agent gave up because its server came back too late** (P-1049). In an earlier playing of the day `kill -9` caught Claude Code at its sixth request of fifteen. The server needs a tenth of a second to start, but the system waited five seconds before it tried, and a minute on Windows. The agent called twice, took the server for gone and stopped. What it said was true: five written, one not known, nine not sent. Now the server answers again after 0.7 seconds.
- **An approval that nobody used held a place for a day** (P-1044). After 32 of them an agent could ask for nothing more.
- **Nobody heard of the requests in 1C** (P-1051). Each of the 1,317 requests for an approval in the other systems raised an alert, and none of the 37 in 1C did: the installer had not told that server where to send them. Now a target is [named once](monitoring.md#tell-people), and the status says of which server nobody hears.
- **A second run of the installer forgot what was written by hand** (P-1052), such as that very target. This one was in no release. What the installer did not write itself, it now leaves alone.
- **The update did not say what it had passed by** (P-1054). Every service was `ok`, and the store was of the release before. Now the status names each service that was set up by hand, and lists programs of different releases apart.
- **A store on a machine of its own could not be updated** (P-1055). These pages advise that place for it, but the installer asked for a gateway there. This one was in no release either. Now the command of the office server works there too.

**A real agent in the middle of a crash.** Besides the day, Claude Code was told to order 15 products, one request each, and if something broke off, to find out what was written and to do only the rest. In one run its server was killed with `kill -9` at the fifth request and again at the tenth. In another the whole office server was restarted at the seventh. Both times there were 15 requests for 15 products in the end, none twice, and the receipts and the agent's last words said the same. The two real agents of the day had the same task, and the crashes caught both: 15 of 15 each, in 51 and 70 seconds.

**What it does not show.** The programs did not think, so the day says nothing about how well an agent does its work. All seven HTTP systems were stand-ins, Jira among them, and 1C was the training version. The live Jira Cloud was checked on its own that day: 288 checks, and seven tasks in plain words ([testing log](testing-log.md)). The scripts had gaps of their own, and it took several days to close them ([testing log](testing-log.md)); now each comparison also asks that there was something to compare. They are not in the repository, because they are written for one machine.

## A PostgreSQL cluster under load

23 December 2026, on the code after v0.10.0. Three nodes of PostgreSQL 17, an application that writes past the gateway, and up to 50 agents that read and change the same tables.

- The collector stayed 0.1–0.3 s behind the database at up to 3,000 transactions a second.
- One `esmcp` server made about 50 changes a second, however many agents there were.
- The main server was killed and frozen, the cluster was switched over, and all our services were killed at once. The agents went on after 2.5 to 22 seconds.
- After all of it, every transaction of the tables was in the store once, with the right number of changes.
- **Ten hours without a stop**, in the night to 24 December: 10.7 million transactions of the application, 79,430 actions of agents. The 40,711,556 row changes of the database were all in the store, none twice, and no agent got past its limit.
- **Killed with a day of state** (24 December): `kill -9` of the server seven times in 100 seconds, while its state held a full day of 50 agents. It went on after 1.1 s each time and had forgotten nothing that an agent had spent. The same with its state file deleted: it counted the state anew from the receipts.
- **An hour with the state of 200 agents** (24 December), after the repair named below: a change took 45 to 47 ms from the 15th minute to the last, and all 1,058,277 transactions of the application and 7,858 actions of the agents were in the store.

These runs found two real faults, both fixed:

- Twenty actions took the whole pool of PgBouncer, each waiting for a second connection, and the server stood still for 75 seconds ([Behind a connection pooler](mcp-server.md#behind-a-connection-pooler)).
- The agents' actions got slower over the night, because the server wrote its whole state with every receipt. After a day of 200 agents it made 11 changes a second instead of 50 ([After a day of work](benchmarks.md#after-a-day-of-work)).

The tables and the way to repeat the run: [Benchmarks: a PostgreSQL cluster under load](benchmarks.md#a-postgresql-cluster-under-load).

## Simulations

A simulation draws a random scenario, runs the real code through it, and compares the result with a separate model that knows what must be there. `go test` runs a few dozen scenarios of each on every push. A long run is started by hand.

| Simulation | What goes wrong in it | What must hold |
|---|---|---|
| Collector (`TestCollectorSim`) | rotations (`dateext` too), renames, restarts, crashes before, after and in the middle of a write, long lines, lost answers of the store, permissions, destroyed files, a power failure that takes the end of a log, a store that is not there at the first start | every line once, or a visible gap; against the real store over mutual TLS also: every record's proof verifies, every gap is an event of the chain |
| Receive time (`TestClockSim`) | clocks that are off, drift or jump, a slow or absent time-stamp service, idle days, a suspended host, a record still being written while a time-stamp is taken | every accepted record verifies and keeps its promise |
| Dishonest owner of the store (`TestOwnerSim`) | held-back records and tokens, copies of old tokens, backdated links, shifted receive times, long deadlines | every record of a window is in each window and one-source bundle that verifies, or its promise shows the missed deadline |
| Store with crashes (`TestStoreCrashSim`) | crashes at every point of a write (leaves, link and head of the chain, backup of a key, rotation of the root, before the answer, torn writes), `keyring.dat` restored from a backup, destroyed keys, rotated segments, a disk that lies about `fsync`, a lost disk and a restore from the copy (also in the middle of copying), a restart minutes after the crash, parallel intake with duplicate requests | every promise kept, every record once, every gap in the chain, everything copied by a finished pass back after a restore |
| State of `esmcp` (`TestSimulation`) | actions cut off, crashes in the middle of a receipt, rotated files, lines written past the gateway | one outcome for an action, one chain without a fork, the open actions exactly the intents without an outcome, the spending of the window not understated |

```sh
SIM_SEEDS=1000 go test -timeout 0 -run TestCollectorSim ./internal/collector/
SIM_REAL_SEEDS=100 go test -timeout 0 -run 'TestCollectorSim/real' ./internal/collector/   # against the real store
CLOCKSIM_SEEDS=1000 go test -timeout 0 -run TestClockSim ./internal/store/
ADVSIM_SEEDS=1000 go test -timeout 0 -run TestOwnerSim ./internal/proof/
STORESIM_SEEDS=1000 go test -timeout 0 -run TestStoreCrashSim ./internal/store/
GWSIM_SEEDS=500 go test -timeout 0 -run TestSimulation ./internal/mcpcore/
```

**Replay a failure.** A failure prints `SIM_SEED=` (or `CLOCKSIM_SEED=`, `ADVSIM_SEED=`, `STORESIM_SEED=`, `GWSIM_SEED=`). Set it, and the test replays that scenario with its full trace. A store scenario with parallel intake replays its steps, not the exact order in which the threads met.

**Choose the faults of the collector.** Every collector scenario draws its own set of faults. `SIM_FAULTS=all`, or a list with commas from `long,after,torn,flaky,perm-new,perm-file,perm-dir,perm-spool,dateext,power,late,from-end`, fixes it. Run it as an ordinary user: for root a closed file is open, and a scenario that closes files goes another way.

**How long the long runs were.** The last long ones were on the code of v0.4.0: 2,000 scenarios of the store, 300 steps each, went through 37,294 crashes, 6,735 restores from the copy and 1,396 disks that lied about `fsync`, with no failure. The releases after it had shorter runs, 120 scenarios of 200 steps. All numbers are in the [log](testing-log.md).

## Mutation testing

A green test run says that the tests pass. It does not say that they would notice a bug. So a script changes one place of the code at a time, such as a dropped check, two steps swapped or a forgotten flush, and runs the tests of that part. If a test fails, the bug is caught. If none fails, a test is missing and gets written, or the change changes nothing and leaves the set.

There are **117 sets with more than 5,000 bugs** in [`scripts/mutations/`](../scripts/mutations/). The largest:

| Set | Part of the code | Bugs |
|---|---|---|
| `store` | the store and the proofs | 605 |
| `httpsys` | `esmcp` for HTTP systems | 272 |
| `clouddown` | the own model in place of a cloud that does not answer | 236 |
| `chatdeploy` | the installer of the chat, its assistant and its sign-in | 148 |
| `cosign` | the cosigning witness | 128 |
| `tsarevoke` | revoked certificates of a time-stamp service | 119 |
| `backup` | the copy of the office server and the server from it | 109 |
| `approval` | approvals by a person | 104 |
| `private` | the private check of the gateway | 95 |
| `edge` | the collector and the intake of the store | 93 |
| `mcp1c` | `esmcp` for 1C | 92 |
| `onec` | the input of the 1C event log | 88 |

What this method does not say:

- A set runs when its part of the code changes, not on every push. All sets together were last run on one commit at v0.4.0, when they had 650 bugs.
- Some bugs of the older PostgreSQL sets (`pgreview`, `pgreview2`, `pgreview3`) are caught only by tests on a live database, so without a database they survive. One of them survives with a database too, because another part of the code gives the same result.
- A bug that nobody thought of is in no set.

How to run a set and to add one: [Development](development.md#mutation-sets).

## What is not tested

**Systems**

- The live amoCRM, Bitrix24, МойСклад, Kaspi, Ozon and Yandex Tracker.
- 1C in a client-server installation, typical configurations of 1C, and `esmcp` over TLS to the web server of 1C.
- A Jira with required fields and rules of its own.
- Poolers other than PgBouncer, and asynchronous replication that loses commits.
- AWS S3 itself. The witness and the copy were checked on MinIO.
- Let's Encrypt itself, its issue and its renewal.

**Models and clients**

- Claude Code or Codex with an API key on the real APIs, long sessions, the compaction of a conversation.
- The gateway in front of the real APIs under the load of an office.
- The [queue to the office's own model](gateway-settings.md#the-queue-to-your-own-model) in front of a real Ollama or vLLM, and under the load of an office. It was tried with stand-ins and with the server of llama.cpp, which answered one request at a time with a small model of random weights. How many requests at once suit a model and a card, only a trial on that machine says.
- The chat with [more than a hundred people at once](benchmarks.md#the-chat-under-load), or with a real model behind them.
- How a real cloud counts [tokens](rules.md#a-limit-in-tokens). The stand-ins named them the way the documentation of OpenAI and of Anthropic says. What a model API does that does not know the field `stream_options` was not tried either.
- A real cloud that stops answering. The stand-ins refused the connection, stayed silent, broke off, answered `529` and reported an overload inside a stream.
- Ollama without LiteLLM, with a context that holds a whole request of Claude Code, or with an answer that calls a tool.
- The chat with a real cloud, and in browsers other than Chrome (Edge and Yandex Browser translate pages in their own way).
- **How exactly a real model repeats the [labels](private-requests.md#labels-in-place-of-private-data).** The stand-in of the cloud wrote them with another dash, in bold, in other brackets and cut in two, as models do. What a real one does with them, and how well it works with a text full of labels, was not measured: there was no key of one. A label that the gateway does not know again stays in the answer as it is, and the person sees `[IIN-1]`. No value reaches the cloud because of that.
- **How well a real model works as the chat's assistant.** In every check of the assistant the model is a stand-in with written steps: the checks show what happens around the model, not how clever it is. `esgate check-agent` asks a model of yours.
- **The sign-in of the real Google and the real Microsoft.** They need keys of a real company. A stand-in answered at their addresses, by the same protocol. So the steps in their consoles were not tried, nor what they answer to a wrong secret or a wrong address of return.
- The assistant in a temporary conversation of Open WebUI, with its scheduled tasks and with its subagents.
- The browser extension on the AI sites themselves, and in Firefox.
- The Code tab of the Claude app in [observation](observation.md).
- The VS Code extensions of Claude Code and Codex on a Linux machine that `essetup` set up.

**Machines**

- A real Windows domain: the logon script of the [group policy](group-policy.md) and the forced installation of the extension by policy on a machine of a domain.
- `essetup` on Fedora, RHEL, Arch and openSUSE: the folders are taken from their documentation. The installers on Linux systems other than Ubuntu 24.04, and with SELinux.
- An approved change on Windows in CI: it sets the page of approvals up there and allows nothing, because that machine has no database. By hand it was tried once ([testing log](testing-log.md)).
- `esme` with the real Claude Code and Codex on Windows and macOS.
- In CI, a double click on `essetup.exe` and the question of Windows about administrator rights: the machines of CI have no desktop.
- A network with a distance, the power cut of a real server, production hardware. The power-offs of Windows were those of a virtual machine.

**Paths of failure**

- A failed `fsync` of a directory or of a fresh `sign.key`, and an S3 listing without a marker. These paths need a fault of hardware or of the service. They were checked by reading the code.

**The pages in the browser.** No test in the repository opens the manager's page, the page of approvals or the graphs in a browser. Their servers have tests, and the pages were looked at in Chrome by hand. The extension and `esverify.html` do have a test in a real browser.

**What no test can say.** The product proves what was recorded, not that everything was recorded. Its limits by design are in [Known limitations](limitations.md), and what a proof means is in [What is proven](what-is-proven.md).

## Run the checks yourself

On a clone of the repository, on Linux with bash:

| What | Command | Needs |
|---|---|---|
| All tests | `go build ./... && go vet ./... && go test -race -timeout 20m ./...` | Go 1.26.12 or newer, a C compiler for the race detector |
| A log line to its proof, a caught forgery, a destroyed key | `scripts/demo.sh` | Go, Python 3 |
| An intruder deletes lines of a log | `scripts/demo-intruder.sh` | Go, Python 3 |
| An agent and the journal of its tools | `scripts/demo-agent.sh` | Go, Python 3, `jq` |
| A dispute about one purchase of an agent | `scripts/demo-purchase.sh` | Go, Python 3, `openssl` |
| A live Pipelock | `PIPELOCK_BIN=/path/to/pipelock scripts/demo-pipelock.sh` | Go, Python 3, `curl`, Pipelock 3.6.0 |
| The store and a collector in Docker | `scripts/docker-check.sh` | Docker |
| An agent in PostgreSQL, its undo | `scripts/docker-check-pg.sh` | Docker, about two minutes |
| The same with crashes, on your PostgreSQL programs | `experiments/pg-undo/run.sh` | Go, PostgreSQL 14 or newer, Python 3 |
| A cluster with a failover and a pooler | `experiments/pg-ha/run.sh` | Go, Docker, `psql`, Python 3, about 12 minutes |
| A cluster under load | [Benchmarks](benchmarks.md#measure-on-your-own-machine) | a test machine |
| An agent in 1C | `experiments/1c-journal/demo-agent.sh` | Docker, the training platform of 1C ([guide](../experiments/1c-journal/README.md), in Russian) |
| The browser extension | `CHROME=/path/to/chrome scripts/browser-check.sh` | Go, Python 3, `curl`, Node 22, Chrome for Testing or Chromium |
| The page that checks a proof | `CHROME=google-chrome scripts/verifypage/check.sh` | Go, Node 22, Chrome |
| One set of injected bugs | `python3 scripts/mutate.py keyring` | Go, Python 3 |

The checks of the installers create users, services and files in the system. Run them only on a machine that you can throw away:

```sh
mkdir -p dist
go build -o dist/ ./cmd/esgate ./cmd/esview ./cmd/esreceipt ./cmd/esmcp ./cmd/esapprove ./cmd/essetup ./cmd/evidencestore ./cmd/escollect ./cmd/esverify ./cmd/esundo
sudo python3 scripts/linux-check.py dist --pg --chat
```

`--pg` and `--chat` make the parts with a live PostgreSQL and with Docker a must. Without them the script skips a part whose program is not on the machine.

`backup-check.py` makes a copy of a working office, wipes the machine and builds the server from the copy again. PostgreSQL, Docker and `gpg` have to be there:

```sh
sudo python3 scripts/backup-check.py dist
```

`chat-live.py` sets up an office with the real Open WebUI and gives its assistant whole tasks. If the machine has a Chrome, it also opens the chat's page in it. It pulls the image of Open WebUI, more than a gigabyte, or takes the one that `--image` names:

```sh
sudo python3 scripts/chat-live.py dist
```

`chat-load.py` fills such an office with people who ask at the same moment, and prints who waited, how long, and how much of the processor and the memory it took. Docker and PostgreSQL have to be there. With 30 people it takes about a quarter of an hour:

```sh
sudo python3 scripts/chat-load.py dist --people 30
```

On Windows, in PowerShell 7 as administrator, with `esgate`, `esview`, `esreceipt`, `escollect`, `esmcp`, `esapprove` and `essetup` built into `dist`:

```powershell
pwsh scripts/windows-check.ps1 -Bin dist
```

The check on a live Jira Cloud changes one issue and puts it back. Give it a test site and a token of a test user:

```sh
mkdir -p bin && go build -o bin/ ./cmd/esmcp ./cmd/esreceipt ./cmd/esapprove
JIRA_SITE=https://example.atlassian.net JIRA_LOGIN=bot@office.example:TOKEN python3 scripts/jira-live-check.py -bin bin -issue KAN-1
JIRA_SITE=https://example.atlassian.net JIRA_LOGIN=bot@office.example:TOKEN python3 scripts/jira-live-deep.py -bin bin -issue KAN-1
```

`mutate.py`, the checks on Jira and the stands in `experiments/` print in Russian. The other scripts print in English. A demo whose store did not start prints the log of the store. If its port is taken, `PORT=19443` moves it.

## By date

The diary of the checks has a page of its own, word for word: [Testing log](testing-log.md).

## See also

- [Benchmarks](benchmarks.md): speed, disk, memory, times of recovery
- [Testing log](testing-log.md): every run with its date and commit
- [Known limitations](limitations.md): what the product does not do
- [What is proven](what-is-proven.md): what a proof says and what it does not
- [Development](development.md): building, tests, how to propose a change
