# Install on Linux

[← README](../README.md) · [All pages](README.md)

One server in the office holds the gateway before the model APIs, the manager's page, the servers before your databases and systems, the employees' chat and, for a start, the evidence store. One command installs it and asks what you need.

`install.sh` is in v0.11.0 and later. With an older release run the installers [one at a time](#one-installer-at-a-time).

## On this page

- [Before you start](#before-you-start)
- [Step 1. Download and check](#step-1-download-and-check)
- [Step 2. Run the installer](#step-2-run-the-installer)
- [Step 3. Check that it works](#step-3-check-that-it-works)
- [Step 4. Open the ports](#step-4-open-the-ports)
- [Step 5. Add the employees](#step-5-add-the-employees)
- [Step 6. Tell people](#step-6-tell-people)
- [Step 7. A copy every night](#step-7-a-copy-every-night)
- [Add a database, a system or the chat later](#add-a-database-a-system-or-the-chat-later)
- [Without questions: an answers file](#without-questions-an-answers-file)
- [The server's certificate](#the-servers-certificate)
- [The store on a machine of its own](#the-store-on-a-machine-of-its-own)
- [One installer at a time](#one-installer-at-a-time)
- [What is where](#what-is-where)
- [Update and remove](#update-and-remove)
- [If something goes wrong](#if-something-goes-wrong)
- [Limits](#limits)

## Before you start

| You need | Why |
|---|---|
| Linux with systemd, x86-64 or arm64 | Every part is a systemd service under a user of its own |
| `python3` | The installers use it. Debian, Ubuntu and Red Hat have it; `apt install python3` in a minimal image |
| Rights of root (`sudo`) | To add services and their users |
| A name or an address by which the machines of the office call this server | A client refuses a server it reached by a name that is not in its certificate |

Some parts need more. Leave them out, or add them later:

| Part | What it needs |
|---|---|
| Private requests stay in the office | A model of your own on this machine that speaks the OpenAI API: Ollama, LiteLLM, vLLM ([Private requests](private-requests.md)) |
| The employees' chat | Docker, and a model of your own ([The chat](chat.md)) |
| A server before a database | PostgreSQL 14 or newer, and somebody who can run SQL there as its superuser |
| The undo of an agent's action | The evidence store, and `wal_level = logical` in PostgreSQL. A change of `wal_level` takes a restart of the database |
| A server before 1C | The extension in the 1C base ([1C:Enterprise](1c.md)) |
| A server before Jira, a CRM or a shop | An address of its API and a key made for the server ([A system with an HTTP API](http.md)) |
| The graphs in Grafana | Docker, 1.5 GB of disk for two images and 700 MB of memory ([Graphs](graphs.md)) |

How much of a machine it takes is in [Benchmarks](benchmarks.md). On a server for many agents, choose the performance profile of the processor: it made a change [more than twice as fast](benchmarks.md#the-processors-power-saving-counts).

## Step 1. Download and check

```sh
V=https://github.com/Nikolay1994Kaz/evidencestore/releases/latest/download
curl -fLO $V/evidencestore-office-linux-amd64.tar.gz
curl -fLO $V/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
```

The last command prints `evidencestore-office-linux-amd64.tar.gz: OK`. On an ARM machine take `evidencestore-office-linux-arm64.tar.gz`.

To check that the archive was built from the source code of the project and by nobody else, use the GitHub CLI: `gh attestation verify evidencestore-office-linux-amd64.tar.gz --repo Nikolay1994Kaz/evidencestore`.

```sh
tar xzf evidencestore-office-linux-amd64.tar.gz
cd evidencestore-office
```

The folder holds the programs, the installers, `essetup` for the employees' machines (Linux and Windows) and the [ready descriptions](http.md#ready-descriptions) of seven systems.

## Step 2. Run the installer

```sh
sudo ./install.sh
```

It asks a few questions. Enter takes the answer in brackets. Nothing is changed before you say yes at the end.

1. **This server.** Its name or address, the certificate, the login of the first manager.
2. **The office's own model.** The installer looks for one at the usual ports of Ollama and LiteLLM and names what it found. Without a model of your own, what is private goes to the cloud and is only marked. It also asks whether this model answers the agents while the cloud does not.
3. **What agents may work with.** A PostgreSQL database, a system with an HTTP API, 1C, as many as you have. For each: who may change data there, and whether a person approves the changes. A PostgreSQL of this machine is found by itself: the installer names its databases and the tables of the one you choose. If nobody approves changes, it offers the page with [the button that stops all agents](approvals.md#stop-all-agents).
4. **The chat for the employees**, if there is Docker and a model. If the office has servers of step 3, the installer also asks whether the chat's people may [work with them there](chat.md#the-databases-in-the-chat).
5. **The evidence store**, and who time-stamps it.
6. **The graphs** of all this in Grafana, if there is Docker. The answer in brackets is no: they can be added any day.
7. **The folder for the copies of this server**, on another disk or on another machine. Enter leaves it for later ([Step 7](#step-7-a-copy-every-night)).

Then it shows the plan and starts on your yes:

```text
The plan
  1. the gateway and the manager's page
     ./install-server.sh --name gate.office.example --manager director --local-model http://127.0.0.1:11434 …
  2. pg-shop: agents and the database shop
     ./install-mcp.sh --name pg-shop --title Warehouse --database 'host=127.0.0.1 port=5432 dbname=shop' …
  3. jira: agents and Jira Cloud
     ./install-mcp.sh --name jira --system jira --url https://example.atlassian.net …
  4. the evidence store and what is sent to it
     ./install-store.sh --tsa digicert
  5. the rows before and after each change of pg-shop, and the undo
     ./install-store.sh --database pg-shop --tables public.customers,public.orders --setup-db

Start? (Y/n):
```

The end of the output holds what is shown only once: the token of the first manager, the tokens of new approvers, the passwords of the administrators of the chat and of the graphs. Write them down.

Your answers are kept in `/etc/evidencestore/office.ini`, without keys and passwords. They are written before the first step: if a step stops, correct the reason it names and go on with `sudo ./install.sh --answers /etc/evidencestore/office.ini`.

## Step 3. Check that it works

```sh
sudo ./install.sh --status
```

```text
ok   gateway          https://gate.office.example:8443      last request: just now
ok   manager's page   https://gate.office.example:8096
ok   approvals        https://gate.office.example:8097      last decision: none yet
ok   jira             https://gate.office.example:8445/mcp  last action: just now
ok   pg-shop          https://gate.office.example:8444/mcp  last action: just now
ok   evidence store
ok   collector
ok   rows of pg-shop

programs     vX.Y.Z (commit 5455068b5e1c, go1.26.12 linux/amd64)
certificate  until Dec 24 04:36:51 2028 GMT (730 days)
store        15 records, last time-stamp 2026-12-24 04:37:22 UTC
alerts       nobody is told of an action in jira, pg-shop that waits for a person: docs/monitoring.md, Tell people
copies       the last one of 2026-12-24 03:00 UTC, 38 MB, whole: /mnt/backup/evidencestore-gate-20261224-030001Z.tar.gz.gpg
```

The first rows are the services, each with `ok` or `BAD` and what it did last. Under them are the version of the programs, the last day of the certificate, the store with its records and its last time-stamp, who is told when an action waits ([Step 6](#step-6-tell-people)), and the last copy of the server ([Step 7](#step-7-a-copy-every-night)). What needs you stands at the end under `Not right`, with what to do. The exit code is 1 then, so a monitoring script can call it.

Programs of two releases side by side are listed apart. A service of these programs that somebody [set up by hand](upgrade.md#installed-by-hand) is named in a line `by hand`.

Then open the manager's page, `https://gate.office.example:8096`, and sign in with the token of the manager. The browser warns about a certificate the installer made itself: see [the server's certificate](#the-servers-certificate).

If PostgreSQL is not on this machine, the installer has written the SQL that makes the server's role to a file and has shown the command. The database's administrator runs it; until then the server is up and refuses the agents' calls, because it cannot enter the database.

## Step 4. Open the ports

The installer does not touch the firewall. Open these ports to the machines of the office only, not to the internet:

| Port | What | Who connects |
|---|---|---|
| 8443 | The gateway before the model APIs | Employees' machines |
| 8096 | The manager's page | Managers |
| 8097 | The page of approvals | Those who approve |
| 8444 and up | The servers before databases and systems, one each | Employees' machines |
| 443 | The chat | Employees' browsers |
| 8098 | The graphs | The administrators |

The store, the pages of numbers and the database of the graphs listen on 127.0.0.1 only and need no open port. With `ufw`:

```sh
sudo ufw allow from 10.0.0.0/8 to any port 8443,8096,8097,8444 proto tcp
```

## Step 5. Add the employees

One person:

```sh
sudo esgate users add -name ivanov -access llm,pg-shop -department Sales -setup ivanov.essetup
```

Many at once, from a table that Excel saved as CSV:

```sh
sudo esgate users issue -csv people.csv -setup-dir people
```

When new people join, add them to the same table and run it again with `-new`: those who are on the list already stay as they are.

Each person gets a file. It holds their token, the gateway's address and certificate, and the addresses of the servers their access names. On their machine it goes next to `essetup.exe` (a double click) or `essetup` (Linux, `sudo ./essetup`), and Claude Code and Codex work through the gateway. The steps: [Employees' machines](employees-machines.md). The columns of the table: [People and tokens](people-and-tokens.md).

People who approve changes or see other people's requests (`approve`, `view`) have a token for the browser, and their agent has one of its own. Such a person does not go into the table: add them with `-agent-access`, as in [A manager and their agent](people-and-tokens.md#a-manager-and-their-agent).

## Step 6. Tell people

An action that needs an approval waits until somebody opens the page. So that people hear of it at once, name a Telegram chat or a webhook in the settings of the gateway and run `sudo ./install.sh --update`: every server takes it from there. The four steps: [Tell people](monitoring.md#tell-people).

## Step 7. A copy every night

The server is one machine. Its disk holds the people and their tokens, the rules, the keys and the receipts, and a dead disk takes them all. Name a folder on another disk, or a mounted folder of another machine:

```sh
sudo sh -c 'umask 077; openssl rand -base64 24 >/root/backup.password; cat /root/backup.password'
sudo ./install.sh --backup /mnt/backup --password-file /root/backup.password
```

Write the password down in another place: no copy opens without it. The command makes the first copy at once and one every night, while people work. When the server dies, one command makes another machine the server from a copy, and nothing changes for the employees: [Back up the office server](backup.md).

## Add a database, a system or the chat later

Run `sudo ./install.sh` again. It lists what is installed and asks about what you add. What is there is not touched and not restarted, and with a store on this machine the receipts of the new server go to it as well. [The graphs](graphs.md) and the nightly copy are added in the same way.

Then give the new server to the people who need it, and a new file for their machine:

```sh
sudo esgate users access -name ivanov -access llm,pg-shop,jira   # what is open to them, the whole list
sudo esgate users renew -name ivanov -setup ivanov.essetup       # a new token and a file with the new server
```

## Without questions: an answers file

For a second office, for a machine set up by a script, or to have the settings in one place:

```sh
./install.sh --template >office.ini        # an answers file with comments
nano office.ini
./install.sh --answers office.ini --plan   # what it would run
sudo ./install.sh --answers office.ini
```

An office with a model, one database, Jira and the store:

```ini
[office]
names = gate.office.example, 10.0.0.5
certificate = own
manager = director

[model]
url = http://127.0.0.1:11434
name = qwen3:8b
words = Romashka LLP, project Falcon

[postgres pg-shop]
title = Warehouse
host = 127.0.0.1
database = shop
tables = public.customers, public.orders
writers = ivanov, petrova
approve_over = 50
approvers = sidorova
prepare = yes
keep_changes = yes

[system jira]
kind = jira
url = https://example.atlassian.net
secret.login = /root/jira.login
writers = ivanov
approve_over = 0
approvers = sidorova

[store]
time_stamps = digicert
```

Run it again after a change of the file:

- A section that has not changed is not touched: its service is not restarted, and nobody's work is cut off.
- A section with a changed setting, or with a newer file of a key, is installed again.
- A section you delete from the file stays installed. To take a server away: `sudo ./install-mcp.sh --name jira --remove`. It leaves the page of approvals too, and the manager's page goes on showing what its agents did.

The file holds no keys. Delete the files with keys it names once the servers and the chat run: they keep copies of their own, and a run of the installer does not ask for the files again.

Before the first step the installer checks what it can: the files it names, the ports, the tables of a database of this machine and its `wal_level`. A refusal here changes nothing.

### Every setting of the answers file

`[office]`

| Setting | What it is |
|---|---|
| `names` | How the machines of the office call this server: DNS names or addresses, with commas. The first one goes into the employees' files |
| `certificate` | `own` (made here), `letsencrypt` or `files`. See [the certificate](#the-servers-certificate) |
| `certbot_name` | With `letsencrypt`: the name certbot keeps the certificate under. The first of `names` by default |
| `tls_cert`, `tls_key` | With `files`: the certificate and its key, PEM |
| `manager` | The login of the first manager, who sees the requests of every department |
| `gateway_port`, `page_port` | 8443 and 8096 by default |

`[model]`, the office's own model

| Setting | What it is |
|---|---|
| `url` | Its address without a path: `http://127.0.0.1:11434`. Plain `http` only to this machine |
| `name` | The model that answers what is private, by its name there. Ollama needs it |
| `key_file` | The file with its key, one line |
| `words` | The company's words that make a request private, at least 3 letters each |
| `when_down` | `yes`: this model also answers [while the cloud does not](llm-gateway.md#when-the-cloud-does-not-answer), the agents and the chat. `no`: they get an error. Without the setting, a new chat has it and the agents do not |
| `requests` | How many requests the model answers at once. The rest wait in [the queue of the gateway](gateway-settings.md#the-queue-to-your-own-model), private ones first. For Ollama it is `1` until you raise `OLLAMA_NUM_PARALLEL`. Without the setting the model gets them all |

`[postgres NAME]`, a database

| Setting | What it is |
|---|---|
| `title` | How the manager's page calls it |
| `host`, `port`, `database` | Where it is |
| `sslmode`, `sslrootcert` | As in PostgreSQL. To another machine the connection is encrypted without them; `verify-full` with `sslrootcert` also checks whose database it is |
| `tables` | The tables agents work with: `public.customers, public.orders`. The server's role gets nothing else |
| `writers` | Who may change data. Everybody else the server lets in only reads |
| `approve_over` | A change of more rows than this waits for a person |
| `approvers` | Who decides, and who can [stop all agents](approvals.md#stop-all-agents). Nobody decides about their own agent. If one person decides about everything: [A small company](approvals.md#a-small-company). Without `approve_over` nothing waits for them, and the page has the button alone |
| `prepare` | `yes`: make the role in the database now, as the user `postgres` of this machine. `no`: write the SQL to a file |
| `keep_changes` | `yes`: the store keeps the rows before and after each change, and an action can be undone. Needs `[store]` |
| `agents_only` | With `keep_changes`: raise an alert on every change of these tables that did not come through the server. Only for tables no other program writes |
| `listen_port` | The server's port. The first free one from 8444 by default |

`[system NAME]`, a system with an HTTP API

| Setting | What it is |
|---|---|
| `kind` | `amocrm`, `bitrix24`, `jira`, `kaspi`, `moysklad`, `ozon`, `yandex-tracker`, or a path to a [description of your own](http-description.md) |
| `url` | The address of its API |
| `secret.NAME` | The file with the key the description calls NAME. The keys of each system: [Ready descriptions](http.md#ready-descriptions) |
| `value.NAME` | A value the description asks for that is no secret |
| `approve_over` | 0: every change waits for a person. An action changes one record, so other numbers mean nothing here |
| `title`, `writers`, `approvers`, `listen_port` | As for a database |

`[1c NAME]`, a base of 1C:Enterprise: `url`, `user`, `password_file`, and `title`, `writers`, `approve_over`, `approvers`, `listen_port` as above.

`[chat]`, the employees' chat

| Setting | What it is |
|---|---|
| `admin` | The email of its first administrator |
| `models`, `default_model` | The office's models to show, and the one a new conversation starts with |
| `language`, `contact` | The language of the messages to people (`en`, `ru`) and whom they tell a person to ask |
| `domain` | The domain of the people's emails. The one of `admin` by default, unless that is a public mail service. `none`: only people on the list may ask |
| `sso` | `google`, `microsoft` or `oidc`: people [sign in with the company's account](chat.md#sign-in-with-the-companys-account), and the chat's passwords are closed. `no` opens them again |
| `sso_client_id`, `sso_secret_file` | The chat's number at that sign-in, and the file with the secret that goes with it |
| `sso_tenant`, `sso_url` | For `microsoft` the number of the company's directory, for `oidc` the address of the company's own sign-in |
| `signup` | `yes`: people register themselves and wait for approval |
| `port` | 443 by default |
| `embeddings` | A model of Ollama that reads documents, such as `bge-m3` |
| `cloud_url`, `cloud_key_file`, `cloud_models` | A model in the cloud: its API, the file with the key, the models to show. Without `[model]` the chat has this one alone, and the cloud gets [labels in place of what is private](chat.md#an-office-without-a-model-of-its-own) |
| `cloud_group`, `cloud_limit`, `cloud_tokens` | The group of the chat that may ask it, the questions a day for each person, and the [tokens a day](chat.md#how-much-of-the-cloud-a-person-may-use), for which there is no limit without the line. Without `[model]` and without `cloud_group` everybody in the chat may |
| `words` | The company's words that make a question private, at least 3 letters each, for an office without `[model]` |
| `databases` | The servers above that [the chat's assistant](chat.md#the-databases-in-the-chat) works with, such as `pg-shop, jira`. It is the whole list: a server that is no longer in it is taken off the chat |
| `agent_model`, `agent_steps` | The model of that assistant, and how many steps a question may take (30) |

`[store]`, the evidence store: `time_stamps` (`digicert`, `nca` for the National Certification Authority of Kazakhstan, `local` for a trial without the internet), `backup` and `mirror` (folders on two other disks for the copy of the keyring and of the root keys, both secret), `months` (how long records are kept before their keys are offered for destruction; 24 by default, 0 is forever).

`[monitoring]`, the graphs in Grafana. The section without a setting is enough: `language` (`en`, `ru`), `port` (8098 by default), `days` (how long the numbers are kept, 90 by default), `name` (how browsers call the page). [What the installer does](graphs.md#set-the-graphs-up).

`[people]`: `csv`, a table of employees, and `files`, the folder for their files.

`[backup]`, a copy of this server every night: `folder`, `keep` (how many stay; 14 by default), `at` (03:00 by default) and `password_file`. What they mean: [Back up the office server](backup.md#set-it-up).

## The server's certificate

| `certificate` | What happens | When to take it |
|---|---|---|
| `own` | The installer makes a certificate for two years, from a CA made for it. The key of that CA is not kept. The CA's certificate is in every employee's file and as `/etc/evidencestore/tls/office-ca.crt` | A trial, an office without a domain |
| `letsencrypt` | The installer takes the certificate that certbot keeps, and the services take each renewal by themselves | An office with a domain. Every browser and program trusts it |
| `files` | The installer copies your certificate and key | An office with a CA of its own, which its machines trust |

A new certificate of the kind `own` has a new CA, and every employee's machine needs a new file (`esgate users renew -setup`). To make one: `sudo ./install-server.sh --new-cert --name gate.office.example`, with every name.

### A certificate from Let's Encrypt

The server needs a public DNS name, such as `gate.office.example`. It does not have to be reachable from the internet: with the DNS challenge the domain is proved by a TXT record. Inside the office the name has to lead to the server's address, by a record in the office's DNS or by an A record with the private address in the public zone. Let's Encrypt issues nothing for `localhost`, for a private address or for a name such as `server.local`.

1. Get the certificate on the server:

   ```sh
   sudo apt install certbot
   sudo certbot certonly --manual --preferred-challenges dns -d gate.office.example
   ```

   certbot names a TXT record, `_acme-challenge.gate.office.example`. Add it where the DNS of the domain is kept, then press Enter.
2. Run the installer with `certificate = letsencrypt`, or `sudo ./install-server.sh --letsencrypt gate.office.example --manager director`.

The installer copies the certificate for the services and writes certbot's deploy hook, `/etc/letsencrypt/renewal-hooks/deploy/evidencestore`. After each renewal the hook copies the new pair. The gateway, the pages and the servers take it within about 10 seconds without a restart; the chat is restarted.

**A certificate got with `--manual` is not renewed by itself.** It is good for 90 days, and certbot cannot put the TXT record there again. Take one of three ways:

- The DNS provider has an API and certbot a plugin for it (`certbot-dns-cloudflare`, `certbot-dns-route53` and others): get the certificate with `certbot certonly --dns-<provider> …`, and renewals need nobody.
- Delegate `_acme-challenge.gate.office.example`, by one CNAME record, to a zone that has such an API.
- Repeat the manual command and the TXT record every two months. `sudo ./install.sh --status` shows the last day of the certificate, and two weeks before it names the certificate under `Not right` and ends with code 1.

## The store on a machine of its own

A store on the office server shows every later change of a record. But whoever is root on that machine can delete the store whole. On a machine that the administrator of the office server does not administer, they cannot. Leave `[store]` out of the answers, and take three steps:

```sh
sudo ./install-store.sh --describe >office.json                                             # 1. on the office server
sudo ./install-store.sh --name logs.office.example --sources office.json --out office.tgz   # 2. on the store's machine
sudo ./install-store.sh --bundle office.tgz                                                 # 3. on the office server
```

The file of the first step holds names and public keys only. The bundle of the second holds the private keys of the collectors: carry it over a safe way and delete it afterwards. The office server needs to reach the port 8465 of the store's machine.

The undo is not set up in this case, because `esundo` takes the evidence from the store itself ([Undo](undo.md)).

After a new server of `install.sh`, repeat the three steps: only the new sources are added.

On the store's machine `sudo ./install.sh --status` shows the store, and `sudo ./install.sh --update` takes it to the release of the folder. The office server does not see a store on another machine in its own status.

## One installer at a time

`install.sh` runs these scripts, and you can run them yourself. Each has a `--help` with every parameter. Run again without parameters, a script updates its programs and keeps the settings. With parameters it changes what they name. Whatever else you wrote into a settings file by hand stays: a time limit, `notify`, `metrics_listen`.

| Script | What it installs | Needs |
|---|---|---|
| `install-server.sh` | The gateway `esgate` and the manager's page `esview` | |
| `install-mcp.sh` | One server before a database, a system or 1C (`esmcp`), and the page of approvals (`esapprove`) | `install-server.sh` before it |
| `install-chat.sh` | The chat, Open WebUI in Docker, behind the gateway | `install-server.sh` before it |
| `install-store.sh` | The evidence store, the collectors, the undo `esundo` | `install-server.sh` before it, or a machine of its own |
| `install-monitoring.sh` | The pages of numbers of every program, VictoriaMetrics and Grafana ([Graphs](graphs.md)) | `install-server.sh` before it; run it again after a new server |

### The gateway and the manager's page

```sh
sudo ./install-server.sh --name gate.office.example --manager director \
    --local-model http://127.0.0.1:11434 --private-model qwen3:8b --term "Romashka LLP"
```

- `--name` once for each name or address the machines use. Put first the one every machine reaches: it goes into the employees' files. The script warns when the first is this machine's own name, a name without a domain or a name it cannot resolve.
- A name the installed certificate does not have is refused before anything is touched; `--new-cert` with every `--name` makes a new certificate.
- `--local-model`, `--private-model`, `--local-model-key` and `--term` write the private check into the settings ([Private requests](private-requests.md)). Given on a later run, they change that part and leave the rest. The script asks the model for its list first: a name that is not there is refused with the list.
- `--local-when-down` lets that model answer the agents [while the cloud does not](llm-gateway.md#when-the-cloud-does-not-answer). The next runs keep it, and `--no-local-when-down` turns it off.
- `--local-requests N` tells how many requests that model answers at once; the rest wait [for their turn](gateway-settings.md#the-queue-to-your-own-model). The next runs keep it, and `--local-requests 0` takes the limit off.
- `--force` writes the settings anew, with the local model as this run names it. The words of the company, and the servers on the page, stay; the chat's routes come back with a run of `install-chat.sh`.
- Before the services start, the script checks the settings as a start does and stops with the reason on the screen. Once they run, it asks the gateway for its certificate and checks it against every name.

### A server before a database, a system or 1C

```sh
sudo ./install-mcp.sh --name pg-shop --title "Warehouse" --writers ivanov,petrova \
    --database "host=127.0.0.1 port=5432 dbname=shop" --tables public.customers,public.orders --setup-db
sudo ./install-mcp.sh --name jira --port 8445 --writers ivanov \
    --system jira --url https://example.atlassian.net --secret login=jira.login
sudo ./install-mcp.sh --name 1c-trade --port 8446 --title "1C Trade" \
    --onec https://1c.office.example/trade/hs/es --user esmcp --password-file 1c.password
```

- **The database.** The script makes up a role, `esmcp_pg_shop`, and its password. The role gets the rows of the tables you named and nothing else: to read, and to change once a rule lets somebody change data. With `--setup-db` it makes the role as the user `postgres` of this machine; without it, it writes the SQL to a file, with the password as a SCRAM verifier and not as text. Run it again with `--tables` alone for a new list of tables, or after a change of the rules.
- **Everything the parameters do not say** goes into a file of settings, `--settings FILE` ([The settings of esmcp](mcp-server.md)).
- **The rules.** When the rules file has no rule of this server, the script adds two: the people of `--writers` may change data (100 rows an action, 1,000 rows an hour, 10 actions a minute; in a system with an HTTP API one record an action and 50 an hour), and everybody the server lets in may read. Rules that are there are never changed. Rules you took out stay out, and the server then refuses every call: that is how a database is closed. The rules: [Rules](rules.md).
- **Approvals.** `--approve-over 50 --approvers petrova` puts changes of more than 50 rows before a person and sets up the page where they decide ([Approvals](approvals.md)). `--approvers petrova` alone sets the page up for [the button that stops all agents](approvals.md#stop-all-agents). Where the page is there, every server of this machine follows it.
- `--loopback` listens on 127.0.0.1 without TLS, for a trial with the agents on the same machine.
- At the end the script waits until the server listens and prints what it wrote to its log. A database or a 1C it could not reach is named there.

### The chat

[The chat in one run](chat.md#the-chat-in-one-run) and [the reference of install-chat.sh](chat.md#reference-install-chatsh).

### The store, the collectors and the undo

```sh
sudo ./install-store.sh
sudo ./install-store.sh --database pg-shop --tables public.customers,public.orders --setup-db
```

- The first command sends the receipts of the gateway, of every server and of the page of approvals to a store on this machine. Run it again after a new server.
- The second also keeps the rows before and after every change of these tables, and sets up `esundo`. `pg-shop` is the name of the server of `install-mcp.sh`. The database needs `wal_level = logical`; the script says so when it is not, and does not change it.
- When the server reaches the database through PgBouncer, give the address of the database itself: `--db-address "host=… port=…"`. In a cluster, the address of its current primary.
- Without `--backup` and `--mirror` the copies of the keys lie next to the data, and a broken disk takes them together. Without its keys a store cannot be read.
- `--agents-only` raises an alert on every change of these tables past the server.

Then an action can be undone ([Undo](undo.md)):

```sh
sudo esundo check -config /etc/evidencestore/esundo/pg-shop.json -xid 48213
```

## What is where

| What | Where |
|---|---|
| Programs | `/usr/local/bin` |
| Settings | `/etc/evidencestore`: `esgate/gate.json`, `esview/view.json`, `esmcp/<name>/mcp.json`, `esapprove/approve.json`, `chat/`, `store/`, `escollect/`, `esundo/`, `monitoring/` |
| People and rules | `/etc/evidencestore/users.json`, `/etc/evidencestore/rules.json` |
| The certificate | `/etc/evidencestore/tls` |
| Keys, receipts, the store's data | `/var/lib/evidencestore/<service>` |
| Logs | The journal: `journalctl -u esgate` |
| What the installers remember | `/etc/evidencestore/server.json`, `office.ini`, `chat/chat.json` |

| Service | Runs as |
|---|---|
| `esgate`, `esview`, `esapprove` | A user of the same name |
| `esmcp-<name>` | The user `esmcp-<name>`, one for each server |
| `esstore` | `esstore` |
| `escollect`, `escollect-db-<name>` | `escollect` |
| `eschat` | A container of Docker |
| `esmetrics`, `esgrafana` | Containers of Docker, as the user `esmonitor` |
| `esbackup`, by a timer once a day | `root`: it reads the folders of all the others |

Each service writes to its own folder only, and nobody but root reads the keys and the settings of another. `esgate users` finds the users file, the gateway's address and the CA in `server.json`, so on this machine its commands need neither.

**Copies.** One command copies `/etc/evidencestore`, `/var/lib/evidencestore` and the chat every night, while the server works, and one command makes another machine the server from such a copy: [Back up the office server](backup.md). A copy holds the keys of the server and its store, so it is as secret as the machine itself ([Copies of the office server](keys.md#copies-of-the-office-server)).

## Update and remove

```sh
sudo ./install.sh --update      # in the folder of the new release
sudo ./install.sh --remove      # deletes the services and the programs
```

An update puts the programs of this folder in place of the installed ones, restarts the services and prints the status. The settings, the keys, the people and the receipts stay. What changed between releases and the way back: [Upgrade](upgrade.md). On [the store's own machine](#the-store-on-a-machine-of-its-own) the command is the same.

**What the installers did not set up, they do not update.** A store or a collector that was put here by hand keeps its old programs, and the status names it in the line `by hand` ([Installed by hand](upgrade.md#installed-by-hand)).

**Nothing is stopped until every running program has said that it would start again** with its files as they are now. A slip left by hand in a settings file, in `rules.json` or in the list of employees does not hurt a service that runs: it keeps what it read earlier. After a restart it would not come up. So the update names the file and the reason and stops there, and the office works on.

`--remove` keeps the data and the settings. To delete these too, look at what is there first: `/etc/evidencestore` and `/var/lib/evidencestore`. When a store kept the changes of a database, the script prints the SQL that drops the slot: until then the database keeps its log for it and its disk fills.

## If something goes wrong

| What you see | Why | What to do |
|---|---|---|
| `step 3 of 5 did not finish: the reason is above` | One installer refused. What was installed before it works and stays | Correct the reason and run the command the message names: the steps that are done are not repeated |
| `the services need it` about systemd | The machine is a container, or a Linux without systemd | [Install in Docker](install-docker.md) |
| `… works on what it read earlier, and would not start again with its files as they are now` | Somebody changed a settings file, the rules or the list of employees by hand, and there is a mistake in it. The service still runs with what it read before | Correct what the lines above the message name, then run the same command again. Nothing was stopped |
| `the gateway does not start with …` | `esgate -check` refused the settings | The line above names the setting |
| `BAD  pg-shop … activating` | The server does not start | `journalctl -u esmcp-pg-shop -n 20` |
| `nothing is sent yet: escollect`; `BAD  collector … nothing of esgate, … is sent yet` | The evidence store does not answer: another name, a closed port, a store that is not started. Or it refuses the sources that the line names | `journalctl -u escollect -n 20`. When a store that did not answer is there, the collector goes on by itself and sends what was written meanwhile |
| The server is `ok`, but every call is refused | It cannot enter the database, or the rules let nobody in | The end of its log; `esmcp -config /etc/evidencestore/esmcp/pg-shop/mcp.json -check` |
| `wal_level=replica` | The undo reads the log of the database, and it is written with too little in it | `ALTER SYSTEM SET wal_level = logical;`, restart PostgreSQL, run the installer again |
| A browser says the certificate is not trusted | The certificate has a CA the installer made | Give the machine `office-ca.crt`, or take [a certificate from Let's Encrypt](#a-certificate-from-lets-encrypt) |
| `is not in the certificate` | The machines call the server by a name that is not in it | `sudo ./install-server.sh --new-cert` with every `--name` |

More: [Troubleshooting](troubleshooting.md).

## Limits

- The installer opens no port in a firewall and gets no certificate from Let's Encrypt.
- It installs neither Docker, nor PostgreSQL, nor a model.
- It does not change `wal_level` and does not restart a database.
- The certificates of the collectors are for two years, and no script renews them yet.
- The gateway does not delete rotated files of its receipts on Linux: the manager's page reads them. When the store has them and the disk is short, delete the oldest by hand ([Gateway receipts](gateway-receipts.md)).
- The log of events of 1C is connected by hand ([1C:Enterprise](1c.md)).

## See also

- [Employees' machines](employees-machines.md): what to do on each of them.
- [Rules](rules.md): who may do what.
- [Monitoring](monitoring.md): metrics and alerts. [Graphs](graphs.md): the same in Grafana.
- [Install in Docker](install-docker.md) and [Install by hand](install-by-hand.md): the store and its collectors without the office server.
