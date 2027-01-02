# Install on Windows

[← README](../README.md) · [All pages](README.md)

One Windows machine in the office holds the gateway before the model APIs, the manager's page, the servers before your databases and systems, and the page of approvals. A double click installs it and asks what you need.

`install.cmd` is in v0.11.0 and later. With an older release run the installers [one at a time](#one-installer-at-a-time).

The evidence store and the employees' chat run on Linux only. A store on a Linux machine takes the receipts of this server too: see [The evidence store](#the-evidence-store).

## On this page

- [Before you start](#before-you-start)
- [Step 1. Download and check](#step-1-download-and-check)
- [Step 2. Run the installer](#step-2-run-the-installer)
- [Step 3. Check that it works](#step-3-check-that-it-works)
- [Step 4. Add the employees](#step-4-add-the-employees)
- [Step 5. Tell people](#step-5-tell-people)
- [Add a database or a system later](#add-a-database-or-a-system-later)
- [Without questions: an answers file](#without-questions-an-answers-file)
- [The server's certificate](#the-servers-certificate)
- [The evidence store](#the-evidence-store)
- [One installer at a time](#one-installer-at-a-time)
- [What is where](#what-is-where)
- [Settings changed by hand](#settings-changed-by-hand)
- [Update and remove](#update-and-remove)
- [Copies](#copies)
- [If something goes wrong](#if-something-goes-wrong)
- [Limits](#limits)

## Before you start

| You need | Why |
|---|---|
| Windows 10, 11 or Windows Server, 64-bit | Every part is a Windows service. PowerShell 5.1, which Windows has, is enough |
| Rights of an administrator | To add services and firewall rules |
| A name or an address by which the machines of the office call this server | A client refuses a server it reached by a name that is not in its certificate |

Some parts need more. Leave them out, or add them later:

| Part | What it needs |
|---|---|
| Private requests stay in the office | A model of your own on this machine that speaks the OpenAI API, such as Ollama ([Private requests](private-requests.md)) |
| A server before a database | PostgreSQL 14 or newer, and somebody who can run SQL there as its superuser |
| A server before 1C | The extension in the 1C base ([1C:Enterprise](1c.md)) |
| A server before Jira, a CRM or a shop | An address of its API and a key made for the server ([A system with an HTTP API](http.md)) |

## Step 1. Download and check

From the [latest release](https://github.com/Nikolay1994Kaz/evidencestore/releases/latest) take `evidencestore-office-windows-amd64.zip` and `SHA256SUMS`. Then in PowerShell, in the folder with both:

```powershell
(Get-FileHash evidencestore-office-windows-amd64.zip).Hash
Select-String office-windows SHA256SUMS
```

Both lines show the same number. The letters are capital in the first and small in the second.

To check that the archive was built from the source code of the project and by nobody else, use the GitHub CLI: `gh attestation verify evidencestore-office-windows-amd64.zip --repo Nikolay1994Kaz/evidencestore`.

Unpack the archive into a folder of its own, such as `C:\evidencestore-office`: right click, **Extract All**. It holds the programs, the installers, `essetup.exe` for the employees' machines and the [ready descriptions](http.md#ready-descriptions) of seven systems.

## Step 2. Run the installer

1. Double click `install.cmd` in the unpacked folder.
2. Windows may say that it protected your PC, because the programs are not signed by a certificate Windows knows. Choose **More info**, then **Run anyway**.
3. Agree to run it as administrator.

It asks a few questions. Enter takes the answer in brackets. Nothing is changed before you say yes at the end.

1. **This server.** Its name or address, the certificate, the login of the first manager.
2. **The office's own model.** The installer looks for one at the usual port of Ollama. Without a model of your own, what is private goes to the cloud and is only marked. It also asks whether this model answers the agents while the cloud does not.
3. **What agents may work with.** A PostgreSQL database, a system with an HTTP API, 1C, as many as you have. For each: who may change data there, and whether a person approves the changes. If nobody does, it offers the page with [the button that stops all agents](approvals.md#stop-all-agents).
4. **The evidence store.** The bundle that its Linux machine made for this server. On the first run there is none yet: press Enter.

Then it shows the plan and starts on your yes. The end of the output holds what is shown only once: the token of the first manager and the tokens of new approvers. Write them down.

Your answers are kept in `C:\ProgramData\evidencestore\office.ini`, without keys and passwords. They are written before the first step: if a step stops, correct the reason it names and go on with `.\install.cmd -Answers C:\ProgramData\evidencestore\office.ini`.

## Step 3. Check that it works

In PowerShell as administrator, in the folder of the installer:

```powershell
.\install.cmd -Status
```

The rows are the services, each with `ok` or `BAD` and what it did last. Under them are the version of the programs, the last day of the certificate, and who is told when an action waits for a person ([Step 5](#step-5-tell-people)). What needs you stands at the end under `Not right`, and the exit code is 1 then. Programs of two releases side by side are listed apart, and a service that somebody [set up by hand](upgrade.md#installed-by-hand) is named in a line `by hand`.

Then open the manager's page, `https://gate.office.example:8096`, and sign in with the token of the manager. The browser warns about a certificate the installer made itself: see [the server's certificate](#the-servers-certificate).

For a database the installer has written the SQL that makes the server's role to a file and has shown the command. The database's administrator runs it; until then the server is up and refuses the agents' calls, because it cannot enter the database.

The installer opens the ports in the firewall of Windows for the machines of the local network:

| Port | What | Who connects |
|---|---|---|
| 8443 | The gateway before the model APIs | Employees' machines |
| 8096 | The manager's page | Managers |
| 8097 | The page of approvals | Those who approve |
| 8444 and up | The servers before databases and systems, one each | Employees' machines |

## Step 4. Add the employees

In PowerShell as administrator. One person:

```powershell
& "C:\Program Files\evidencestore\esgate.exe" users add -name ivanov -access "llm,pg-shop" -department Sales -setup ivanov.essetup
```

Many at once, from a table that Excel saved as CSV:

```powershell
& "C:\Program Files\evidencestore\esgate.exe" users issue -csv people.csv -setup-dir people
```

When new people join, add them to the same table and run it again with `-new`: those who are on the list already stay as they are.

Each person gets a file. It holds their token, the gateway's address and certificate, and the addresses of the servers their access names. On their machine it goes next to `essetup.exe`, and a double click on the program sets the machine up. The steps: [Employees' machines](employees-machines.md). The columns of the table: [People and tokens](people-and-tokens.md).

People who approve changes or see other people's requests (`approve`, `view`) have a token for the browser, and their agent has one of its own. Such a person does not go into the table: add them with `-agent-access`, as in [A manager and their agent](people-and-tokens.md#a-manager-and-their-agent).

## Step 5. Tell people

An action that needs an approval waits until somebody opens the page. So that people hear of it at once, name a Telegram chat or a webhook in the settings of the gateway and run `.\install.cmd -Update`: every server before 1C or an HTTP system takes it from there. The four steps: [Tell people](monitoring.md#tell-people).

## Add a database or a system later

Double click `install.cmd` again. It lists what is installed and asks about what you add. What is there is not touched and not restarted.

A person who is on the list already gets the new server, and a new file for their machine:

```powershell
$esgate = "C:\Program Files\evidencestore\esgate.exe"
& $esgate users access -name ivanov -access "llm,pg-shop,jira"
& $esgate users renew -name ivanov -setup ivanov.essetup
```

## Without questions: an answers file

For a second office, or to have the settings in one place. In PowerShell as administrator:

```powershell
.\install.cmd -Template >office.ini      # an answers file with comments
notepad office.ini
.\install.cmd -Answers office.ini -Plan  # what it would run
.\install.cmd -Answers office.ini
```

An office with a model, one database and Jira:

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

[system jira]
kind = jira
url = https://example.atlassian.net
secret.login = C:\keys\jira.login
writers = ivanov
approve_over = 0
approvers = sidorova
```

Run it again after a change of the file. A section that has not changed is not touched, a section with a changed setting or a newer file of a key is installed again, and a section you delete from the file stays installed. The file holds no keys: delete the files with keys it names once the servers run, because the servers keep copies of their own.

The settings are those of [the answers file on Linux](install-linux.md#every-setting-of-the-answers-file) with four differences:

- `certificate` is `own` or `files`. There is no certbot here.
- `prepare = yes` makes the role in the database with `psql` of this machine as the user `postgres`, and `psql` asks for the password.
- There is no `[chat]`, and no `keep_changes` for a database: both need Linux.
- `[store]` has one setting, `bundle`: the file that the store's machine made for this server ([The evidence store](#the-evidence-store)).

## The server's certificate

With `certificate = own` the installer makes a certificate for two years, from a CA made for it. The key of that CA is not kept: a machine that trusts it trusts what it has issued and nothing more. The CA's certificate is in every employee's file and as `C:\ProgramData\evidencestore\tls\office-ca.crt`: give it to a machine without `essetup` whose browser opens the pages.

A new certificate comes with a new CA, and every employee's machine needs a new file (`esgate users renew -setup`). To make one: `.\install-server.ps1 -NewCert -Name gate.office.example`, with every name.

The certificate names no CRL and no OCSP address, because no CA is left to publish them. PowerShell, browsers and the programs of the agents take it. `curl.exe` of Windows refuses it without `--ssl-no-revoke`.

An office with a CA of its own gives the files: `certificate = files`, `tls_cert`, `tls_key`. The services take a new pair without a restart.

## The evidence store

The store runs on Linux, best on a machine that the administrator of this server does not administer: they cannot change there what has been recorded. A service on this machine, `escollect-office`, sends it the receipts of the gateway, of every server and of the page of approvals. Three steps:

1. Here, in PowerShell as administrator, in the folder of the installer:

   ```powershell
   Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force; Unblock-File .\*.ps1
   .\install-store.ps1 -Describe office.json
   ```

   The file holds names and public keys, nothing secret.
2. On the store's machine, in the folder of the [Linux release](install-linux.md#step-1-download-and-check):

   ```sh
   sudo ./install-store.sh --name logs.office.example --sources office.json --out office.tgz
   ```

   `--name` is how this server reaches that machine. The firewall there has to let this server in to the port 8465.
3. Here again:

   ```powershell
   .\install-store.ps1 -Bundle office.tgz
   ```

The last lines say how many records of each source the store has confirmed. The bundle holds the private keys of the collectors: carry it over a safe way, and delete it on both machines afterwards.

- While the store is away, the services work as before, and what is not sent waits on this machine. On its first start the collector needs the store. If the store does not answer then, the service runs and waits for it, and the installer and `-Status` say that nothing is sent yet. What is written meanwhile is sent when the store answers.
- After a new server, repeat the three steps. `.\install.cmd -Status` names a server whose receipts do not go to the store.
- `.\install-store.ps1 -Remove` deletes the service. The settings and what is not sent yet stay.
- A store [in Docker](install-docker.md#the-store-and-its-collectors) makes a bundle of another kind, for one source: `.\install-server.ps1 -Collector llm-gate.tgz` takes it, for the receipts of the gateway.

What the store proves about these records, and what it does not: [What is proven](what-is-proven.md).

## One installer at a time

`install.ps1` runs these scripts, and you can run them yourself, in PowerShell as administrator. `Get-Help .\install-mcp.ps1 -Detailed` prints every parameter. Run again without parameters, a script updates its programs and keeps the settings.

Windows does not run scripts by default. In the same window, first:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
Unblock-File .\*.ps1
```

Both hold for that window and that folder only. `install.cmd` needs neither.

### The gateway and the manager's page

```powershell
.\install-server.ps1 -Name gate.office.example,10.0.0.5 -Manager director `
    -LocalModel http://127.0.0.1:11434 -PrivateModel qwen3:8b -Terms "Romashka LLP", "Project North"
```

| Parameter | What it does |
|---|---|
| `-Name` | How the machines of the office call this server. The first one goes into the employees' files |
| `-TlsCert`, `-TlsKey` | A certificate you have, and its key, PEM |
| `-NewCert` | A new certificate with a new CA |
| `-Manager` | The first manager. The token is printed once |
| `-LocalModel`, `-PrivateModel`, `-LocalModelKey`, `-Terms` | The private check ([Private requests](private-requests.md)). Plain `http` only to this machine. Given on a later run, they change that part and leave the rest |
| `-LocalWhenDown on` | That model also answers the agents [while the cloud does not](llm-gateway.md#when-the-cloud-does-not-answer). The next runs keep it, and `off` turns it off |
| `-LocalRequests N` | How many requests that model answers at once; the rest wait [for their turn](gateway-settings.md#the-queue-to-your-own-model). The next runs keep it, and `0` takes the limit off |
| `-Collector` | The bundle of a store in Docker for the gateway's receipts: the `.tgz`, or the folder unpacked from it. The gateway then deletes a rotated file of its receipts once the store has it; without a collector of this kind rotated files stay |
| `-GatewayPort`, `-ViewPort`, `-Allow` | 8443, 8096, and who may reach them through the firewall (`LocalSubnet`) |
| `-Force` | The settings anew. The servers on the page stay |
| `-Remove` | Deletes the services, the firewall rules and the programs. The data stays |

Before the services start, the script checks the settings as a start does (`esgate -check`) and stops with the reason on the screen.

### A server before a database, a system or 1C

```powershell
.\install-mcp.ps1 -Name pg-shop -Title "Warehouse" -Writers ivanov,petrova `
    -Database "host=127.0.0.1 port=5432 dbname=shop" -Tables public.customers,public.orders
.\install-mcp.ps1 -Name jira -Port 8445 -Writers ivanov `
    -System jira -Url https://example.atlassian.net -Secret login=jira.login
.\install-mcp.ps1 -Name 1c-trade -Port 8446 -Title "1C Trade" `
    -OneC https://1c.office.example/trade/hs/es -User esmcp -PasswordFile 1c.password
```

- **The database.** The script makes up a role, `esmcp_pg_shop`, and its password, and writes the SQL that makes the role to a file. The role gets the rows of the tables you named and nothing else: to read, and to change once a rule lets somebody change data. The password is in that file as a SCRAM verifier and not as text.
- **Everything the parameters do not say** goes into a file of settings, `-Settings FILE` ([The settings of esmcp](mcp-server.md)).
- **The rules.** When the rules file has no rule of this server, the script adds two: the people of `-Writers` may change data (100 rows an action, 1,000 rows an hour, 10 actions a minute; in a system with an HTTP API one record an action and 50 an hour), and everybody the server lets in may read. Rules that are there are never changed ([Rules](rules.md)).
- **Approvals.** `-ApproveOver 50 -Approvers petrova` puts changes of more than 50 rows before a person and sets up the page where they decide ([Approvals](approvals.md)). `-Approvers petrova` alone sets the page up for [the button that stops all agents](approvals.md#stop-all-agents). Where the page is there, every server of this machine follows it. Nobody decides about their own agent. If one person decides about everything: [A small company](approvals.md#a-small-company).
- `-Loopback` listens on 127.0.0.1 without TLS, for a trial with the agents on the same machine.
- At the end the script waits until the server listens and prints what it wrote to its log. A database or a 1C it could not reach is named there.

### The receipts to the store

[The evidence store](#the-evidence-store): `install-store.ps1 -Describe` and `-Bundle`.

By hand, without the scripts: [Install by hand](install-by-hand.md#the-gateway-as-a-windows-service).

## What is where

| What | Where |
|---|---|
| Programs | `C:\Program Files\evidencestore` |
| Settings, keys, receipts, logs | `C:\ProgramData\evidencestore`, a folder for each service: `esgate\`, `esview\`, `esmcp\<name>\`, `esapprove\`, `escollect\<source>\` |
| People and rules | `users.json`, `rules.json` in the same folder |
| The certificate | `tls\` |
| What the installers remember | `server.json`, `office.ini` |

Each service runs under a virtual account of its own (`NT SERVICE\esgate`, `NT SERVICE\esmcp-<name>`), reads its settings and writes its own folders only. The folder is closed to all but SYSTEM and the administrators, and the programs refuse to start when somebody else can read their keys.

Every user of a machine can make folders in `C:\ProgramData`. If `C:\ProgramData\evidencestore` was there before the first installation and belongs to somebody else, the installer stops before it writes anything: the owner of a folder can open it again later. Look at who made it. `takeown /F C:\ProgramData\evidencestore /A /R /D Y` gives it to the administrators.

## Settings changed by hand

What you write into a settings file stays through an update and through a new run of the installer with other answers. The installers change only the keys they set themselves.

1. Edit the file in an editor that keeps UTF-8. Notepad of Windows 10 and later does. A mark at the beginning of the file (BOM) is fine. UTF-16, which `>` and `Out-File` of Windows PowerShell write, is refused with the line named.
2. Check it before a restart, the checks of a start without a start:

   ```powershell
   & "C:\Program Files\evidencestore\esgate.exe" -config C:\ProgramData\evidencestore\esgate\gate.json -check
   ```

   It prints `ok` and the routes, or the error. What it cannot see: the rights of the service's own account, and a port already taken.
3. `Restart-Service esgate`. The gateway waits up to 30 seconds for the answers in progress and takes no new requests meanwhile.

A service that cannot read its settings does not get as far as its log. The reason is then in the Event Viewer, the log **Application**.

## Update and remove

In PowerShell as administrator, in the folder of the new release:

```powershell
.\install.cmd -Update
.\install.cmd -Remove     # deletes the services, the firewall rules and the programs
```

An update puts the programs of this folder in place of the installed ones, starts the services again and prints the status. The settings, the keys, the people and the receipts stay. What changed between releases and the way back: [Upgrade](upgrade.md).

**Nothing is stopped until every running program has said that it would start again** with its files as they are now. A slip left by hand in a settings file, in `rules.json` or in the list of employees does not hurt a service that runs: it keeps what it read earlier. After a restart it would not come up. So the update names the file and the reason and stops there, and the office works on.

`-Remove` keeps `C:\ProgramData\evidencestore`. Look at what is in it before you delete it: the keys, the people and the receipts.

## Copies

On Linux one command makes [a copy every night and a new server from it](backup.md). Windows does not have it yet. Here you copy one folder yourself: `C:\ProgramData\evidencestore`. It holds the settings, the people and their tokens, the rules, the keys, the certificate and the receipts. The programs come from the archive of the release, and the databases have their own backup.

**The copy holds every key of this server.** Keep it on an encrypted disk that only the administrators can open.

### Make a copy

In PowerShell as administrator. `E:` is another disk with NTFS, which keeps the permissions of the files. The services stand still for the time of the copy, so do it when nobody works:

```powershell
$run = Get-Service esgate, esview, esapprove, esmcp-*, escollect-* -ErrorAction SilentlyContinue | Where-Object Status -eq Running
$run | Stop-Service
$taken = (Get-Date).ToUniversalTime().ToString("yyyyMMdd-HHmmss")
robocopy C:\ProgramData\evidencestore "E:\evidencestore-${taken}Z" /E /COPY:DATSO /DCOPY:DAT /R:2 /W:2
$run | Start-Service
```

The name of the folder is the time of the copy in UTC: you need it for the way back. The services stand still, so nothing is written while the folder is copied. In the last lines of `robocopy` the column `FAILED` has to be 0 everywhere.

### A new server from a copy

1. **Switch the old server off for good.** Two servers with the same keys write two histories, and the evidence store takes only one.
2. **On the new machine**, unpack the archive of the same release or of a newer one, open PowerShell as administrator in that folder, and put the copy in its place:

   ```powershell
   robocopy E:\evidencestore-20261227-030000Z C:\ProgramData\evidencestore /E /COPY:DATSO /DCOPY:DAT /R:2 /W:2
   ```

3. **Tell the journals that this server comes from a copy**, before anything is started. Without this the new receipts take numbers that the old server has used, and to the store that looks like a forgery ([why](backup.md#how-the-journal-shows-it)). In the same window:

   ```powershell
   $copied = "2026-12-27T03:00:00Z"        # the time from the name of the folder
   $here = (Get-Location).Path
   $data = "C:\ProgramData\evidencestore"
   foreach ($f in Get-Item $data\escollect\*\collector.json -ErrorAction SilentlyContinue) {
       .\escollect.exe -config $f.FullName -restored -copied $copied
   }
   foreach ($f in Get-Item $data\esgate\gate.json, $data\esapprove\approve.json, $data\esmcp\*\mcp.json -ErrorAction SilentlyContinue) {
       $c = Get-Content -Raw -LiteralPath $f.FullName | ConvertFrom-Json
       $name = if ($c.gateway) { $c.gateway } elseif ($f.Name -eq "mcp.json") { "esmcp" } else { $f.Directory.Name }
       Push-Location $f.DirectoryName
       & $here\esreceipt.exe restored -key $c.key -gateway $name -file $c.receipts -copied $copied
       Pop-Location
   }
   ```

   Each journal answers with one line. Run it once more if it was interrupted: it writes nothing twice. A source that `cannot go on` does not hold the others: [what to do about it](configuration.md#when-the-spool-comes-from-an-old-copy).
4. **Install the office over it**, with the answers the old server kept:

   ```powershell
   Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
   .\install.cmd -Answers C:\ProgramData\evidencestore\office.ini
   ```

5. **On the store's machine**, if the receipts go to a store: run the `evidencestore sources bind` commands that `escollect` printed in step 3. Until then the store refuses this server, and the receipts wait here.
6. **Lead the name of the server to the new machine** in the office's DNS. The employees' machines stay as they are.

What the new server does not know, and what to look at first: [What the new server does not know](backup.md#what-the-new-server-does-not-know).

These steps have not been run as a whole on a live Windows server yet. Try them on a spare machine before you need them, [cut off from the office](backup.md#try-it-before-you-need-it).

## If something goes wrong

| What you see | Why | What to do |
|---|---|---|
| `running scripts is disabled on this system` | Windows does not run scripts by default | Use `install.cmd`, or the two commands in [One installer at a time](#one-installer-at-a-time) |
| Windows protected your PC | The programs have no signature Windows knows | Check the archive ([Step 1](#step-1-download-and-check)), then **More info**, **Run anyway** |
| `… works on what it read earlier, and would not start again with its files as they are now` | Somebody changed a settings file, the rules or the list of employees by hand, and there is a mistake in it. The service still runs with what it read before | Correct what the lines above the message name, then run the same command again. Nothing was stopped |
| `nothing is sent yet: escollect-office, …` | The store does not answer: another name, a closed port, a store that is not started. Or it refuses the sources that the line names | The end of `C:\ProgramData\evidencestore\escollect\office\log\escollect.log`. When a store that did not answer is there, the service goes on by itself |
| `not running: escollect-office` | The store refuses every source, or the settings of the collector have a mistake | The end of the same log |
| `no certificate for esmcp-jira` | The store does not know this server yet | The three steps of [The evidence store](#the-evidence-store) again |
| `belongs to …, not to SYSTEM or the administrators` | Somebody else made a folder the installer needs | See [What is where](#what-is-where) |
| A service does not start and its log is empty | It cannot read its settings, or cannot write its log | The Event Viewer, **Application** |
| `BAD pg-shop …` | The server does not start | The end of `C:\ProgramData\evidencestore\esmcp\pg-shop\log\esmcp.log` |
| The server is `ok`, but every call is refused | It cannot enter the database, or the rules let nobody in | The end of its log; run the SQL file the installer wrote |
| `only the administrators read it` | `esgate users` was run without the rights of an administrator | Open PowerShell with **Run as administrator** |

More: [Troubleshooting](troubleshooting.md).

## Limits

- The programs are not signed with a certificate Windows knows, so SmartScreen warns once.
- No store, no chat and no undo on Windows: `evidencestore`, `esundo` and the chat run on Linux.
- No graphs are set up. The pages for a Grafana you have are in the archive, in the folder `monitoring` ([Graphs](graphs.md#on-windows)).
- No command makes the copies: [Copies](#copies).
- Nothing rotates the receipts of the servers before databases. When a file is large, rename it to a name that begins with its own (`receipts.jsonl.1`): the server, the page and a collector follow it.
- The certificates of the collectors are for two years, and no script renews them yet.

## See also

- [Employees' machines](employees-machines.md) and [Group policy](group-policy.md): one machine, and many at once.
- [Rules](rules.md): who may do what.
- [Monitoring](monitoring.md): metrics and alerts.
