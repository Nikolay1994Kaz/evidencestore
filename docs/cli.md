# Commands

[← README](../README.md) · [All pages](README.md)

Every program, its commands, its flags and its exit codes. For the settings files see [Configuration](configuration.md), [the gateway](gateway-settings.md) and [the MCP server](mcp-server.md#the-settings-file).

## On this page

- [The programs](#the-programs)
- [What all programs share](#what-all-programs-share)
- The gateway and the office: [`esgate`](#esgate) · [`esview`](#esview) · [`esapprove`](#esapprove) · [`essetup`](#essetup) · [`esme`](#esme)
- Agents in databases and systems: [`esmcp`](#esmcp) · [`esundo`](#esundo)
- The evidence store: [`evidencestore`](#evidencestore) · [`escollect`](#escollect) · [`eswitness`](#eswitness)
- Checking: [`esverify`](#esverify) · [`esreceipt`](#esreceipt)
- [The installers](#the-installers)

## The programs

| Program | What it does | Who runs it |
|---|---|---|
| [`esgate`](#esgate) | The gateway before the model APIs. Also keeps the list of people and shows the rules | A service of the office server; the administrator |
| [`esview`](#esview) | The page with the requests to the models and the actions of the agents | A service of the office server |
| [`esapprove`](#esapprove) | The page where a person approves an agent's change | A service of the office server |
| [`esmcp`](#esmcp) | The server between agents and PostgreSQL, 1C or a system with an HTTP API | A service of the office server, or the agent's machine |
| [`esundo`](#esundo) | Takes back what a transaction did in PostgreSQL | The administrator of the database |
| [`essetup`](#essetup) | Sets up an employee's machine for the gateway | The administrator, or a group policy |
| [`esme`](#esme) | A journal of your own agents on your own computer | Anybody, for themselves |
| [`evidencestore`](#evidencestore) | The store of evidence and the commands of its operator | A service of the store's host; the operator |
| [`escollect`](#escollect) | Reads a log and sends it to the store | A service next to the log |
| [`eswitness`](#eswitness) | Cosigns the heads of the store's chain | Someone who is not the store's administrator |
| [`esverify`](#esverify) | Checks a bundle of evidence | The auditor, on any machine |
| [`esreceipt`](#esreceipt) | Makes and checks signed receipts | The developer of a gateway; the auditor |

## What all programs share

- **`-version`** prints the version and the commit. `evidencestore`, `eswitness`, `esreceipt` and `esundo` take the word `version` too.
- **`-h`** prints the flags. A flag may be written with one dash or two.
- **A service needs only `-config FILE`.** It refuses a setting it does not know, and names the file and the setting.
- **Exit codes**, unless a program's section says otherwise:

  | Code | Meaning |
  |---|---|
  | 0 | Done |
  | 1 | Refused or failed: the message says why |
  | 2 | The command line is wrong |

## esgate

```
esgate -config gate.json            run the gateway
esgate users   COMMAND …            the list of people and their tokens
esgate policy  show | can …         the rules, in words
esgate changed -file FILE …         who changed the rules or the list, for the record
esgate cert    -name NAME …         a certificate for an office without a CA
esgate check-agent -url URL …       can a model work with tools
esgate fingerprint -values FILE …   fingerprints of the company's lists
esgate browser -key FILE …          the browser extension
```

| Flag | What it does |
|---|---|
| `-config FILE` | The settings. Default: `gate.json` |
| `-check` | Checks the settings as a start does, prints the routes and the warnings, such as people whose token opens [a page for people and also what programs use](people-and-tokens.md#a-manager-and-their-agent). Code 1: the gateway would not start |
| `-pubkey` | Prints the gateway's public key, for the store and the manager's page |
| `-notify-test` | Sends a test message to every target of `notify`. Code 1: one did not take it |
| `-scan BODY.json` | Prints what [the private check](private-requests.md) finds in a request. Code 1: it found something |
| `-new-token` | Prints a token and its SHA-256 for a users file written by hand |

### esgate users

[People and tokens](people-and-tokens.md) shows these at work.

| Command | What it does |
|---|---|
| `add -name NAME -access llm[,…]` | Puts a person, a service or an agent on the list and prints the token, once |
| `add -name NAME -access view[,approve] -agent-access llm[,…]` | Puts a person and their agent on the list, each with a token of its own |
| `issue -csv PEOPLE.csv` | The same for everybody in a table |
| `access -name NAME [-access …] [-sees …]` | Changes what a person may use, with the same token |
| `set -name NAME [-email …] [-department …]` | Changes a person's email or department, with the same token. An empty value takes it away |
| `owner -name AGENT -owner NAME` | Names another person who answers for an agent |
| `renew -name NAME` | A new token; the old one stops working |
| `revoke -name NAME` | Takes the person off the list |
| `list` | Prints the list, without tokens |
| `domain -domain D` | Says whether the domain is a public mail service such as gmail.com, where anybody can open a mailbox. Code 3: it is, and `add` refuses it as the `-domain` of a service |

| Flag | For | What it does |
|---|---|---|
| `-file FILE` | all | The users file. On a server of the installers it may be left out |
| `-name NAME` | all but `issue`, `list` | 1 to 128 Latin letters, digits and `. _ @ -` |
| `-access LIST` | `add`, `access` | What the entry may use, comma-separated: `llm` (the gateway), `view` (the manager's page), `approve` (the page of approvals), the name of a server before a database |
| `-agent-access LIST` | `add` | The person's agent goes on the list too, as `NAME-agent`, and may use these. `-setup` then writes the agent's token, and the person's own is [for the browser](people-and-tokens.md#a-manager-and-their-agent) |
| `-department D` | `add`, `set` | The person's department |
| `-sees D1,D2` | `add`, `access` | The departments whose requests the person sees; `*` for all |
| `-email E` | `add`, `set` | A service that signs people in itself names the person by it |
| `-expires WHEN` | `add`, `renew`, `issue` | The term of the token: `2027-06-30`, an RFC 3339 time, or `90d`. Without it, no term |
| `-owner NAME` | `add`, `owner` | The entry is an agent with a token of its own, and this person answers for it |
| `-setup FILE` | `add`, `renew` | Also writes the employee's file for [`essetup`](#essetup). Refused for a person with `view` or `approve`: give their agent a token of its own |
| `-setup-dir DIR` | `issue` | The same for each person of the table |
| `-csv FILE` | `issue` | The table; `-` for standard input |
| `-new` | `issue` | People already on the list stay as they are. For a table that grows |
| `-gateway URL`, `-ca FILE`, `-mcp LIST` | with `-setup`, `-setup-dir` | What goes into the employee's file. On a server of the installers they may be left out |
| `-codex-route openai` | with `-setup`, `-setup-dir` | Codex with an API key instead of a ChatGPT sign-in |
| `-observe` | with `-setup`, `-setup-dir` | The file sets up [observation](observation.md) |
| `-vouches HEADER`, `-from ADDRESSES` | `add` | The entry is a service that names the person behind each request in this header, from these addresses only |
| `-domain D`, `-groups HEADER`, `-group-ids HEADER` | with `-vouches` | People who are not on the list, by the domain of their email; the headers with their groups |

### esgate policy

| Command | What it does |
|---|---|
| `show [-config gate.json] [-file rules.json]` | Prints the rules in words, for the gateway and every server before a database. Code 1: the rules have an error |
| `can -name NAME [-group G]… [-config …] [-file …]` | Prints what the rules let one person or agent do, and who may allow their large changes |

`-file` reads that file instead of the one in the settings: check a new version before it replaces the old one.

### esgate changed

The gateway [records every change](gateway-receipts.md#a-change-of-the-rules-or-of-the-people) of the rules file and of the users file. `esgate users` and the installers leave it a note of who made the change. For a change with an editor or with a script of your own, this command leaves one:

```sh
sudo esgate changed -file /etc/evidencestore/rules.json -with "deploy-rules.sh 2027-01-04"
```

| Flag | What it does |
|---|---|
| `-file FILE` | The rules file or the users file, already changed |
| `-with WORDS` | What the change was made with, or why: a script with its parameters, or a few words, up to 200 bytes |
| `-was COPY` | A copy of the file as it was before. With it, a change that somebody else made by hand in between is not taken for yours |

Run it right after the change: the gateway waits 3 seconds for the note and then records a change by hand. The name is that of the user of the system, through `sudo` the one who called it.

### esgate check-agent

Checks whether a model can work with tools: find a record and change it, take three steps in a row, correct a call after an error, stop at a refusal, not make up what is not there. The tools go nowhere. [`install-chat.sh`](chat.md#not-every-model-can) runs it for the assistant of the chat; by itself it asks any model API:

```sh
esgate check-agent -url http://127.0.0.1:11434/v1 -model qwen3:8b
```

| Flag | What it does |
|---|---|
| `-url URL` | The API of the model, which speaks Chat Completions, up to `/chat/completions`. It may be a route of the gateway: `https://gate.office.example:8443/local` |
| `-model ID` | The model, by the name the API lists |
| `-runs N` | How many times each of the five tasks is done. Default: 3 |
| `-within TIME` | How long all of it may take. Default: `5m`. What is done by then is judged |
| `-language en` or `ru` | The language of the tasks. Default: `en` |
| `-system FILE` | The words the assistant works with (its system prompt) |
| `-key FILE` | The key of the API, one line: it goes into `Authorization` |
| `-token FILE` | A token for the gateway, one line: it goes into `x-es-token` |
| `-header "Name: value"` | One more header; give it once for each |
| `-ca FILE` | The CA that issued the certificate of the gateway |
| `-connect ADDRESS` | The address to connect to in place of the one that the name in `-url` leads to |

Code 0: the model fits. 3: it slips, and the output says at what. 4: it calls no tools. 1: it could not be checked.

### esgate cert, fingerprint, browser

| Command | Flags |
|---|---|
| `cert` | `-name NAME`, once for every name and address of the server; `-dir DIR` for the three files it writes |
| `fingerprint` | `-values FILE` (a CSV or a text file), `-column NAME` for a CSV, `-template FILE`: each may be repeated. `-out FILE` ([Private requests](private-requests.md)) |
| `browser` | `-key FILE`, `-new` to make the key, `-gateway URL`, `-unpacked DIR` ([The browser](browser.md)) |

## esview

| Flag | What it does |
|---|---|
| `-config FILE` | The settings. Default: `view.json` |
| `-check` | Checks the settings as a start does, prints whose receipts the page reads and who sees what. Code 1: something is wrong |
| `-new-token` | Prints a token and its SHA-256, for a page without a users file |

## esapprove

| Flag | What it does |
|---|---|
| `-config FILE` | The settings. Default: `approve.json` |
| `-check` | Checks the settings, the key, the people and the receipts of the servers, prints who decides about what. Code 1: something is wrong |
| `-pubkey` | Prints the public key, for the servers and the store |

## esmcp

| Flag | What it does |
|---|---|
| `-config FILE` | The settings. Default: `mcp.json` |
| `-check` | Reads the rules as this server does and prints them. Code 1: an error in them. Warns of agents [on whose changes nobody can decide](approvals.md#a-small-company) |
| `-rules FILE` | With `-check`: checks this file instead, before it replaces the old one |
| `-setup-sql` | Prints the SQL that makes the server's role in the database. A superuser runs it |
| `-tables LIST` | With `-setup-sql`: the tables agents work with, `schema.table`, comma-separated |
| `-read-only` | With `-setup-sql`: the role may only read them |
| `-pubkey` | Prints the server's public key, for the store, the collector and the manager's page |
| `-new-token` | Prints a token and its SHA-256, for agents named in the settings |
| `-notify-test` | Sends a test message to every target of `notify` |

## esundo

```
esundo check -config undo.json -xid N -out plan.json
esundo apply -config undo.json -plan plan.json -by WHO -reason WHY
```

| Flag | For | What it does |
|---|---|---|
| `-config FILE` | both | Where the store and the database are |
| `-xid N` | `check` | The transaction to take back |
| `-out FILE` | `check` | Writes the plan here |
| `-show N` | `check` | How many conflicts to print. Default: 10 |
| `-bodies DIR`, `-dsn DSN` | `check` | Without a store: the records that `esverify -bodies` wrote, and the database |
| `-search-path LIST` | `check` | The schemas of the check and of the undo, after `pg_catalog` |
| `-plan FILE` | `apply` | The plan of `check` |
| `-by WHO`, `-reason WHY` | `apply` | Who takes it back, and why: both go into the journal |

| Exit code | Meaning |
|---|---|
| 0 | Done |
| 1 | An error, or a wrong command line |
| 2 | The undo of this transaction cannot be built from these records |
| 3 | A row changed after `check`. Nothing is applied: run `check` again |
| 4 | The connection broke at the end. Look whether the undo is in the database before you repeat it |

[Undo](undo.md) shows both steps with their output.

## essetup

Linux: `sudo ./essetup`. Windows: a double click on `essetup.exe`. With the employee's file in the same folder no flags are needed.

| Flag | What it does |
|---|---|
| `-file FILE` | The employee's file. Default: the only `*.essetup` in the program's folder |
| `-gateway URL`, `-token TOKEN` | Instead of a file |
| `-ca-cert FILE`, `-mcp LIST`, `-codex-route openai` | With `-gateway`: the CA of the server, the servers before databases as `name:port`, Codex with an API key |
| `-user` | Without administrator rights: only the settings in the person's own profile. For the logon script of [a group policy](group-policy.md) |
| `-user-home DIR` | The profile to set up, when it is not that of the person who runs the program |
| `-no-claude-code`, `-no-codex`, `-no-browser` | Leaves that program alone |
| `-observe` | [Observation](observation.md): the programs go to their models themselves |
| `-journal URL` | Opens the person's own journal in the browser, signed in. Changes nothing |
| `-remove` | Takes all of it away |
| `-no-pause` | Does not wait for Enter at the end |

## esme

| Command | What it does |
|---|---|
| `esme` | Turns the journal on, the first time, and opens it |
| `esme undo` | Lists what the agents did to files |
| `esme undo N` | Takes change N back |
| `esme status` | Shows what runs and how much is kept |
| `esme off` | Takes the settings away and stops. The journal and the copies stay |

| Flag | For | What it does |
|---|---|---|
| `-dir DIR` | all | The folder of the journal, its key and the copies |
| `-no-claude-code`, `-no-codex`, `-no-files` | `esme` | Leaves that out, and remembers it. `-no-files=false` takes it back |
| `-no-browser` | `esme` | Does not open the journal |
| `-n N`, `-all` | `undo` | How many changes to list (default: 20); every change |
| `-yes` | `undo N` | Does not ask |
| `-created` | `undo N` | Also removes the files the change created |
| `-force` | `undo N` | Also brings back files that somebody changed since. What is there now is kept as another change |

## evidencestore

Every command takes `-config FILE`. The commands of the operator talk to the running store through its admin socket, on the same machine.

### Set up and run

| Command | What it does |
|---|---|
| `init` | Makes the keyring and the signing key, once |
| `serve` | Runs the store |
| `docker init -host NAMES` | In the container: the CA, the certificates, the settings, `init` and `store.pub` |
| `docker add-source -name NAME` | In the container: a new source and the bundle of its collector on standard output. `add-collector` of the image calls it |
| `host init -dir DIR -host NAMES …` | The first command outside Docker, in directories you name. `install-store.sh` calls it |
| `host add-source -name NAME -out DIR` | A source and the certificate of its collector, `DIR/NAME.crt` and `.key`. A source that is there is kept |
| `dev-setup -dir DIR [-source NAME] [-log FILE] [-port N]` | A demo store in an empty directory |
| `dev-pki -out DIR -source NAME …` | Demo certificates |

| Flag | For | What it does |
|---|---|---|
| `-host NAMES` | `docker init`, `host init` | The names and addresses the collectors reach the store by, comma-separated |
| `-tsa digicert\|nca\|local` | `docker init`, `host init` | Who time-stamps. `local` is the demo service inside the store |
| `-tsa-files DIR` | `host init` | The folder `tsa` of the release, with the certificates of the time-stamp services |
| `-listen ADDR` | `host init` | Default: `127.0.0.1:8465` |
| `-data`, `-roots`, `-backup`, `-mirror` | `host init` | The directories of the records, of the root keys, of the copy of the keyring and of the copy of the root keys |
| `-content-type T` | `add-source` | What is in the records ([Content types](configuration.md#content-types)) |
| `-gateway-key KEY`, `-subject-field F` | `host add-source` | For receipts: the public key they are signed with, and the field that tells the records apart |
| `-retention-months N` | `add-source` | After how many months the key of a month is offered for destruction. Default: never |
| `-file LOG`, `-server URL`, `-image IMAGE` | `docker add-source` | The log on the collector's host, the address of the store, the image of the collector |
| `-reload` | `docker add-source` | Restarts the store in the container, so that it takes the source |

### Look and stamp

| Command | What it does |
|---|---|
| `status` | The state of the store as JSON ([Monitoring](monitoring.md)) |
| `statement` | The signed head of the chain |
| `stamp` | A time-stamp now, not at the next interval |
| `tsa-root -out FILE` | The root certificate of the built-in demo time-stamp service |
| `seal-statement [-out FILE]` | The text your organization seals with its own certificate ([Keys](keys.md)) |

### Make a bundle: proof

| Command | What is in the bundle |
|---|---|
| `proof -source S -seq N` | One record |
| `proof -source S -from T -to T` | Every record of one source in the window. Other sources are not seen in it |
| `proof -source S -subject V -from T -to T` | The same, with only the records of one subject open |
| `proof -window -from T -to T` | Every record of every source in the window: for an investigation inside the organization |

| Flag | What it does |
|---|---|
| `-dek` | Puts the keys of the records in, so that their bodies can be read |
| `-show-label` | One record: shows its subject label |
| `-to-head H` | The bundle reaches at least head H, one that a witness has seen |
| `-out FILE` | Writes to a file. Default: standard output |

[Proof bundles](bundles.md) says what each shows and hides.

### Keys and retention

| Command | What it does |
|---|---|
| `keys list` | Every key and its state |
| `keys due` | The months whose retention has ended |
| `keys deactivate -scope S [-force]` | Closes a month: no new records under its key |
| `keys schedule -scope S -approve A -approve B [-wait 168h]` | Plans the destruction of a key, with two people |
| `keys cancel -scope S -approve A` | Takes the plan back |
| `keys complete` | Destroys the keys whose waiting time has passed |
| `keys destroy-orphan-roots` | Destroys roots of the keyring that `keyring.dat` does not know |

[Keys and retention](keys.md) has the whole path.

### Collectors and disasters

| Command | What it does |
|---|---|
| `sources bind -source S -epoch E` | Accepts a collector that was installed anew. The installation before it is refused from then on |
| `restore -from URL -store-key KEY [-copy-key FILE]` | Rebuilds the store from its copy ([Copy, restore and the witness](copy-and-witness.md)) |
| `exclude` | Lists the records that stop the start: they are not the ones the chain holds |
| `exclude -positions P -by NAME` | Starts once without them. The chain keeps who said so |

## escollect

| Flag | What it does |
|---|---|
| `-config FILE` | The settings. Default: `collector.json` |
| `-once` | Reads and sends what is there, then ends |
| `-promises` | Lists the numbers of the records the store has signed a promise for |
| `-setup-sql` | Prints the SQL that prepares the database for a `postgres` source |
| `-restored -copied TIME` | Once, on a server that came back from a copy, with the collector stopped: the sources go on from the copy. Prints the command for the store's host ([When the spool comes from an old copy](configuration.md#when-the-spool-comes-from-an-old-copy)). `TIME` is when the copy was finished, such as `2026-12-27T03:00:00Z` |
| `-logs-lost` | With `-restored`: the log a source was reading is lost for good, so it goes on without it |
| `-with-store` | With `-restored`: the store came back from the same copy, so there is nothing to run on its host |

## eswitness

| Command | What it does |
|---|---|
| `init -config FILE` | Makes the witness's key and prints its verifier key |
| `serve -config FILE` | Cosigns the heads of the stores in the settings |
| `vkey -config FILE` | Prints the verifier key, for auditors |

## esverify

```sh
esverify -proof proof.json -store-key store.pub -tsa-trust tsa.crt
```

| Flag | What it does |
|---|---|
| `-proof FILE` | The bundle |
| `-store-key KEY` | The public key of the store, or a file with it. Take it from the organization yourself, not from the bundle |
| `-tsa-trust CERT[,CERT]` | The certificates of the time-stamp service you trust |
| `-seal-trust CERT[,CERT]`, `-seal-subject ATTR=VALUE` | The key of the store by the seal of the organization, instead of `-store-key` |
| `-gateway-key KEY` | The public key of a gateway: checks its signatures too. May be repeated |
| `-promise FILE` | The promise the collector holds: checks that the store kept it |
| `-heads DIR` | Heads you took from a witness yourself |
| `-witness-key VKEY` | The key of a cosigning witness. May be repeated |
| `-from T`, `-to T` | Your window, for a bundle over a window |
| `-linked BUNDLE` | The bundle of the records that an action's receipts name in another source. May be repeated |
| `-tsa-crl CRL`, `-tsa-revoked FILE` | Revoked certificates of time-stamp services ([Revoked TSA certificates](revoked-tsa.md)) |
| `-allow-no-tsa` | Accepts a bundle without a time-stamp after the record. Then only the store vouches for the time |
| `-body FILE`, `-bodies DIR` | Once the bundle verifies, writes the opened records out as they were sent |
| `-json` | The report as JSON |

| Exit code | Meaning |
|---|---|
| 0 | The bundle verifies |
| 1 | It does not. Also a bundle that cannot be read, and a broken promise |
| 2 | The command line, a key, a certificate or a list is wrong, or the bodies you asked for are not open in this bundle |

[What is proven](what-is-proven.md) says what each code means for an auditor.

## esreceipt

| Command | What it does |
|---|---|
| `keygen -key FILE` | Makes a key and prints its public key |
| `pubkey -key FILE [-jwk]` | Prints the public key, or the key as a JSON Web Key |
| `sign -key FILE -gateway NAME -file RECEIPTS [-head FILE]` | Signs the steps from standard input and adds them to the file |
| `verify -gateway-key KEY -file RECEIPTS` | Checks the format, the signature and the chain of every receipt. `-gateway-key` may be repeated |
| `jws -file RECEIPTS` | Prints every receipt as a compact JWS |
| `restored -key FILE -gateway NAME -file RECEIPTS -copied TIME [-head FILE]` | Once, on a server that came back from a copy, before the gateway starts: a receipt that says so, and the numbers go on from the clock ([After a restore from a copy](receipts.md#after-a-restore-from-a-copy)) |

Code 1: a receipt does not verify, or a step was refused.

## The installers

They are in the archive for Linux and in the zip for Windows. A second run without options updates the programs and keeps the settings. To see the options: `./install-server.sh --help` on Linux, `Get-Help .\install-server.ps1 -Detailed` in PowerShell.

| Linux | Windows | What it installs |
|---|---|---|
| `install.sh` | `install.cmd` | The whole office: asks, shows the plan and runs the others |
| `install-server.sh` | `install-server.ps1` | The gateway and the manager's page |
| `install-mcp.sh` | `install-mcp.ps1` | A server before a database, 1C or an HTTP system, and the page of approvals |
| `install-store.sh` | `install-store.ps1` | The evidence store and the collectors. On Windows: the collectors, with a store on Linux |
| `install-chat.sh` | | The employees' chat |
| `install-backup.sh` | | A copy of the office server every night, and a server from such a copy ([Back up the office server](backup.md)). `install.sh --backup` and `--restore` call it |
| | `setup-client.ps1` | An employee's machine, when `essetup.exe` may not be used |
| | `gpo-share.ps1` | The shared folder for a group policy |

`install-backup.sh` leaves one more command on the server, `esbackup`:

| Command | What it does |
|---|---|
| `esbackup now` | Makes a copy now |
| `esbackup status` | When the last copy was made, and whether it is whole. Code 1: it is not, or it is older than two days |
| `esbackup check FILE [--password-file FILE]` | Reads a copy to its end and compares it with its own list |

Their options are on the pages [Install on Linux](install-linux.md) and [Install on Windows](install-windows.md).
