# Development

[← README](../README.md) · [All pages](README.md)

For people who change the code, or who build it to check it: how to build and test, how to find missing tests with injected bugs, how to add a system with an HTTP API, and where things are in the repository.

How the project is tested, and how far you can trust that, is on another page: [Testing](testing.md).

## On this page

- [Build](#build)
- [Run the tests](#run-the-tests)
- [Live tests on a database](#live-tests-on-a-database)
- [Simulations, demos and other checks](#simulations-demos-and-other-checks)
- [Mutation sets](#mutation-sets)
- [Add a system description](#add-a-system-description)
- [How the repository is laid out](#how-the-repository-is-laid-out)
- [Propose a change](#propose-a-change)
- [How a release is made](#how-a-release-is-made)
- [See also](#see-also)

## Build

You need Go 1.26.12 or newer. Work on Linux: the store, the witness and the undo exist only there.

```sh
git clone https://github.com/Nikolay1994Kaz/evidencestore.git
cd evidencestore
mkdir -p bin
go build -o bin/ ./cmd/...
```

After that `bin/` holds twelve programs, each of them a single file. `bin/evidencestore version` prints the version, the commit and the Go version it was built with. A program built from a changed tree says so: `+dirty` or `modified`.

Outside the standard library the code uses two modules, `golang.org/x/mod` and `golang.org/x/sys`.

For another system, set `GOOS` and `GOARCH`:

```sh
GOOS=windows GOARCH=amd64 go build -o bin/ ./cmd/esgate
```

A release has these programs:

| System | Programs |
|---|---|
| Linux, amd64 and arm64 | all twelve |
| Windows, amd64 | `esgate`, `esview`, `esmcp`, `esapprove`, `esreceipt`, `escollect`, `esverify`, `essetup`, `esme` |
| macOS, amd64 and arm64 | `esverify`, `esreceipt`, `esme` |

`escollect` also builds for macOS, and its tests pass there. A release has no file of it, so you build it yourself.

## Run the tests

One line is the gate that every change has to pass:

```sh
go build ./... && go vet ./... && go test -race -timeout 20m ./...
```

- The race detector needs a C compiler.
- `-timeout 20m` is there for the package of the gateway, which takes 4 to 7 minutes under the race detector. Without it Go stops a package after 10 minutes.
- A test that needs something your machine does not have, such as a live database, Chrome or a time-stamp service, is skipped. `go test -v` shows which one, and why.

### Both versions of Go

CI and releases use the version named in `go.mod`. A newer Go on your machine stays in use, and its standard library behaves differently in places. One example: only the newer library limits how deep JSON may be nested, so a test passed with one version and failed with the other. Before you propose a change, run the gate with both:

```sh
go build ./... && go vet ./... && go test -race -timeout 20m ./...
export GOTOOLCHAIN=go1.26.12
go build ./... && go vet ./... && go test -race -timeout 20m ./...
```

Go downloads that version by itself.

### The Windows and macOS code from Linux

`go vet` compiles the tests as well, so it finds code that does not build on the other system:

```sh
GOOS=windows GOARCH=amd64 go vet ./internal/collector/ ./internal/onecinput/ ./cmd/escollect/
GOOS=darwin GOARCH=arm64 go vet ./internal/collector/ ./internal/onecinput/ ./cmd/escollect/
```

The tests themselves run on Windows and macOS in CI. The jobs of CI are in [Testing](testing.md#on-every-push).

## Live tests on a database

These tests need a real PostgreSQL. They run when a variable names it, and are skipped otherwise. **Give them a cluster that you can throw away:** they make roles, tables and replication slots in it.

| Variable | What is tested | What the database must be |
|---|---|---|
| `PGINPUT_TEST_DSN` | the input of the database log, `esmcp`, approvals and the undo: `./internal/pginput -run Live` | PostgreSQL 14 or newer with `wal_level = logical` and `max_slot_wal_keep_size = 2GB`. No user in the DSN: the tests sign in with several roles, without passwords (`trust`) |
| `PGWIRE_TEST_DSN` | the client of the PostgreSQL protocol: `./internal/pgwire -run Live` | `wal_level = logical`, and a role with `REPLICATION` that may create tables |
| `ESVIEW_TEST_DSN` | the list of the manager's page in PostgreSQL: `./internal/view` | a database, and a role with `CREATEROLE` that owns it |
| `PGINPUT_CRASH_DSN` | the outcome of an action after a crash: `./internal/pginput -run TestLiveFenceAfterACrash` | a cluster of its own on the same machine. **The test kills a process of PostgreSQL**, so run it as root or as the owner of the cluster |
| `PGINPUT_RESTORE_DSN` and `PGINPUT_RESTORE_DATA` | a database that was restored from a copy: `./internal/pginput -run TestLiveRestored` | a cluster of its own, PostgreSQL 16 from the packages of Debian or Ubuntu. **The test stops it and puts its data directory back.** The socket is in the folder `sock` next to the folder `data` |

CI runs all of them on every push, the last two through a script that makes a cluster for each and removes it afterwards. It needs root and PostgreSQL 16 from the packages of Debian or Ubuntu:

```sh
go test -c -o /tmp/pginput.test ./internal/pginput
sudo scripts/live-restore.sh /tmp/pginput.test
```

To start a database for the first two, in the way CI does it:

```sh
docker run -d --name pglive -p 127.0.0.1:55441:5432 \
  -e POSTGRES_DB=live -e POSTGRES_HOST_AUTH_METHOD=trust \
  postgres:17 -c wal_level=logical -c max_replication_slots=20 -c max_wal_senders=20 -c max_prepared_transactions=10
until docker exec pglive pg_isready -q -h 127.0.0.1 -U postgres -d live; do sleep 1; done
docker exec pglive bash -c 'echo "max_slot_wal_keep_size = 2GB" >> "$PGDATA/postgresql.conf"'
docker exec pglive psql -h 127.0.0.1 -U postgres -d live -Atc "SELECT pg_reload_conf()"

PGINPUT_TEST_DSN="host=127.0.0.1 port=55441 dbname=live" go test ./internal/pginput -run Live -v
PGWIRE_TEST_DSN="host=127.0.0.1 port=55441 user=postgres dbname=live" go test ./internal/pgwire -run Live -v

docker rm -f pglive
```

`max_slot_wal_keep_size` has to stand in `postgresql.conf`, not after `-c`: a test changes it with `ALTER SYSTEM`, and `-c` would win over that.

Two more variables: `ES_CHROME` is the path of Chrome for the test that opens the packed browser extension. `ES_TSA_URL`, with the certificates in `ES_TSA_ROOTS` (paths with commas), asks a real time-stamp service: `go test -run Live ./internal/tsa/`.

## Simulations, demos and other checks

- **Simulations** draw random crashes and compare the result with a model. How to run a long one, and how to replay a scenario that failed: [Simulations](testing.md#simulations).
- **Demos and installations** each run with one command: [Run the checks yourself](testing.md#run-the-checks-yourself). The demos build the programs first. To run one on installed programs instead:

  ```sh
  ES_BIN=/usr/local/bin scripts/demo.sh
  ```

- **Speed and disk:** [Benchmarks](benchmarks.md).

## Mutation sets

A script puts one bug at a time into the code and runs the tests. A bug that no test notices shows a missing test. Why the project does this: [Mutation testing](testing.md#mutation-testing). The sets are the files in [`scripts/mutations/`](../scripts/mutations/), one for each part of the code: `keyring`, `evlog`, `tsa`, `store`, `edge`, `gateway` and the others.

### Run a set

```sh
python3 scripts/mutate.py keyring          # the whole set
python3 scripts/mutate.py keyring M1a M6   # two bugs of it
```

The script prints in Russian:

| Word | What it means | What to do |
|---|---|---|
| `пойман` | Caught. The line names the test that failed | Nothing |
| `ВЫЖИЛ` | Survived: all tests passed with the bug in the code | Write the missing test. Or take the entry out, if the change changes nothing |
| `НЕ СОБРАЛСЯ` | The changed code does not compile, which says nothing about the tests | Write the bug in another way |
| `УСТАРЕЛ` | The text to replace is not in the file exactly once: the code has moved on | Update the entry |
| `итого` | The last line: caught, survived, not compiled, outdated | |

The exit code is 0 only when every bug of the set was caught.

- **The tests must pass without a bug first.** Otherwise the script does not start, because a red test would "catch" everything.
- **It changes the files in your tree** and puts each one back, also when you stop it with Ctrl+C. After `kill -9` a bug can stay in the code. The next run finds it and does not start until you put the file back.
- **It takes long.** Each bug costs a build and a run of the tests with the race detector. Start a large set in the background.
- A run of the tests that takes more than 10 minutes counts as caught: the bug made the program hang.
- `MUTATE_NO_RACE=1` turns the race detector off, for a machine without a C compiler.
- The sets `winlayer` and `winmcp` hold bugs of the Windows code. CI runs them on Windows, in the workflow `win-mutants`.

### Add a bug

An entry replaces an exact text in one file:

```json
{
  "packages": ["./internal/mcphttp/"],
  "run": "^Test",
  "note": "The description of a system with an HTTP API",
  "mutations": [
    {
      "name": "D1 any name of a system is taken",
      "file": "internal/mcphttp/desc.go",
      "old": "if !nameRE.MatchString(f.Name) {",
      "new": "if false {"
    }
  ]
}
```

| Field | What it holds |
|---|---|
| `packages` | The packages whose tests must catch the bugs |
| `run` | May be left out: a pattern for `go test -run`, when only some tests of a large package guard this code |
| `note` | May be left out: what the set guards |
| `name` | A short label first, then what the bug does. The label is what you give on the command line |
| `file` | The file, from the root of the repository |
| `old`, `new` | The text to find, exactly once in the file, and the text in its place |

A good bug is one that a person could make: a check taken out, a limit off by one, two steps in the wrong order, a lock given back too early, an error that nobody reads. When you add a check to the code, add the bug that takes it out.

## Add a system description

A system with an HTTP API needs no Go code. Its description is a JSON file: [Describe a system of your own](http-description.md) builds one step by step. To add it to the [ready descriptions](http.md#ready-descriptions) of the repository:

1. **Put the file into** `configs/systems/NAME.json`. `name` in it is `NAME`, and `about` is not empty, neither of the system nor of any tool. A test checks this.

2. **Write a stand-in** of the system in `internal/mcphttp/systems_test.go`, as one more entry of the list `sites`. It holds:
   - the key that the system expects, and in which header;
   - one record, and the answers of the system in the form that its documentation gives;
   - at least one call of **every** tool: what the agent must see, what must go to the system, and what must be left in the record. Take a call that the system refuses, too.

3. **Run the test.** It fails for a file without a stand-in and for a tool without a call:

   ```sh
   go test ./internal/mcphttp -run TestReadySystems
   ```

4. **Check the file as an administrator would.** `esmcp -config FILE -check` prints every tool with its request, and names the arguments that the server cannot compare with the record: [Try it](http-description.md#try-it).

5. **Try it on the live system,** with a record of your own: read it, change one field, change it back. `scripts/jira-live-check.py` does this for Jira.

6. **Add a row** to the table in [Ready descriptions](http.md#ready-descriptions), with the habits of this system. If you had no live system, say so in [Testing](testing.md#real-systems-and-stand-ins).

## How the repository is laid out

| Folder | What is in it |
|---|---|
| `cmd/` | One folder for each program: its flags, its settings, its start as a service |
| `internal/` | The code that the programs share. See the next table |
| `configs/` | Example settings. `systems/`: the ready descriptions. `systemd/`: units for Linux. `tsa/`: certificates of time-stamp services |
| `deploy/` | The installers in `linux/` and `windows/`, and what the Docker images need in `docker/` |
| `scripts/` | The demos, the checks of the installers, the build of a release, `mutate.py` and its sets |
| `experiments/` | Stands with real systems: 1C, a PostgreSQL cluster, load, the undo under crashes, Open WebUI, the collector on Windows. Each has a guide, in Russian |
| `docs/` | This documentation. `releases/`: what each version changed. `dev/`: notes for developers, in Russian |
| `compose.yaml`, `Dockerfile` | The trial of PostgreSQL in Docker, and the image with all programs |
| `.github/workflows/` | CI and the release |

The main packages of `internal/`:

| Part | Packages |
|---|---|
| The store | `store` (the engine), `server` (the intake), `evidence` (the format of a record), `evlog` (the log of records), `auditchain` (the hash chain), `keyring` (keys and their destruction), `tsa` (time-stamps), `ship` (the copy), `config` |
| Proofs and witnesses | `proof` (bundles and their check), `verifypage` (the check in a browser), `cosign`, `witness` |
| The collector | `collector`, `input`, `alert`; for PostgreSQL `pginput`, `pgoutput`, `pgtap`; for the 1C event log `onecinput` |
| Receipts | `gateway` |
| The gateway of models | `llmgate`, `fingerprint` (the company's lists), `prompttext`, `browserext` and `crx` (the browser extension) |
| The MCP server | `mcpcore` (what all systems have in common), `mcpserver` (PostgreSQL), `mcp1c`, `mcphttp`, `pgrole` (what a database role may do) |
| Approvals | `approval` (what a request and a decision are), `approver` (the page) |
| Undo | `pgundo`; `fileundo` for the files of `esme` |
| People and rules | `users`, `policy` |
| The manager's page | `view`, `showcase` (the made-up office of the [demo](demo.md)) |
| The employee's machine | `clientsetup`, `openurl` |
| Used by many | `pgwire` (the client of the PostgreSQL protocol), `strictjson` and `utf8file` (settings files), `tlsreload`, `metrics`, `lastseen` (the last versions of a file that a process has read), `winacl` (who can read a file on Windows), `pki` (certificates for demos and tests), `version` |

A map of the code with the path of one record through it is in [`docs/dev/ARCHITECTURE.md`](dev/ARCHITECTURE.md).

## Propose a change

1. **Look for the reason first.** [`docs/dev/DECISIONS.md`](dev/DECISIONS.md) says why things are as they are, and what was left out on purpose. [`docs/dev/FINDINGS.md`](dev/FINDINGS.md) is the log of every finding of the code review, with what is still open. Both are in Russian.
2. **Change the code together with a test** that fails without the change.
3. **Run the gate** [with both versions of Go](#both-versions-of-go), and the [mutation set](#mutation-sets) of the part you changed.
4. **Open a pull request** to `master`. GitHub Actions runs the same gate and the installations on it.

**A weakness goes another way.** Do not open an issue or a pull request for it. Report it privately: [SECURITY.md](../SECURITY.md).

**Languages.** Comments in the code, commit messages and the notes in [`docs/dev/`](dev/) are in Russian. What the programs print and this documentation are in English. The manager's page and the page of approvals are written in Russian. The manager's page is also served in English: every Russian string in `internal/view/ui/` has its translation in `internal/view/en.json`, and a test fails when one is missing.

What is on `master` and in no release yet is listed in [`docs/releases/unreleased.md`](releases/unreleased.md). The licence is Apache 2.0.

## How a release is made

A tag `v*` starts CI, and its last job makes the release. That job runs only when all other jobs have passed.

1. It checks that `deploy/docker/store/compose.yaml` names the image of this tag. If not, it stops before anything is published.
2. `scripts/release.sh dist` builds the programs, the page `esverify.html`, the archives of the office server for Linux, and puts the installers and `SHA256SUMS` next to them. It refuses a program that was built from a changed tree.
3. GitHub attests where and from which commit the files were built. How to check that: [Checking a release](../SECURITY.md#checking-a-release).
4. The image for amd64 and arm64 is made from the same programs, published, and checked with `scripts/docker-check.sh`.
5. The page of the release takes its text from `docs/releases/`, from the file named after the tag.

To build the same files on your machine:

```sh
scripts/release.sh dist
```

## See also

- [Testing](testing.md): what is checked, on which systems, and what is not
- [Describe a system of your own](http-description.md)
- [Benchmarks](benchmarks.md)
- [Limitations](limitations.md)
