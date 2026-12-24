# On master since v0.10.0

[← README](../../README.md) · [All pages](../README.md)

What the code on master has and the programs of v0.10.0 do not. It comes with the next release; until then, [build it from master](../development.md#build). The rest of the documentation describes master. Coming from v0.10.0, nothing has to change: [Upgrade](../upgrade.md#what-to-do-between-two-releases).

## Installing

- **One command for the whole office.** `sudo ./install.sh` on Linux and a double click on `install.cmd` on Windows ask what the office has, show the plan and call the other installers in the right order. The answers are kept in a file without passwords, so the same office can be installed again without questions. `--status` shows every service, the versions of the programs, the certificate and the store, says what is not right, and names the services that were set up by hand; `--update` and `--remove` do what they say ([Linux](../install-linux.md), [Windows](../install-windows.md)).
- **The office server for Windows in one archive**, `evidencestore-office-windows-amd64.zip`, with the programs, the installers and the ready descriptions of systems.
- **The evidence store on the office server in one run.** `install-store.sh` installs the store, the collectors of all the receipts and, with `--database`, the collector of the PostgreSQL log and the undo. The store may stand on a machine of its own, where `install.sh --update` updates it too ([The store on a machine of its own](../install-linux.md#the-store-on-a-machine-of-its-own)).
- **The receipts of a Windows office server reach a store on Linux** in three steps, with `install-store.ps1`. Before, only the gateway's receipts had a way there ([The evidence store](../install-windows.md#the-evidence-store)).
- **A server before a ready system without a settings file**: `install-mcp.sh --name jira --system jira --url … --secret login=FILE`. For PostgreSQL, `--database` with `--tables` makes the role in the database too, and `esmcp -setup-sql -tables …` prints its SQL.
- **The employee's file knows the servers.** The installers write down the ports of the servers before your databases, and `esgate users add … -setup` puts those the person may use into their file. `-mcp` is not needed there any more.
- **Who is told, named once.** The target of the alerts stands in the settings of the gateway, and the installers give it to every server before 1C or an HTTP system and to the collector of each database. `--status` says of which server nobody is told ([Tell people](../monitoring.md#tell-people)).
- **What you write into a settings file by hand stays** through an update and through another run of the installers with other answers.
- **A mistake in a file no longer takes a working service down.** Before anything is stopped, the installers ask each running program whether it would start again with its settings, its rules and the list of employees as they are now. If not, the update names the reason and ends, and the service works on ([Update and remove](../install-linux.md#update-and-remove)).
- **`esgate users issue -new`** gives tokens only to the people of a sheet who are not on the list yet.
- **`esview -check`** checks the settings of the manager's page as a start does, and prints whose receipts it reads and who sees what.

## Agents and limits

- **What agents read.** A rule may ask for a receipt of every read (`log_reads`), without the data, and limit how many rows and kilobytes an agent reads in a window (`window_read_rows`, `window_read_kb`). The manager's page sums the reads by agent, with the busiest hour ([What agents read](../reads.md)). The installers write `log_reads` into new rules. Existing rules stay as they are.
- **The answer to a change no longer carries data past the limit of reads.** An agent that may change rows could make a statement fail on purpose and read a table in the text of the error: thousands of phones in ten calls, and the same text went into the receipts. Now an error of a statement that has already run comes as its code, its kind and the names of the table, the column and the constraint. The numbers of rows and the words of your own triggers are counted with the reads, and so is a preview of an undo ([What the answer to a change tells](../reads.md#what-the-answer-to-a-change-tells)). The limit of reads itself is new since v0.10.0. The text in the answers and in the receipts is older: every release with `esmcp` has it.
- **A server does not slow down over the day.** After a day of work by 200 agents a server before a database made 11 changes a second instead of 50, because it wrote its whole state with every receipt. Now it writes what changed. The large part of the state lies in a second file, `<head>.state` ([Benchmarks](../benchmarks.md#after-a-day-of-work)).
- **Many agents through PgBouncer.** Twenty actions at once took every connection of the pool, and the server stood still for 75 seconds. Now at most `pooler_actions` run at once, 8 by default, and the rest wait their turn ([Behind a connection pooler](../mcp-server.md#behind-a-connection-pooler)).
- **An approval that the agent did not use** no longer keeps its place among the requests that wait. It used to hold one of the agent's 32 places for a day, and an agent with 32 of them could ask for nothing more. The page of approvals now has a separate list of such requests, with who allowed them and when.
- **On a Windows server, agents that work at the same time** no longer get in each other's way. A receipt could fail to be written, with `Access is denied`, while another session was reading the state of the server, and the change was refused.
- **A server that was killed is back at once.** The gateway, the pages and the servers before databases waited 5 seconds on Linux and a minute on Windows before they started again, and an agent that had called twice in that time gave up on its task. Now they wait half a second on Linux and 2 seconds on Windows, and `--status` shows how many times a service was started again ([A service that was killed](../monitoring.md#a-service-that-was-killed-or-keeps-stopping)).
- The alert `identity` comes once an hour for a table, not on every transaction of the application.

## Smaller things

- A collector whose mask is `receipts.jsonl*` no longer takes the empty lock file next to the receipts for a log.
- `evidencestore keys due` prints the fields `scope`, `state` and `due_since`.
- `evidencestore proof` without `-source` and `-seq` says what to name.
- A server before an HTTP system that was killed in the middle of a change waits, after its start, until the system could have finished the request, and only then writes that the outcome is unknown ([Outcomes](../http.md#outcomes)).
- A server that was killed in the middle of a write no longer leaves temporary files next to its key.

## Measured and checked

- [A PostgreSQL cluster under load](../testing.md#a-postgresql-cluster-under-load): three nodes, an application writing past the gateway and up to 50 agents, with the primary killed on the way, and [ten hours without a stop](../benchmarks.md#ten-hours-without-a-stop).
- [The same office a day later](../testing.md#the-same-office-a-day-later): the office upgraded in place, 650 checks, and a working day of 25 employees and four bots with fourteen crashes and stops on the way.
- The documentation is written anew: a page for each task, [an index](../README.md), a page of [commands](../cli.md), [benchmarks](../benchmarks.md), [troubleshooting](../troubleshooting.md) and [upgrading](../upgrade.md). A check in CI keeps the links and the flags right.
