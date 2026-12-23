# A journal for yourself

[← README](../README.md)

`esme` is for one person at their own computer. It keeps a journal of what Claude Code and Codex do there, and it takes back what they did to your files. One program and one command; nothing leaves the computer:

```sh
go install github.com/Nikolay1994Kaz/evidencestore/cmd/esme@latest
esme
```

Without Go: `esme` for Linux, macOS and Windows is in every [release](https://github.com/Nikolay1994Kaz/evidencestore/releases) from v0.10.0.

`esme` finds the agents, turns their own log on, starts the journal and opens it in the browser. After that:

- **The journal**: every question and its answer, the commands the model asked to run, who let each one run — you, the settings or nobody —, whether it succeeded and what the question cost. All of it can be searched, and the card of a question has the command that goes on with that conversation.
- **Files**: what each command did to files, and `esme undo N` to take change N back.

Agents that are open at that moment have to be started again: they read their settings at the start. Codex also keeps a process in the background with its old settings; `codex app-server daemon stop` ends it. At its next start Codex asks about the hooks of esme (“Hooks need review”): until you choose “Trust all and continue”, Codex is in the journal, but its changes to files are not.

| Command | |
|---|---|
| `esme` | turn it on the first time, open the journal every time; `-no-files` leaves the copies of files out, `-no-claude-code` and `-no-codex` leave a client alone. This is remembered: `-no-files=false` takes it back |
| `esme undo`, `esme undo N` | what was done to files; take change N back |
| `esme status` | what is running, which client is set up, how much is kept |
| `esme off` | take the settings away and stop; the journal and the copies stay in their folder |

## Taking a change back

```
$ esme undo
What was done to files, the newest first. `esme undo N` shows what of change N comes back, and asks.

    1  today 08:21   Claude Code  -3         rm -rf src notes.txt && echo cleaned
       notes.txt, src/api/secret.go, src/main.go

$ esme undo 1
Change 1, today 08:21, Claude Code in /home/me/shop:
  rm -rf src notes.txt && echo cleaned
Comes back as it was:
  notes.txt  32 bytes
  src/api/secret.go  32 bytes
  src/main.go  44 bytes
Go ahead? [y/N] y
Done: 3 files. `esme undo 2` takes this back.
```

The agents have little of this themselves. `/rewind` in Claude Code brings back the files its own editing tools changed in that conversation, not what a shell command deleted; Codex 0.179.0 has no undo of files. Git has what was committed, and here `notes.txt` and the last lines of `main.go` were not.

How it works: before each command and each edit the client calls a hook, and esme compares the project's folder — the git repository the agent works in, or the folder itself — with the last look at it and copies what is new or changed; after the command it looks again and writes down the difference. Uncommitted and ignored files are kept as well. A file that has not changed is not read again: with 5,000 of them both looks together take about 0.04 s, and the first look at a project takes as long as reading it.

What an undo does not touch:

- a file that somebody changed after the command stays as it is, and the plan says so; `-force` brings back the older one, and what lay there is kept as a change of its own;
- files the command created stay; `-created` removes them;
- a git repository that has moved on since: it comes back as a whole or not at all, never a branch without its index;
- an undo is a change too: the number it prints takes it back.

What is not copied, and the change says so where it matters:

- folders of dependencies and caches (`node_modules`, `.venv`, `__pycache__`, `.gradle`, `.next` and the like, and any folder with a [`CACHEDIR.TAG`](https://bford.info/cachedir/)), a file over 50 MB, another disk mounted inside the project;
- a project of more than 40,000 files, or one with more than 1 GB of new content or 20 seconds of reading at once: from it only the paths named in the command are kept, and it is tried again a day later;
- the whole home folder, a whole disk and the system's folders, when an agent works right in them: again only what the command names;
- outside the project, whatever the command does not name: a path that comes from a variable, a script or a program of its own. `rm -rf ../old`, `rm ~/notes/*.txt` and `cd ../other && make clean` are seen;
- files changed by tools other than the shell and the client's own editing tools, such as an MCP server.

A command the client sent to the background, one it was stopped in the middle of, and one you refused have no end the client tells of: what changed is written down with the next question of the conversation or with `esme undo`, marked as such, and may hold what you did yourself meanwhile. `esme undo -all` also lists what changed between the commands.

Copies are kept for 14 days and up to 4 GB, the oldest go first. They hold everything that lay in the project, `.env` and keys included, in a folder only you can read. The journal itself has no term: it stays until you delete the folder.

## What it changes on the computer

- `~/.claude/settings.json`: the variables of [Observation only](llm-gateway.md#observation-only) in `env`, with the address of the journal on this computer, and four hooks. `~/.codex/config.toml`: the table `[otel]`; `~/.codex/hooks.json`: three hooks. With `-no-files` there is one hook in each, which starts the journal. Your own keys and hooks stay, and the file as it was before stays next to it as `.bak`.
- One folder: `~/.local/share/evidencestore/me` on Linux, `~/Library/Application Support/evidencestore/me` on macOS, `%LOCALAPPDATA%\evidencestore\me` on Windows. The journal, its key, the token, a copy of the program for the hooks, the copies of files and the program's own log `esme.log` are all in it.
- One process, on `127.0.0.1:4790` or, when that port is taken, on another. After a restart of the computer it starts with the first conversation, by the hook.

`esme` sends nothing anywhere: the requests of the agents go to their models as before, past it. When it is stopped or broken, the agents work on, without the journal.

A client that already sends its log elsewhere — to your office's evidencestore or to a collector of your own — is left as it is, and `esme` says so: Claude Code and Codex send it to one place only.

## Limits

- **It is a journal for you, not evidence against you or the agent.** The receipts are signed and chained as everywhere in evidencestore, but the key lies in the same account the agents work under, and so do the journal and the copies: an agent that wants to can rewrite all of it. Evidence needs a gateway on another machine and the store ([For an office](../README.md#for-an-office)).
- **Your own computer, with no strangers on it.** The page and the journal take only your token, but the port belongs to whoever takes it first. On a machine shared with other people, one of them could take it while esme is not running, and the agents would send their log there. At the start of a conversation esme checks who is at the port and tells you when it is not esme.
- **What the journal knows, the clients say.** Whatever [Observation only](llm-gateway.md#observation-only) does not see is not here either: AI sites in the browser, the files Codex has read, programs other than these two.
- **Run with the clients on Linux only so far.** Real Claude Code 2.1.354 and Codex 0.179.0 were run with it on Linux. On Windows Server 2025 and macOS 15 its tests pass in CI, the service as a process of its own among them; with the real clients it has not been tried there yet.
