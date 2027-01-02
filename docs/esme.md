# A journal for yourself

[← README](../README.md) · [All pages](README.md)

`esme` is for one person at their own computer. It keeps a journal of what Claude Code and Codex do there, and it takes back what they did to your files. It is one program and one command, and nothing leaves the computer.

**On this page**

- [What it is for](#what-it-is-for)
- [Install it and turn it on](#install-it-and-turn-it-on)
- [Commands](#commands)
- [Taking a change back](#taking-a-change-back)
- [What it changes on the computer](#what-it-changes-on-the-computer)
- [If something goes wrong](#if-something-goes-wrong)
- [Uninstall](#uninstall)
- [Limits](#limits): [what is not copied](#what-is-not-copied)

## What it is for

- **The journal** has every question and its answer, and the commands the model asked to run. It says who let each command run (you, the settings or nobody), whether it succeeded, and what the question cost. You can search all of it. The card of a question has the command that goes on with that conversation.
- **Files**: what each command and each edit did to your files. `esme undo N` takes change N back.

The agents have little of this themselves:

| | What it brings back |
|---|---|
| `/rewind` in Claude Code | The files that its own editing tools changed in that conversation. Not what a shell command deleted |
| Codex 0.179.0 | Nothing: it has no undo of files |
| Git | What was committed |
| `esme undo` | What a command or an edit changed or deleted in the project, uncommitted and ignored files too |

## Install it and turn it on

1. **Get the program.** With Go:

   ```sh
   go install github.com/Nikolay1994Kaz/evidencestore/cmd/esme@latest
   ```

   Without Go, take the file for your system from a [release](https://github.com/Nikolay1994Kaz/evidencestore/releases), v0.10.0 or later: `esme-linux-…`, `esme-darwin-…` (macOS) or `esme-windows-amd64.exe`. Check it, give it its short name and put it into a folder of your `PATH`:

   ```sh
   sha256sum -c SHA256SUMS --ignore-missing
   mv esme-linux-amd64 esme && chmod +x esme
   ```

2. **Run it:**

   ```sh
   esme
   ```

   It finds the agents, turns their own log on, starts the journal and opens it in the browser:

   ```text
   esme is on for Claude Code and Codex. What they do from their next start on is in the journal; it stays on this computer, in
     /home/me/.local/share/evidencestore/me
   …
   The journal is open in the browser: http://127.0.0.1:4790
   ```

3. **Start the open agents again.** They read their settings at the start. Codex also keeps a process in the background with its old settings. This ends it:

   ```sh
   codex app-server daemon stop
   ```

4. **Trust the hooks in Codex.** At its next start Codex asks about the hooks of esme ("Hooks need review"). Choose "Trust all and continue". Until then Codex is in the journal, but its changes to files are not.

5. **Check it.** Ask an agent one question and look at the journal. Then:

   ```sh
   esme status
   ```

   ```text
   The journal is running at http://127.0.0.1:4790.
   Claude Code: in the journal, with copies of the files it changes.
   Codex: in the journal, with copies of the files it changes.
   Copies of files: 12.3 MB, 5 changes that can be taken back, 2 folders.
   Everything is in /home/me/.local/share/evidencestore/me
   ```

After a restart of the computer there is nothing to do: the journal starts with the first conversation.

## Commands

| Command | What it does |
|---|---|
| `esme` | Turns it on the first time and opens the journal every time |
| `esme undo` | Lists what was done to files |
| `esme undo N` | Shows what comes back of change N, asks, and takes the change back |
| `esme status` | Shows what is running, which client is set up and how much is kept |
| `esme off` | Takes the settings away and stops. The journal and the copies stay in their folder |
| `esme help`, `esme -version` | The commands, the version |

| Flag of `esme` | What it does |
|---|---|
| `-no-files` | The journal alone, without copies of files. Remembered: `-no-files=false` takes it back |
| `-no-claude-code`, `-no-codex` | Leaves this client alone. Remembered in the same way |
| `-no-browser` | Does not open the browser |
| `-dir FOLDER` | Another folder for the journal, its key and the copies. Every command takes it |

The exit code is 0 when it is done, 1 when it is refused, and 2 for a wrong call.

## Taking a change back

List the changes, then take one back by its number. `esme` first shows what comes back, and asks:

```text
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

In this example `notes.txt` and the last lines of `main.go` were not committed, so Git did not have them. An undo is a change too: the number that it prints takes it back.

**In the list,** `-3` means three deleted files, `~3` changed ones and `+3` created ones. `.git` means that only the files of a git repository changed. The name is the client, `you` for an undo, or `between` for what changed between the commands. The list leaves out changes that only created files or touched `.git`, and what changed between the commands. `-all` shows them too.

| Flag of `esme undo` | What it does |
|---|---|
| `-force` | Also brings back the files that somebody changed since. What lies there now is kept as a change of its own |
| `-created` | Also removes the files that the change created |
| `-yes` | Does not ask. Without it, a call from a script changes nothing |
| `-all` | Lists every change |
| `-n N` | How many changes to list. 20 by default |

**What an undo leaves alone.** The plan says it for each file:

| Part of the plan | What it means |
|---|---|
| `Comes back as it was:` | The content, the rights and the time of the file come back |
| `Is removed (the change created it):` | With `-created`, or when you take an undo back |
| `Stays as it is now:` | Somebody changed the file after the command. `-force` brings back the older one. A git repository that has moved on since comes back as a whole or not at all, never a branch without its index |
| `Stays (the change created it; -created removes it):` | The command created the file |
| `Cannot come back, there is no copy:` | The file was [not copied](#what-is-not-copied), or its copy is too old |

### How it works

Before each command and each edit the client calls a hook. `esme` compares the project's folder with the last look at it, and copies what is new or changed. The project's folder is the git repository in which the agent works, or else the folder itself. After the command `esme` looks again and writes down the difference.

- Uncommitted and ignored files are kept as well.
- A file that has not changed is not read again. Only the first look at a project takes as long as reading it.
- A command that only reads, such as `cat`, `ls` or `git status`, makes no copy.

**Commands without an end.** The client does not tell the end of a command that it sent to the background, of one it was stopped in the middle of, and of one that you refused. What such a command changed is written down with the next question of the conversation or with `esme undo`, and marked `(its end is not known)`. It may hold what you did yourself in the meantime.

### How long the copies are kept

Copies are kept for 14 days and up to 4 GB. The oldest go first. They hold everything that lay in the project, `.env` and keys included, in a folder that only you can read. The journal itself has no term. It stays until you delete the folder.

## What it changes on the computer

| What | Where |
|---|---|
| Settings of Claude Code | `~/.claude/settings.json`: four hooks, and in `env` the variables of [observation](observation.md) with the address of the journal on this computer |
| Settings of Codex | `~/.codex/config.toml`: the table `[otel]`. `~/.codex/hooks.json`: three hooks |
| One folder | Linux: `~/.local/share/evidencestore/me`. macOS: `~/Library/Application Support/evidencestore/me`. Windows: `%LOCALAPPDATA%\evidencestore\me` |
| One process | `127.0.0.1:4790`, or another port when that one is taken. The hook starts it with the first conversation after a restart of the computer |

Your own keys and hooks in these files stay. The file as it was before stays next to it as `.bak`. With `-no-files` there is one hook in each client, which starts the journal. If `CLAUDE_CONFIG_DIR`, `CODEX_HOME` or `XDG_DATA_HOME` is set, the folder named there is used.

The folder holds everything of `esme`:

| In the folder | What it is |
|---|---|
| `receipts/` | The journal: signed [receipts](receipts.md) of the conversations (`gate.jsonl`) and of the changes to files (`files.jsonl`) |
| `files/` | The copies of files |
| `key`, `token`, `users.json` | The key that signs the journal, and your token for its page |
| `bin/` | A copy of the program, which the hooks call |
| `esme.json`, `esme.log` | The settings and the log of the program itself |

**`esme` sends nothing anywhere.** The requests of the agents go to their models as before, past it. When it is stopped or broken, the agents work on, without the journal.

**A client that already sends its log elsewhere is left as it is**, and `esme` says so. The log may go to your office's evidencestore or to a collector of your own. Claude Code and Codex send it to one place only.

## If something goes wrong

| What you see | Cause | What to do |
|---|---|---|
| A conversation is not in the journal | The agent was open when `esme` was turned on | Start the agent again. For Codex, end its background process too |
| The changes of Codex are not in `esme undo` | Codex does not trust the hooks yet | Choose "Trust all and continue" at its start, or open `/hooks` in Codex |
| `nothing to set up. …` | No client was found, or each is left as it is. The message says which | Install Claude Code or Codex first |
| `… left as it is: it already sends its telemetry to …, and it can send it to one place only` | The client has another collector in its settings | Take that setting out if you want the journal here |
| `… left as it is: this computer is set up by your office's evidencestore …` | The office keeps a journal of this computer | Nothing. The office's settings come before yours |
| `… settings.json is not a JSON object: the setup leaves it alone; fix or remove it and run the program again` | The settings of the client are damaged | Repair the file and run `esme` again |
| `The browser did not open (…). Open this link yourself, within a minute; it works once:` | There is no browser that the program can open | Open the link that is printed under it |
| At the start of a conversation: `esme: another program is using esme's port (4790), and this conversation is not in the journal. …` | Another program took the port | Run `esme`. It moves to another port. Then start the agent again |
| `the journal did not start in 10 seconds: … says why` | The process could not start | Read `esme.log` in the folder of `esme` |
| `no change N: its number is wrong, or it was cleaned out as an old one` | The change is older than the copies are kept | It cannot be taken back |
| `nothing is changed yet: run it again with -yes` | There is nobody to ask, for example in a script | Add `-yes` |
| `… is not copied as a whole: …. Only what a command names is.` | The project is too large, or the agent works in your whole home folder | See [What is not copied](#what-is-not-copied) |

## Uninstall

1. Turn it off. It takes its settings out of the clients and stops the process:

   ```sh
   esme off
   ```

2. Close the agents that are open now. They still call the program in the folder of `esme`.
3. Delete the folder, if you do not need the journal and the copies any more. `esme off` prints its path.
4. Delete the program itself. The `.bak` files next to the settings of the clients stay until you delete them.

## Limits

- **It is a journal for you, not evidence against you or the agent.** The receipts are signed and chained as everywhere in evidencestore. But the key lies in the account in which the agents work, and so do the journal and the copies. An agent that wants to can rewrite all of it. Evidence needs a gateway on another machine and the store ([How it works](how-it-works.md#three-layers)).
- **Your own computer, with no strangers on it.** The page and the journal take only your token, but a port belongs to whoever takes it first. On a machine shared with other people, one of them could take it while `esme` is not running. The agents would then send their log there. At the start of a conversation `esme` checks who is at the port, and tells you when it is not `esme`.
- **What the journal knows, the clients say.** What [observation](observation.md#limits) does not see is not here either: AI sites in the browser, the files that Codex has read, programs other than these two.
- **The page of the journal opens in Russian.** The link «English» in its header opens it in English. The commands and their output are in English.
- **With the real clients it was run on Linux only.** On Windows and macOS its tests pass ([How it was tested](testing.md)).

### What is not copied

The change says so where it matters.

| Not copied | More |
|---|---|
| Folders of dependencies and caches | `node_modules`, `bower_components`, `.pnpm-store`, `venv`, `.venv`, `.tox`, `.nox`, `__pycache__`, `.mypy_cache`, `.pytest_cache`, `.ruff_cache`, `.gradle`, `.next`, `.nuxt`, `.svelte-kit`, `.turbo`, `.parcel-cache`, `.cache`, `.terraform`, `.dart_tool`, `Pods`, `DerivedData`, and any folder with a [`CACHEDIR.TAG`](https://bford.info/cachedir/) |
| A file over 50 MB | |
| Another disk mounted inside the project | |
| A large project as a whole | More than 40,000 files and folders, more than 1 GB of new content at once, or more than 20 seconds of reading. Then only the paths that the command names are kept. `esme` tries the whole project again a day later |
| The whole home folder, a whole disk, the system's folders | When an agent works right in them, only what the command names is kept |
| Outside the project, what the command does not name | A path that comes from a variable, from a script or from a program of its own. `rm -rf ../old`, `rm ~/notes/*.txt` and `cd ../other && make clean` are seen |
| A large folder outside the project, even if the command names it | One command gets copies of at most 5,000 files and 256 MB there, within 5 seconds |
| What other tools change | Only the shell and the client's own editing tools are watched, not an MCP server, for example |

## See also

- [Observation](observation.md): the same journal for an office, on a server of its own
- [The gateway for AI models](llm-gateway.md): when rules must hold, not only a journal
- [Gateway receipts](receipts.md): the format of the journal
- [How it was tested](testing.md)
