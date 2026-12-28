# Back up the office server

[← README](../README.md) · [All pages](README.md)

The office has one server. When its disk dies, the people and their tokens, the rules, the keys, the certificate, the receipts and the conversations of the chat die with it. One command makes a copy of all this every night, and one command makes another machine the server from such a copy. The employees change nothing: the same address, the same tokens, the same passwords.

This page is for the administrator of an office server on Linux that [`install.sh`](install-linux.md) set up. On Windows there is no such command yet: [which folders to copy](install-windows.md#copies). For an evidence store on a machine of its own there is [a copy of another kind](copy-and-witness.md).

```sh
sudo ./install.sh --backup /mnt/backup          # a copy now, and one every night
sudo ./install.sh --restore FILE                # on a clean machine: the server from the copy
```

## On this page

- [Set it up](#set-it-up)
- [What is in a copy](#what-is-in-a-copy)
- [What stands still while it is made](#what-stands-still-while-it-is-made)
- [Is the last copy good](#is-the-last-copy-good)
- [A new server from a copy](#a-new-server-from-a-copy)
- [What the new server does not know](#what-the-new-server-does-not-know)
- [How the journal shows it](#how-the-journal-shows-it)
- [Try it before you need it](#try-it-before-you-need-it)
- [If something goes wrong](#if-something-goes-wrong)
- [Limits](#limits)

## Set it up

1. **Choose the folder.** It is on another disk, or it is a mounted folder of another machine (NFS, SMB). A folder on the server's own disk works too, with a warning: it saves you from a mistake and not from a dead disk.

   The command remembers which disk the folder is on. When that disk is not mounted at night, no copy is made, and [people are told](#is-the-last-copy-good). An upgrade does not change what it remembers. Only `--backup FOLDER` does.

2. **Make a password.** A copy holds the keys of the server, the passwords of its databases, the private requests and the chat. Without a password whoever reads the folder has all of it, and whoever can write there can put a changed copy in the place of yours.

   ```sh
   sudo sh -c 'umask 077; openssl rand -base64 24 >/root/backup.password; cat /root/backup.password'
   ```

   Write it down in another place: on paper in a safe, in a password manager. When the machine is gone, no copy opens without it.

3. **Run the command**, in the folder of the release. On a new server the questions of `./install.sh` ask for the folder too, and then the first copy is made at the end of the installation.

   ```sh
   sudo ./install.sh --backup /mnt/backup --password-file /root/backup.password
   ```

   It makes the first copy at once and prints where it is, how big it is and what stood still. From then on a timer of systemd makes one every night. The folder of the release is not needed for that. The server keeps the password in `/etc/evidencestore/backup.password`, open to root only, and the file you named can go.

| Parameter | Default | What it does |
|---|---|---|
| `--password-file FILE` | no password | Encrypts the copies with the password in the first line of the file (gpg, AES-256). At least 12 characters of plain text, and only its owner may read the file. The marks that Windows adds to a line are not part of the password |
| `--no-password` | | From now on without a password. The server forgets the old one, and the copies made with it still open only with it: keep it as long as you keep them |
| `--keep N` | `14` | How many copies stay. The oldest is deleted only after a new one was read back and found whole |
| `--at HH:MM` | `03:00` | When. If the machine was off at that hour, the copy is made when it is on again |

The same in an [answers file](install-linux.md#without-questions-an-answers-file):

```ini
[backup]
folder = /mnt/backup
keep = 14
at = 03:00
password_file = /root/backup.password
```

Run the command again to change something: what you do not name stays. `sudo ./install-backup.sh --remove` ends the copies; those that are there stay.

## What is in a copy

One file, `evidencestore-HOST-DATE-TIMEZ.tar.gz`, with `.gpg` at the end when it has a password. The time in the name is UTC. Only root can read it.

| In the copy | |
|---|---|
| `/etc/evidencestore` | People and rules, settings, the certificate and its key, the passwords and keys to databases and systems |
| `/var/lib/evidencestore` | The signing keys, the receipts, the approvals, the evidence store on this machine, the accounts, conversations and documents of the chat, the people and the pages of the graphs (Grafana) |
| The files of the services | With what `systemctl edit` added to them and to the timer of the copies |
| Versions | Of the programs and of the chat's image |

| Not in the copy | Where it comes from |
|---|---|
| The programs and the image of the chat | The archive of the release and the registry of the image |
| The databases agents work with | Their own backup |
| The office's own model | Install it again |
| `/etc/letsencrypt` | Set certbot up again. The certificate itself is in the copy and works until its last day |
| An evidence store that has [a copy of its own](copy-and-witness.md#copy-and-restore) (`replica.url`) | From that copy. The office's copy holds its settings and its keys |
| Files outside the two folders that the settings or a service name: a log of yours that a collector reads, the root certificate of a database, the folders of a service set up by hand | Copy them by their own means. Each copy names them in its log, and `--status` and `--plan` name them too |

It is an ordinary archive. Without our program: `gpg -d FILE | tar xz`. `MANIFEST.json`, the last file in it, lists every file with its size, owner and SHA-256.

## What stands still while it is made

The gateway, the servers before databases, the page of approvals and the manager's page work on. No request waits and none is cut off.

- **The chat** stands still for a moment while its database is copied a second time. Whoever sends a question in that moment gets the answer a little later. The graphs, when the server has them, stand still in the same way.
- **The evidence store on this machine and the collectors** are stopped while their folders are copied. Nobody waits for them. The collectors remember where they stopped and send the rest afterwards. A store that starts first asks for a time-stamp, and takes records again when it has one. If the time-stamp service cannot be reached at that hour, the records wait at the collectors.

The command prints how long each of them stood. In our run with 2 GB of documents in the chat, a copy took a minute and a half. The chat, the store and the collectors stood still for 0.1 seconds each, and of about 6,000 requests that people and agents made meanwhile, none failed.

The copy needs room on the disk of the server too: as much as the database and the vectors of the chat take, until the copy is done. It never takes the last gigabyte of that disk.

## Is the last copy good

A new copy is read back from the disk and compared with the list of its files. The databases in it are checked by SQLite, the settings are read as JSON. Only then it gets its name, and only then an old one is deleted. So a file with a name is a whole copy.

```sh
sudo ./install.sh --status
```

```text
copies       the last one of 2026-12-27 03:00 UTC, 312 MB, whole: /mnt/backup/evidencestore-gate-20261227-030001Z.tar.gz.gpg
```

`--status` reads the whole file each time. It ends with the exit code 1 when the last copy is not there, was damaged later or is older than two days, when the last try failed or was cut off, and when the disk of the copies is not mounted. It says so when no copies are made at all.

**When a copy could not be made at night**, those whom the gateway tells about incidents get a message ([Tell people](monitoring.md#tell-people)). They get it too when the copy was stopped or killed halfway, for want of memory for example. The webhook of the type `json` gets it as an event of the kind `copy-failed`. The reason is also in `journalctl -u esbackup`, and `sudo esbackup now` tries again. If the whole machine went off in the middle of a copy, no message is sent, and `--status` says so.

Two more commands work anywhere on the server:

```sh
sudo esbackup status                  # the same line, without the rest
sudo esbackup check FILE              # read any copy through, an old one too
```

## A new server from a copy

You need the copy, its password, and the archive of the same release or of a newer one. `HEADER.json`, the first file in the copy, names the release. The new machine has the same Linux requirements as [an installation](install-linux.md#before-you-start), and Docker when the server had the chat.

1. **Switch the old server off for good.** If its disk is only half dead, take the machine off the network. Two servers with the same keys write two histories, and the evidence store takes only one. The command looks for the old server under its names and stops when it still answers.

2. **Look into the copy.** This changes nothing:

   ```sh
   sudo ./install.sh --restore /mnt/backup/evidencestore-gate-20261227-030001Z.tar.gz.gpg --plan
   ```

   It asks for the password of the copy. `--password-file FILE` takes it from a file.

3. **Restore:** the same without `--plan`.

   The copy is read to its end and checked before anything is placed. A damaged file, a wrong password, not enough room, a machine that has evidencestore already: each stops the command with nothing changed. `/var/lib/evidencestore` may be a disk of its own, mounted and empty: the files go into it. Then the accounts of the services are made, the files get their owners by name, the journals are told that the server comes from a copy, and the installers of the release start the services one after another.

   ```text
   [1 of 6] the gateway and the manager's page ... done
   [2 of 6] jira ... done
   [3 of 6] pg-shop ... done
   [4 of 6] the evidence store and the collectors ... done
   [5 of 6] the chat (its image is downloaded, which can take some minutes) ... done
   [6 of 6] a copy every night, to /mnt/backup ... done
   ```

   A step that does not finish does not stop the others. What it said is on the screen, and the step is in the list at the end. From the first step on, a broken connection to the machine does not stop the command either.

   A service that was turned off on the old server (`systemctl disable`) is off here too.

4. **Do what the list at the end says.** The machine cannot do this part itself. The list is also in `/var/lib/evidencestore/backup/restored.txt`, which only root can read. `--status` names that file until you delete it. The usual items:

   | In the list | What to do |
   |---|---|
   | The name of the server leads elsewhere | Change its record in the office's DNS. If the employees' machines call it by an address, give the new machine that address |
   | The evidence store is on another machine | Its administrator runs the `sources bind` commands from the list there, once for each source. Until then the store refuses this server and may raise its alert about a second installation, and the collectors hold the receipts. Afterwards they send them by themselves |
   | The evidence store has [a copy of its own](copy-and-witness.md#copy-and-restore) | Run the commands of the list as they are printed, in that order: `evidencestore restore` brings the records back from that copy, the next lines bring the keys, and `install-store.sh` starts the store |
   | A database was on the old server | Bring it back from its own backup, with its roles |
   | The company's sign-in of the chat | A certificate authority of the company's own lay in the store of the old machine. Put it into the store of this one, or nobody can [sign in](chat.md#1-register-the-chat-there) |
   | A folder or a file outside the copy | Bring it back, or change the setting that names it |
   | The collector stands still with one of its logs | The log lay outside the copy, or its system was removed before the copy was made. The other logs are sent already. Bring this one back, or say that it is lost for good (`-logs-lost`). The commands for both are in the list |
   | A server is not installed, because its receipts have to go on under new numbers first | Its receipts were on another disk. Connect the disk, or make the folder as the list says, then run the two commands under it |

Nothing changes on the employees' machines. Their files, tokens and the certificate are those of the old server.

**How long it takes.** In our runs a server without a chat was back in about 20 seconds, and one with 2 GB of documents in the chat in two minutes, from a copy on a local disk. The image of the chat was on that machine already: about 4 GB have to be downloaded where it is not.

## What the new server does not know

The copy is of last night, and the old server worked on until it died. What happened in between is not on the new server:

- **Requests for approval are forgotten, all of them.** A yes that was given before the failure does not work any more: the old server may have made that change already, and the new one cannot know. The agent asks again, and the page of approvals says that the same was asked before the restore, however long ago that was. A request from after the copy is not known here at all, so the page also shows for a week that the server came back from a copy. **Before you allow a change, look into the database or the system whether it is there already.**
- **The limits do not count it.** What an agent changed in the last hour before the copy counts, what it changed after the copy does not.
- **People and rules** that were changed after the copy are as they were before. Look first of all for employees who were taken off the list that day.
- **The chat** has no conversations from after the copy.
- **An evidence store on this machine** is back at that night too. If an outside [witness](witnesses.md) saw it later than that, the two disagree from now on, and rightly: the store did lose the end of its chain. What to do then: [When a witness reports a difference](witnesses.md#when-a-witness-reports-a-difference).

What the old server had already sent to a store on another machine is there: the receipts of that time are not lost.

## How the journal shows it

A receipt has a number and names the one before it, so nobody can take one out without a trace. The copy ends at some receipt, say 5,712. The old server wrote on, up to 5,790. If the new server went on with 5,713, the store would see two different receipts under one number, and that is what a forgery looks like.

So the first receipt of each journal on the new server says what happened: this server was restored from a copy of that time, and the copy ends at receipt 5,712. The numbers go on from the clock: the second of the restore with six more digits, such as 1,798,363,200,000,001. The old server never came near them. A second restore from the same copy, a trial or a repair, is made at another second and gets other numbers.

| Where | What you see |
|---|---|
| The manager's page | A line at the top: when the server was restored, and from a copy of what time. Requests of agents that waited then are marked as no longer valid |
| `esreceipt verify` | A `note` with the time of the copy. The exit code is 0 |
| The log of the store | `the server of a gateway was restored from a copy`, with the numbers that are here and not on that server. The metric `evidencestore_gateway_restored_total` counts it |
| [`esverify`](bundles.md#check-a-bundle) | The bundle verifies. The report names the restore, and says under "does not prove" that this is the word of the gateway: its key signs it. When the body of that receipt is closed in the bundle, it is only the word of the store, and the report says that |

The restore explains only what is newer than the copy. When receipts that were in the copy are missing, each of these places calls it a break in the chain, as without a restore.

The word of the gateway is not a proof. Whoever holds the key of the gateway could write such a receipt to hide others. So when the store or an auditor shows a restore, ask who restored the server and when. [What is proven](what-is-proven.md) keeps the full list.

**The store on another machine** accepts the new server after one word of its administrator: `evidencestore sources bind`, with the values the restore has printed. From that moment it refuses the old server, should somebody switch it on again.

**Upgrade that store first** when it runs a release older than the office server's. A store or an `esverify` that does not know a restore yet calls the first receipt a break in the chain and gives no reason.

**A list of requests kept in PostgreSQL** is newer than the restored files. What to do with it: [The list in Postgres](manager-page.md#the-list-in-postgres).

## Try it before you need it

A copy nobody has restored is a hope. Try it on a spare machine or a virtual one, once after the setup and once a year.

**Cut that machine off from the office first**: from the databases, the systems (a cloud one such as Jira too), the evidence store and the employees. It comes up with the real keys and passwords, and it would work with the real systems. It may reach the registry of the chat's image and the time-stamp service.

**Carry the copy there as a file.** Do not connect the folder of the nightly copies: the restored server goes on making copies, and it would put its own among yours.

Then restore, sign in to the manager's page and to the chat, and delete the machine. Do not run the `sources bind` commands from its list.

## If something goes wrong

| What you see | Why | What to do |
|---|---|---|
| `no folder /mnt/backup: is its disk connected?` | The folder is not there at night | Mount it, and put the mount into `/etc/fstab` |
| `… was on the disk mounted at … and is on the one mounted at … now` | The disk is not mounted, and the empty folder under it is on another disk. No copy was made there on purpose | The same. If the folder is to stay where it is now, `sudo ./install.sh --backup FOLDER` once more |
| `no space left for the copy` | The folder is full, or fewer than 1 GB would be left on the server's own disk | Fewer copies with `--keep`, or a bigger disk. The last good copy stays |
| `it was killed before it was done: this machine ran out of memory` | The system stopped the copy to save the others. The services it had stopped work again | `sudo esbackup now` when there is memory. More of it if this happens again |
| `… is not plain text: Windows wrote it as UTF-16` | The file with the password was made by a program of Windows | Make it on the server, as the message says |
| `… is not valid JSON: correct it or take it away` | Somebody made a slip in a file of settings. Its service still runs with what it read before, and would not start again | Correct the file. `sudo ./install.sh --status` and the log of the service say more |
| `the database … is damaged` | SQLite found an error in the database of the chat | The chat has the same error. Its last good database is in the last good copy |
| `the password does not open …` | Another password | The password of the day this copy was made |
| `… is damaged: it was cut off or changed after it was made` | A disk fault, an interrupted transfer, or somebody changed it | Take another copy. `sudo esbackup check FILE` finds a whole one |
| `the clock of this machine says …, and the copy is of …` | The clock of the new machine is behind | Set the clock. The new numbers of the receipts come from it |
| `the server of this copy still answers at …` | The old server works | Switch it off for good, then run the command again |
| `evidencestore is on this machine already` | A restore wants a clean machine | Take another one. On the same machine: `./install.sh --remove`, and move `/etc/evidencestore` and `/var/lib/evidencestore` aside. A disk mounted there stays, and what is on it goes elsewhere |
| `the programs in … are older … than those of the copy` | The archive is of an earlier release | Take the release the message names, or a later one |
| `waiting for the store`, `… this collector goes on when the store says …` in `journalctl -u escollect` | The store on the other machine has not accepted this server yet | `evidencestore sources bind` there, as the list of the restore says. The collector goes on by itself |
| `the source stands still` there | A log this collector was reading is not on this machine. The other sources go on | The commands of the list in `/var/lib/evidencestore/backup/restored.txt` |

## Limits

- What happened after the last copy is not in it. For more copies a day, run `sudo systemctl edit esbackup.timer` and add `[Timer]` with one line for each hour, such as `OnCalendar=*-*-* 13:00:00`. An upgrade and a restore keep this.
- A copy older than the retention of the store holds records whose keys the store has destroyed since. Keep no more copies than you need: [a copy keeps what the store has forgotten](keys.md#copies-of-the-office-server).
- A service that was set up by hand is copied while it runs and is put back without being started. The list at the end names it, with the folders of its own that no copy has.
- Copies carry the name of the machine that made them, and `--keep` counts only its own. After a restore on a machine with another name, the copies of the old server stay until you delete them.
- An office in Docker (`docker compose`) is not covered: copy the folder with `compose.yaml` while the containers are stopped.
- The numbers behind the graphs are not in a copy: they start anew.
