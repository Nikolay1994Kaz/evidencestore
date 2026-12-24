# Quick start

[← README](../README.md) · [All pages](README.md)

Five ways to see it work on your own machine. Each takes minutes and leaves nothing behind that you cannot delete with one command.

| You want to see | Go to | You need | Time |
|---|---|---|---|
| A deleted log line come back with a proof | [The store in one command](#the-store-in-one-command) | Docker | 1 minute |
| The same with a log of your own, step by step | [The store on your own log](#the-store-on-your-own-log) | Linux | 5 minutes |
| Who asked the models what | [The gateway with Claude Code](llm-gateway.md#try-it-on-one-machine) | Linux or Windows, Claude Code | 5 minutes |
| An agent work in PostgreSQL within limits, and its change taken back | [An agent on a database](postgres.md#try-it-in-docker) | Docker, Claude Code or Codex | 10 minutes |
| What your own agents did on your computer, and an undo for files | [A journal for yourself](esme.md) | Linux, Windows or macOS | 2 minutes |

To set it up for a company instead, go to [Install](install.md).

## The store in one command

```sh
docker run --rm ghcr.io/nikolay1994kaz/evidencestore
```

Inside the container:

1. A collector sends three lines of a practice `auth.log` to a store.
2. An intruder deletes the line with their address from the file.
3. The store gives that line back in a proof bundle, and `esverify` checks it offline: `VERIFIED`, with the deleted line below it.
4. One byte of the bundle is changed: `NOT VERIFIED`.

It takes about a second once the image is there. Nothing leaves the container.

## The store on your own log

You need `evidencestore`, `escollect` and `esverify` on your `PATH`: [download the programs](install-by-hand.md), or run `go install ./cmd/...` in a copy of the repository.

1. **Prepare a folder.** `dev-setup` makes demo certificates, the settings of the store and of the collector, and the keys. The time-stamps come from a demo service inside the store.

   ```sh
   evidencestore dev-setup -dir ~/es-try -source app
   ```

   With `-log /path/to/your.log` the collector reads a log of yours. With `-port 9443` the store takes another port than 8443.

2. **Start the store** in a second terminal, and leave it running:

   ```sh
   cd ~/es-try && evidencestore serve -config store.json
   ```

   Two warnings are right for a trial: `keys.backup_dir` is not set, and after two minutes the collector of `app` is lost.

3. **Write a line and send it.** With `-once` the collector sends what the file holds and ends. As a service it follows the file. If you named a log of your own, leave out the first line.

   ```sh
   cd ~/es-try
   echo "$(date -Is) user=alice action=login" >> app.log
   escollect -config collector.json -once
   ```

4. **Take a proof of record 1.** `stamp` takes a time-stamp now, otherwise the store takes one every ten minutes. `-dek` puts the key of this record in, so that its text can be read.

   ```sh
   evidencestore stamp -config store.json
   evidencestore proof -config store.json -source app -seq 1 -dek -out proof.json
   evidencestore tsa-root -config store.json -out tsa-root.crt
   ```

5. **Check it, as an auditor would.** This needs the three files and no store:

   ```sh
   esverify -proof proof.json -store-key store.pub -tsa-trust tsa-root.crt
   ```

   The first word and the last one is `VERIFIED`. Between them are the checks, the two time-stamps around the record, and your line under `Body:`. The receive time can lie up to a second before the time in your line, because it follows the last time-stamp and those name whole seconds. The same three files can be checked [in the browser](check-in-browser.md).

6. **Now be the intruder.** Change a character of `proof.json` in an editor and check again: `NOT VERIFIED`, with the check that failed.

`evidencestore status -config store.json` shows what the store holds. To start over, stop the store and delete `~/es-try`.

A real installation also has certificates of its own, a public time-stamp service, copies of the keys on other disks, and the store on another machine than the logs: [Install](install.md).

<details>
<summary>What <code>dev-setup</code> does, step by step by hand</summary>

`dev-pki` writes a demo CA, a certificate for the server and one for the source `app` into `pki/`. The store takes the name of a source from the certificate. The last line of `init` is the public key of the store: the collector keeps it as `store_key`, and an auditor gives it to `esverify`.

```sh
mkdir -p ~/es-try && cd ~/es-try
evidencestore dev-pki -source app
cat > store.json <<'EOF'
{
  "data_dir": "data",
  "roots_dir": "roots",
  "listen": "127.0.0.1:8443",
  "tls": {"cert": "pki/server.crt", "key": "pki/server.key", "client_ca": "pki/ca.crt"},
  "tsa": {"url": "local"},
  "sources": [{"name": "app", "content_type": "text"}]
}
EOF
evidencestore init -config store.json | tee init.txt
tail -1 init.txt > store.pub
cat > collector.json <<EOF
{
  "server": "https://127.0.0.1:8443",
  "ca": "pki/ca.crt", "cert": "pki/app.crt", "key": "pki/app.key",
  "store_key": "$(cat store.pub)",
  "spool_dir": "spool",
  "file": "app.log", "from_start": true
}
EOF
```

</details>

## Demos

Scripts of the repository that play a whole story from beginning to end. They need Linux with bash, python3 and Go 1.26.12 or newer; with `ES_BIN=/usr/local/bin` they take installed programs and need no Go. Each starts a store of its own on `127.0.0.1`.

```sh
git clone https://github.com/Nikolay1994Kaz/evidencestore && cd evidencestore
scripts/demo.sh
```

| Script | The story | Also needs |
|---|---|---|
| `scripts/demo.sh` | Three lines, a proof, a forgery that is caught, and a month's key destroyed: the proof still verifies, the text is gone | |
| `scripts/demo-intruder.sh` | An intruder with root cleans `auth.log`. Every deleted line comes back from the store, and a bundle of the whole session proves that none is missing | |
| `scripts/demo-agent.sh` | An AI agent copies a customer file, and the line about it disappears from the agent's log. The store gives it back. `DEMO_AGENT=claude` runs a real Claude Code and spends its tokens | jq |
| `scripts/demo-purchase.sh` | An agent makes three purchases. One comes out as evidence, the others stay closed | openssl |
| `scripts/demo-pipelock.sh` | The journal of a real [Pipelock](pipelock.md) gateway | curl, `PIPELOCK_BIN` |
| `experiments/pg-undo/run.sh` | An agent on PostgreSQL, a person's edit in between, alerts, limits and an undo | PostgreSQL 14 or newer |
| `experiments/1c-journal/demo-agent.sh` | An agent in a 1C base, up to `esverify` | The training version of 1C:Enterprise |

`DEMO_TSA=digicert scripts/demo.sh` takes the time-stamps from the public service of DigiCert, `DEMO_TSA=nca` from the National Certification Authority of Kazakhstan. `PORT=` sets another port when 18443 is taken.

## Next

- [How it works](how-it-works.md): the parts, and the way of one action through them.
- [Install](install.md): the office server, the store, the employees' machines.
- [What is proven, and what is not](what-is-proven.md).
