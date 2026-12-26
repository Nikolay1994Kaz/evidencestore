# Install in Docker

[← README](../README.md) · [All pages](README.md)

The image `ghcr.io/nikolay1994kaz/evidencestore` holds every program of the project for Linux (amd64, arm64). This page runs from it the evidence store with its collectors, and the gateway with the manager's page.

For an office server with databases, approvals and the chat, use the installer of [Linux](install-linux.md) or [Windows](install-windows.md): it makes the keys, the certificate, the settings and the rules for you.

## On this page

- [Which way to take](#which-way-to-take)
- [The store and its collectors](#the-store-and-its-collectors)
- [The gateway and the manager's page](#the-gateway-and-the-managers-page)
- [Tags and what is checked](#tags-and-what-is-checked)
- [If something goes wrong](#if-something-goes-wrong)
- [Limits](#limits)

## Which way to take

| You want | Take |
|---|---|
| To see a proof in one minute | `docker run --rm ghcr.io/nikolay1994kaz/evidencestore` ([Quick start](quick-start.md)) |
| To try an agent on a PostgreSQL database, with limits and the undo | [`compose.yaml`](../compose.yaml) of the repository ([Try it in Docker](postgres.md#try-it-in-docker)) |
| To keep the logs of your hosts in a store | [The store and its collectors](#the-store-and-its-collectors) |
| A gateway before the model APIs, in containers | [The gateway and the manager's page](#the-gateway-and-the-managers-page) |

## The store and its collectors

The store runs on one host and a collector on each host whose log it keeps. The store makes a CA for its collectors and gives each one a bundle with its certificate, key, settings and compose file. Every host needs Docker with Docker Compose and nothing else.

### Step 1. Start the store

On the store's host:

```sh
mkdir store && cd store
curl -fsSLO https://raw.githubusercontent.com/Nikolay1994Kaz/evidencestore/v0.11.0/deploy/docker/store/compose.yaml
ES_HOST=logs.example.com docker compose up -d
```

`ES_HOST` is the name or the address the collectors reach the store by. Several go with commas: all of them into the server's certificate, the first one into the collectors' settings. The collectors need the port 8443.

These settings are read at the first start only:

| Variable | What it does | Default |
|---|---|---|
| `ES_HOST` | The names of the store | needed |
| `ES_TSA` | Who time-stamps: `digicert`, `nca` (the National Certification Authority of Kazakhstan), or `local`, a demo service in the store for a trial without the internet | `digicert` |
| `ES_BACKUP_DIR` | The folder for the copy of the keyring. Another disk, better another machine | `backup/` next to `compose.yaml` |
| `ES_ROOTS_MIRROR_DIR` | The folder for the copy of the root keys | `roots-mirror/` next to `compose.yaml` |

### Step 2. Make a bundle for each host with a log

```sh
docker compose exec -T store add-collector web1 > web1.tgz
```

`-T` keeps Docker from giving the command a terminal, which would break the archive. The key of the collector exists only in the bundle: treat it as a password.

By default the collector reads `/var/log/auth.log`. Another log: `-file /var/log/secure`; its folder is mounted read-only. Also `-content-type` and `-retention-months`.

### Step 3. Start the collector

Copy `web1.tgz` to the host, and there:

```sh
tar -xzf web1.tgz && cd web1 && docker compose up -d
```

### Step 4. Check that it works

On the store's host:

```sh
docker compose exec store evidencestore status
```

`records` grows when the log grows. A proof of the first record, for an auditor:

```sh
docker compose exec store evidencestore stamp
docker compose exec -T store evidencestore proof -source web1 -seq 1 -dek > bundle.json
esverify -proof bundle.json -store-key "$(cat config/store.pub)" \
    -tsa-trust "$(ls config/tsa/digicert/*.crt | paste -sd,)"
```

`esverify` ends with `VERIFIED`. It is one program from the [release](https://github.com/Nikolay1994Kaz/evidencestore/releases/latest), and it needs neither the store nor the internet. The folder under `config/tsa/` is that of the time-stamp service you chose: `digicert` or `nca-kz`. For the demo service of `ES_TSA=local`, `docker compose exec -T store evidencestore tsa-root -out /tmp/tsa-root.crt` writes its root inside the container, and `docker compose exec -T store cat /tmp/tsa-root.crt > tsa-root.crt` brings it out.

### What is where

Next to `compose.yaml` on the store's host, owned by root:

| Folder | What is in it |
|---|---|
| `config/` | `evidencestore.json`, the server's certificate, `store.pub`, the CA of the collectors with its key in `config/ca/` |
| `data/` | The records and the chain |
| `roots/` | The root keys. **Do not copy the whole directory somewhere:** `roots/` must have no copy apart from its mirror, or a destroyed key can still be opened |
| `backup/`, `roots-mirror/` | The copies of the keys, unless you named other folders ([Keys and retention](keys.md)) |

The collector keeps its spool in the volume `spool`: the lines the store has not signed for yet, and the number of this installation. `docker compose down -v` deletes it and makes a new installation, which the store refuses until the operator runs `evidencestore sources bind` ([Configuration](configuration.md#collector)).

Both containers run as root without capabilities and with a read-only file system. The collector gets one capability, `DAC_READ_SEARCH`, to read the log and its key.

Operator commands go through the container and find the settings themselves: `docker compose exec store evidencestore status`, likewise `proof`, `stamp` and `keys`.

## The gateway and the manager's page

The settings, the key, the certificate and the receipts stay on the host, in a folder that only root reads. Here it is `/srv/esgate`.

1. Prepare the folder, the key and the certificate:

   ```sh
   IMAGE=ghcr.io/nikolay1994kaz/evidencestore:latest
   sudo install -d -m 0700 /srv/esgate /srv/esgate/receipts /srv/esgate/keys /srv/esview
   sudo docker run --rm -v /srv/esgate:/srv/esgate $IMAGE esreceipt keygen -key /srv/esgate/keys/gate.key
   sudo docker run --rm -v /srv/esgate:/srv/esgate -w /srv/esgate $IMAGE esgate cert -name gate.office.example
   ```

2. Write `/srv/esgate/gate.json`. Paths are those of the container, and `listen` takes `0.0.0.0`:

   ```json
   {
     "listen": "0.0.0.0:8443",
     "tls_cert": "/srv/esgate/gate.crt",
     "tls_key": "/srv/esgate/gate.key",
     "users_file": "/srv/esgate/users.json",
     "receipts": "/srv/esgate/receipts/gate.jsonl",
     "key": "/srv/esgate/keys/gate.key"
   }
   ```

   All settings: [Settings of the gateway](gateway-settings.md).
3. Add the first person, then start the gateway:

   ```sh
   sudo docker run --rm -v /srv/esgate:/srv/esgate $IMAGE \
       esgate users add -file /srv/esgate/users.json -name director -access view -sees '*' -agent-access llm
   sudo docker run -d --name esgate --restart unless-stopped -p 8443:8443 -v /srv/esgate:/srv/esgate \
       $IMAGE esgate -config /srv/esgate/gate.json
   ```

   The first command prints two tokens, once. Write them down. The first is of `director`, who types it on the manager's page. The second is of `director-agent`, for the settings of the director's Claude Code or Codex: [A manager and their agent](people-and-tokens.md#a-manager-and-their-agent).
4. Write `/srv/esview/view.json`. `gateway_key` is the public key that `esreceipt keygen` printed in the first step:

   ```json
   {
     "listen": "0.0.0.0:8096",
     "tls_cert": "/srv/esgate/gate.crt",
     "tls_key": "/srv/esgate/gate.key",
     "receipts": ["/srv/esgate/receipts/gate.jsonl*"],
     "gateway_key": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
     "users_file": "/srv/esgate/users.json",
     "view_log": "/srv/esview/views.jsonl"
   }
   ```

   All settings: [The manager's page](manager-page.md).
5. Start the page. It sees the receipts, the users file and the certificate read-only, and writes only its own folder:

   ```sh
   sudo docker run -d --name esview --restart unless-stopped -p 8096:8096 \
       -v /srv/esgate/receipts:/srv/esgate/receipts:ro -v /srv/esgate/users.json:/srv/esgate/users.json:ro \
       -v /srv/esgate/gate.crt:/srv/esgate/gate.crt:ro -v /srv/esgate/gate.key:/srv/esgate/gate.key:ro \
       -v /srv/esview:/srv/esview $IMAGE esview -config /srv/esview/view.json
   ```

   Open `https://gate.office.example:8096` and sign in with the token of `director`, the first of the two.

Later people are added through the gateway's container: `docker exec esgate esgate users add -file /srv/esgate/users.json …`. The command writes the file in place, so the page sees the change.

Stop the gateway with `docker stop -t 40 esgate`: it gives the answers in progress half a minute to end and writes their receipts.

## Tags and what is checked

| Tag | What it is |
|---|---|
| `v0.11.0` and the like | One release. Take this one for anything that has to stay as it is |
| `latest` | The last release |

Check that an image was built by the project's CI: `gh attestation verify oci://ghcr.io/nikolay1994kaz/evidencestore:v0.11.0 --repo Nikolay1994Kaz/evidencestore`.

[`scripts/docker-check.sh`](../scripts/docker-check.sh) runs the store and a collector on one Docker host, through to `esverify`. CI runs it on every push and on the published image of every release.

## If something goes wrong

| What you see | Why | What to do |
|---|---|---|
| The archive of `add-collector` does not unpack | The command had a terminal | Add `-T` |
| The collector writes `x509: certificate is valid for …` | It reaches the store by a name that was not in `ES_HOST` at the first start | Start the store anew with every name, or give the collectors a name that is there |
| The store refuses a collector after `down -v` | The spool is gone, and this is a new installation | `docker compose exec store evidencestore sources bind -source web1 -epoch …`: the refusal names the epoch ([Accept a reinstalled collector](configuration.md#accept-a-reinstalled-collector)) |
| `docker compose` starts the store of an older release again | `compose.yaml` names the image of its release | Take the `compose.yaml` of the new one ([Upgrade](upgrade.md)) |

## Limits

- The collectors' certificates are for two years and the CA for ten. No command renews them yet.
- A collector gets one source. Several logs on one host are several bundles.
- The store and the collectors run in Linux containers. For a Windows host with a log: [A collector host on Windows](install-by-hand.md#a-collector-host-on-windows).

## See also

- [Configuration](configuration.md): every setting of the store and the collector.
- [Keys and retention](keys.md) and [Copy and witnesses](copy-and-witness.md): before you rely on it.
- [Install by hand](install-by-hand.md): the same with systemd.
