# Install by hand

[← README](../README.md) · [All pages](README.md)

This page is for an administrator who sets the parts up without the installers: the store, a collector, a witness, the gateway or a server before a database, each on a machine of its own.

For an office server, the installers of [Linux](install-linux.md) and [Windows](install-windows.md) do all of this. For the store in containers: [Docker](install-docker.md).

## On this page

- [A store host](#a-store-host)
- [A collector host](#a-collector-host)
- [A collector host on Windows](#a-collector-host-on-windows)
- [A witness host](#a-witness-host)
- [The gateway as a systemd service](#the-gateway-as-a-systemd-service)
- [A server before a database as a systemd service](#a-server-before-a-database-as-a-systemd-service)
- [The gateway as a Windows service](#the-gateway-as-a-windows-service)
- [A server before a database as a Windows service](#a-server-before-a-database-as-a-windows-service)
- [See also](#see-also)

The unit files are in [`configs/systemd/`](../configs/systemd), and an example of every settings file is in [`configs/`](../configs). Take the programs from a [release](https://github.com/Nikolay1994Kaz/evidencestore/releases/latest) and [check them](install.md#check-a-download).

## A store host

1. Make the user and its folders:

   ```sh
   useradd --system --home-dir /var/lib/evidencestore --shell /usr/sbin/nologin evidencestore
   install -d -o evidencestore -g evidencestore -m 0700 /var/lib/evidencestore /var/lib/evidencestore-roots
   install -m 0755 evidencestore-linux-amd64 /usr/local/bin/evidencestore
   ```

2. Make the folders for the copies of the keys on two other disks, better on another machine, for the same user, with the disks mounted. They are `keys.backup_dir` and `keys.roots_mirror_dir` in the settings. Take a folder on the mounted disk and not the mount point itself: an empty mount point is there even when nothing is mounted on it. Neither `init` nor the store makes these folders, because a missing folder looks like an unmounted disk.
3. Write `/etc/evidencestore/evidencestore.json`, starting from [`configs/evidencestore.example.json`](../configs/evidencestore.example.json). Paths in it that do not begin with `/` start at its folder, so copy `configs/tsa/` next to it. Put there the server's certificate and key, readable by the user of the service, and the CA that issues the collectors' certificates: your own CA. `evidencestore dev-pki` is for demos.
4. Make the keys. The command prints the public key of the store. Collectors take it as `store_key`, and auditors give it to `esverify -store-key`:

   ```sh
   sudo -u evidencestore evidencestore init -config /etc/evidencestore/evidencestore.json
   ```

5. Start the service:

   ```sh
   cp configs/systemd/evidencestore.service /etc/systemd/system/
   systemctl enable --now evidencestore
   ```

6. Check it. Commands of the operator talk to the store through a socket that belongs to its user:

   ```sh
   sudo -u evidencestore evidencestore status -config /etc/evidencestore/evidencestore.json
   ```

The unit gives the service a read-only file system apart from its own folders (`ProtectSystem=strict`). A copy or a witness in a folder (`file://` in `replica.url` or `witness.url`) has to be added to `ReadWritePaths`.

If a disk with a copy goes away, the store works on and reports every failed copy until the folder is back ([Keys and retention](keys.md), [Monitoring](monitoring.md)).

## A collector host

One service for each source, or one for several with a `sources` list ([Configuration](configuration.md#several-sources-in-one-process)).

1. Make the user. The unit adds it to the group `adm`, which reads `/var/log` on Debian and Ubuntu:

   ```sh
   useradd --system --no-create-home --shell /usr/sbin/nologin escollect
   install -m 0755 escollect-linux-amd64 /usr/local/bin/escollect
   ```

2. For each source put its certificate and `/etc/escollect/<source>.json`, starting from [`configs/collector.example.json`](../configs/collector.example.json), with `spool_dir` set to `/var/lib/escollect/<source>`.
3. Start it:

   ```sh
   cp configs/systemd/escollect@.service /etc/systemd/system/
   systemctl enable --now escollect@<source>
   ```

4. Check that `records` of the source grows at the store (`evidencestore status`).

## A collector host on Windows

The collector also reads logs on Windows. The store and the witness run on Linux only. It is a Windows service, one for each source, under an account of its own, `NT SERVICE\escollect-<source>`, which reads only what it is given.

1. Take `escollect-windows-amd64.exe` from a release, check it and rename it to `escollect.exe`.
2. Make the bundle. A store [in Docker](install-docker.md#step-2-make-a-bundle-for-each-host-with-a-log) does it itself: `docker compose exec -T store add-collector web1 > web1.tgz`. For a store without Docker put together the same files: the certificate and the key your CA issued for the source, the CA's certificate, and `collector.json` ([example](../configs/collector.example.json)). Unpack it here: `tar -xzf web1.tgz`.
3. In PowerShell as administrator, in the same folder:

   ```powershell
   $src = "web1"                       # the source's name, as in the bundle
   $svc = "escollect-$src"; $d = "C:\ProgramData\escollect\$src"; $p = "C:\Program Files\escollect"
   New-Item -ItemType Directory -Force $p, $d | Out-Null
   icacls $d /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"
   Copy-Item escollect.exe $p
   Copy-Item $src\*.crt, $src\$src.key, $src\collector.json $d
   # in $d\collector.json: "spool_dir": "spool", "log": "log/escollect.log", and "file" (or "glob"): the log to read
   New-Item -ItemType Directory -Force "$d\spool", "$d\log" | Out-Null
   New-Service $svc -BinaryPathName "`"$p\escollect.exe`" -config $d\collector.json" -StartupType Automatic | Out-Null
   sc.exe config $svc obj= "NT SERVICE\$svc"
   sc.exe failure $svc reset= 86400 actions= restart/60000/restart/60000/restart/60000
   sc.exe failureflag $svc 1
   icacls $d /grant "NT SERVICE\${svc}:(OI)(CI)RX"
   icacls "$d\spool" /grant "NT SERVICE\${svc}:(OI)(CI)M"
   icacls "$d\log" /grant "NT SERVICE\${svc}:(OI)(CI)M"
   icacls "D:\logs\web1" /grant "NT SERVICE\${svc}:(OI)(CI)R"   # the folder of the log it reads
   sc.exe start $svc
   ```

**Why the folder is closed first.** Every user of the machine reads what is in `C:\ProgramData` and can add files to its folders, unless the access list says otherwise. The first `icacls` leaves `$d` to SYSTEM and the administrators, and what is copied in afterwards takes that. The service then reads its settings, certificates and key, and writes only its spool and its log.

**When the collector refuses to start.** It does so when its settings or their folder, its key, its `spool_dir` or the folder of its log is open to Everyone, Users, Authenticated Users, Guests, ANONYMOUS LOGON, INTERACTIVE, NETWORK, Domain Users or Domain Guests. Whoever reads the key sends records to the store as this source. Whoever can add a file to the spool has it sent as one. The refusal is in the log, with the `icacls` commands that close it. A service that cannot open its log writes why to the Event Viewer (**Application**, source `escollect`).

**Its log.** Without `log` in the settings, a service writes `escollect.log` next to them; a collector run by hand writes to the window.

**On a stop** the service ends the current pass, with the spool and the head of the chain on disk. After an error it starts again in a minute.

**One service or several sources in one.** One service for each source keeps each account to its own log. One file of settings with several `sources` runs them all in one service, under one account that reads all their logs.

**In place of a task of the Task Scheduler:** stop it and delete the task (`Unregister-ScheduledTask "escollect web1"`), keep `spool_dir` where it was or move it whole with the collector stopped, and name it in the settings. The service goes on from where the task stopped.

The collector of the receipts of an office server is set up by [`install-store.ps1`](install-windows.md#the-evidence-store).

## A witness host

Somebody other than the store's administrator runs it.

1. Make the user and its folder:

   ```sh
   useradd --system --home-dir /var/lib/eswitness --shell /usr/sbin/nologin eswitness
   install -d -o eswitness -g eswitness -m 0700 /var/lib/eswitness
   install -m 0755 eswitness-linux-amd64 /usr/local/bin/eswitness
   ```

2. Write `/etc/eswitness/eswitness.json`, starting from [`configs/eswitness.example.json`](../configs/eswitness.example.json), with the public key of each store.
3. Make its key. The command prints the verifier key, for `witness.cosigners` of the store and for auditors:

   ```sh
   sudo -u eswitness eswitness init -config /etc/eswitness/eswitness.json
   ```

4. Start it:

   ```sh
   cp configs/systemd/eswitness.service /etc/systemd/system/
   systemctl enable --now eswitness
   ```

What a witness gives and how an auditor uses it: [Witnesses](witnesses.md).

## The gateway as a systemd service

`install-server.sh` is the shorter way on the same machine ([Install on Linux](install-linux.md)). By hand:

1. Make the user, the folders and the key:

   ```sh
   useradd --system --no-create-home --shell /usr/sbin/nologin esgate
   install -m 0755 esgate-linux-amd64 /usr/local/bin/esgate
   install -m 0755 esreceipt-linux-amd64 /usr/local/bin/esreceipt
   install -d -o root -g esgate -m 0750 /etc/esgate
   install -d -o esgate -g esgate -m 0750 /var/lib/esgate /var/lib/esgate/receipts
   install -d -o esgate -g esgate -m 0700 /var/lib/esgate/keys
   sudo -u esgate esreceipt keygen -key /var/lib/esgate/keys/gate.key
   ```

2. Write `/etc/esgate/gate.json` ([Settings of the gateway](gateway-settings.md)) and give the file, the certificate and its key to the group `esgate`, readable (`chmod 0640`).
3. Check the settings as a start does: `sudo -u esgate esgate -config /etc/esgate/gate.json -check`.
4. Write the unit, `/etc/systemd/system/esgate.service`:

   ```ini
   [Unit]
   Description=esgate: gateway in front of the model APIs
   After=network-online.target
   Wants=network-online.target
   StartLimitIntervalSec=300
   StartLimitBurst=50

   [Service]
   User=esgate
   ExecStart=/usr/local/bin/esgate -config /etc/esgate/gate.json
   Restart=on-failure
   RestartSec=500ms
   # The answers in progress get half a minute to end.
   TimeoutStopSec=40s
   UMask=0027
   NoNewPrivileges=yes
   ProtectSystem=strict
   ReadWritePaths=/var/lib/esgate
   ProtectHome=yes
   PrivateTmp=yes

   [Install]
   WantedBy=multi-user.target
   ```

5. `systemctl enable --now esgate`, then `journalctl -u esgate -n 5`.

## A server before a database as a systemd service

`install-mcp.sh` is the shorter way on the office server. On a machine of its own, use [`configs/systemd/esmcp.service`](../configs/systemd/esmcp.service): its header says which folders and files it expects. The settings: [The MCP server](mcp-server.md). The role in the database:

```sh
esmcp -config mcp.json -setup-sql -tables public.customers,public.orders >role.sql
psql -v ON_ERROR_STOP=1 -U postgres -d shop -f role.sql
```

The first command prints the SQL that makes the role named in `dsn`, with the rights that the rules need and nothing else. The password is in it as a SCRAM verifier. It has to stand in `dsn` as `password=`: this command does not read `PGPASSWORD`. `-read-only` makes a role that only reads.

The page of approvals by hand: [`configs/systemd/esapprove.service`](../configs/systemd/esapprove.service).

## The gateway as a Windows service

`install-server.ps1` does this in one run ([Install on Windows](install-windows.md)). By hand, in other folders: `C:\Program Files\esgate` and `C:\ProgramData\esgate`.

1. Drop `-windows-amd64` from the names of the programs:

   ```powershell
   Rename-Item esgate-windows-amd64.exe esgate.exe
   Rename-Item esreceipt-windows-amd64.exe esreceipt.exe
   Rename-Item esview-windows-amd64.exe esview.exe
   ```

2. In PowerShell as administrator:

   ```powershell
   $d = "C:\ProgramData\esgate"; $p = "C:\Program Files\esgate"
   New-Item -ItemType Directory -Force $p, $d | Out-Null
   icacls $d /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"
   New-Item -ItemType Directory -Force "$d\keys", "$d\receipts", "$d\log" | Out-Null
   Copy-Item esgate.exe, esreceipt.exe $p
   New-Service esgate -BinaryPathName "`"$p\esgate.exe`" -config $d\gate.json" -StartupType Automatic | Out-Null
   sc.exe config esgate obj= "NT SERVICE\esgate"
   sc.exe failure esgate reset= 3600 actions= restart/2000/restart/10000/restart/60000
   sc.exe failureflag esgate 1
   icacls "$d\keys" /grant "NT SERVICE\esgate:(OI)(CI)M"
   icacls "$d\receipts" /grant "NT SERVICE\esgate:(OI)(CI)M"
   icacls "$d\log" /grant "NT SERVICE\esgate:(OI)(CI)M"
   & "$p\esreceipt.exe" keygen -key "$d\keys\gate.key"
   icacls "$d\keys\gate.key" /grant "NT SERVICE\esgate:R"
   # gate.json in $d, with "receipts": "receipts/gate.jsonl", "key": "keys/gate.key", "log": "log/esgate.log",
   # tls_cert and tls_key in $d\keys, and "collector_spools" with the spool_dir of the receipts' collector
   icacls "$d\gate.json" /grant "NT SERVICE\esgate:R"
   icacls $d /grant "NT SERVICE\esgate:RX"
   New-NetFirewallRule -DisplayName esgate -Direction Inbound -Protocol TCP -LocalPort 8443 -RemoteAddress 10.0.0.0/8 -Action Allow
   sc.exe start esgate
   ```

- `*S-1-5-18` and `*S-1-5-32-544` are SYSTEM and the Administrators group by their numbers, which do not depend on the language of Windows.
- If `$d` was there already, check that you made it: the owner of a folder can change its access list later (`(Get-Acl $d).Owner`).
- `RX` on `$d` itself, without inheritance, lets the service check who else reaches the folder.
- `esreceipt keygen` does not take the access of the folder: the key is open only to whoever ran it, SYSTEM and the administrators.
- `esgate` and `esreceipt` refuse a key that Everyone, Users, Authenticated Users, Guests, INTERACTIVE, NETWORK, Domain Users or Domain Guests can read or change. `esgate` refuses the same of its settings and their folder, of the folders of receipts and logs and of `tls_key`. The message names the groups and the `icacls` commands that close it.
- The gateway writes the head of its chain next to the key, so it needs to change files there.
- Narrow `-RemoteAddress` to the office's machines.
- A collector that reads the receipts needs read access to `$d\receipts`: grant it to the collector's own account by name ([Send the receipts to the store](gateway-receipts.md#send-the-receipts-to-the-store)), never to a group of all users.

## A server before a database as a Windows service

`install-mcp.ps1` does this in one run on the office server. By hand, on a machine of its own, with `esmcp.exe` and `esreceipt.exe` in the current folder, in PowerShell as administrator:

```powershell
$d = "C:\ProgramData\esmcp"; $p = "C:\Program Files\esmcp"
New-Item -ItemType Directory -Force $p, $d | Out-Null
icacls $d /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"
New-Item -ItemType Directory -Force "$d\keys", "$d\receipts", "$d\log", "$d\tls" | Out-Null
Copy-Item esmcp.exe, esreceipt.exe $p
& "$p\esreceipt.exe" keygen -key "$d\keys\esmcp.key"
# mcp.json in $d: "listen", "tls_cert" and "tls_key" (in $d\tls), "receipts": "receipts/receipts.jsonl",
# "key": "keys/esmcp.key", "log": "log/esmcp.log", "service", "policy": "rules.json",
# the agents or the users file, and dsn or the section 1c or http; rules.json in $d
& "$p\esmcp.exe" -config "$d\mcp.json" -check
New-Service esmcp -BinaryPathName "`"$p\esmcp.exe`" -config `"$d\mcp.json`"" -StartupType Automatic | Out-Null
sc.exe config esmcp obj= "NT SERVICE\esmcp"
sc.exe failure esmcp reset= 3600 actions= restart/2000/restart/10000/restart/60000
sc.exe failureflag esmcp 1
icacls $d /grant "NT SERVICE\esmcp:RX"
icacls "$d\mcp.json" /grant "NT SERVICE\esmcp:R"
icacls "$d\rules.json" /grant "NT SERVICE\esmcp:R"
icacls "$d\keys" /grant "NT SERVICE\esmcp:(OI)(CI)M"
icacls "$d\keys\esmcp.key" /grant "NT SERVICE\esmcp:R"
icacls "$d\receipts" /grant "NT SERVICE\esmcp:(OI)(CI)M"
icacls "$d\log" /grant "NT SERVICE\esmcp:(OI)(CI)M"
icacls "$d\tls" /grant "NT SERVICE\esmcp:(OI)(CI)RX"
New-NetFirewallRule -DisplayName esmcp -Direction Inbound -Protocol TCP -LocalPort 8444 -RemoteAddress LocalSubnet -Action Allow
sc.exe start esmcp
```

- As a service, `esmcp` serves the network mode only: settings without `listen` are refused. Its log goes to `log`, by default `esmcp.log` next to the settings. A service that cannot open its log writes why to the Event Viewer (**Application**, source `esmcp`).
- It refuses to start when its settings (they hold a password), their folder, its key, `tls_key`, the folder of the receipts or of the log is open to a group of all users. The message names the `icacls` commands that close it. A users file is checked the same way: grant the service `R` on the file and `RX` on its folder.
- The password of the role or of the 1C user is `dsn` or `1c.password` in the settings, or `PGPASSWORD` or `ESMCP_1C_PASSWORD` in the environment of the service (the multi-string value `Environment` under `HKLM\SYSTEM\CurrentControlSet\Services\esmcp`).
- On a stop, calls that wait in a queue get `503`, and calls in progress run to their end. A call cut off by a crash is settled at the next start.
- Nothing rotates the receipts file on Windows. Rename it to a name that begins with its own (`receipts.jsonl.1`): the server and the collector follow it.
- The collector that sends the receipts to the store reads `$d\receipts`: grant its account `(OI)(CI)RX` there. On the server of 1C one collector can send both the event log of 1C and these receipts, with a `sources` list in one file of settings; its account then reads both.

## See also

- [Configuration](configuration.md): every setting of the store and the collector.
- [Keys and retention](keys.md), [Copy and witnesses](copy-and-witness.md).
- [Monitoring](monitoring.md): metrics, alerts, health checks.
