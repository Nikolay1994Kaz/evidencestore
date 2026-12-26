# Many Windows machines: a group policy

[← README](../README.md) · [All pages](README.md)

In a Windows domain, the domain can set up the employees' machines for the [gateway](llm-gateway.md). Nobody walks from desk to desk, and no employee needs administrator rights. This page is for the administrator of the domain. For one machine at a time, see [Employees' machines](employees-machines.md).

**On this page**

- [How it works](#how-it-works)
- [Before you start](#before-you-start)
- [A certificate the machines trust already](#a-certificate-the-machines-trust-already)
- [The settings: a logon script](#the-settings-a-logon-script)
- [Check that it works](#check-that-it-works)
- [What the logon script writes](#what-the-logon-script-writes)
- [Add, renew and remove people](#add-renew-and-remove-people)
- [If something goes wrong](#if-something-goes-wrong)
- [Limits](#limits)

## How it works

- **The certificate.** The machines have to trust the gateway's certificate. Either it comes from a CA they trust already, or a policy gives them the CA.
- **The settings.** A logon script runs `essetup -user` as the person who signs in, without a window. It takes that person's own file from a shared folder and writes the settings of Claude Code and Codex into the person's profile.
- **The browser.** A policy installs the [browser extension](browser.md), if you want one. The same logon script gives it the gateway's address and the person's token.

The person can change settings that lie in their own profile. That suits [observation](observation.md), which holds up nothing anyway. For settings a person cannot change, run `essetup` or `setup-client.ps1` as an administrator on each machine, with the tool that manages your machines ([Employees' machines](employees-machines.md)).

## Before you start

You need:

- a gateway that the machines reach by a DNS name, such as `gate.office.example`;
- a folder on a file server of the domain;
- three files from a release or from the office server's archive: `essetup.exe` (`essetup-windows-amd64.exe` in a release), `essetup-logon.cmd` and `gpo-share.ps1`;
- the sign-in names of the employees (the `sAMAccountName`: `ivanov` in `CORP\ivanov`). Use the same names on the gateway's users file, because the logon script looks for `%USERNAME%.essetup`.

## A certificate the machines trust already

| The certificate comes from | What the machines need | The employees' files |
|---|---|---|
| The company's own CA (Active Directory Certificate Services) | Nothing: the domain's machines trust it | Without a CA |
| Let's Encrypt, for a name in a domain the company owns | Nothing: every machine trusts it ([Install on Linux](install-linux.md)) | Without a CA |
| The gateway's own CA (`esgate cert`, or `install-server.sh --name`) | The CA, from a policy | A CA in them is passed over |

### The company's own CA

1. Request a certificate for the gateway's DNS name: the Web Server template, with the name as a subject alternative name.
2. Export it with its key as `gate.pfx`.
3. Make PEM files of it:

   ```sh
   openssl pkcs12 -in gate.pfx -nodes -nocerts -out gate.key
   openssl pkcs12 -in gate.pfx -nokeys -out gate.crt
   ```

   If the company's CA has more than one level, `gate.crt` holds the gateway's certificate first, and then the CAs between it and the root.
4. Give both files to the installer of the office server. On Linux:

   ```sh
   sudo ./install-server.sh --tls-cert gate.crt --tls-key gate.key --manager director
   ```

   On Windows: `install-server.ps1 -TlsCert gate.crt -TlsKey gate.key`.

### The gateway's own CA

Put `office-ca.crt` among the trusted roots of the domain's machines with a policy: Computer Configuration > Policies > Windows Settings > Security Settings > Public Key Policies > Trusted Root Certification Authorities > Import.

This CA can vouch only for the names of the gateway (a critical name constraint). A machine that trusts it trusts no other site through it. Name the gateway by a DNS name of the company's domain. For a server that is known only by its IP address, the CA vouches for no name at all, and Claude Code refuses a CA that is constrained by IP addresses.

## The settings: a logon script

1. On the office server, as root, make a file for each person. `people.csv` has one line for each employee, under their sign-in name:

   ```csv
   name,access,department
   ivanov,llm,Sales
   petrova,llm,Purchasing
   ```

   ```sh
   esgate users issue -file users.json -csv people.csv -setup-dir people \
     -gateway https://gate.office.example:8443 -observe > tokens.csv
   ```

   `-observe` makes files for observation. Leave it out for the full gateway. On a server that `install-server.sh` set up, leave out `-file` and `-gateway` too. The command writes `people/ivanov.essetup`, `people/petrova.essetup` and so on, and prints the tokens once. The files hold the same tokens, so delete `tokens.csv` if you do not need it.

   A person with `view` or `approve` does not go into this table. `esgate users add … -agent-access llm -setup people/petrova.essetup` makes the file with the token of [their agent](people-and-tokens.md#a-manager-and-their-agent). The name of the file stays the person's sign-in name.

2. Copy the files of `people` into the folder on the file server, for example `C:\Shares\essetup`. Put `essetup.exe` and `essetup-logon.cmd` next to them.

3. On the file server, in PowerShell as administrator, close the folder and share it:

   ```powershell
   .\gpo-share.ps1 -Folder C:\Shares\essetup -Domain CORP -Share 'essetup$'
   ```

   ```text
   == essetup.exe and essetup-logon.cmd: read by everyone who signs in
   == ivanov.essetup: read by CORP\ivanov only
   == petrova.essetup: read by CORP\petrova only
   == the share \\FILESERVER\essetup$: a person sees only the files they may read

   Done: 2 of 2 employees' files are read by their own accounts only.
   ```

4. In the Group Policy Management console, open a policy that is linked to the employees' organizational unit. Add the script, without parameters: User Configuration > Policies > Windows Settings > Scripts (Logon/Logoff) > Logon > Add: `\\fileserver\essetup$\essetup-logon.cmd`.

At each sign-in the script runs, as the person:

```bat
essetup.exe -user -file \\fileserver\essetup$\%USERNAME%.essetup -no-pause
```

A person without a file is passed over.

### Reference: gpo-share.ps1

| Parameter | Default | What it does |
|---|---|---|
| `-Folder` | required | The folder with `essetup.exe`, `essetup-logon.cmd` and the `NAME.essetup` files |
| `-Domain` | the domain of the current user | The domain of the accounts, as in `CORP\ivanov`. For accounts of this machine, its name |
| `-Share` | none | The name of the share to make. A `$` at the end hides it from the list of shares. Without this parameter, share the folder yourself |

The script sets these permissions:

| File | Who can read it |
|---|---|
| `NAME.essetup` | The account `DOMAIN\NAME` only |
| `essetup.exe`, `essetup-logon.cmd` | Everyone who signs in |
| The folder itself | Everyone who signs in can open it. On the share, a person sees only the files they may read |

Administrators and SYSTEM have full control of everything. The script removes all other permissions of the folder and of these files.

## Check that it works

1. Sign in as one of the people and wait. By default Windows runs logon scripts five minutes after the sign-in.
2. Read what the script said, on that machine:

   ```powershell
   Get-Content "$env:LOCALAPPDATA\evidencestore\essetup.log"
   ```

   ```text
   == Claude Code: C:\Users\ivanov\.claude\settings.json
   == Codex: C:\Users\ivanov\.codex\config.toml, with the token in it
   == the gateway answers: ok
   == the browser: the gateway does not hand out the browser extension (no browser_key in its config), so the browser is left alone

   Done: Claude Code and Codex of ivanov go to their models themselves and send their log to the gateway.
   ```

   At the next sign-ins the first two lines end in `(as it was)`: the script changes nothing that is as it should be. The log keeps the last run only.
3. Start Claude Code or Codex again and ask one short question. It stands on the [manager's page](manager-page.md) under the person's name.

## What the logon script writes

| What | Where | What stays |
|---|---|---|
| Claude Code | The `env` of `%USERPROFILE%\.claude\settings.json`: the keys of [the gateway](employees-machines.md#claude-code) or of [observation](observation.md) | The person's own keys. The previous file stays as `settings.json.bak` |
| Codex | `%USERPROFILE%\.codex\config.toml`, with the token in the file itself | The person's own settings. The previous file stays as `config.toml.bak` |
| The browser | `%LOCALAPPDATA%\evidencestore`, and entries for Chrome and Edge in the person's registry | See [The browser](browser.md). Only when the gateway hands out the extension |

The script does not do what takes administrator rights:

- It adds no CA. If the file holds one, the log says that the CA is not added.
- It writes no managed settings and no machine variable. With files for the full gateway, Claude Code therefore has no `allowedProviders`, and the person can point it elsewhere.
- Claude Code gets no [MCP servers of the office](employees-machines.md#the-offices-mcp-servers), because it takes them from managed settings only. Codex gets them.

## Add, renew and remove people

- **A new person:** `esgate users add -name sidorov -access llm -department Sales -setup sidorov.essetup`, with `-observe` if you use it. Copy the file into the folder and run `gpo-share.ps1` again, with the same parameters.
- **A new token,** or a change from observation to the full gateway: `esgate users renew -name ivanov -setup ivanov.essetup`. Replace the file in the folder and run `gpo-share.ps1` again. The old token stops working within 10 seconds, and the new one comes at the person's next sign-in, so do this when the person can sign in again. `issue` refuses a person who is on the list already: renew people one by one.
- **A person who leaves:** `esgate users revoke -name ivanov`, and delete the file.
- **Everybody:** taking the script out of the policy does not remove the settings. Let a logon script run this once, as the person:

  ```bat
  \\fileserver\essetup$\essetup.exe -user -remove -no-pause
  ```

  It takes out of the profile what `essetup -user` put there and leaves the rest. It needs no employee's file.

## If something goes wrong

| What you see | Why | What to do |
|---|---|---|
| A person's first questions are not on the page | At the first sign-in, Claude Code or Codex was started before the logon script ran | Start it again. The delay is a policy: Computer Configuration > Administrative Templates > System > Group Policy > Configure Logon Script Delay |
| No `essetup.log` on the machine | The person has no file, the file has another name, or the policy does not reach the person | Name the file as the person signs in, run `gpo-share.ps1` again, and check the policy with `gpresult /r` |
| `gpo-share.ps1` warns: `CORP\ivanov is not an account` | The file's name is not a sign-in name. Only administrators read it | Rename the file to the person's sign-in name and run the script again |
| `No essetup.exe in …`, `No employee's files … in …` | The folder is not complete | Copy the missing files there |
| `The share essetup$ is …, not …: name another share` | The share exists and points to another folder | Give `-Share` another name |
| `the gateway did not answer over TLS` in the log | The machine does not trust the certificate, or does not reach the gateway | [A certificate the machines trust already](#a-certificate-the-machines-trust-already) |
| `… has an [otel] table of its own` in the log, and nothing is set up | The person's Codex sends its telemetry elsewhere, and Codex takes one such table | Take that table away. [Observation](observation.md) |
| The log says that `settings.json` is not a JSON object, and nothing is set up | The person's file of Claude Code is broken | Repair the file |

## Limits

- The settings lie in the person's profile, and the person can change them. The next sign-in writes them again.
- Each file holds a personal token. Whoever can read the file can send as that person, so keep the folder closed and run `gpo-share.ps1` after every change.
- The method is for Windows. For Linux machines, run `essetup` with the tool that manages them.

## See also

- [Employees' machines](employees-machines.md): one machine, and what each setting does
- [Observation](observation.md): what the journal has without the gateway in the way
- [The browser](browser.md): the policy for the extension
- [People and tokens](people-and-tokens.md): the CSV and its columns
