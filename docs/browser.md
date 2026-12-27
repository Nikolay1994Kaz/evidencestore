# The browser: what is sent on AI sites

[← README](../README.md) · [All pages](README.md)

What people type into ChatGPT, Claude, Gemini, DeepSeek or Copilot in a browser never passes the [gateway](llm-gateway.md). The gateway's browser extension sees a message on the page at the moment it is sent, with the files attached to it, and passes it to the gateway. The gateway writes [receipts](gateway-receipts.md), and the [manager's page](manager-page.md) shows the message with the mark «через браузер» (in the browser).

The extension records. It holds nothing up, refuses nothing and shows nothing on the page, so tell the employees about it.

**On this page**

- [What the extension sees](#what-the-extension-sees)
- [How the parts fit together](#how-the-parts-fit-together)
- [Install it](#install-it)
- [Check that it works](#check-that-it-works)
- [What a receipt holds](#what-a-receipt-holds)
- [Remove it](#remove-it)
- [Reference: esgate browser](#reference-esgate-browser)
- [If something goes wrong](#if-something-goes-wrong)
- [Limits](#limits)

## What the extension sees

| Service | Sites |
|---|---|
| ChatGPT | `chatgpt.com`, `chat.openai.com` |
| Claude | `claude.ai` |
| Gemini | `gemini.google.com` |
| DeepSeek | `chat.deepseek.com` |
| Copilot | `copilot.microsoft.com`, `m365.cloud.microsoft` |

It works in Chrome and Edge, version 111 or later, on Windows and Linux.

A message counts as sent when the person presses Enter in the message box, or a button, and the site empties the box right after (within 3 seconds). Its files are those the person picked, dropped or pasted since the last message.

| What was sent | What goes to the gateway |
|---|---|
| The text | All of it, up to 1,048,576 characters |
| Text files: `.txt`, `.csv`, `.md`, `.json`, `.log`, source code and the like | Name, type, size, SHA-256, and the first 256 KB of the text for the [private check](private-requests.md). UTF-8, UTF-16 and Windows-1251 are read |
| `.docx`, `.xlsx`, `.pptx` | The same. Of a `.docx`: its headers, footers, notes and comments too. Of a `.xlsx`: the words and the numbers of its sheets |
| PDF files, pictures and other files | Name, type, size and SHA-256. Their text is not read |
| A file larger than 32 MiB | Name, type and size only |
| More than 20 files in one message | The first 20 |

The gateway checks the text of the files and does not keep it. The site's answer is not recorded.

## How the parts fit together

```mermaid
flowchart LR
  E["essetup on the machine"] -->|address and token| X["Extension"]
  S["AI site in the browser"] --> X
  X -->|what was sent| G["Gateway"]
  %% The empty node at the end keeps GitHub's buttons off the last box.
  G ~~~ Z[" "]
  style Z fill:none,stroke:none
```

- **The gateway** signs the extension with a key of its own and serves it at `/browser/updates.xml` and `/browser/extension.crx`. No token is needed there, because the extension holds no secret.
- **A policy** of the domain tells Chrome and Edge to install the extension from there. The browsers keep it up to date and do not let the person turn it off.
- **`essetup`** on the machine gives the extension the gateway's address and the person's token. On the machine of [a manager](people-and-tokens.md#a-manager-and-their-agent) it is the token of their agent, and what they send on AI sites is recorded under that name.

## Install it

### Step 1. Make the key

The key is the extension's ID on every machine. Make it once, on the office server, as the gateway's own user:

```sh
sudo runuser -u esgate -- esgate browser -key /var/lib/evidencestore/esgate/keys/browser.pem -new \
  -gateway https://gate.office.example:8443
```

```text
created /var/lib/evidencestore/esgate/keys/browser.pem (keep it: the extension's ID on every office machine comes from it)
extension ID: hgkmjjaimdkblcgiplfigdncbcmipfgl
version:      1.0.1
gateway config: "browser_key": "/var/lib/evidencestore/esgate/keys/browser.pem"
group policy for Chrome and Edge, ExtensionInstallForcelist:
  hgkmjjaimdkblcgiplfigdncbcmipfgl;https://gate.office.example:8443/browser/updates.xml
```

Your ID is another one. Keep the last line for Step 3, and keep the key with the gateway's other keys: a new key is a new extension.

On Windows, run this as administrator. Only the gateway's service and the administrators can read the gateway's `keys` folder:

```powershell
.\esgate.exe browser -key C:\ProgramData\evidencestore\esgate\keys\browser.pem -new -gateway https://gate.office.example:8443
```

### Step 2. Give the key to the gateway

1. Add `"browser_key": "/var/lib/evidencestore/esgate/keys/browser.pem"` to the gateway's settings, `/etc/evidencestore/esgate/gate.json`.

2. Check the settings. The answer names the extension and the line of the policy:

   ```sh
   sudo runuser -u esgate -- esgate -config /etc/evidencestore/esgate/gate.json -check
   ```

   ```text
   browser extension hgkmjjaimdkblcgiplfigdncbcmipfgl version 1.0.1: served at /browser/updates.xml; group policy ExtensionInstallForcelist: …
   ```

3. Restart the gateway:

   ```sh
   sudo systemctl restart esgate
   ```

### Step 3. Install the extension by policy

Put the line of Step 1 into a group policy that is linked to the employees or to their machines:

| Browser | Where in the policy |
|---|---|
| Chrome | Administrative Templates > Google > Google Chrome > Extensions > Configure the list of force-installed apps and extensions. The policy templates (ADMX) come from Google |
| Edge | Administrative Templates > Microsoft Edge > Extensions > Control which extensions are installed silently |

Private windows run no extensions. Turn them off in the same policy:

| Browser | Policy | Value |
|---|---|---|
| Chrome | Incognito mode availability | Incognito mode disabled |
| Edge | Configure InPrivate mode availability | InPrivate mode disabled |

On Windows, the browsers install an extension that is not from a store only on a machine that is joined to a domain, or managed in another way. They fetch it only if the machine [trusts the gateway's certificate](group-policy.md#a-certificate-the-machines-trust-already).

On Linux, Chrome reads its policy from a file in `/etc/opt/chrome/policies/managed/`:

```json
{
  "ExtensionInstallForcelist": [
    "hgkmjjaimdkblcgiplfigdncbcmipfgl;https://gate.office.example:8443/browser/updates.xml"
  ]
}
```

### Step 4. Give the extension the address and the token

The [logon script](group-policy.md#the-settings-a-logon-script) does this with the rest: at each sign-in, `essetup -user` asks the gateway for the extension's ID and sets the browsers up for this person.

On one machine without the logon script, run it as the person, next to their employee's file. The two options leave Claude Code and Codex as they are:

```sh
./essetup -user -no-claude-code -no-codex
```

```text
== the browser: the extension hgkmjjaimdkblcgiplfigdncbcmipfgl gets the gateway's address and the token from …
```

`essetup` as an administrator, a double click or `sudo ./essetup`, does not set the browser up.

**What it writes.** A copy of the program, `browser.json` with the address and the token, and a description for the browsers go into `%LOCALAPPDATA%\evidencestore` (on Linux `~/.local/share/evidencestore`). The person's registry names that copy to Chrome, Edge and Chromium; on Linux, their folders in the profile do. The copy answers this extension only. If AppLocker allows no programs in the profile, allow that copy of `essetup.exe`. With `-no-browser`, `essetup -user` leaves the browser alone.

## Check that it works

1. Open `chrome://policy` or `edge://policy`: `ExtensionInstallForcelist` is there with your line.
2. Open `chrome://extensions` or `edge://extensions`: the extension «evidencestore» is installed, and it cannot be turned off.
3. Send a short message on one of the sites.
4. Open the [manager's page](manager-page.md). The message stands there under the person's name, with the site and the mark «через браузер».

The gateway's log has a line `sent from the browser` for each message.

## What a receipt holds

The gateway writes a pair of receipts for each message, as in [observation](observation.md). The request receipt has:

| Field | What it holds |
|---|---|
| `route` | `/browser` |
| `path` | The conversation's path on the site, without its query. What the check finds in it is hidden |
| `prompt` | The text. What the [private check](private-requests.md) finds is hidden (`[iin]`), and the company's own lists and templates are looked for too, when they are set |
| `sha256` | The hash of the text, only when nothing in it was hidden. Next to a text with `[iin]` in it, the hash would let anyone find the hidden number by trying them all |
| `files` | For each file: `name` (what is found in it is hidden), `type`, `size`, `sha256`, and `read` when its text was checked |
| `seen` | `by` is `browser`, `client` is the site, `version` is that of the extension, `found` counts what the check found in the text, the names and the files |

The message has gone to the site before the gateway knows of it. What the check finds is marked, not stopped. With `notify` in the [gateway's settings](gateway-settings.md), the gateway tells a person of it. A [task number](task-numbers.md) counts when the message itself names it.

## Remove it

1. Take the line out of the policy: the browsers remove the extension.
2. Take the settings off the machines: `essetup -user -remove`, as each person. This also removes the settings of Claude Code and Codex that `essetup -user` wrote.
3. Take `browser_key` out of the gateway's settings and restart it. From then on `essetup -user` leaves the browsers alone.

## Reference: esgate browser

```sh
esgate browser -key FILE [-new] [-gateway URL] [-unpacked DIR]
```

| Option | What it does |
|---|---|
| `-key FILE` | The extension's key (PEM). The same key is the same extension ID |
| `-new` | Make the key if the file does not exist. A key that is there stays |
| `-gateway URL` | The gateway's address as the machines call it, for the line of the policy. Default: the address that `install-server.sh` recorded |
| `-unpacked DIR` | Also write the extension unpacked into a new folder, to load it by hand or to publish it in a store |

## If something goes wrong

| What you see | Why | What to do |
|---|---|---|
| The gateway does not start after Step 2 | A key made by root is root's alone, and the gateway cannot read it | `sudo chown esgate: FILE`. The file stays readable by its owner only |
| The extension is not in the browser | The policy has not reached the machine, the machine is not in a domain, or it does not trust the gateway's certificate | Look at `chrome://policy`; open `https://gate.office.example:8443/healthz` in the browser: it must show no warning |
| The extension is there, but no messages come | `essetup -user` has not run for this person, or it ran before the gateway had the key | Sign in again, and read `essetup.log` ([Group policy](group-policy.md#check-that-it-works)) |
| `the browser: the gateway does not hand out the browser extension` | The gateway has no `browser_key`, or it was not restarted | Step 2 |
| Messages come late | The gateway did not answer, or it was reading 4 bodies already (2 of one person) | Nothing: what was sent waits in the browser and is sent again every minute |

## Limits

- **What the extension does not see:** Firefox, Safari, the desktop and phone apps of these services, and sites that are not on the list. A person with another browser of their own is not seen: let the policy allow only the managed ones.
- **What waits can be lost.** While the gateway does not answer, the last 50 messages wait in the browser's memory, and closing the browser drops them.
- **What counts as sent.** A file that was attached and taken away again is counted with the next message. A message that the site refused after it emptied the box is counted as sent.
- **Size.** One message goes to the gateway in at most 8 MB. If its files do not fit, the texts of the largest files are left out: they are recorded by name, size and hash, as not read.
- **After an update of the extension,** a page that was open before sends nothing until it is loaded again.
- **It records; it does not guard.** A person can send past it with the developer tools of the browser on the site's page. Where people do not need these tools, set the policy `DeveloperToolsAvailability` to 2, which turns them off. The default (0) turns them off only for extensions that a policy installed.

How the extension was checked is in [Testing](testing.md).

## See also

- [Group policy](group-policy.md): the certificate and the logon script
- [Private requests](private-requests.md): what the check looks for
- [Observation](observation.md): Claude Code and Codex without the gateway in the way
- [The manager's page](manager-page.md): reading what was recorded
