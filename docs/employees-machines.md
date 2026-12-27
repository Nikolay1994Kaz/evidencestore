# Employees' machines

[← README](../README.md) · [All pages](README.md)

Set up an employee's computer so that Claude Code and Codex send their requests through the [gateway](llm-gateway.md) under that person's name. This page is for the administrator. The employee starts one program and answers one question of the system.

Two cases have pages of their own: many Windows machines of a domain ([Group policy](group-policy.md)), and recording without the gateway in the agents' way ([Observation](observation.md)).

**On this page**

- [What works through the gateway](#what-works-through-the-gateway)
- [Step 1. Make the employee's file](#step-1-make-the-employees-file)
- [Step 2. Set up the machine](#step-2-set-up-the-machine): [Windows](#on-windows), [Linux](#on-linux)
- [Step 3. Check that it works](#step-3-check-that-it-works)
- [What the program changes](#what-the-program-changes)
- [The office's MCP servers](#the-offices-mcp-servers)
- [Take the settings off](#take-the-settings-off)
- [Settings by hand](#settings-by-hand): [Claude Code](#claude-code), [the Claude app](#the-claude-app), [Codex](#codex), [other clients](#other-clients-of-the-openai-api)
- [Reference: essetup and setup-client.ps1](#reference-essetup-and-setup-clientps1)
- [If something goes wrong](#if-something-goes-wrong)
- [Limits](#limits)

## What works through the gateway

| Client | What passes the gateway | How it is set up |
|---|---|---|
| Claude Code in a terminal or in VS Code | Every question, with a subscription or an API key | `essetup`, or [by hand](#claude-code) |
| Codex in a terminal and in its editor extension | Every question, with a ChatGPT sign-in or an API key | `essetup`, or [by hand](#codex) |
| The Claude app, signed in with an account | Nothing. Its chats go to Anthropic, and its Code tab refuses to work on a machine set up for the gateway | Use Claude Code in a terminal or in VS Code |
| The Claude app in its gateway mode | The chats and the Code tab, with an API key only | [In the app](#the-claude-app) |
| A program or an SDK that speaks the OpenAI API | Its requests, if it can add a header to them | [By hand](#other-clients-of-the-openai-api) |
| The company's chat (Open WebUI) | Every question | Nothing on the machine: [The chat](chat.md) |
| ChatGPT, Claude, Gemini and other AI sites | Nothing. A browser extension records what is sent there | [The browser](browser.md) |

## Step 1. Make the employee's file

The employee's file, `ivanov.essetup`, holds what the machine needs: the gateway's address, the person's [personal token](people-and-tokens.md) and the CA of the gateway's certificate.

1. On the office server, as root, add the person to the users file. On a server of the installers, Linux or Windows, the command finds the users file, the gateway's address and the CA itself, and puts in the servers before your databases that `-access` names:

   ```sh
   esgate users add -name ivanov -access llm,pg-shop -department Sales -setup ivanov.essetup
   ```

   On any other server, name them:

   ```sh
   esgate users add -file users.json -name ivanov -access llm -department Sales \
     -setup ivanov.essetup -gateway https://gate.office.example:8443 -ca office-ca.crt
   ```

   The command prints the token, this one time, and names the file:

   ```text
   the employee's file ivanov.essetup holds the token of ivanov: on their machine, put it next to the program and start it (Windows: a double click on essetup.exe; Linux: sudo ./essetup), which sets up Claude Code and Codex; then delete it
   ```

   **A person who approves changes or sees other people's requests** (`approve` or `view` in `access`) gets a file with the token of their agent. Their own token opens pages that an agent must not open, so the command refuses to write it into a file. This makes both entries, and the file:

   ```sh
   esgate users add -name petrova -access view,approve -sees Sales -department Sales -agent-access llm,pg-shop -setup petrova.essetup
   ```

   petrova types her own token, the one on the screen, in the browser: [A manager and their agent](people-and-tokens.md#a-manager-and-their-agent).

2. Copy `ivanov.essetup` to the person's machine. The token is inside, so treat the file as a password. On Linux only the user who made the file can read it. On Windows, whoever can read its folder can.

These options decide what goes into the file:

| Option | What it puts into the file |
|---|---|
| `-gateway URL` | The gateway's address as the employees' machines call it, without a path |
| `-ca FILE` | The CA that issued the gateway's certificate. Leave it out when the machines trust that CA already |
| `-mcp pg-shop:8444` | The [office's MCP servers](#the-offices-mcp-servers), `name:port` of each, comma-separated. On a server of the installers it is not needed |
| `-codex-route openai` | Codex with an API key. The default, `chatgpt`, is Codex with a ChatGPT sign-in |
| `-observe` | [Observation](observation.md) instead of the gateway |

If the person is on the list already, `esgate users renew -name ivanov -setup ivanov.essetup` writes a file with a new token, and the old token stops working. For many people at once, `esgate users issue -setup-dir people` writes one file for each person of a CSV ([People and tokens](people-and-tokens.md)).

## Step 2. Set up the machine

The program is `essetup`. Take it from a release (`essetup-windows-amd64.exe`, `essetup-linux-amd64`, `essetup-linux-arm64`) or from the office server's archive (`essetup.exe`, `essetup`).

### On Windows

1. Put `essetup.exe` and `ivanov.essetup` into one folder on the machine's own disk, not on a network drive.
2. Double-click `essetup.exe`.
3. The program is not signed, so Windows may show «Windows protected your PC», and an antivirus may hold it. [Check the file](install-windows.md) as you check the other programs. Then press **More info** and **Run anyway**.
4. Windows asks for administrator rights. Answer **Yes**. If the person is not an administrator, Windows asks for an administrator's password; Codex is still set up for the person who started the program.
5. Read the result. The window stays open until you press Enter:

   ```text
   == the CA … is among the trusted roots now (thumbprint …)
   == Claude Code: C:\Program Files\ClaudeCode\managed-settings.d\evidencestore.json
   == Codex: C:\Users\ivanov\.codex\config.toml, and ES_TOKEN in the machine's environment (for programs started from now on)
   == the gateway answers: ok

   Done: Claude Code and Codex on this machine send their requests through the gateway as ivanov.
   ```

6. Delete `ivanov.essetup`: it holds the token.
7. Restart the computer before the person uses Codex. Its token is in a variable of the machine, and a program started from an old window does not see it.

There is no PowerShell window, no execution policy and nothing to type. In a script or a remote session that has administrator rights already, the program asks nothing and does not wait for a key.

### On Linux

1. Put `essetup` and `ivanov.essetup` into one folder on the machine.
2. Run the program from the account of the person who works there:

   ```sh
   sudo ./essetup
   ```

   Without `sudo` the program starts itself again through `sudo`, which asks for the password.

   ```text
   == the CA … is among the trusted roots now (thumbprint …)
   == Claude Code: /etc/claude-code/managed-settings.d/evidencestore.json
   == Codex: /home/ivanov/.codex/config.toml, with the token in it: only the owner of the profile reads the file
   == the gateway answers: ok

   Done: Claude Code and Codex on this machine send their requests through the gateway as ivanov.
   ```

3. Delete `ivanov.essetup`.

If root starts the program itself, without `sudo`, the program sets up root's own profile and warns about it. Name the person's profile then: `./essetup -user-home /home/ivanov`.

## Step 3. Check that it works

1. Look for `the gateway answers: ok` in the program's result: the machine reaches the gateway and trusts its certificate. This does not test the token. The first request does.
2. Close the windows of Claude Code and Codex and start them again. A program that was open before does not see the new settings.
3. End the background process of Codex, which keeps the settings it started with (a restart of the computer ends it too):

   ```sh
   codex app-server daemon stop
   ```

4. Ask one short question in Claude Code and one in Codex.
5. Open the [manager's page](manager-page.md). Both questions stand there under the person's name within a few seconds. Without the page, look at the gateway's receipts file: each request adds two [receipts](gateway-receipts.md) with the person's name.

## What the program changes

| What | On Windows | On Linux |
|---|---|---|
| The CA from the employee's file | The machine's trusted roots, as `evidencestore gateway CA` | The system's store of trusted CAs |
| Claude Code | `C:\Program Files\ClaudeCode\managed-settings.d\evidencestore.json` | `/etc/claude-code/managed-settings.d/evidencestore.json`, mode `0640`: root and the person's group read it |
| Codex | `%USERPROFILE%\.codex\config.toml` | `~/.codex/config.toml`, mode `0600`, its folder `0700` |
| The token of Codex | The machine's variable `ES_TOKEN` | In `config.toml` itself |

A person cannot change the settings of Claude Code: they are [managed settings](https://code.claude.com/docs/en/managed-settings). In `config.toml` the program changes only its own parts, and the previous file stays as `config.toml.bak`.

**Whose token it is.** On Windows the token belongs to the machine: whoever works on it sends as that person, and every account of the machine can read the token. On Linux it belongs to the person's account: another account reads neither file, not even while the program writes them.

**The CA.** Claude Code (its native installer, or npm with Node 22.15 or later), Codex, `curl` and Python read the system's store. On Debian and Ubuntu the program uses `/usr/local/share/ca-certificates` and `update-ca-certificates`; on Fedora, RHEL, Arch and openSUSE, the folder and the command those systems have for it. Browsers on Windows read the machine's roots. Browsers on Linux as a rule do not: Firefox keeps a store in its profile, Chrome and Chromium in `~/.pki/nssdb`. Whoever opens the manager's page or the chat in a browser on Linux adds `office-ca.crt` in the browser's settings. A certificate from Let's Encrypt needs none of this.

**What the program refuses to touch.** It writes into a person's profile with administrator rights, so it stops, before it changes anything on the machine, when:

- the profile does not exist, for example after a typo in `-user-home`;
- `.codex` leads out of the profile (a link or a junction) or belongs to somebody else;
- `config.toml` is a link, belongs to another person or is larger than 4 MiB.

A `.codex` that is a link to the person's own folder inside the profile is fine.

## The office's MCP servers

The person's agents can also get the office's [MCP servers](mcp-server.md): a database, 1C or another system. Give the person access to them, and make the file anew:

```sh
esgate users access -name ivanov -access llm,pg-shop,1c-trade
esgate users renew -name ivanov -setup ivanov.essetup
```

For [a manager](people-and-tokens.md#a-manager-and-their-agent), give the access to their agent: `petrova-agent` in both commands, and `petrova.essetup` as the file.

On a server of the installers this is all: the ports are known there. On any other server name them, each with its port on the gateway's machine: `-mcp pg-shop:8444,1c-trade:8445`.

- **Claude Code** gets the servers in its managed settings (`managedMcpServers`), with the token in the `Authorization` header. `/mcp` lists them under Managed MCPs, next to the servers the person added. This needs Claude Code 2.1.259 or later; an earlier version ignores the key. Claude Code takes only `https` addresses there: add a server on a loopback address by hand, with `claude mcp add`.
- **Codex** gets a table `[mcp_servers.NAME]` for each server, with time for a call that waits for a [person's approval](approvals.md): `tool_timeout_sec = 900` and the header `x-es-wait`. By default Codex drops a call after a minute.

At its end `essetup` asks each server for an answer and prints `the MCP server pg-shop answers: …`.

A new list replaces the previous one. With a file that names no servers, Claude Code loses them; Codex keeps its tables on Windows and loses them on Linux. MCP servers that the person added with another token are never touched.

## Take the settings off

Run the program with `-remove`. It needs no employee's file. On Windows:

```powershell
.\essetup.exe -remove
```

On Linux:

```sh
sudo ./essetup -remove
```

The program removes the settings of Claude Code, its own parts of `config.toml`, the variable `ES_TOKEN` and the CA it added. If it cannot remove something, it removes the rest and names what is left. Settings that `essetup -user` wrote ([Group policy](group-policy.md)) stay: that person takes them off with `essetup -user -remove`.

To close the gateway to a person, take the token away on the server. You do not need the machine for that: `esgate users revoke -name ivanov`.

## Settings by hand

Use this part on macOS, where the program does not run, or to see what the program writes.

The machine has to trust the gateway's certificate first. Each client then sends the person's token in the header `x-es-token`. In a trial on a loopback address without a users file, it sends the sender's name in `x-es-user` instead: 1 to 128 Latin letters, digits and `. _ @ -`. Without the header, the gateway answers `403` and names the header that is missing.

### Claude Code

Put this into the [managed settings](https://code.claude.com/docs/en/managed-settings) file, which a developer cannot override:

```json
{
  "allowedProviders": ["customEndpoint"],
  "env": {
    "ANTHROPIC_BASE_URL": "https://gate.office.example:8443/anthropic",
    "ANTHROPIC_CUSTOM_HEADERS": "x-es-token: estk_…",
    "CLAUDE_CODE_GATEWAY_HINT_HEADERS": "1"
  }
}
```

| Key | What it does |
|---|---|
| `ANTHROPIC_BASE_URL` | The gateway's address. With no other credential next to it, the developer's own login stays in force: the request carries it and the gateway forwards it ([Subscriptions and gateways](https://code.claude.com/docs/en/llm-gateway#subscriptions-and-gateways)) |
| `ANTHROPIC_CUSTOM_HEADERS` | The person's token. An MCP server of the office takes the same token: `claude mcp add … --header "Authorization: Bearer estk_…"` |
| `allowedProviders` | Claude Code on this machine accepts no other destination than the gateway. Needs Claude Code 2.1.285 or later |
| `CLAUDE_CODE_GATEWAY_HINT_HEADERS` | Adds the class of each request and the id of the question it serves. The receipts keep both |

If your organization delivers Claude Code's policy from claude.ai or from the HKLM registry, Claude Code does not read the file. Put the same keys into that policy.

On Linux everyone has to be able to open the folder of the file (`0755`). From a closed folder Claude Code reads nothing, and it works past the gateway without a word.

Claude Code on a Node older than 22.15 reads only a PEM file that `NODE_EXTRA_CA_CERTS` names.

What Claude Code sends to a gateway, and what a gateway must forward, is in its [gateway compatibility guide](https://code.claude.com/docs/en/llm-gateway-protocol).

### The Claude app

The Claude desktop app, signed in with an account, sends its chats and its Code tab to Anthropic itself. It takes no gateway address from the settings above. It does read `allowedProviders`, and the Code tab then answers «Your organization doesn't allow this API key or provider». The requests do not leave past the gateway, but the person needs another way to work:

- **Claude Code in a terminal or in VS Code.** It reads the settings above, and the sign-in with a subscription works.
- **The app's mode for [third-party inference](https://claude.com/docs/third-party/claude-desktop/gateway).** The chats and the Code tab then both go through the gateway. It needs an API key: a subscription does not work in this mode, and the app signs out of the account.
  1. Open Developer → Configure Third-Party Inference and choose the provider Gateway.
  2. Set the base URL to `https://gate.office.example:8443/anthropic`, letter for letter as in `ANTHROPIC_BASE_URL`.
  3. Add the header `x-es-token` with the person's token to the custom headers.

In [observation](observation.md) the settings have no `allowedProviders`, and the Code tab is not refused.

### Codex

Codex takes a model provider from `~/.codex/config.toml` (`%USERPROFILE%\.codex\config.toml` on Windows). The program in a terminal and the editor extension read the same file. Keys of the top level go before the first table:

```toml
model_provider = "esgate"

[model_providers.esgate]
name = "esgate"
base_url = "https://gate.office.example:8443/chatgpt"
wire_api = "responses"
requires_openai_auth = true
env_http_headers = { "x-es-token" = "ES_TOKEN" }
```

| Key | What it does |
|---|---|
| `base_url` | Ends in `/chatgpt` for a ChatGPT sign-in and in `/openai` for an API key |
| `requires_openai_auth` | Keeps the developer's own sign-in. Codex sends its ChatGPT token and `ChatGPT-Account-ID` with every request, and the gateway forwards both unchanged, as OpenAI asks ([Sign in with ChatGPT through a gateway](https://learn.chatgpt.com/docs/enterprise/sign-in-with-chatgpt-through-a-gateway)) |
| `env_http_headers` | Takes the token from the variable `ES_TOKEN`. An office's MCP server takes the same variable: `bearer_token_env_var = "ES_TOKEN"` |
| `http_headers` | Instead of `env_http_headers`, the token in the file itself: `{ "x-es-token" = "estk_…" }` |
| `supports_websockets` | Leave it unset. The provider then speaks HTTP, which is all the gateway serves |

**Without a users file**, send the sender's name: `env_http_headers = { "x-es-user" = "USERNAME" }` on Windows, `"USER"` on Linux and macOS. The gateway refuses a login with other letters (Cyrillic, spaces). Write a name then: `http_headers = { "x-es-user" = "ivanov" }`.

**Settings a developer cannot change.** An administrator can deliver the provider as a requirement: `%ProgramData%\OpenAI\Codex\requirements.toml` on Windows, `/etc/codex/requirements.toml` on Linux and macOS, or the cloud-managed requirements of a ChatGPT workspace ([Managed configuration](https://developers.openai.com/codex/enterprise/managed-configuration)). Check that your version of Codex accepts a model provider there.

**The sandbox on Windows.** Codex runs shell commands only inside its sandbox there, and without the setting it can refuse every command. Set `windows.sandbox = "unelevated"`.

**Compressed requests.** Codex can compress its requests (zstd). The gateway forwards such a request but cannot read it: the receipt has `"encoding": "zstd"`, the size and the hash, and no text. Turn the compression off:

```toml
[features]
enable_request_compression = false
```

### Other clients of the OpenAI API

1. Give the client the address `https://gate.office.example:8443/openai` where it had `https://api.openai.com/v1`.
2. Add the header `x-es-token` with the person's token to its requests.

Most SDKs can add a header. A client that cannot is refused with `403`. Open WebUI signs people in itself and names each of them: see [The chat](chat.md).

## Reference: essetup and setup-client.ps1

Without options, `essetup` takes the only `NAME.essetup` in its own folder.

| Option | What it does |
|---|---|
| `-file FILE` | Names the employee's file |
| `-gateway URL`, `-token TOKEN` | Set the machine up without a file |
| `-ca-cert FILE`, `-mcp LIST`, `-codex-route ROUTE` | With `-gateway`: the CA (PEM or DER), the MCP servers (`name:port`, comma-separated), `chatgpt` or `openai` |
| `-user-home DIR` | The profile of the person whose Codex is set up. Default: the profile of the person who started the program |
| `-no-claude-code`, `-no-codex` | Leave one of the two alone |
| `-observe` | [Observation](observation.md), also with a file that was made without it |
| `-user` | Only the settings in the person's own profile, without administrator rights: [Group policy](group-policy.md) |
| `-no-browser` | With `-user`: leave the [browser](browser.md) alone |
| `-journal URL` | Open the person's [own journal](manager-page.md#everyones-own-journal) in the browser. Changes nothing on the machine |
| `-remove` | Take the settings off |
| `-no-pause` | Never wait for Enter |
| `-version` | Print the version |

Without an employee's file, the same setup looks like this:

```sh
sudo ./essetup -gateway https://gate.office.example:8443 -token estk_… -ca-cert office-ca.crt -mcp pg-shop:8444
```

| Exit code | Meaning |
|---|---|
| 0 | Done. On Windows also: a copy with administrator rights was started, and its own window shows the result |
| 1 | Refused or failed; the message says why |
| 2 | The command line is wrong |

**From PowerShell.** `setup-client.ps1` writes the same files, for tools that manage machines with scripts. Run it as administrator, in Windows PowerShell 5.1 or PowerShell 7:

```powershell
.\setup-client.ps1 -Gateway https://gate.office.example:8443 -Token estk_… -CaCert office-ca.crt -Mcp pg-shop:8444
```

For a person with `view` or `approve`, `-Token` is the token of their [agent](people-and-tokens.md#a-manager-and-their-agent). The script cannot tell the two apart.

Its other parameters are `-CodexRoute`, `-UserHome`, `-NoClaudeCode`, `-NoCodex` and `-Remove`. The script does not know observation. `essetup -remove` removes everything the script wrote; `setup-client.ps1 -Remove` leaves what observation wrote into `config.toml`.

## If something goes wrong

| What you see | Why | What to do |
|---|---|---|
| `no employee's file (NAME.essetup) in …` | The file is not next to the program | Put it there, or name it with `-file` |
| `2 employee's files in …: keep the one for this machine` | Several files lie in the folder | Keep one, or name it with `-file` |
| `administrator rights were not given` | Someone answered No | Start the program again and answer Yes |
| `warning: the gateway did not answer over TLS at …/healthz` | The machine does not trust the certificate, the certificate has another name, the port is closed or the gateway is stopped | The settings are written, but requests do not pass yet. For the certificate, make a new file with `-ca office-ca.crt`. Otherwise open the port or start the gateway |
| `warning: the MCP server … did not answer over TLS` | Its port is closed in the server's firewall, or it listens on a loopback address | Open the port, or install the server on the network address |
| `403`, `this gateway needs your personal token` | On Windows, Codex was started from a window that was open before the setup | Restart the computer |
| `403`, `the token in the x-es-token header is not on the users list` | The token was renewed or revoked | `esgate users renew -name ivanov -setup ivanov.essetup`, and run the program again |
| `403`, `the personal token of ivanov ended at …` | The token's term is over | The same, with a new term: `-expires 90d` |
| `403`, `ivanov may not use this gateway` | The person has no `llm` in `access` | `esgate users access -name ivanov -access llm`, with the person's whole list |
| `403`, `petrova may not use this gateway`, and petrova is a manager | Her own token is in the settings, and it is for the browser | Make a file with the token of her agent: `esgate users renew -name petrova-agent -setup petrova.essetup`. Give her a new token too: `esgate users renew -name petrova` |
| Codex works, but its questions are not on the manager's page | Its background process has the old settings | `codex app-server daemon stop`, or restart the computer |
| Claude Code works, but its questions are not on the page | The organization delivers its policy from claude.ai or the registry | Put the same keys into that policy |
| «Your organization doesn't allow this API key or provider» in the Claude app | The Code tab does not go through the gateway with an account | [The Claude app](#the-claude-app) |
| Codex on Windows refuses every command: `blocked by policy` | No sandbox is set | `windows.sandbox = "unelevated"` in `config.toml` |
| `… is not a folder of the profile`, `… does not belong to the owner of the profile` | The program does not write through links or into other people's files | Make `.codex` the person's own folder, or give the file to the person |

## Limits

- `essetup` runs on Windows and Linux. On macOS, set the clients up by hand.
- A token names its owner, not the person at the keyboard. A copied token sends under the owner's name.
- An agent can read the token on the machine. For an employee it opens what their agent uses anyway. The token of a manager opens more, so [it stays off the machine](people-and-tokens.md#a-manager-and-their-agent).
- On Linux, a machine is set up for one person. Claude Code of another account there cannot read the settings and works past the gateway.
- Claude Code and Codex make a few requests of their own past any gateway, such as sign-in and updates. The [compatibility guide](https://code.claude.com/docs/en/llm-gateway-protocol#optional-endpoints-and-startup-traffic) of Claude Code names its own.
- The gateway does not see a client that is not set up for it. The [manager's page](manager-page.md) shows who is on the users list and sends nothing.
- The ChatGPT desktop app takes no gateway address, so nothing here sees it.

Which versions of the clients were checked, and how, is in [Testing](testing.md).

## See also

- [People and tokens](people-and-tokens.md): the users file, terms, renewing and revoking
- [Group policy](group-policy.md): many Windows machines at once
- [Observation](observation.md): recording without the gateway in the way
- [The browser](browser.md): what is sent on AI sites
