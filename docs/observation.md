# Observation: a journal without the gateway in the way

[← README](../README.md) · [All pages](README.md)

In observation, Claude Code and Codex go to their models themselves, and send the [gateway](llm-gateway.md) their own log. The gateway writes [receipts](gateway-receipts.md) from that log, and the [manager's page](manager-page.md) shows them. Nothing is held up and nothing is refused. This is a good first step for an office that does not want a new server between its people and their work.

**On this page**

- [Observation or the full gateway](#observation-or-the-full-gateway)
- [Switch it on](#switch-it-on)
- [What is recorded](#what-is-recorded)
- [Private data is marked, not moved](#private-data-is-marked-not-moved)
- [Move to the full gateway later](#move-to-the-full-gateway-later)
- [Settings by hand](#settings-by-hand)
- [Reference: the receipts of observation](#reference-the-receipts-of-observation)
- [Reference: the log endpoint](#reference-the-log-endpoint)
- [If something goes wrong](#if-something-goes-wrong)
- [Limits](#limits)

```mermaid
flowchart LR
  A["Claude Code, Codex"] -->|questions| M[Model API]
  A -->|own log| G[Gateway]
  G --> R[Receipts]
  R --> P["Manager's page"]
```

## Observation or the full gateway

| | Observation | The full gateway |
|---|---|---|
| When the gateway is down | The agents keep working; what they do then is not in the journal | The agents cannot reach their models |
| [Rules and limits](rules.md) | Do not apply | Apply to every request |
| [Private data](private-requests.md) | Is marked after it has gone to the cloud | Can stay with the office's own model |
| What the receipts rest on | The word of the program on the person's machine | What the gateway itself passed on |
| Who allowed each action of an agent | Recorded | Not recorded |
| The Code tab of the Claude app | Works | Refuses to work |
| The office's [MCP servers](mcp-server.md) | Work, with their own rules, limits and approvals | The same |

## Switch it on

1. Make the person's file with `-observe`. On a Linux server that `install-server.sh` set up, as root:

   ```sh
   esgate users add -name ivanov -access llm -department Sales -setup ivanov.essetup -observe
   ```

   On any other server, name the users file, the gateway's address and the CA too: `-file users.json -gateway https://gate.office.example:8443 -ca office-ca.crt`.

2. Run `essetup` on the person's machine, next to the file, as [Employees' machines](employees-machines.md#step-2-set-up-the-machine) says: a double click on Windows, `sudo ./essetup` on Linux. The result names the mode:

   ```text
   == Claude Code: /etc/claude-code/managed-settings.d/evidencestore.json (observation: it goes to its model itself and sends its log to https://gate.office.example:8443/otel/v1/logs)
   == Codex: /home/ivanov/.codex/config.toml, with the token in it (observation: it goes to its model itself and sends its log to https://gate.office.example:8443/otel/v1/logs)
   == the gateway answers: ok

   Done: Claude Code and Codex on this machine go to their models themselves and send their log to the gateway as ivanov.
   When the gateway does not answer, they keep working, and what they do then is not in the journal.
   ```

3. Close Claude Code and Codex and start them again. End the background process of Codex, which keeps its old settings: `codex app-server daemon stop`, or restart the computer.

4. Ask one short question. It stands on the manager's page within seconds, with the mark «мимо шлюза» (past the gateway).

`essetup -observe` does the same with a file that was made without `-observe`. A machine that worked through the gateway moves to observation when you run the program again: the gateway's provider in Codex and the variable `ES_TOKEN` go. For many Windows machines, use a [group policy](group-policy.md).

**Tell the employees.** The log carries what they typed, the answers, and what their agent read from files, as a request through the gateway does.

## What is recorded

| | Claude Code | Codex |
|---|---|---|
| The question | Yes | Yes |
| The answer | Yes | Yes, the final one |
| The tools called, with their arguments | Yes | Yes |
| Who allowed each call, and whether it succeeded | Yes | Yes, except a refusal: the person's Esc ends the turn, and the log says nothing of the command |
| How the program was set to ask | Its permission mode, at each call | When it asks, and what a command may do without asking, at the start of the conversation |
| The requests to the model, checked for private data | Yes, the first 60 KB of each body | The question only |
| The model, the tokens, the number of requests, errors of the API | Yes | The model and the requests; tokens when the API names them |
| What the question cost, as the program counts it | Yes, by API prices, with a subscription too | When its log names it |

**Who allowed an action.** The manager's page says it in words at each call: a person allowed it, a person refused it, or nobody was asked. In the list, a refused call is struck through. The mark «без ограничений» (without limits) stands at a question whose commands ran without questions and without a sandbox: `bypassPermissions` of Claude Code, or `never` with `danger-full-access` of Codex.

**When a question ends.** Until the response receipt is written, the page says «ещё идёт» (still going). The gateway writes it when:

- the model gave its last answer, without asking for a tool, and nothing came for 10 seconds after it;
- the next question of the same session came;
- the session was silent and the gateway did not see the last answer: for 30 minutes in Claude Code, and for 2 minutes in Codex;
- the gateway stopped.

While the model waits for a tool it asked for, the gateway waits up to 30 minutes: the program may be asking the person. What comes after the response receipt goes into a new pair, which names the first one.

**The title of a conversation.** Codex also asks the model for the conversation's title, with the person's question inside. The gateway records this as a question of class `auxiliary`, and the page as «служебный запрос самой программы» (the program's own request).

## Private data is marked, not moved

The [private check](private-requests.md) reads what the log carries. What it finds is counted in `seen.found`, hidden in the receipt (`[iin]`) and shown on the page. A text with something hidden keeps no `sha256`: with the hash, somebody could find the hidden value by trying.

The question has gone to the cloud already. In observation nothing goes to the local model, and nothing is refused. With `notify` in the [gateway's settings](gateway-settings.md), the gateway tells a person of the finding while the question still goes on.

## Move to the full gateway later

1. Decide what the gateway does with private requests and write the [rules](rules.md): from here on they apply.
2. Make a new file without `-observe`. The person gets a new token, and the old one stops working:

   ```sh
   esgate users renew -name ivanov -setup ivanov.essetup
   ```

3. Run `essetup` on the machine with this file. It takes the log settings out and writes the gateway's address.
4. Restart the programs, on Windows the computer, and [check that it works](employees-machines.md#step-3-check-that-it-works).

No option of `essetup` turns a file made with `-observe` into one for the gateway. If you still have the token, `essetup -gateway https://gate.office.example:8443 -token estk_…` sets the machine up without a new file.

To end observation without a gateway, run `essetup -remove`. `setup-client.ps1 -Remove` does not take the log settings of Codex away.

## Settings by hand

**Claude Code** takes these variables from managed settings and from the person's own settings, not from a project's ([Monitoring](https://code.claude.com/docs/en/monitoring-usage)):

```json
{
  "env": {
    "CLAUDE_CODE_ENABLE_TELEMETRY": "1",
    "OTEL_LOGS_EXPORTER": "otlp",
    "OTEL_METRICS_EXPORTER": "none",
    "OTEL_EXPORTER_OTLP_LOGS_PROTOCOL": "http/json",
    "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT": "https://gate.office.example:8443/otel/v1/logs",
    "OTEL_EXPORTER_OTLP_HEADERS": "x-es-token=estk_…",
    "OTEL_LOG_USER_PROMPTS": "1",
    "OTEL_LOG_TOOL_DETAILS": "1",
    "OTEL_LOG_ASSISTANT_RESPONSES": "1",
    "OTEL_LOG_RAW_API_BODIES": "1"
  }
}
```

**Codex** keeps the person's own provider. Its `config.toml` gets one table, with the token in the file on Windows too:

```toml
[otel]
log_user_prompt = true
log_agent_responses = true
exporter = { otlp-http = { endpoint = "https://gate.office.example:8443/otel/v1/logs", protocol = "json", headers = { "x-es-token" = "estk_…" } } }
```

**The certificate.** The clients check the gateway's certificate as the machine does. `essetup` puts the CA of the employee's file among the trusted roots. By hand, use the machine's roots or `NODE_EXTRA_CA_CERTS`: Claude Code's exporter does not take `OTEL_EXPORTER_OTLP_CERTIFICATE`. A certificate from a CA the machines trust already, such as the company's own or Let's Encrypt, needs nothing.

## Reference: the receipts of observation

A question is a pair of receipts, as a request through the gateway is. The request receipt is written when the question's first event comes, the response receipt when the question is over. Their route is `/otel`.

`seen` says that the gateway knows of the question from the client's log:

| Field of `seen` | What it holds |
|---|---|
| `by` | `telemetry` |
| `client`, `version` | `claude-code` or `codex`, and its version |
| `at` | When the client recorded the event, by its own clock |
| `found` | What the private check found, by kind |
| `model`, `calls`, `errors` | In the response receipt: the model, the number of requests to it, and how many of them failed. The outcome of the question is that of the last request, so an attempt that the client repeated with success is no failure |
| `approval`, `sandbox` | Codex: when it asks a person, and what a command may do without asking, as the conversation started |
| `tools_more` | Tool calls beyond the 200 that the receipt lists |
| `continues` | The number of the pair this one continues |

Each call in `tool_calls` of the response receipt has a `verdict`:

| Field of `verdict` | What it holds |
|---|---|
| `decision` | `allowed` or `denied` |
| `by` | `person`: they answered the program's question. `settings`: its settings or its mode, and nobody was asked. `reviewer`: the program's own automatic check. `hook`: a script from its settings |
| `keep` | The person's answer holds for later calls too: `session` or `always` |
| `mode` | The permission mode of Claude Code at that moment |
| `said` | The client's own words |

Next to it, `ok` tells whether the call succeeded, and `error` names the kind of its error. A denied call has neither, because it did not run. A call that an earlier «always» or «for this session» let through is `settings` in the log of Claude Code.

## Reference: the log endpoint

The gateway takes the log at `POST /otel/v1/logs`: OTLP over HTTP in JSON, plain or compressed with gzip, with the person's token in `x-es-token`. It takes metrics (`/otel/v1/metrics`) and traces (`/otel/v1/traces`) and drops them. No route of the gateway may be named `/otel`.

| Answer | Why |
|---|---|
| `200` | Taken |
| `400` | The body is not OTLP logs in JSON, or it is larger than 32 MiB unpacked |
| `403` | No valid token, or the person has no `llm` in `access` |
| `404`, `405` | Another path under `/otel/`, or not a `POST` |
| `415` | Protobuf. The message names the setting to change |
| `503` with `Retry-After` | The gateway reads 4 bodies already (2 of one person), those of the [browser extension](browser.md) included, or it could not write a receipt, for example on a full disk. The exporters repeat the batch |

| Limit | Value |
|---|---|
| Events in one batch | 2048 |
| New questions in one batch | 64 |
| Open questions of one person | 256; the person's oldest is closed first |
| Open questions in all | 10,000 |

## If something goes wrong

| What you see | Why | What to do |
|---|---|---|
| No question on the page | The program was not restarted, or the background process of Codex has its old settings (`codex exec` reads the settings each time) | Restart the program; `codex app-server daemon stop` |
| No question on the page for a time | The gateway did not answer then | Nothing brings these questions back. [Watch the gateway](monitoring.md) |
| `essetup`: `… has an [otel] table of its own` | The person's Codex sends its log elsewhere, and Codex takes one `[otel]` table. Nothing was changed | Take that table away, or set the machine up with `-no-codex` |
| `415` in the client's log | The client sends protobuf | `http/json` for Claude Code, `protocol = "json"` for Codex |
| «ещё идёт» for a long time | The model waits for a tool, up to 30 minutes, or the gateway crashed while the question was open | After a crash such a question gets no response receipt |

## Limits

- **It is the client's word.** The gateway was not there. Whoever controls the machine can make its log say anything, or turn the log off.
- **Nothing is stopped.** Rules and limits of the gateway do not apply, and nothing keeps a request from the cloud.
- **What Codex read is not checked.** Codex sends no bodies of its requests, so the gateway sees the question, the answer and the tool calls, but not the files the agent read.
- **An action in a database is not tied to its question.** The number that ties them travels in the requests through the gateway. In observation, the [card of an action](manager-page.md#what-agents-did-in-the-databases) does not find the question.
- **Codex does not number its events.** If its exporter repeats a batch, requests and tokens are counted twice. Tool calls are not.
- Whether the Code tab of the Claude app sends its log has not been checked.

Which versions were checked is in [Testing](testing.md).

## See also

- [Employees' machines](employees-machines.md): setting up one computer
- [Group policy](group-policy.md): many Windows machines
- [The manager's page](manager-page.md): reading the journal
- [The browser](browser.md): what is sent on AI sites
