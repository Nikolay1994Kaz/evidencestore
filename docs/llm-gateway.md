# A gateway in front of the model API: esgate

[← README](../README.md)

`esgate` stands between an AI client and the model's API. This first version does one thing: it lets every request through unchanged and writes down who asked what and what came back, as [gateway receipts](receipts.md) that a collector hands to the store. It has no rules, refuses nothing for its content and picks no model. The client it is written for is Claude Code pointed at it with `ANTHROPIC_BASE_URL`; a developer keeps their own login, API key or subscription, and the gateway forwards it.

It is new and has run only against a stand-in for the model API: see [What was checked](#what-was-checked) before a pilot.

## What it promises

- **A request is recorded before it leaves.** The `request` receipt is on disk (fsync) before the request is forwarded. If it cannot be written, the request is refused with `503` and nothing is sent.
- **The client and the model see each other's bytes.** The request body, the `authorization`, `x-api-key` and `anthropic-*` headers, the response stream, its headers and the bodies of errors pass through as they are. The gateway removes its own sender header and `Accept-Encoding` from the request (it reads the answer as it passes and asks for it uncompressed), and no `Forwarded` or `X-Forwarded-*` header leaves the office.
- **The answer is streamed, not held.** Each event reaches the client as it arrives.
- **Every answer has an outcome on record.** The `response` receipt is written when the answer ends, breaks off or never comes, and says which.

What it does not promise is in [Limits](#limits). The first of them: the sender's name is the client's word.

## Try it on one machine

With `esgate` and `esreceipt` on your `PATH`:

```sh
mkdir -p ~/gate-try/keys ~/gate-try/receipts && cd ~/gate-try
esreceipt keygen -key keys/gate.key
cat > gate.json <<'EOF'
{"listen": "127.0.0.1:8787", "receipts": "receipts/gate.jsonl", "key": "keys/gate.key"}
EOF
esgate -config gate.json
```

In another terminal, run Claude Code through it:

```sh
ANTHROPIC_BASE_URL=http://127.0.0.1:8787 ANTHROPIC_CUSTOM_HEADERS="x-es-user: $USER" claude
```

Every request adds two lines to `receipts/gate.jsonl`. `esreceipt verify -gateway-key "$(esgate -config gate.json -pubkey)" -file receipts/gate.jsonl` checks them by the rules of the store.

## Settings

```json
{
  "listen": "0.0.0.0:8443",
  "tls_cert": "/etc/esgate/tls.crt",
  "tls_key": "/etc/esgate/tls.key",
  "upstream": "https://api.anthropic.com",
  "user_header": "x-es-user",
  "receipts": "/var/lib/esgate/receipts/esgate.jsonl",
  "key": "/etc/esgate/esgate.key",
  "gateway": "esgate"
}
```

| Key | Meaning |
|---|---|
| `listen` | the address clients connect to |
| `tls_cert`, `tls_key` | the gateway's certificate and key. Every request carries the client's API key or login token, so without them the gateway listens on a loopback address only |
| `upstream` | the model API, `https://api.anthropic.com` by default; a path in it goes before the path of the request. Plain `http` only to a loopback address |
| `user_header` | the header that names the sender, `x-es-user` by default |
| `receipts` | the receipts file; the collector reads it |
| `key` | the gateway key (`esreceipt keygen`), readable by the gateway's system user only |
| `gateway` | the name of the receipts chain, `esgate` by default |
| `head` | where the gateway keeps the head of its chain; by default next to the key, never in the directory of the receipts file ([Writing receipts](receipts.md#writing-receipts-esreceipt)) |
| `max_text` | how many bytes of the sender's text and of the answer's text go into a receipt: 65536 by default, at most 131072 |

Relative paths are taken from the directory of the settings file. `GET /healthz` answers `ok` for a liveness check.

## On the developers' machines

Claude Code takes the gateway's address and the sender's name from its settings. In the [managed settings](https://code.claude.com/docs/en/managed-settings) file, which a developer cannot override:

```json
{
  "allowedProviders": ["customEndpoint"],
  "env": {
    "ANTHROPIC_BASE_URL": "https://gate.office.example:8443",
    "ANTHROPIC_CUSTOM_HEADERS": "x-es-user: ivanov",
    "CLAUDE_CODE_GATEWAY_HINT_HEADERS": "1"
  }
}
```

- `ANTHROPIC_BASE_URL` alone, with no gateway credential next to it, leaves the developer's own login in force: the request carries it and the gateway forwards it ([Subscriptions and gateways](https://code.claude.com/docs/en/llm-gateway#subscriptions-and-gateways)).
- `ANTHROPIC_CUSTOM_HEADERS` names the sender, one value per machine.
- `allowedProviders` makes the gateway the only destination that Claude Code on that machine accepts.
- `CLAUDE_CODE_GATEWAY_HINT_HEADERS` adds the class of each request and the id of the prompt it serves, which the receipts keep.

The machines must trust the gateway's certificate. What Claude Code sends to a gateway, and what a gateway must forward, is in its [gateway compatibility guide](https://code.claude.com/docs/en/llm-gateway-protocol); the Claude Code versions these settings need are named on those pages.

## To the store

The receipts file is an ordinary [`receipt/v2`](receipts.md) source. At the store:

```json
{"name": "llm-gate", "content_type": "receipt/v2", "gateway_key": "<esgate -config gate.json -pubkey>", "subject_field": "action", "retention_months": 24}
```

Point a collector at the receipts file ([Installing](install.md)). A bundle for one session then opens that session's receipts and no others:

```sh
evidencestore proof -config store.json -source llm-gate -subject SESSION -from FROM -to TO -out session.json
esverify -proof session.json -store-key KEY -tsa-trust ROOT -gateway-key <64 hex> -bodies DIR
```

## The receipts

Two per request, both under the action that is the client's session (`x-claude-code-session-id`, or `no-session` when the client sends none), tied by `req` in the body:

```json
{"v":2,"gateway":"esgate","seq":41,"prev":"…","time":"2026-11-30T11:02:23.4Z","action":"5f0c2a1e-…","step":"request",
 "body":{"req":"cf165329dfbd3200","user":"ivanov","path":"/v1/messages","model":"claude-…","stream":true,"class":"main",
         "prompt":"delete order 15","messages":57,"bytes":184220,"sha256":"d7556b3b…"},"jws":"…"}
{"v":2,"gateway":"esgate","seq":42,"prev":"…","time":"2026-11-30T11:02:24.0Z","action":"5f0c2a1e-…","step":"response",
 "body":{"req":"cf165329dfbd3200","user":"ivanov","status":200,"answer":"Order 15 is deleted.","tool_uses":["Bash"],
         "stop":"end_turn","usage":{"in":1200,"out":300,"cache_read":98000},"bytes":4310,"sha256":"716d4111…","ms":607,"complete":true},"jws":"…"}
```

**`request`**: `user` (from the sender header), `path`, `model`, `stream`, the client's `class`, `prompt_id` and `agent_id` when it sends them, `prompt` (the text blocks of the sender's last message, cut to `max_text`, with `prompt_cut`), `tool_results` (how many tool results that message carries and their size, never their content), `messages` (how many the conversation holds), and `bytes` and `sha256` of the whole request body. `unparsed` marks a body the gateway could not read: it was forwarded as it was.

**`response`**: `status` of the model's answer, `answer` (the text of the answer, cut to `max_text`, with `answer_cut`), `tool_uses` (the names of the tools the model asked the client to call), `stop`, `usage` (tokens, as the API counts them), `bytes` and `sha256` of the whole response body, `ms` from the request to the end of the answer, and `complete`: the answer reached its end. `error` is the type of the model's error, or why there was no answer (`upstream-unreachable`, `client-gone`). `unparsed` marks a response of which only the size and the hash are kept.

A receipt is not the conversation. Claude Code sends the whole history with every request, megabytes of it, and a receipt is one record of the store: what is new goes in as text, the rest as a count and a hash. The model's thinking and the arguments of tool calls are not kept.

## Limits

- **The sender's name is the client's word.** The gateway does not authenticate it: it comes from a settings file on the developer's machine, and anyone who can reach the gateway's port can send any name, and fill the journal with requests under it. It serves a demonstration and an honest office; a dispute needs the machine's certificate behind the name, and that is not built. Until then, let only the office's machines reach the port.
- **Only what goes through the gateway.** A client that is not pointed at it, a browser chat, another tool: none of it is seen. Claude Code also makes a few requests of its own straight to `api.anthropic.com`, past any gateway ([the compatibility guide](https://code.claude.com/docs/en/llm-gateway-protocol#optional-endpoints-and-startup-traffic) names them).
- **Two paths, one format.** `/v1/messages` and `/v1/messages/count_tokens` in the Anthropic Messages format. Any other path is refused with `404`, the model list among them. Clients of another format, such as Codex, are not served.
- **No rules.** Nothing is refused for its content and nothing is sent to another model.
- **File contents are counted, not kept.** What an agent reads from files reaches the model as tool results, and a receipt holds their number and size. Whether a given file left the office is not answered by a receipt: only the hash of the whole request stands for it.
- **The text is what the client put last.** `prompt` holds every text block of the sender's last message, and Claude Code adds blocks of its own there (reminders, context) next to what the person typed.
- **A refused request leaves no receipt.** A request without a valid sender name, to another path or over the size limit never leaves the office, and writing to disk on the word of anyone who reaches the port would let them fill the journal; such requests go to the gateway's own log.
- **The request is held in memory** while it is forwarded: up to 40 MiB each. The receipts are written one at a time, each with an fsync.
- **The response receipt can be missing.** If the gateway dies between the two receipts, the request receipt stands alone: what left and from whom is recorded, what came back is not.
- **Not in the releases.** `scripts/release.sh` does not build it; the Docker image holds it.

Everything in [Gateway receipts](receipts.md#what-a-bundle-proves) applies: a receipt proves who wrote it, not that it is true, and a request the gateway never saw leaves nothing to find.

## What was checked

On 30 November 2026, against a stand-in for the model API:

- the tests of `internal/llmgate` and `cmd/esgate`, with the race detector: bytes unchanged in both directions, headers, streaming without buffering, the request receipt before forwarding, no forwarding without it, a broken stream, an unreachable upstream, parallel requests on one chain, the stream cut at every byte;
- by hand: the built `esgate`, a streamed request through it, `esreceipt verify`, then the receipts through a collector into a store, a bundle for the session and `esverify` with the gateway key: `VERIFIED`.

Not checked: a real Claude Code against it, with a subscription login or with an API key; the real `api.anthropic.com` behind it; long sessions and compaction; the load of an office.
