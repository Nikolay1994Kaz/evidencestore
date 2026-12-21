# On master since v0.9.0

[← README](../../README.md)

What the code on master has and the binaries of v0.9.0 do not. It comes with the next release; until then, build it from master ([Install](../../README.md#install)). The rest of the documentation describes master.

- **Observation only** ([Observation only](../llm-gateway.md#observation-only)). Claude Code and Codex go to their models themselves and send their own log to the gateway over OpenTelemetry; the gateway writes a pair of receipts for each question, checks it for private data and hides what it finds, and the manager's page marks these rows «мимо шлюза». Nothing is held up: when the gateway is down, the agents keep working, without the journal. No `allowedProviders`, so the Code tab of the Claude app is not refused. `esgate users add|renew|issue -observe` writes the mode into the employee's file; `essetup -observe` sets it up from any file.
- **`esgate cert` makes a CA for the gateway's names only.** The CA that goes among the machines' trusted roots carries a name constraint for the DNS names given with `-name`, so the machines trust it for no other site. Addresses are not constrained: Claude Code refuses a certificate under a CA constrained by IP addresses. `install-server.sh --name` makes its certificate the same way. A certificate made before stays good; a new one comes with a new CA, as before.
