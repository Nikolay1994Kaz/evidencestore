# On master since v0.11.0

[← README](../../README.md) · [All pages](../README.md)

What the code on master has and the programs of v0.11.0 do not. It comes with the next release; until then, [build it from master](../development.md#build). The rest of the documentation describes master.

**`esmcp`, PostgreSQL**

- A machine that loses its power or its network in the middle of an action no longer holds the rows of that action for five minutes. PostgreSQL now notices the loss about 30 seconds after the running statement ends ([When the server's machine vanishes](../mcp-server.md#when-the-servers-machine-vanishes)).

**`esmcp`, all systems**

- When an action that was cut off fills the window of the limits, the refusal and the alert name that action. Before, they told the agent to ask for a higher limit.
