# On master since v0.11.0

[← README](../../README.md) · [All pages](../README.md)

What the code on master has and the programs of v0.11.0 do not. It comes with the next release; until then, [build it from master](../development.md#build). The rest of the documentation describes master.

**An agent has a key of its own**

- The token in an employee's file lies in the settings of Claude Code and Codex, where an agent can read it. With `approve` or `view` in the person's access, the agent could approve the changes of other people's agents and read other people's requests. Such a token no longer goes into the file: `esgate users add -setup`, `renew -setup` and `issue -setup-dir` refuse, change nothing and say what to do instead. A person without these two pages is added as before.
- `esgate users add … -agent-access llm,pg-shop -setup petrova.essetup` puts a person and their agent on the list with one command. The file holds the agent's token, and the person types their own in the browser ([A manager and their agent](../people-and-tokens.md#a-manager-and-their-agent)).
- `esgate users access`, `install-mcp.sh --approvers` and `install-mcp.ps1 -Approvers` still give the right to a person whose token may be on a machine already, and now warn and name the two commands that part them. `esgate -check` names the people whose token opens a page for people and also what programs use.
- **What to do after the upgrade.** Run `esgate -config FILE -check`. For each person it names, give the agent an entry of its own and the person a new token.
- The commands no longer give an agent (`owner`) `view` or `approve`. Lists that have it are read as before.

**Approvals in a small company**

- Nobody decides about their own agent. Where one person decides about everything, nobody can allow a large change of that person's agent, and the request waits for a day and is closed. `esmcp -check` now names such agents and says why. So does the log of the server when it starts, and both installers at their end. It is a warning: the exit code and the start are as before.
- `esgate policy can` says who may allow the changes that wait for a person.
- Three ways out, with ready commands and rules: [A small company](../approvals.md#a-small-company).
- `esapprove -check` no longer counts a person whose token has ended among those who decide.
- The page of approvals no longer takes the decision of a person who came to answer for the agent while the request waited. `esmcp` never followed such a decision, but the request then stood as allowed for 15 minutes, and nobody else could decide.

**`esgate users`**

- Two commands at the same time no longer lose people. Before, both read the same list and the second one wrote over the people of the first, which had already printed their tokens and ended with 0.
- An agent of a person who has left stays on the list and is let in by nobody. When somebody with the same name comes, that agent works again with its old token. `add` and `issue` now warn about it and name the agent.
- When the disk is full, the list stays as it was. Before, it could be left cut short, and a service that started then refused it.
- A token that could not be printed, for example into a file on a full disk, is an error now, and the message names the command for a new one. Before, `add` and `renew` ended with 0.

**The manager's page**

- The tab of actions says who acted. Under the name of a person whose agent came with the personal token stands «действовал агент этого человека».

**`esmcp`, PostgreSQL**

- A machine that loses its power or its network in the middle of an action no longer holds the rows of that action for five minutes. PostgreSQL now notices the loss about 30 seconds after the running statement ends ([When the server's machine vanishes](../mcp-server.md#when-the-servers-machine-vanishes)).

**`esmcp`, all systems**

- When an action that was cut off fills the window of the limits, the refusal and the alert name that action. Before, they told the agent to ask for a higher limit.
