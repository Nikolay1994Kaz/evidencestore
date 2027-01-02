# On master since v0.12.0

[← README](../../README.md) · [All pages](../README.md)

What the code on master has and the programs of v0.12.0 do not. It comes with the next release; until then, [build it from master](../development.md#build). The rest of the documentation describes master.

## The chat

- **An office without a model of its own gets the chat too.** Until now it needed a server with a video card for the model that answers what is private. `install-chat.sh --cloud … ` without `--local-model` sets the chat up with a model in the cloud alone. In place of an IIN, a card, an account, a phone, a passport number, a password and the company's own words the cloud gets labels such as `[IIN-1]`, and the person reads the real values. The same holds for documents and for the rows that the assistant reads in the databases. What no label can stand for, such as a confidentiality mark or a picture, is refused with a sentence that says why. A customer's name goes to the cloud as it is unless the company has listed it ([An office without a model of its own](../chat.md#an-office-without-a-model-of-its-own)).
- New options of `install-chat.sh`: `--no-local-model`, `--no-cloud-group`, `--cloud-pictures` and `--no-cloud-pictures`. In `install.sh` the section `[chat]` works with `cloud_url` and without `[model]`, and has `words`.
- While the office's own model is busy, a person reads that it is, and when to ask again. Until now the question hung ([A busy model](../chat.md#a-busy-model)).

## Agents

- **One button stops all agents.** The page of approvals has «Остановить агентов». Whoever decides there presses it when something is wrong, and no agent reads or changes anything through the servers of this office until people let them go on. A change that is under way is rolled back where that is still possible. The models and the chat go on without the databases. Who pressed it, when and why is a signed receipt ([Stop all agents](../approvals.md#stop-all-agents)).
- The page can be there for that button alone, with no change that waits: `--approvers NAMES` without `--approve-over` (`-Approvers` on Windows), and a question in the wizard of `install.sh` and `install.cmd`.
- A server that is taken away (`install-mcp.sh --remove`, `install-mcp.ps1 -Remove`) leaves the page of approvals too. Until now it stayed in the page's settings. Once its folder was deleted as well, no later run of that installer came to its end, and an office server restored from a copy came back without its MCP servers. What an earlier release has left there, the next run takes off.
- New in the receipts: the cause `stopped`; the steps `stop` and `resume` in those of `esapprove`. New metrics: `esapprove_agents_stopped`, `cause="stopped"` in `esmcp_actions_total`, `why="resume"` in `esapprove_refused_total`.

## The gateway

- **A queue to the office's own model, private requests first.** A model on a server of the office answers one request at a time, or a few. Until now it got all of them, and a question that may not go to the cloud waited behind an agent's subagents. With `max_local_requests` the gateway sends no more than that at once. Private requests go first, then the questions, last the titles and the tags of the chat, and people take turns. Nobody waits longer than a minute: then the client gets `503` and repeats the request ([The queue to your own model](../gateway-settings.md#the-queue-to-your-own-model)). Without the setting everything is as it was. In the installers it is `--local-requests`, `-LocalRequests` and `requests` in the section `[model]`, and the wizard asks for it.
- **A restart no longer sends a private conversation to the cloud.** The gateway keeps the list of the conversations that stay with the office's own model in a file beside the head of its chain. Until now it was in memory only: after an update or a change of a setting, the next question of such a conversation went to the cloud if it had nothing private in it. The same holds for the conversations of agents that the own model answered while the cloud was down ([The file of conversations](../gateway-settings.md#the-file-of-conversations)).
- **The time until an answer begins.** The receipt of an answer, the card on the manager's page, the metrics and the graphs say when the first word came, and not only when the last one did. It tells a slow model from a long answer.
- A gateway that remembers 100,000 private conversations no longer forgets another one each time that one of them goes on.
- A route of Chat Completions can have `"labels": true`, and a rule `"private": "labels"` ([Labels in place of private data](../private-requests.md#labels-in-place-of-private-data)). Claude Code and Codex have no labels: in code they would break it.
- **Every change of the rules and of the list of people is recorded.** The gateway writes a signed receipt when either file is different: which rule or whose access, what it was and what it is now, when, and who did it with which command. `esgate users` and the installers name themselves. A change with an editor is recorded too, as one by hand, without a name; [`esgate changed`](../cli.md#esgate-changed) gives it one. Until now a receipt said only which version of the rules was in force ([A change of the rules or of the people](../gateway-receipts.md#a-change-of-the-rules-or-of-the-people)). At its first start the new gateway records both files as they are. New metric: `esgate_settings_changes_total`.
- New in the receipts: `labelled` and `waited_ms` in the request, `restored` and `first_ms` in the answer, and `refused` in `private`. Receipts of earlier releases are read as before. New metrics: `esgate_private_labelled_total`, `esgate_first_token_seconds`, `esgate_local_in_flight`, `esgate_local_waiting`, `esgate_local_limit`, `esgate_local_wait_seconds`, and `why="private"` and `why="local-busy"` in `esgate_refused_total`.

## The manager's page

- «Личное закрыто метками» (private data behind labels): how many requests went to the cloud with labels, and for what. A question that the gateway refused for what is in it says so.
- New tab «Правила и люди» (rules and people) for those who see everyone: who was let in and shut out, and which rule became another one ([Rules and people](../manager-page.md#rules-and-people)).
- **A report of a month for a director.** One page to print or to save as a PDF: what private data went to the cloud and whose, what the agents changed and who allowed it, when people stopped the agents, which rules became others, and whether the journal is intact ([The report of a month](../manager-page.md#the-report-of-a-month)).
- **The page speaks English.** The link «English» in its header opens the same page at `/en/`. The page of approvals is still in Russian.
- A change of a record that was refused before the record was read no longer has a column «Было» (was) with «пусто» (empty) in it: nobody had read the former values.

## The demo

- **The manager's page with nothing to install.** `go run ./scripts/showcase -serve 127.0.0.1:8087` opens it over the journal of a made-up office, in the browser alone, in Russian and in English: [The demo](../demo.md). The folder that it makes can be put on any site.

## Upgrading

- A manager's page that keeps its list in PostgreSQL moves its tables to version 8 at the first start.
- Where the page of approvals is on the machine, `install.sh --update` writes the section `approvals` to the servers that did not have it: the button stops agents at all of them. Their rules stay as they are, and nothing waits for a person that did not before. A server whose own settings list agents without an `owner` is named and left as it is.
- An esgate of v0.12.0 and earlier does not start with a route that has `labels`, nor with `max_local_requests`. Before you go back, take the chat off or give it a model of the office's own, and take the limit off with `--local-requests 0`.
- The first start of the new gateway still knows nothing of the conversations of before: its file begins with them.
