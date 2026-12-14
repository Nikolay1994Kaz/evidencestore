# On master since v0.8.0

[← README](../../README.md)

What the code on master has and the binaries of v0.8.0 do not. It comes with the next release; until then, build it from master ([Install](../../README.md#install)). The rest of the documentation describes master.

## The office server

- **On Windows in one run.** `install-server.ps1` installs the gateway, the manager's page and the collector of the receipts as services under their own accounts; `setup-client.ps1` points Claude Code and Codex on an employee's machine at the gateway ([In one run](../llm-gateway.md#in-one-run), [On the developers' machines](../llm-gateway.md#on-the-developers-machines)). With `-LocalModel` the installer writes the routes and the private check itself, and it checks the gateway's settings before the services start. `install-mcp.ps1` installs an MCP server for a database or for 1C as a service in one run and puts it on the page's tab of actions ([PostgreSQL: on Windows](../postgres.md#on-windows)); `setup-client.ps1 -Mcp` gives those servers to Claude Code and Codex on an employee's machine.
- **An employee's Windows machine with a double click: `essetup.exe`.** `esgate users add -setup`, `renew -setup` and `issue -setup-dir` write the person's file (the gateway's address, their token, the CA); next to it, the program asks Windows for administrator rights and does what `setup-client.ps1` does, with nothing to type ([On the developers' machines](../llm-gateway.md#on-the-developers-machines)). It is not signed.
- **On Linux in one run.** `install-server.sh` installs the gateway and the manager's page as systemd services under their own users, with the same parameters as on Windows; `install-mcp.sh` installs an MCP server for a database or for 1C ([On Linux](../llm-gateway.md#on-linux), [PostgreSQL: on Linux in one run](../postgres.md#on-linux-in-one-run)).
- **A certificate without a CA of your own: `esgate cert`.** It makes the server's certificate and the CA that issued it, and keeps no CA key ([In one run](../llm-gateway.md#in-one-run)).
- **The users file by commands: `esgate users add`, `renew`, `revoke`, `issue`, `list`.** A token is printed once and the file keeps its hash; a token can have a term. `issue` takes the people as a CSV, also as Excel saves it: `;` or tabs between columns, Windows-1251 or UTF-16, Russian column names ([Who sent it](../llm-gateway.md#who-sent-it-personal-tokens)).
- **A gateway on the network needs a users file**: without one it listens on a loopback address only.
- **Open WebUI names the employee.** An entry of the users file with `vouches` is a service that signs people in itself: with each request it names, in that header, the person by the `email` on their entry, and the gateway records the request under the person's login, with `via`; the service's token works only from the addresses in its `from`. Open WebUI's own requests (the title of a conversation, its tags) are marked by their `class`, and its headers do not go past the gateway. The databases (`esmcp`) do not read the service's header yet ([Open WebUI](../llm-gateway.md#open-webui)).
- **Limits on requests at once**, for the gateway as a whole and for one person (`max_requests`, `max_requests_per_person`), and for the page's API.
- **The gateway rotates its receipts file** (`rotate_mb`) and deletes a rotated file once the collector has sent it ([To the store](../llm-gateway.md#to-the-store)).
- **Metrics for Prometheus** from the gateway and the page (`metrics_listen`; [Monitoring](../monitoring.md)).
- **`esgate` and `esview` in the Docker image**, and the collector as a Windows service with a log of its own.

## What the gateway records and where it sends

- **Tool calls with their arguments.** The command a model asked to run, the file it asked to read: in the response receipt, with what the private check finds replaced by its kind ([The receipts](../llm-gateway.md#the-receipts)).
- **The private check finds less that is not private and more that is.** A time stamp or an order number is no longer a card number: a card number needs the first digits and the length of a payment system besides the Luhn check. A document marking is found as a word of its own, not inside «Политика конфиденциальности». A password on a YAML line without quotes (`password: …` in `compose.yaml`) is found. Of a connection string only the password is replaced in the receipt ([Private requests to a local model](../llm-gateway.md#private-requests-to-a-local-model)).

- **Rules: who may use which route, and how many requests a day.** A rules file (`policy` in the settings) names groups of people and departments, and for each route who may use it, with a limit a day and private requests sent to the local model. A request no rule lets through, or one over its limit, gets `403` and is recorded with what the person tried to send; every receipt names the rule that decided and the version of the file. The file is taken without a restart, and a broken one leaves the previous version in use. `esgate policy show` prints the rules and `esgate policy can` what they let a person do. A route marked `local` is the office's own model ([Rules](../llm-gateway.md#rules)).
- **People and groups from Open WebUI.** With `domain` on its line, the service that vouches for people names people who are not on the users list too, by an email of that domain: their name is the email before @, and an email of another domain, or a name already on the list, is refused. With `groups` and `group_ids`, the gateway reads the groups a person has in Open WebUI (`{{USER_GROUPS}}`, `{{USER_GROUP_IDS}}`), and a rules file names them in `service_groups`: the people of a group may use the cloud, everyone else the local model. Groups whose names have a comma or a `%` are not taken. The receipts name the groups and, for a person without an entry, their email ([People without an entry, and groups of Open WebUI](../llm-gateway.md#people-without-an-entry-and-groups-of-open-webui)).
- **The cloud for the chat.** An example of settings and rules for a chat in Open WebUI: the office's own model for everyone, the cloud for a group with 50 questions a day each (`configs/esgate.chat.example.json`, `configs/rules.chat.example.json`). Open WebUI's own requests (the title of a conversation, its tags, the follow-ups) go to the local model of a route with `private` and do not count against a limit, so a limit counts questions; their receipts have `task`. What is private goes to the local model, not to a refusal, also once the day's limit is reached ([The cloud for the chat](../llm-gateway.md#the-cloud-for-the-chat)).
- **Words for the people of the chat.** With `chat_language` (`en`, `ru`) and `chat_contact`, a person refused in Open WebUI reads one short sentence and whom to ask: the day's limit (with «ask our model» when the rules open it to them), a model not open to them, their account, the chat itself; the log and the receipt keep the details. With `chat_note`, a question the private check sent to the local model ends with a note saying that the office's model answered and why, by the kinds of what was found; the receipt keeps the model's answer as it came, with `note`. An example of Open WebUI's environment with a banner: `configs/open-webui.chat.env.example` ([What the chat's people are told](../llm-gateway.md#what-the-chats-people-are-told)).

## The manager's page

- **Personal tokens for managers, and departments.** A manager sees the requests of the employees whose department they are given; who looked at what goes to a view log.
- **An agent's task is one row.** The requests an agent makes for the steps of a task are folded under the person's question, with the tools and commands of those steps and how the task ended.
- **Search by commands.** With the list in memory, the search finds a request by what the model asked the tools to do: `git push`, a file name.
- **What agents did in the databases**, a second tab: the actions of agents in PostgreSQL and 1C from the receipts of `esmcp` and `esundo`, with the limit that stopped an action and the undo that reverted it ([What agents did in the databases](../llm-gateway.md#what-agents-did-in-the-databases)).
- **An error in words** («модель перегружена») with the API's own name for it in the card; an answer the gateway could not parse is marked as such and not shown as empty.
- **The office's own model is «Локально», and a request the rules refused is «Отказ».** A route marked `local` is no longer shown as «Облако»; a refused request is counted neither as cloud nor as local, nor among the person's errors, its card names the rule or the limit, and the page's API gives its `route` as `refused`. The card of a request that went to the cloud says whether its route checked it for private data. The tables of the list in Postgres move to version 3 at the first start ([For a manager](../llm-gateway.md#for-a-manager)).
- **The chat on the page.** A request that came through Open WebUI is marked «через чат»; a conversation is one row however many questions it holds; a service request of the chat that went to the local model is «Локально» with the reason «служебный запрос чата»; «Отказано» above the list counts the requests the rules refused and shows them at a click. The tables of the list in Postgres move to version 4 at the first start ([For a manager](../llm-gateway.md#for-a-manager)).

## The MCP server

- **`esmcp` for Windows**, as a service in the network mode: on the Windows server of 1C or next to a PostgreSQL on Windows ([On Windows](../postgres.md#on-windows)).
- **An action cut off in the middle is settled for every agent** at the next start, and the limits are counted from the gateway's state next to its key, not by reading the receipts file again.

## The store

- **A start past damaged records, on the operator's word**, and a search that finds the next whole record after a damaged place ([A damaged record](../copy-and-witness.md#a-damaged-record)).

## Fixed

- `esgate users add -sees "Отдел продаж"` wrote two departments, «Отдел» and «продаж», and the manager saw no one: a space is now part of a department's name.
- The installer for Windows no longer takes a data folder that belongs to another account.
- The local model's answer no longer keeps a private value of the question that it repeats in a form the check does not find by itself: the password of a connection string without the string, or a value cut off in the middle. A value found anywhere in a request that goes to the local model is now replaced wherever the question's text, the answer or the arguments of a tool repeat it ([Private requests to a local model](../llm-gateway.md#private-requests-to-a-local-model)).
- A task of Claude Code 2.1.340 is one row on the manager's page again: the «Tool loaded.» it puts next to the results of its tools no longer counts as the person's text.
- A demo whose store could not start says so and prints the store's log, instead of failing at its first call to the store.

## Not done

Listed where they belong: [Limits](../llm-gateway.md#limits) of the gateway, [what the tab of actions does not show](../llm-gateway.md#what-agents-did-in-the-databases), [What is not there yet](../1c.md#what-is-not-there-yet) for 1C, and [Known limitations](../limitations.md).
