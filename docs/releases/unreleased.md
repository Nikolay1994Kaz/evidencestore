# On master since v0.11.0

[← README](../../README.md) · [All pages](../README.md)

What the code on master has and the programs of v0.11.0 do not. It comes with the next release; until then, [build it from master](../development.md#build). The rest of the documentation describes master.

**The databases know who asks in the chat**

- `esmcp` now takes the chat's token as the gateway does. The chat names the person with each call, and the call goes under that person: their name, the rules of their department, their own limits, with `"via": "webui"` in the receipt. One connection in Open WebUI serves everybody. Before, each person needed a connection of their own. What a person does from the chat and from Claude Code with the same token counts together ([The databases in the chat](../chat.md#the-databases-in-the-chat)).
- **What changes after the upgrade.** An entry with `vouches` no longer comes in as itself. If you gave the chat a database and rules under its own name, its calls now go under the people it names, by their rules, and a call in which it names nobody gets `403`. See what is open to whom with `esgate policy can -config FILE -name webui` and with the name of a person.
- A person who is not on the users list gets no database, also where `domain` lets them ask the models.
- Whoever asked in the chat cannot approve the change themselves: the request stands under their own name.
- The manager's page, the page of approvals and the alerts say that a call came through the chat. `esmcp -check` names the people whom the chat can bring in, and those it cannot because they have no email on the list.
- Access that you take away also stops the calls that already wait in the queue of that person, and a rule for `"*"` no longer covers somebody who has just left the list.
- `client` in a receipt is the program that sent this very call. When one person had two programs open, it could be the other one.

**The chat works: an assistant with your databases**

- `sudo ./install-chat.sh --database pg-shop` puts an assistant into the chat's list of models. An employee writes a task in plain words, and the assistant takes the steps itself: it finds the records, changes them, waits for an approval, checks and answers. Everything goes under that employee's name, with the rights of their department and with a receipt. The server may be a PostgreSQL database, 1C or a system with an HTTP API, and there may be several. The model may be your own or one of the cloud (`--agent-model`). `--no-database` takes a server off ([The databases in the chat](../chat.md#the-databases-in-the-chat), [How the agent works](../chat.md#how-the-agent-works)). In the answers file of `install.sh` it is `databases` in `[chat]`.
- The installer checks whether the model can work with tools, with training tasks through the gateway, and warns if it cannot. `install-chat.sh --check-agent ID` and the new `esgate check-agent` do it at any time ([Not every model can](../chat.md#not-every-model-can)).
- **A task of the assistant is one question of the day.** The requests that only bring the model the results of tools no longer count toward the limit of a rule (`--cloud-limit`), up to 30 for each question. Before, a task of nine steps used up ten of fifty. This is for the chat only; with a personal token every request counts, as before. The receipt has `uncounted` in place of `count`. The setting is `chat_steps`, and `0` counts them all.
- **"Try again" no longer changes the data twice.** When a person has the answer made anew, or corrects the question, the model goes through all its steps again. "Raise the price by 10 %" raised it twice. Now the server refuses the second change with the cause `asked-again` and says what is done already. It is the same when a colleague does it in a conversation that they share.
- A question to the assistant does not go to the model when none of its systems is open to the person or answers: the model would make the answer up. The person reads why. If only some are missing, a line under the answer names them.
- Open WebUI now stops after 30 rounds of tools for a question (`--agent-steps`); its own limit is 1024. This holds also for the chat's own tools (`--builtin-tools`).
- `esgate users set -name ivanov -email ivanov@office.example -department Sales` changes the email and the department of a person who is on the list. The token stays the same. Before, this was an edit of the file by hand.
- The first message of a second conversation no longer waits until a long call of the first one ends. The chat gave up after 10 seconds and said that the database could not be reached.
- The manager's page shows an action whose result never reached the model, because the person pressed "stop", under the question that asked for it.

**The chat's page and its installer**

These concern a chat of v0.11.0 too. They take effect with the next run of `sudo ./install-chat.sh`.

- **The chat is Open WebUI 0.14.3 now.** The versions before it have known security holes. A chat that is installed stays on its version until you move it, and the installer and `install.sh --status` say so: make [a copy of the server](../backup.md), then `sudo ./install-chat.sh --image ghcr.io/open-webui/open-webui:v0.14.3`. Accounts, conversations and the assistant stay, and people sign in once more. There is no way back to the version before, because the new one changes the chat's database ([Update Open WebUI](../chat.md#change-update-and-remove)).
- **Two things that Open WebUI can do are off.** It can save a page that a model has written and open it again, with a policy of its own instead of the chat's, so the company's data could leave with its pictures. And with the program Tether on their machine a person could add a model to the chat and ask it past the gateway ([The chat in one run](../chat.md#the-chat-in-one-run)).
- **The chat lets only its own page read it.** Before, a page of another service on the same machine or the same domain could read the conversations of a person who was signed in.
- **An answer can no longer carry the company's data away by itself.** Open WebUI shows an answer as a page: the browser loads its pictures and runs the scripts of a page inside it. A sentence hidden in a record or in a document could make the model write a picture whose address holds a customer's phone, and a stranger's server got it while the person only read. Now the page loads from the chat's own server only and runs only its own scripts. **What people will notice:** a picture from another site is not shown in an answer, and a page that the model has written is shown without its scripts. Charts, diagrams, formulas and Python work as before ([What an answer can load](../chat.md#what-an-answer-can-load)). An Open WebUI that you set up by hand needs one line more: [the example file](../../configs/open-webui.chat.env.example) has it.
- **Nobody becomes the chat's administrator by coming first.** When the first start of a chat failed halfway, the service came up later by itself, without an administrator, and Open WebUI gives that role to the first person who opens the page. Now such a chat starts only with the administrator you have named, and otherwise not at all. **Look at the list once after the upgrade:** in the chat, Settings > Users, everybody with the role "admin" has to be somebody you know.
- The password of the first administrator is not lost when the first run breaks off. The next run shows it, and until it is changed it stays in a file that only root can read.
- A run that is refused or breaks off leaves everything as it was. Before, the rules, the users list and the token of the chat were changed already. The gateway then did not start after the next reboot, or the cloud stayed open to the former group although the last lines named the new one.
- A run that asks for another group or limit of the cloud says so and stops when the gateway's rules were changed by hand. Before, it ended well and changed nothing.
- The chat comes back when Docker was stopped and started, as an update of the package does.
- A new `--local-model-key` reaches the gateway at once. Before, it went on with the former key until its next restart.
- `install.sh` with an answers file no longer asks for the chat's key files that you have deleted after the installation.

**People sign in to the chat with the company's account**

- `sudo ./install-chat.sh --sso google --sso-client-id ID --sso-secret FILE` lets people in with their account in Google Workspace. `--sso microsoft --sso-tenant TENANT` does the same with Microsoft 365, and `--sso oidc --sso-url URL` with an OpenID Connect server of your own. Nobody makes accounts by hand any more: a new person of the company's domain comes in at once, others are refused, and accounts made earlier open to the same email. The installer first tries the sign-in, then closes the chat's passwords and ends the sign-ins opened with them. A sign-in now lasts a day, not four weeks. `--no-sso` opens the passwords again. Accounts that people had registered themselves and nobody had approved are deleted then, and after `--no-sso` the old password of a self-registered account opens it no more. In the answers file of `install.sh` these are `sso`, `sso_client_id`, `sso_secret_file`, `sso_tenant` and `sso_url` in `[chat]` ([Sign in with the company's account](../chat.md#sign-in-with-the-companys-account)).
- `--no-domain` is for a company without a domain of its own. A person with a mailbox at gmail.com can sign in, waits for approval in the chat, and asks only when they are on the users list.
- **A public mail service is no longer taken for the company's domain.** The installer took the domain from the administrator's email. With an administrator at gmail.com the gateway let in anybody with a mailbox there who had an account in the chat. Now such a domain is left out by default, and `--domain gmail.com` and `esgate users add -domain gmail.com` are refused. A list that has such a domain already works as before. **After the upgrade run `esgate -config FILE -check`:** it warns if yours does.
- `esgate users revoke` says when the chat still lets the person ask the models, by the domain of their email, and what to do there.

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

**A copy of the office server, and a server from the copy**

- `sudo ./install.sh --backup /mnt/backup` makes a copy of the whole office server and sets up one every night: the people and their tokens, the rules, the keys, the certificate, the receipts, the approvals, the evidence store on this machine, the accounts, conversations and documents of the chat. The gateway and the pages work on while it is made. Each copy is read back and checked before it gets its name, and `--password-file` encrypts it. The last 14 stay (`--keep`). What the settings name and the copy does not have is listed each time. When the disk of the copies is not mounted, no copy is made in its place.
- `sudo ./install.sh --restore FILE` makes a clean machine the server of the copy. It asks for the password of the copy, and the employees change nothing: the address, the tokens and the certificate are the same. A damaged file, a wrong password or a machine that has evidencestore already stops it before anything is placed. At the end it prints what is left for you, with the commands ready to run, and keeps the list in a file. A connection that breaks does not stop it, and one log or server that cannot go on does not hold the others.
- `sudo ./install.sh --status` says when the last copy was made and whether it is whole. When a copy fails or is killed at night, those whom the gateway tells about incidents get a message. `--status` and `--update` also name a part of the office whose settings are there and whose service is not. `--update` leaves a service off that you turned off with `systemctl disable --now`.
- The wizard asks for the folder, and the answers file has a section `[backup]`. All of it: [Back up the office server](../backup.md). On Windows there is no command yet, but the page now says [which folders to copy](../install-windows.md#copies).

**After a restore: the journal says so**

- The first receipt of each journal on the restored server is a mark: this server comes from a copy of that time, and the copy ends at that receipt. Before, a server brought back by hand went on with numbers that the evidence store already had, and that looks like a forgery. The manager's page, `esreceipt verify`, the store's log and `esverify` name the restore, and a new metric counts it, `evidencestore_gateway_restored_total` ([After a restore from a copy](../receipts.md#after-a-restore-from-a-copy)).
- An approval given before the failure does not work after the restore, because the lost server may have made that change already. The agent asks again, and the page of approvals says that the same was asked before, however long ago. For a week it also says from which copy the server came.
- `esreceipt restored` writes the mark, and `escollect -restored` takes a collector's folder from a copy to the store again. `install.sh --restore` runs both. By hand you need them for a server that was not set up by `install.sh`. A collector whose folder came from an old copy used to stop for good. Now its error names the way out. Lines written since the copy get new numbers and are not taken for delivered ones.

**Upgrade a store on another machine first.** A store of an earlier release takes the mark too, but calls it a broken chain and does not say why. So does an earlier `esverify`.

**`esgate`**

- **A model API that sends a request on to another address (HTTP 3xx) no longer gets the client there.** Open WebUI and other clients follow such an answer by themselves, past the gateway, with the question, the token and the person's email. Now the client gets `502`, the receipt says `upstream-redirected`, and the log names the address. If an API of yours has moved, write its new address into `upstream`.
- The office's own model can answer while the cloud does not. A route with `"when_down": "local"` sends its requests there when the API cannot be reached, breaks off or refuses. Nobody sees the error: the gateway asks the cloud again by itself, for a question of the chat once and for a request of Claude Code or Codex for up to 20 seconds, and then the office's own model answers. In the chat a note says so. A conversation of an agent stays with that model. An overloaded model does not take the other models of the route with it. The receipts, the manager's page, `/metrics` and the alerts say when it happened and why ([When the cloud does not answer](../llm-gateway.md#when-the-cloud-does-not-answer)).
- New metrics: `esgate_cloud_down` and `esgate_down_to_local_total`. With `notify`, a message comes when an API, or one model of it, has not answered for a minute, and when it answers again. Both work without `when_down` too.
- A request over a connection that went silent no longer hangs for a quarter of an hour: the gateway notices in about 30 seconds. One case is left, with an API that speaks only HTTP/1.1 ([Limitations](../limitations.md)).
- A request that met a connection the API was just closing, or had closed before anybody used it, goes out again over a new one. Before, the client got `502`.
- **Private data that may have gone to the cloud raises an alert.** When the gateway has begun to send a request and the connection breaks off before an answer, the cloud may have got it. Before, the receipt said `upstream-unreachable`, as if there had been no connection, and nobody was told. Now the receipt says `upstream-broke-off`, the request counts as private data in the cloud, and the alert and the manager's page say that it may have gone. A program of yours that reads the receipts should know the new word ([Why there was no answer](../gateway-receipts.md#why-there-was-no-answer)).
- A client that leaves before the gateway has a connection to the model API no longer raises such an alert, because nothing was sent. The receipt says `not-forwarded`, before it was `client-gone`.
- **The gateway takes requests from the moment it starts.** At the start it reads the receipts of the day, for the limits and the task numbers, and it opened its port only after that. With 43,000 receipts everybody got a refused connection for 3 to 7 seconds. Now the port is open at once, and a request that comes meanwhile waits for its answer. The reading takes about a second ([Change a setting](../gateway-settings.md#change-a-setting)).

**Graphs**

- `install-monitoring.sh`, new on Linux: Grafana with four ready pages in English or Russian, over the numbers that every program gives. They show the office at a glance, the requests to the models, the actions of agents and the evidence store. The period, the breakdown and the query of a graph can be changed on the screen. `install.sh` asks about the graphs, and `[monitoring]` in the answers file sets them up ([Graphs](../graphs.md)).
- `install-monitoring.sh --pages-only` switches the pages of numbers on and writes the list of targets for a Prometheus of your own.

**Metrics**

- `esmcp` and `esapprove` have a `/metrics` page, with the setting `metrics_listen`: the calls and their time, the changes by outcome and cause, the rows changed and read, the requests that wait for a person and for how long.
- The gateway also counts the answers by status, the time people wait for one, and the tokens. The gateway, the servers and the store say how much of their disk is free.
- New [alert rules](../monitoring.md#alert-rules-for-prometheus) for Prometheus: a server or the page of approvals that does not run, an outcome nobody knows, a request that waits for over an hour, a disk that fills up.
- Every counter is on its page from the start of the program, as zero. Before, a counter with a label came only with its first event, and `increase()` of Prometheus did not see that event. **Replace alert rules that you copied from the documentation of an earlier release.** They take a counter that appears for an event, so they would fire for ten minutes after each start.
- `esgate_private_to_cloud_requests_total` counts a request with private data once, however many kinds it holds. `esview_action_receipts_not_intact` says that a receipt of a server was changed or removed.

**The collector**

- A new source no longer falls silent when the store does not answer at its first start. Before, it stopped for good, and where one collector reads several sources, the others worked on and nothing showed it. Now it waits for the store and begins by itself. What was written meanwhile comes too, also without `from_start`: the place where the source begins is decided when it starts. An error that does not pass by itself, such as a wrong key or `403`, still stops it at once ([Collector](../configuration.md#example-of-the-collectors-file)).
- The installers and `install.sh --status`, `install.cmd -Status` name a source that has sent nothing to the store yet, with the reason in the log. The service of its collector runs, so `not running` no longer says it.

**The manager's page**

- A request that the office's own model answered in place of the cloud has the reason «облако не отвечало» and a link to the attempt before it. A page that keeps its list in PostgreSQL moves its tables to version 7 at the first start. An older `esview` does not open them after that.
- The tab of actions says who acted. Under the name of a person whose agent came with the personal token stands «действовал агент этого человека».
- **A person always sees their own agents.** The requests and the actions of an agent that has a token of its own stand under its own name. A manager who does not see their own department, and a person who sees only themselves, did not find them on the page. Now everybody sees the agents that they answer for (`owner`), on this page and on the page of approvals. Whose changes a person may allow has not changed: never those of their own agent ([Who sees what](../manager-page.md#who-sees-what)).

**The installers**

- `install-chat.sh` sets `when_down` when it adds the cloud to a chat. For a chat that has its cloud already, give `--local-when-down`.
- `install-server.sh` and `install-mcp.sh` ask the programs they bring before they stop anything. When a program does not know a setting of the installed release, they name it and stop nothing. **Going back to v0.11.0** needs some settings taken off first: [Going back](../upgrade.md#from-a-later-release-to-v0110).
- `install-server.sh --local-when-down` and `install-server.ps1 -LocalWhenDown on` turn it on for the routes of Claude Code and Codex. `install.sh` and `install.cmd` ask about it; in the answers file it is `when_down` in `[model]`.
- The chat finds servers by names that only the machine's `/etc/hosts` knows. Before, its container did not see that file.
- `install.sh --bin DIR` no longer fails at the step of the chat.
- `install-store.sh --database` stops at a database with `wal_level=replica` and says what to set. The run after that finished the work, but it did not restart the collector of the receipts. The receipts of `esundo` then did not come to the store until that collector started again, and nothing said so. Now that run restarts it. An office where this has happened needs nothing but the upgrade: the receipts come from the first one on.

**`esmcp`, PostgreSQL**

- A machine that loses its power or its network in the middle of an action no longer holds the rows of that action for five minutes. PostgreSQL now notices the loss about 30 seconds after the running statement ends ([When the server's machine vanishes](../mcp-server.md#when-the-servers-machine-vanishes)).

**`esmcp`, all systems**

- When an action that was cut off fills the window of the limits, the refusal and the alert name that action. Before, they told the agent to ask for a higher limit.
- Every refusal names the number of its receipt: `action … was refused: …`. Before, a refused read did not, and the manager's page said that the model had not heard of the refusal.

**The logs of the services**

- **Whoever reaches a port can no longer fill the disk with lines of the log.** This holds for the gateway, the manager's page, the page of approvals, `esmcp`, the store and the witness. Of requests without a valid token, and of connections that break off or break the protocol before a request, the first 20 in a minute are written, and the rest are counted in one line. Before, only the gateway did this, and only for requests. Everywhere else each of them was a line, and one connection over HTTP/2 could write about 20 MB of log in a second without a token.
- People and agents that a service knows and turns away, such as those with a token past its term, have a count of their own.
- What the other side sent is cut at 400 bytes in these lines. Before, one request to the manager's page or to the page of approvals, with a path of 1 MB and no token, left a line of 4 MB.
