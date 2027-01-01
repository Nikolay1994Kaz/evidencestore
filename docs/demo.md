# The demo

[← README](../README.md) · [All pages](README.md)

The [manager's page](manager-page.md) over the journal of a made-up office, in your browser. You install nothing, there is no server behind it, and nothing that you do there leaves your computer.

![The demo in English: a dark bar on top says that the office is made up and the page is real, with a choice of who looks and a button that forges a record; under it stands the manager's page with the employees, the counts of requests to the cloud and to the office's own model, and the latest questions](assets/demo.png)

**On this page**

- [Open it](#open-it)
- [What to look at](#what-to-look-at)
- [What is real and what is made up](#what-is-real-and-what-is-made-up)
- [Put it on a site](#put-it-on-a-site)
- [Limits](#limits)

## Open it

You need [Go](https://go.dev/dl/) 1.26.12 or newer and a copy of the repository:

```sh
git clone https://github.com/Nikolay1994Kaz/evidencestore && cd evidencestore
go run ./scripts/showcase -serve 127.0.0.1:8087
```

Open `http://127.0.0.1:8087` in a browser on the same machine. The page is in Russian, and the link «English» in its header opens it in English. It loads 3 MB, writes the journal of two months, signs it and checks it. That takes a few seconds, and a dark bar on top says when it is done.

## What to look at

The office sells cable and lamps. Eleven people and an agent that works at night ask models in the cloud, a model of the office's own, a warehouse in PostgreSQL, a 1C base and a CRM.

1. **The five counts on top.** Most questions go to the cloud. What held something private went to the office's own model, or to the cloud with [labels](private-requests.md#labels-in-place-of-private-data) in place of it. Press the orange count: these few requests took a phone number to the cloud as it was. They were sent on an AI site, past the gateway, and the [browser extension](browser.md) told of them.
2. **A task of an agent.** Open a question of `ivanov` about prices. The card shows what he asked, each step of the agent, and the change in the warehouse. It touched more than 50 rows, so it waited until a person allowed it.
3. **The tab «Actions in databases».** Press «stopped»: one agent wanted to delete thousands of rows at once, and the rules allow 500. Another asked for 30% off the whole stock, and the director said no.
4. **The tab «Rules and people».** Who changed a limit, who took access from whom, and one edit of the file by hand, without a name.
5. **The tab «Monthly report».** The same month on one sheet, [for a director](manager-page.md#the-report-of-a-month). Print it, or save it as a PDF.
6. **«View as».** The head of Sales sees one department. An employee sees only what is their own. The code of the server decides that by the [users file](people-and-tokens.md), as in an office, and the page does not get the rest.
7. **«Forge a record».** In the journal's file one word of a record is changed after it was signed, as someone with access to the disk would do it. The page shows the record and says that the signature does not fit.

While the page is open, the office goes on working: every half a minute or so a new request comes on top.

## What is real and what is made up

| Part | What it is |
|---|---|
| The page and its server | Real. It is the code of `esview`, built for the browser: the lists, the counts, the search, the rights of whoever looks, and the check of each signature and of the chain |
| The receipts | In the format of the [gateway](gateway-receipts.md) and of the [servers](mcp-server.md), signed with Ed25519. The keys are made when you open the page |
| The people, the questions, the answers, the numbers | Made up. The dates move, so that the last month is always there |
| The gateway, the models, the databases | Not there. A program wrote the receipts that they would have written |

So the demo shows what a manager sees, and what the page proves about a journal. It does not show that the gateway and the servers do what they promise. For that, try them: [Quick start](quick-start.md).

## Put it on a site

```sh
go run ./scripts/showcase -o demo
```

The folder `demo` then holds plain files. Any web server can give them out, over HTTPS and from a folder of a site too. The program in them asks nothing from other sites.

On GitHub Pages the workflow [`showcase.yml`](../.github/workflows/showcase.yml) does it. In the settings of the repository, under *Pages*, set *Source* to *GitHub Actions*. From then on the workflow builds the demo, checks it in Chrome and publishes it each time the page changes on master. Its button *Run workflow* does the same at once. While Pages are off, it builds and checks, and publishes nothing.

## Limits

- It needs a browser of 2023 or newer: Chrome, Edge, Firefox 113 or Safari 16.4.
- Opened from the disk (`file://…`) it does not work: a browser does not let such a page read the files next to it. Use `-serve`.
- The office lives in the tab. When you load the page again, it is made anew: the same people and the same story, and what you forged is gone.
- It shows six hours ahead. After that nothing new comes until you load the page again.
- The [page of approvals](approvals.md) and the button that stops the agents are not in it. The report shows a stop that was.

## See also

- [The manager's page](manager-page.md): every word on it, and how to set it up
- [Quick start](quick-start.md): trials with the real programs
- [Testing](testing.md): what was checked, and how
