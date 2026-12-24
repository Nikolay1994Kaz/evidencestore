# Describe a system of your own

[← README](../README.md) · [All pages](README.md)

[`esmcp`](mcp-server.md) connects an agent to a system with an HTTP API by a description: a JSON file that names the requests the server may send, the fields the agent sees and the fields it may change. No code is needed.

This page is for the developer who writes such a file. How to set up the server, and what it promises, is on the page [A system with an HTTP API](http.md). Descriptions of seven systems are ready there; look at them for more examples.

On this page:

- [What the API must have](#what-the-api-must-have)
- [A description step by step](#a-description-step-by-step)
- [The complete file](#the-complete-file)
- [Try it](#try-it)
- [Reference](#reference)
- [Common mistakes](#common-mistakes)
- [Limits of the format](#limits-of-the-format)

## What the API must have

| What | Why |
|---|---|
| JSON in the requests and in the answers | The server reads nothing else |
| The key in a header or in the path of the address | A key in the query or in the body cannot be sent |
| A request that reads one record by its number | The server reads the record before and after every change |
| A request that changes one record | One call changes one record |
| A clear sign that a change is made: a code, or better a value in the answer | By this sign the server knows the outcome |

Have the documentation of the API at hand, and a real answer for each request.

## A description step by step

The example is a small CRM at `https://crm.office.example/api`. Its deals have a number, a title, a stage and a sum. From step 2 on, only what is new in the file is shown.

### Step 1. Read one record

The CRM answers `GET deals/410` with

```json
{"data": {"id": 410, "title": "Office chairs", "stage": {"code": "WORK"}, "sum": "1000000.00", "phone": "+7 700 000 0000", "version": 7}}
```

The description of this request:

```json
{
  "name": "crm",
  "about": "The deals of our CRM. A stage is NEW, WORK or WON.",
  "headers": {"Authorization": "Bearer {token}"},
  "tools": {
    "get_deal": {
      "kind": "read",
      "about": "Read a deal by its number.",
      "args": {"id": "integer"},
      "request": {"method": "GET", "path": "deals/{id}"},
      "result": "/data",
      "show": {"id": "/id", "title": "/title", "stage": "/stage/code", "sum": "/sum"}
    }
  }
}
```

- `about` is told to the model. Write there what the model has to know.
- `{token}` comes from a file that [the settings](http.md#settings-of-the-section-http) name in `secrets`.
- `{id}` is the argument that the agent gives.
- `result` is the place of the record in the answer, and `show` names the fields the agent sees. A place is a JSON Pointer: `/data/id`, `/items/0`.

The agent gets

```json
{"id": 410, "stage": "WORK", "sum": "1000000.00", "title": "Office chairs"}
```

The phone is not there, because `show` does not name it.

### Step 2. Find records

Add a tool that gives a list:

```json
{
  "tools": {
    "find_deals": {
      "kind": "read",
      "about": "Find deals, 50 on a page.",
      "args": {
        "stage": {"type": "string", "enum": ["NEW", "WORK", "WON"], "optional": true},
        "page": {"type": "integer", "optional": true}
      },
      "request": {"method": "GET", "path": "deals", "query": {"stage": "{stage}", "page": "{page}", "per_page": "50"}},
      "result": "/data",
      "more": "/next",
      "show": {"id": "/id", "title": "/title", "stage": "/stage/code"}
    }
  }
}
```

- An `optional` argument that the agent does not give is not sent.
- `more` says how to tell that the system has more records: here the answer has something at `/next`. The agent then reads `truncated`, and is told not to count by this list. Without `more` an agent that got one page would call it everything.

### Step 3. Change a record

```json
{
  "tools": {
    "update_deal": {
      "kind": "update",
      "about": "Change the title or the sum of a deal.",
      "read": "get_deal",
      "args": {
        "id": "integer",
        "fields": {"title": "string", "sum": "number"}
      },
      "request": {"method": "PATCH", "path": "deals/{id}", "body": {"title": "{fields.title}", "sum": "{fields.sum}"}},
      "ok": {"/data/id": "{id}"}
    }
  }
}
```

- `args.fields` names the fields the agent may change. It cannot change any other.
- `read` is the tool that gives the record before and after the change. It has to show every field of `fields`. Let it show the number of the record too: then the server checks that it changes the record it has read.
- `ok` is the sign of success: the answer has the number of the deal at `/data/id`.
- If the agent gives only the sum, only the sum is sent.
- The server adds the argument `reason` by itself: the agent has to say why it makes the change.

### Step 4. Say how the system refuses

Add these keys next to `headers`:

```json
{
  "error": "/error/message",
  "refused": {"/error/code": ["QUOTA"]},
  "key_refused": {"X-Auth-Status": ["denied"]}
}
```

- `error` is where the words of a refusal stand. They are all that the agent, the receipt and the alert get of it. Without `error` they get only the code, and nobody knows why the system refused.
- `refused` names values that mean «not done» with any code, also with a 503.
- `key_refused` is for a system that does not answer 401 to a wrong key: see [below](#a-key-the-system-does-not-accept).

### Step 5. Protect a change by somebody else

The deals of this CRM have a version. Send it back with the change, and the CRM itself refuses the change if somebody has edited the deal meanwhile. In `update_deal`:

```json
{
  "tools": {
    "update_deal": {
      "version": "/version",
      "request": {"method": "PATCH", "path": "deals/{id}", "body": {"title": "{fields.title}", "sum": "{fields.sum}", "version": "{version}"}}
    }
  }
}
```

`version` is a place in the record that `get_deal` reads. It does not have to be in `show`.

### Step 6. A status that changes by a transition

Many systems do not take a new status. They take the number of a transition that leads to it. Give the transitions a tool of their own, and let the server find the right one:

```json
{
  "tools": {
    "list_moves": {
      "kind": "read",
      "about": "The moves the deal has now, and the stage each leads to.",
      "args": {"id": "integer"},
      "request": {"method": "GET", "path": "deals/{id}/moves"},
      "result": "/data",
      "show": {"move": "/id", "stage": "/to/code"}
    },
    "move_deal": {
      "kind": "update",
      "about": "Move a deal to another stage.",
      "read": "get_deal",
      "args": {
        "id": "integer",
        "fields": {"stage": {"type": "string", "enum": ["NEW", "WORK", "WON"], "expect": true}}
      },
      "find": {"in": "list_moves", "by": {"stage": "{fields.stage}"}, "take": "move"},
      "request": {"method": "POST", "path": "deals/{id}/moves", "body": {"move": "{found}"}},
      "ok": {"status": 204}
    }
  }
}
```

- `expect` says that the request does not name the field, but changes it.
- `find` looks in the list of `list_moves` for the one item whose `stage` is the stage the agent gave, takes its `move`, and sends it as `{found}`. If there is none, or more than one, nothing is sent.

## The complete file

```json
{
  "name": "crm",
  "about": "The deals of our CRM. A stage is NEW, WORK or WON. The stage is changed with move_deal.",
  "headers": {"Authorization": "Bearer {token}"},
  "error": "/error/message",
  "refused": {"/error/code": ["QUOTA"]},
  "key_refused": {"X-Auth-Status": ["denied"]},
  "tools": {
    "get_deal": {
      "kind": "read",
      "about": "Read a deal by its number.",
      "args": {"id": "integer"},
      "request": {"method": "GET", "path": "deals/{id}"},
      "result": "/data",
      "show": {"id": "/id", "title": "/title", "stage": "/stage/code", "sum": "/sum"}
    },
    "find_deals": {
      "kind": "read",
      "about": "Find deals, 50 on a page.",
      "args": {
        "stage": {"type": "string", "enum": ["NEW", "WORK", "WON"], "optional": true},
        "page": {"type": "integer", "optional": true}
      },
      "request": {"method": "GET", "path": "deals", "query": {"stage": "{stage}", "page": "{page}", "per_page": "50"}},
      "result": "/data",
      "more": "/next",
      "show": {"id": "/id", "title": "/title", "stage": "/stage/code"}
    },
    "list_moves": {
      "kind": "read",
      "about": "The moves the deal has now, and the stage each leads to.",
      "args": {"id": "integer"},
      "request": {"method": "GET", "path": "deals/{id}/moves"},
      "result": "/data",
      "show": {"move": "/id", "stage": "/to/code"}
    },
    "update_deal": {
      "kind": "update",
      "about": "Change the title or the sum of a deal.",
      "read": "get_deal",
      "args": {
        "id": "integer",
        "fields": {"title": "string", "sum": "number"}
      },
      "version": "/version",
      "request": {"method": "PATCH", "path": "deals/{id}", "body": {"title": "{fields.title}", "sum": "{fields.sum}", "version": "{version}"}},
      "ok": {"/data/id": "{id}"}
    },
    "move_deal": {
      "kind": "update",
      "about": "Move a deal to another stage.",
      "read": "get_deal",
      "args": {
        "id": "integer",
        "fields": {"stage": {"type": "string", "enum": ["NEW", "WORK", "WON"], "expect": true}}
      },
      "find": {"in": "list_moves", "by": {"stage": "{fields.stage}"}, "take": "move"},
      "request": {"method": "POST", "path": "deals/{id}/moves", "body": {"move": "{found}"}},
      "ok": {"status": 204}
    }
  }
}
```

## Try it

1. Write [the settings of the server](http.md#setting-it-up) with this section, and the rules of its `service`:

   ```json
   {
     "http": {
       "description": "/etc/esmcp/crm.json",
       "base_url": "https://crm.office.example/api",
       "secrets": {"token": "/etc/esmcp/crm.token"}
     }
   }
   ```

2. Check the file. The command does not contact the system:

   ```sh
   esmcp -config /etc/esmcp/esmcp.json -check
   ```

   After the rules it prints every tool with its request:

   ```text
   system crm, sha256 <SHA-256 of the description>
     the key is not accepted when the answer has X-Auth-Status: denied
     find_deals (page integer (may be left out), stage string (may be left out)): reads GET deals?page={page}&per_page=50&stage={stage}, and the agent sees id, stage (/stage/code), title; there are more records when /next has something
     get_deal (id integer): reads GET deals/{id}, and the agent sees id, stage (/stage/code), sum, title
     list_moves (id integer): reads GET deals/{id}/moves, and the agent sees move (/id), stage (/to/code)
     move_deal (id integer): changes stage string (expected, not sent) with POST deals/{id}/moves {"move":"{found}"}; made when the code is 204; checked with get_deal; {found} is move of list_moves, where stage is {fields.stage}
     update_deal (id integer): changes sum number, title string with PATCH deals/{id} {"sum":"{fields.sum}","title":"{fields.title}","version":"{version}"}; made when /data/id is {id}; checked with get_deal
     address https://crm.office.example/api
     token is read from /etc/esmcp/crm.token
   ```

   If a line says that an argument is `sent as the agent gives it`, the server cannot check this argument against the record. If it names the record, add it to the `show` of the reading tool.

3. Start the server, and ask an agent to read a record you know. Compare each field with the system.
4. Ask for a list that is longer than one page. The agent has to say that there are more records.
5. Take a record of your own. Change one field and change it back. Look at the record in the system each time.
6. Make a change that the system must refuse. The agent has to repeat the words of the system, not only a code.
7. Put a wrong key into the file of the key, and search for something that is there. An empty list without an error means that you need [`key_refused`](#a-key-the-system-does-not-accept).

A change of the description takes a restart of the server. A key in its file does not.

## Reference

The server checks the whole file at start and with `-check`, strictly. An unknown word, a key written twice, a field that is changed and not read back, or an argument that goes nowhere is an error, and the message names its place.

### The file

| Key | Type | Default | What it does |
|---|---|---|---|
| `name` | 1–64 lowercase letters, digits, `.` `_` `-` | required | The name of the system. It is in the receipts |
| `about` | text, up to 4,000 bytes | none | What the model has to know about the system |
| `headers` | names and texts | none | Headers of every request. `{name}` in them comes from `secrets` or `values` of the settings |
| `error` | a place, or a list of places | none | Where an answer has the words of a refusal |
| `refused` | place and list of values | none | Values that mean «not done» with any code. For every tool that changes |
| `key_refused` | header and list of values | none | The sign that [the key is not accepted](#a-key-the-system-does-not-accept) |
| `tools` | 1 to 64 tools by name | required | A name has lowercase letters, digits and `_`. The names `actions`, `undo_preview` and `undo_apply` are the server's own |

### Every tool

| Key | Type | Default | What it does |
|---|---|---|---|
| `kind` | `read` or `update` | required | Whether the tool reads or changes. `create` and `delete` are refused |
| `about` | text, up to 4,000 bytes | a general sentence | What the tool is for, told to the model |
| `args` | names and types | none | [The arguments](#arguments-and-fields). In a tool that changes, `fields` in it names the fields that may be changed |
| `request.method` | `GET` or `POST` to read; `POST`, `PUT` or `PATCH` to change | required | – |
| `request.path` | text | required | The path under `base_url`, without a slash at the start and without `?` |
| `request.query` | names and texts | none | The parameters after `?` |
| `request.headers` | names and texts | none | Headers of this request |
| `request.body` | JSON | none | The body. A `GET` has none |
| `error` | as in the file | that of the file | For this tool, in place of that of the file |

The server sends `Accept: application/json` and, with a body, `Content-Type: application/json; charset=utf-8`. A header of the same name in the description replaces them.

### A tool that reads

| Key | Type | Default | What it does |
|---|---|---|---|
| `result` | a place | the whole answer | Where the answer has the record, or the list of records |
| `show` | list of names, or names and places | required | What the agent sees. The places count from the record |
| `more` | a place, or a number | none | How to tell that a list is not complete: a place that has something when there are more records, such as `/nextPageToken`, or how many records make a full page, such as `50` |

An agent gets at most `max_rows` records of its [rule](rules.md). The answer says `truncated` when there are more, and also when `more` says so. The server does not ask for the next page itself: give the tool an argument for it.

### A tool that changes

| Key | Type | Default | What it does |
|---|---|---|---|
| `read` | the name of a tool that reads | required | It gives the record before and after the change. It has to show every field that may be changed. An argument that it shows under the same name (`id` and `ID` are one) must be the same in the record, or nothing is sent |
| `ok` | places and values, or `{"status": 204}` | required | The sign that the change is made, all of it together: a value in the answer (`{"/result": true}`), the value that must come back (`{"/id": "{id}"}`), or the code |
| `version` | a place in the record | none | A value that goes back with the change as `{version}`, in the query, the body or a header: the version of the record, the currency of a price, or the inner id of a record that people know by its number |
| `refused` | as in the file | that of the file | For this tool, in place of that of the file |
| `find` | `in`, `by`, `take` | none | What the server looks up before the change and sends as `{found}`: in the list of the tool `in`, the one item that has the values of `by`; `take` names the field it takes |

**Prefer a value to a code in `ok`.** A code of 200 is also what a proxy answers, or a page that says that the system is under maintenance.

**`find` needs a complete list.** If `more` says that the list was cut, nothing is sent.

### Arguments and fields

A type is `string`, `integer`, `number`, `boolean` or `date` (`YYYY-MM-DD`). Write it alone (`"id": "integer"`), or as an object with `type` and any of the words below, such as `{"type": "string", "pattern": "[A-Z]+-[0-9]+", "about": "Such as SUP-15."}`:

| Word | Where | What it does |
|---|---|---|
| `about` | both | Told to the model |
| `enum` | both | The only values taken |
| `pattern` | both, strings | A regular expression for the whole string |
| `as` | both, numbers | `"string"`: the number is sent in quotes |
| `optional` | arguments | `true`: the agent may leave it out. `"part"`: the same, and [the text or the object around it](#what-is-not-sent) goes with it |
| `null` | fields | `true`: the field may be emptied. The agent gives `null`, and `null` is sent in place of the value. The person who allows the change sees an empty new value |
| `absent_when_empty` | fields | `true`: the system leaves the field out of the record when it is empty |
| `expect` | fields | `true`: the request does not name the field, but changes it, such as the status after a transition |

- **Every field is optional.** The agent names only those it changes. Two kinds have to be in every call: a field with `expect`, and a field that `find` looks by. The request changes such a field in any case, and a person who allows the change sees only what is named.
- **A field with `expect` must be tied to what is sent**, by `find` or by an `enum` of one value. Otherwise a person would allow the word of the model.
- **Give a transition a tool of its own**, without other fields.
- **The names `reason`, `approval`, `version` and `found`** are the server's own.

### Values in a request

| Name | Where | What it is |
|---|---|---|
| `{id}` | path, query, body, `ok` | The argument `id` |
| `{fields.sum}` | query, body | The new value of the field `sum` |
| `{fields}` | body | All fields the agent gave, as one object |
| `{version}` | query, body, headers | The value at `version` of the record |
| `{found}` | path, query, body | What `find` found |
| `{token}` | headers | A name from `secrets` or `values` of the settings |

- **In a path** a value is one part of it: letters, digits and `_ . ~ @ + = -`, up to 200 characters. The argument cannot be optional.
- **Free text of the model** is taken only as a whole value, not as a part of another text, where it could change the meaning of the rest. With `enum` or `pattern` it may be a part.

### What is not sent

What the agent did not give is left out of the request:

- **A field**, with the object or the item of a list it stands in, if nothing else was given there. `{"stage": {"code": "{fields.stage}"}}` goes whole or not at all.
- **An argument with `"optional": true`**, alone. A constant next to it stays: `{"filter": {"closed": false, "stage": "{stage}"}}` finds only open deals, with a stage and without one.
- **An argument with `"optional": "part"`**, with the object, the item or the text it stands in. Use it for a condition such as `{"field": "STAGE", "op": "=", "value": "{stage}"}`.
- **An object or a list** that is left empty.

### How values are compared

The server compares the record with what the agent asked for by the type of the field:

| Type | What is the same |
|---|---|
| numbers | `1000000` and `"1000000.00"` |
| `boolean` | `Y`, `1` and `true` |
| `date` | Two times on one day, as the system writes them. A system that writes `2027-02-27T19:00:00Z` for 28 February in Almaty means the 27th for the server |
| `string`, `date` | An empty text and `null` |

### A key the system does not accept

Most systems answer 401 to a key they do not accept. Some go on as with a stranger: they find nothing, or say that there is no such record. The agent would then tell a person that there are no deals.

`key_refused` names the header of the answer that gives this away, and its values:

```json
{"key_refused": {"X-Seraph-LoginReason": ["AUTHENTICATED_FAILED", "AUTHENTICATION_DENIED"]}}
```

This is the header of Jira. The server does not read such an answer, whatever its code, and says that the key is not accepted.

## Common mistakes

`-check` gives these messages. Each starts with its place in the file, such as `tools.update_deal.args.fields.sum`.

| Message | What to do |
|---|---|
| `get_deal does not show it, so the change could not be checked: add sum to its show` | Every field that may be changed has to be in the `show` of the tool that reads |
| `the argument x goes nowhere: use {x} in path, query or body, or take it out of args` | Use the argument or delete it |
| `the field sum goes nowhere: use {fields.sum} or {fields} in the body, or say "expect": true …` | Send the field, or mark it with `expect` |
| `{words} is free text of the model inside other text, and it could change the meaning of the rest: …` | Give it a parameter of its own, or limit it with `enum` or `pattern` |
| `"/deals": a path under the address of the system …, without a slash or an address at the start` | Write `deals` |
| `… parameters go into query` | Move what stands after `?` to `query` |
| `"id": a place in the answer starts with a slash, such as /result/id` | Write `/id` |
| `"GET": a tool of the kind update takes POST, PUT, PATCH` | Take the method that changes |
| `ok: how the system says that the change is made, …` | Add `ok` |
| `version is read, and {version} is not sent: …` | Put `{version}` where the system takes the version |
| `find looks for {found}, and it is not sent: …` | Put `{found}` into the query or the body |
| `it is only expected (expect), and nothing ties it to what is sent: …` | Add `find`, or an `enum` of the one value the request leads to |
| `{token} is neither an argument nor a field of the tool` | A key goes into `headers`, not into the query or the body |
| `the type "int" is not one of string, integer, number, boolean, date` | Write `integer` |
| `optional: every field is; the model names those it changes` | Take `optional` out of the field |
| `"create": this version reads records (read) and changes them (update); it does not create them` | Creating records is not possible |
| `unknown field "base_url"` | The address stands in [the settings](http.md#settings-of-the-section-http), not here |

These come while the server works. The agent reads them, and they are in the receipts of changes:

| Message | What to do |
|---|---|
| `the record shows no field X, so the change could not be checked, and nothing was sent. …` | The place in `show` is wrong, or the system leaves an empty field out: add `absent_when_empty` |
| `the record shows no version at "/version", so nothing was sent. …` | Correct the place. It counts from the record, not from the whole answer |
| `get_deal gives a list of N, and a change needs one record: …` | Name one record in `result`, such as `/0` |
| `get_deal gives another record: its id is 411, not 410` | The request does not read by the number the agent gave. Correct its path or query |
| `crm has no such record: its answer has nothing at "/data"` | There is no such record, or `result` is wrong |
| `it answered 200 without the sign of a success that its description names` | Correct `ok`: look at a real answer to a change |
| `list_moves has 2 of them with …, and which one to use is not said: …` | Add an optional argument with the number of the transition, and name it in `by` of `find` |
| `list_moves gave only a part of its list, …` | Ask for a longer page in the request of that tool |

## Limits of the format

- A tool is one request. Creating and deleting records, and changes of several records in one call, are not possible.
- The file is 1 MiB at most. A tool has at most 200 arguments and 200 fields, and `show` at most 200 names.
- A value of the agent is 64 KiB at most, without control characters except line breaks and tabs. A change is about half a megabyte at most, the values before and after together.
- A tool cannot set headers that belong to the connection (`Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, `Accept-Encoding` and the like), nor `Idempotency-Key` and the headers that override the method.
- An answer longer than 4 MiB, or with more than 100,000 values, is not read.
- The server checks that it changes the record it has read only by the arguments that the reading tool shows. `-check` names those it cannot check.
- [A date](#how-values-are-compared) is compared by the day, without its time zone.

## See also

- [A system with an HTTP API](http.md): the server, the outcomes, the alerts, the ready descriptions
- [`configs/systems`](../configs/systems): the seven ready descriptions
- [Rules](rules.md): who may read and who may change
- [Approvals](approvals.md): every change waits for a person
