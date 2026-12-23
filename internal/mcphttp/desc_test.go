package mcphttp

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpcore"
)

// small — короткое описание, которое тесты портят по одному месту.
const small = `{"name":"crm","headers":{"X-Key":"{token}"},"error":"/error","tools":{
 "get":{"kind":"read","args":{"id":"integer"},"request":{"method":"GET","path":"deals/{id}"},"result":"/r","show":["A","B"]},
 "set":{"kind":"update","read":"get","args":{"id":"integer","fields":{"A":"string","B":"number"}},"request":{"method":"PATCH","path":"deals/{id}","body":{"a":"{fields.A}","b":"{fields.B}"}},"ok":{"/id":"{id}"}}}}`

// Ошибка описания названа до запуска, с местом и словами, что поправить:
// иначе она всплыла бы на первом изменении настоящей записи.
func TestParseErrors(t *testing.T) {
	parse(t, small)
	for name, tc := range map[string]struct{ old, new, want string }{
		"not JSON":               {small, `{"name":`, "the JSON is cut short"},
		"a repeated key":         {`"error":"/error"`, `"error":"/error","error":"/e"`, `the key "error" is repeated`},
		"a word of another case": {`"ok":{`, `"OK":{},"ok":{`, "differ only in case"},
		"an unknown word":        {`"error":"/error"`, `"errors":"/error"`, `unknown field "errors"`},
		"an address in the file": {`"error":"/error"`, `"base_url":"https://x"`, `unknown field "base_url"`},
		"no name":                {`"name":"crm"`, `"name":""`, `name: ""`},
		"a name with a slash":    {`"name":"crm"`, `"name":"crm/1"`, `name: "crm/1"`},
		"no tools":               {small, `{"name":"crm","tools":{}}`, "tools: describe at least one tool"},
		"a bad tool name":        {`"get":{"kind"`, `"Get Deal":{"kind"`, "the name of a tool is small letters"},
		"a tool of the core":     {`"get":{"kind"`, `"actions":{"kind"`, "not one of actions, undo_preview, undo_apply"},
		"a kind to come":         {`"kind":"update"`, `"kind":"create"`, "tools.set.kind: \"create\": this version reads records (read) and changes them (update); it does not create them"},
		"an unknown kind":        {`"kind":"read"`, `"kind":"get"`, `tools.get.kind: "get": read or update`},
		"a GET that changes":     {`"method":"PATCH"`, `"method":"GET"`, "tools.set.request.method: \"GET\": a tool of the kind update takes POST, PUT, PATCH"},
		"a DELETE":               {`"method":"PATCH"`, `"method":"DELETE"`, "takes POST, PUT, PATCH"},
		"a read by PUT":          {`"method":"GET"`, `"method":"PUT"`, "takes GET, POST"},
		"a small method":         {`"method":"GET"`, `"method":"get"`, "takes GET, POST"},
		"another host":           {`"path":"deals/{id}","body"`, `"path":"https://evil.example/{id}","body"`, "a path under the address of the system"},
		"a path from the root":   {`"path":"deals/{id}","body"`, `"path":"/deals/{id}","body"`, "a path under the address of the system"},
		"a way up":               {`"path":"deals/{id}","body"`, `"path":"deals/../admin/{id}","body"`, "an empty part, . or .. in the path"},
		"an empty part":          {`"path":"deals/{id}","body"`, `"path":"deals//{id}","body"`, "an empty part"},
		"a query in the path":    {`"path":"deals/{id}","body"`, `"path":"deals?id={id}","body"`, "parameters go into query"},
		"a hole for nothing":     {`"path":"deals/{id}","body"`, `"path":"deals/{number}","body"`, "tools.set.request.path: {number} is not an argument of the tool"},
		"an optional argument in the path": {`"get":{"kind":"read","args":{"id":"integer"}`, `"get":{"kind":"read","args":{"id":{"type":"integer","optional":true}}`,
			"{id} is in the path, so the argument cannot be optional"},
		"a field in the path":             {`"path":"deals/{id}","body"`, `"path":"deals/{id}/{fields.A}","body"`, "{fields.A} is not an argument"},
		"an argument for nothing":         {`"args":{"id":"integer"},"request":{"method":"GET","path":"deals/{id}"}`, `"args":{"id":"integer","x":"string"},"request":{"method":"GET","path":"deals/{id}"}`, "tools.get.request: the argument x goes nowhere"},
		"a change's argument for nothing": {`"args":{"id":"integer","fields"`, `"args":{"id":"integer","x":"string","fields"`, "tools.set: the argument x goes nowhere"},
		"a field for nothing":             {`"b":"{fields.B}"`, `"b":1`, "tools.set.request: the field B goes nowhere"},
		"a field that is not sent and is": {`"B":"number"}`, `"B":{"type":"number","expect":true}}`, "the field B is only expected (expect), so {fields.B} is not sent"},
		"a type of nothing":               {`"id":"integer"},"request":{"method":"GET"`, `"id":"int"},"request":{"method":"GET"`, `tools.get.args.id: the type "int" is not one of string, integer, number, boolean, date`},
		"an argument of the server":       {`"args":{"id":"integer"},"request"`, `"args":{"id":"integer","reason":"string"},"request"`, "tools.get.args.reason: the name is the server's own"},
		"approval as an argument":         {`"args":{"id":"integer"},"request"`, `"args":{"id":"integer","approval":"string"},"request"`, "tools.get.args.approval: the name is the server's own"},
		"a Russian argument":              {`"args":{"id":"integer"},"request"`, `"args":{"id":"integer","имя":"string"},"request"`, "tools.get.args.имя: a name of an argument is 1 to 64 Latin letters"},
		"a Russian field":                 {`"B":"number"}`, `"B":"number","Сумма":"number"}`, "tools.set.args.fields.Сумма: a name of a field"},
		"fields of a read":                {`"get":{"kind":"read","args":{"id":"integer"}`, `"get":{"kind":"read","args":{"id":"integer","fields":{"A":"string"}}`, "tools.get.args.fields: a tool that reads changes no fields"},
		"no fields":                       {`"fields":{"A":"string","B":"number"}`, `"fields":{}`, "tools.set.args.fields: name the fields that may be changed"},
		"fields are a type":               {`"fields":{"A":"string","B":"number"}`, `"fields":"object"`, "tools.set.args.fields: the fields that may be changed, such as"},
		"optional for a field":            {`"B":"number"}`, `"B":{"type":"number","optional":true}}`, "tools.set.args.fields.B: optional: every field is"},
		"optional is a word of no kind":   {`"id":"integer"},"request":{"method":"GET"`, `"id":{"type":"integer","optional":"yes"}},"request":{"method":"GET"`, `optional: true, or "part" if the part of the request the argument stands in means nothing without it`},
		"expect for an argument":          {`"id":"integer"},"request":{"method":"GET"`, `"id":{"type":"integer","expect":true}},"request":{"method":"GET"`, "tools.get.args.id: expect, absent_when_empty and null are for fields, not for arguments"},
		"a bad pattern":                   {`"A":"string"`, `"A":{"type":"string","pattern":"("}`, "tools.set.args.fields.A: pattern: error parsing regexp"},
		"a pattern for a number":          {`"B":"number"}`, `"B":{"type":"number","pattern":"1"}}`, "pattern: only for a string"},
		"an enum of another type":         {`"B":"number"}`, `"B":{"type":"number","enum":["1"]}}`, "tools.set.args.fields.B: enum: a number is expected"},
		"an empty enum":                   {`"B":"number"}`, `"B":{"type":"number","enum":[]}}`, "enum: name the values"},
		"as for a string":                 {`"A":"string"`, `"A":{"type":"string","as":"string"}`, "as: only \"string\", and only for a number"},
		"an unknown word of a field":      {`"A":"string"`, `"A":{"type":"string","min":1}`, `unknown field "min"`},
		"nothing is shown":                {`"show":["A","B"]`, `"show":[]`, "tools.get.show: name the fields the model may see"},
		"show is a word":                  {`"show":["A","B"]`, `"show":"A"`, "tools.get.show: the fields the model sees"},
		"a field shown twice":             {`"show":["A","B"]`, `"show":["A","B","A"]`, "tools.get.show: A is named twice"},
		"no show":                         {`,"show":["A","B"]`, ``, "tools.get.show: the fields the model sees"},
		"a field that is not read back":   {`"show":["A","B"]`, `"show":["A"]`, "tools.set.args.fields.B: get does not show it, so the change could not be checked"},
		"no tool to read with":            {`"read":"get"`, `"read":"set"`, `tools.set.read: "set": name the tool of the kind read`},
		"read is not named":               {`"read":"get",`, ``, `tools.set.read: "": name the tool of the kind read`},
		"the read needs more": {`"get":{"kind":"read","args":{"id":"integer"},"request":{"method":"GET","path":"deals/{id}"}`,
			`"get":{"kind":"read","args":{"id":"integer","shop":"string"},"request":{"method":"GET","path":"{shop}/deals/{id}"}`, "tools.set.args: get needs the argument shop to read the record"},
		"the read needs another type":    {`"get":{"kind":"read","args":{"id":"integer"}`, `"get":{"kind":"read","args":{"id":"string"}`, "tools.set.args.id: the type is integer here and string in get"},
		"no sign of success":             {`"ok":{"/id":"{id}"}`, `"ok":{}`, "tools.set.ok: how the system says that the change is made"},
		"a sign that is a failure":       {`"ok":{"/id":"{id}"}`, `"ok":{"status":404}`, "tools.set.ok.status: 404: a code from 200 to 299"},
		"a sign that is a redirect":      {`"ok":{"/id":"{id}"}`, `"ok":{"status":302}`, "tools.set.ok.status: 302: a code from 200 to 299"},
		"a status in quotes":             {`"ok":{"/id":"{id}"}`, `"ok":{"status":"204"}`, "tools.set.ok.status: 204: a code from 200 to 299"},
		"a sign with a hole for nothing": {`"ok":{"/id":"{id}"}`, `"ok":{"/id":"{x}"}`, "tools.set.ok./id: {x} is neither an argument nor a field"},
		"a sign that is an object":       {`"ok":{"/id":"{id}"}`, `"ok":{"/id":{}}`, "tools.set.ok./id: a string, a number, true or false"},
		"a sign without a slash":         {`"ok":{"/id":"{id}"}`, `"ok":{"id":"{id}"}`, `tools.set.ok.id: "id": a place in the answer starts with a slash`},
		"a place with a stray tilde":     {`"result":"/r"`, `"result":"/a~b"`, "~ is written ~0"},
		"ok for a read":                  {`"result":"/r"`, `"result":"/r","ok":{"/a":1}`, "tools.get: read, find, version, ok and refused are for a tool that changes"},
		"show for a change":              {`"ok":{"/id":"{id}"}`, `"ok":{"/id":"{id}"},"show":["A"]`, "tools.set: result, show and more are for a tool that reads"},
		"refused without values":         {`"ok":{"/id":"{id}"}`, `"ok":{"/id":"{id}"},"refused":{"/error":[]}`, "tools.set.refused./error: the values that mean"},
		"refused is null":                {`"ok":{"/id":"{id}"}`, `"ok":{"/id":"{id}"},"refused":{"/error":[null]}`, "tools.set.refused./error: <nil>: a string, a number, true or false"},
		"the read needs what may be left out": {small, `{"name":"crm","tools":{
 "get":{"kind":"read","args":{"shop":"string"},"request":{"method":"GET","path":"deal","query":{"shop":"{shop}"}},"show":["A"]},
 "set":{"kind":"update","read":"get","args":{"shop":{"type":"string","optional":true},"fields":{"A":"string"}},"request":{"method":"PATCH","path":"deal","body":{"shop":"{shop}","a":"{fields.A}"}},"ok":{"status":200}}}}`,
			"tools.set.args.shop: get needs it to read the record, so it cannot be optional here"},
		"a version that is not sent":                 {`"ok":{"/id":"{id}"}`, `"ok":{"/id":"{id}"},"version":"/v"`, "tools.set.request: version is read, and {version} is not sent"},
		"a version from nowhere":                     {`"b":"{fields.B}"`, `"b":"{fields.B}","v":"{version}"`, "{version} is sent, and version does not say where the record has it"},
		"a body for a GET":                           {`"path":"deals/{id}"},"result"`, `"path":"deals/{id}","body":{}},"result"`, "tools.get.request.body: a GET request has no body"},
		"free text inside a query":                   {`"path":"deals/{id}"},"result"`, `"path":"deals/{id}","query":{"filter":"group=sales;name={name}"}},"result"`, "{name} is neither an argument"},
		"a value for a name of a key":                {`"b":"{fields.B}"`, `"{fields.B}":1`, "tools.set.request.body.{fields.B}: a value goes into the value of a key"},
		"all fields inside a text":                   {`"b":"{fields.B}"`, `"b":"{fields.B}","c":"all {fields}"`, "{fields} is a set of values"},
		"a header of the model":                      {`"X-Key":"{token}"`, `"X-Key":"{ID}"`, "headers.X-Key: {ID}: a header takes the names of secrets"},
		"a header of net/http":                       {`"X-Key":"{token}"`, `"content-length":"5"`, "headers.content-length: this header is not set by a description"},
		"an idempotency key":                         {`"path":"deals/{id}","body"`, `"path":"deals/{id}","headers":{"Idempotency-Key":"1"},"body"`, "tools.set.request.headers.Idempotency-Key: this header is not set"},
		"a header that turns a read into a deletion": {`"X-Key":"{token}"`, `"X-HTTP-Method-Override":"DELETE"`, "headers.X-HTTP-Method-Override: this header is not set by a description"},
		"a version in ok from nowhere":               {`"ok":{"/id":"{id}"}`, `"ok":{"/id":"{version}"}`, "tools.set.ok./id: {version} is neither an argument nor a field of the tool"},
		"error is a number":                          {`"error":"/error"`, `"error":5`, "error: a place in the answer, such as"},
		"error without a slash":                      {`"error":"/error"`, `"error":["/error","detail"]`, `error: "detail": a place in the answer starts with a slash`},
		"error is the whole answer":                  {`"error":"/error"`, `"error":["/error",""]`, "error: an empty place: the whole answer is not the words of a refusal"},
		"found from nowhere":                         {`"b":"{fields.B}"`, `"b":"{fields.B}","w":"{found}"`, "{found} is sent, and find does not say what to look for"},
		"found as an argument":                       {`"args":{"id":"integer"},"request"`, `"args":{"id":"integer","found":"string"},"request"`, "tools.get.args.found: the name is the server's own"},
		"found in the path from nowhere":             {`"path":"deals/{id}","body"`, `"path":"deals/{id}/{found}","body"`, "{found} is not an argument of the tool"},
		"find for a read":                            {`"result":"/r"`, `"result":"/r","find":{"in":"get"}`, "tools.get: read, find, version, ok and refused are for a tool that changes"},
		// Поле, которое не посылается, — слова модели: человек разрешил бы одно,
		// а ушло бы другое.
		"what is only expected is tied to nothing": {`"fields":{"A":"string","B":"number"}`, `"way":"string","fields":{"A":{"type":"string","expect":true}}`,
			"tools.set.args.fields.A: it is only expected (expect), and nothing ties it to what is sent: name it in find, or give it an enum of the one value the request leads to"},
		"two values are expected":    {`"B":"number"}`, `"B":{"type":"number","expect":true,"enum":[1,2]}}`, "tools.set.args.fields.B: it is only expected"},
		"no sign of a dead key":      {`"error":"/error"`, `"error":"/error","key_refused":{"X-Why":[]}`, `key_refused.X-Why: the values that mean "the key is not accepted"`},
		"an empty sign":              {`"error":"/error"`, `"error":"/error","key_refused":{"X-Why":[""]}`, `key_refused.X-Why: "": one value of the header`},
		"two signs in one":           {`"error":"/error"`, `"error":"/error","key_refused":{"X-Why":["OUT, FAILED"]}`, `key_refused.X-Why: "OUT, FAILED": one value of the header, without commas and spaces around it`},
		"a sign with a space":        {`"error":"/error"`, `"error":"/error","key_refused":{"X-Why":["FAILED "]}`, `key_refused.X-Why: "FAILED ": one value`},
		"a sign in no header":        {`"error":"/error"`, `"error":"/error","key_refused":{"X Why":["FAILED"]}`, "key_refused.X Why: not a name of a header"},
		"a sign that is a word":      {`"error":"/error"`, `"error":"/error","key_refused":{"X-Why":"FAILED"}`, "key_refused"},
		"more without a slash":       {`"result":"/r"`, `"result":"/r","more":"next"`, `tools.get.more: "next": a place in the answer starts with a slash`},
		"more is nothing":            {`"result":"/r"`, `"result":"/r","more":""`, "more: the place in the answer that has something when the system has more records"},
		"more is no records":         {`"result":"/r"`, `"result":"/r","more":0`, "or how many records make a full page, such as 50"},
		"more is a half":             {`"result":"/r"`, `"result":"/r","more":2.5`, "or how many records make a full page, such as 50"},
		"more is true":               {`"result":"/r"`, `"result":"/r","more":true`, "or how many records make a full page, such as 50"},
		"more for a change":          {`"ok":{"/id":"{id}"}`, `"ok":{"/id":"{id}"},"more":"/next"`, "tools.set: result, show and more are for a tool that reads"},
		"null for an argument":       {`"id":"integer"},"request":{"method":"GET"`, `"id":{"type":"integer","null":true}},"request":{"method":"GET"`, "tools.get.args.id: expect, absent_when_empty and null are for fields"},
		"null of what is not sent":   {`"B":"number"}`, `"B":{"type":"number","expect":true,"null":true,"enum":[1]}}`, "tools.set.args.fields.B: null: a field that is only expected (expect) is not sent, so it cannot be emptied"},
		"null inside a text":         {small, strings.NewReplacer(`"B":"number"}`, `"B":{"type":"number","null":true}}`, `"b":"{fields.B}"`, `"b":"sum {fields.B}"`).Replace(small), "tools.set.request.body.b: {fields.B} may be null, and inside other text it would be the word null"},
		"null in a query":            {small, strings.NewReplacer(`"B":"number"}`, `"B":{"type":"number","null":true}}`, `"path":"deals/{id}","body"`, `"path":"deals/{id}","query":{"b":"{fields.B}"},"body"`).Replace(small), "tools.set.request.query.b: {fields.B} may be null, and a parameter has no null: put it into the body"},
		"null as a sign of success":  {small, strings.NewReplacer(`"B":"number"}`, `"B":{"type":"number","null":true}}`, `"ok":{"/id":"{id}"}`, `"ok":{"/b":"{fields.B}"}`).Replace(small), "tools.set.ok./b: {fields.B} may be null, and an empty place is no sign of a success"},
		"a header with a line break": {`"X-Key":"{token}"`, `"X-Key":"a\r\nHost: evil"`, "the value of a header is printable ASCII"},
	} {
		if n := strings.Count(small, tc.old); n != 1 {
			t.Errorf("%s: the test finds its place %d times", name, n)
			continue
		}
		_, err := Parse([]byte(strings.Replace(small, tc.old, tc.new, 1)))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s:\n  %v\nwant\n  %s", name, err, tc.want)
		}
	}
	// Все ошибки — разом.
	_, err := Parse([]byte(`{"name":"!","tools":{"a":{"kind":"x"},"b":{"kind":"y"}}}`))
	if err == nil || strings.Count(err.Error(), "\n") != 2 {
		t.Errorf("not all the errors at once: %v", err)
	}
	if _, err := Parse(make([]byte, MaxFile+1)); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("a file without end: %v", err)
	}
	if _, err := Parse([]byte("\xff\xfe{")); err == nil || !strings.Contains(err.Error(), "UTF-16") {
		t.Errorf("UTF-16: %v", err)
	}
	if _, err := Parse(append([]byte("\xef\xbb\xbf"), small...)); err != nil {
		t.Errorf("a file saved by Notepad: %v", err)
	}
}

// Поиск (find): где искать, по чему и что взять, — названо, есть в том чтении и
// пригодится.
func TestFindErrors(t *testing.T) {
	parse(t, moving)
	for name, tc := range map[string]struct{ old, new, want string }{
		"no such tool":                 {`"in":"ways"`, `"in":"way"`, `tools.move.find.in: "way": name the tool of the kind read whose list has what to look for`},
		"in a tool that changes":       {`"in":"ways"`, `"in":"move"`, `tools.move.find.in: "move": name the tool of the kind read`},
		"takes what is not shown":      {`"take":"way"`, `"take":"id"`, `tools.move.find.take: "id": name the field ways shows that goes into the request as {found}`},
		"takes nothing":                {`,"take":"way"`, ``, `tools.move.find.take: ""`},
		"by what is not shown":         {`"by":{"status":`, `"by":{"to":"{fields.status}","status":`, "tools.move.find.by.to: ways does not show it"},
		"by a constant":                {`"name":"{name}"`, `"name":"Close"`, `tools.move.find.by.name: "Close": an argument or a field of the tool`},
		"by a part of a text":          {`"name":"{name}"`, `"name":"to {name}"`, `tools.move.find.by.name: "to {name}": an argument or a field`},
		"by what is not there":         {`"name":"{name}"`, `"name":"{title}"`, `tools.move.find.by.name: "{title}": an argument or a field`},
		"by all the fields":            {`"name":"{name}"`, `"name":"{fields}"`, `tools.move.find.by.name: "{fields}": an argument or a field`},
		"by what may be left out only": {`"status":"{fields.status}","name"`, `"name"`, "tools.move.find.by: name at least one field, or an argument that is not optional, to find it by"},
		"by nothing":                   {`"by":{"status":"{fields.status}","name":"{name}"},`, ``, "tools.move.find.by: name at least one field"},
		"found is not sent":            {`"body":{"way":"{found}"}},"ok":{"/way":"{found}"}`, `"body":{}},"ok":{"status":200}`, "find looks for {found}, and it is not sent"},
		"the list needs more": {`"ways":{"kind":"read","args":{"key":"string"},"request":{"method":"GET","path":"issue/{key}/ways"}`,
			`"ways":{"kind":"read","args":{"key":"string","lang":"string"},"request":{"method":"GET","path":"issue/{key}/ways/{lang}"}`, "tools.move.args: ways needs the argument lang to read the record"},
		"an argument for nothing": {`"name":"{name}"},`, `"status":"{fields.status}"},`, `the key "status" is repeated`},
		"by what may be null": {moving, strings.NewReplacer(`"fields":{"status":{"type":"string","expect":true}}`, `"fields":{"status":{"type":"string","null":true}}`, `"body":{"way":"{found}"}`, `"body":{"way":"{found}","status":"{fields.status}"}`).Replace(moving),
			"tools.move.find.by.status: {fields.status} may be null, and there is nothing to find by it"},
	} {
		if n := strings.Count(moving, tc.old); n != 1 {
			t.Errorf("%s: the test finds its place %d times", name, n)
			continue
		}
		_, err := Parse([]byte(strings.Replace(moving, tc.old, tc.new, 1)))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s:\n  %v\nwant\n  %s", name, err, tc.want)
		}
	}
	// Аргумент, который нужен только поиску, — в деле; без поиска — нет.
	if _, err := Parse([]byte(strings.Replace(moving, `,"name":"{name}"}`, `}`, 1))); err == nil || !strings.Contains(err.Error(), "tools.move: the argument name goes nowhere") {
		t.Errorf("an argument for nothing: %v", err)
	}
	// Значение, к которому запрос ведёт всегда, можно и не искать.
	if _, err := Parse([]byte(strings.NewReplacer(`"status":{"type":"string","expect":true}`, `"status":{"type":"string","expect":true,"enum":["Done"]}`,
		`"find":{"in":"ways","by":{"status":"{fields.status}","name":"{name}"},"take":"way"},`, ``, `,"name":{"type":"string","optional":true}`, ``,
		`{"way":"{found}"}},"ok":{"/way":"{found}"}`, `{"way":"31"}},"ok":{"/way":"31"}`).Replace(moving))); err != nil {
		t.Errorf("a request that always leads to one value: %v", err)
	}
	if text := strings.Join(parse(t, moving).Text(), "\n"); !strings.Contains(text, `with POST issue/{key}/ways {"way":"{found}"}; made when /way is {found}; checked with get; {found} is way of ways, where name is {name} and status is {fields.status}`) {
		t.Errorf("in words:\n%s", text)
	}
}

// ⭐ Постоянное условие описания не пропадает оттого, что агент не назвал
// необязательного рядом: иначе вместо открытых сделок он прочёл бы все.
func TestConstantsStay(t *testing.T) {
	file := func(optional, request string) string {
		return `{"name":"crm","tools":{"find":{"kind":"read","args":{"stage":{"type":"string","optional":` + optional + `},"n":{"type":"integer","optional":` + optional + `},"id":"integer"},"request":` + request + `,"show":["ID"]}}}`
	}
	sent := func(file string, args map[string]any) string {
		t.Helper()
		tool := parse(t, file).tools["find"]
		a := map[string]any{"id": num("7")}
		for k, v := range args {
			a[k] = v
		}
		in, err := tool.input(a)
		if err != nil {
			t.Fatal(err)
		}
		return jsonText(tool.fill(tool.request.body, in))
	}
	const flat = `{"method":"POST","path":"list/{id}","body":{"filter":{"CLOSED":"N","STAGE":"{stage}","deep":{"x":["{n}"]}},"start":"{n}"}}`
	const list = `{"method":"POST","path":"list/{id}","body":{"filter":[{"field":"CLOSED","value":"N"},{"field":"STAGE","op":"=","value":"{stage}"}],"order":[["ID","{n}"]]}}`
	stage := map[string]any{"stage": "WON"}
	for name, tc := range map[string]struct {
		file string
		args map[string]any
		want string
	}{
		"nothing is named":          {file(`true`, flat), nil, `{"filter":{"CLOSED":"N"}}`},
		"a stage is":                {file(`true`, flat), stage, `{"filter":{"CLOSED":"N","STAGE":"WON"}}`},
		"a condition of its own":    {file(`"part"`, list), nil, `{"filter":[{"field":"CLOSED","value":"N"}]}`},
		"the same, named":           {file(`"part"`, list), stage, `{"filter":[{"field":"CLOSED","value":"N"},{"field":"STAGE","op":"=","value":"WON"}]}`},
		"a condition without a way": {file(`true`, list), nil, `{"filter":[{"field":"CLOSED","value":"N"},{"field":"STAGE","op":"="}],"order":[["ID"]]}`},
	} {
		if got := sent(tc.file, tc.args); got != tc.want {
			t.Errorf("%s: %s\nwant %s", name, got, tc.want)
		}
	}
	// Части текста не отнять: текст без одного из значений не посылается весь, и
	// с ним ушло бы условие, которое в нём стоит.
	for at, request := range map[string]string{
		"request.query.filter": `{"method":"GET","path":"list","query":{"filter":"closed=N;id={id};n={n}","s":"{stage}"}}`,
		"request.body.q":       `{"method":"POST","path":"list","body":{"q":"closed=N;n={n}","s":"{stage}","id":"{id}"}}`,
	} {
		if _, err := Parse([]byte(file(`true`, request))); err == nil || !strings.Contains(err.Error(), "tools.find."+at+": the model may leave {n} out, and all the text around it would go with it") {
			t.Errorf("%s: %v", at, err)
		}
		if _, err := Parse([]byte(file(`"part"`, request))); err != nil {
			t.Errorf("%s, said to be of the argument: %v", at, err)
		}
	}
}

// Текст агента внутри чужого текста — только ограниченный: иначе он дописал бы
// к условию запроса своё («x;group=finance»).
func TestFreeTextInsideOtherText(t *testing.T) {
	file := func(arg, query string) string {
		return `{"name":"ms","tools":{"find":{"kind":"read","args":{"name":` + arg + `},"request":{"method":"GET","path":"orders","query":{"filter":"` + query + `"}},"show":["a"]}}}`
	}
	for _, ok := range []string{file(`"string"`, "{name}"), file(`"integer"`, "group=1;name={name}"), file(`"date"`, "day>={name}"),
		file(`{"type":"string","enum":["a","b"]}`, "group=1;name={name}"), file(`{"type":"string","pattern":"[A-Z]+-[0-9]+"}`, "group=1;name={name}")} {
		if _, err := Parse([]byte(ok)); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	if _, err := Parse([]byte(file(`"string"`, "group=1;name={name}"))); err == nil || !strings.Contains(err.Error(), "it could change the meaning of the rest") {
		t.Errorf("free text inside a condition: %v", err)
	}
	body := `{"name":"g","tools":{"find":{"kind":"read","args":{"id":"string"},"request":{"method":"POST","path":"graphql","body":{"query":"{ issue(id: \"{id}\") { title } }"}},"show":["a"]}}}`
	if _, err := Parse([]byte(body)); err == nil || !strings.Contains(err.Error(), "tools.find.request.body.query: {id} is free text") {
		t.Errorf("free text inside a query of GraphQL: %v", err)
	}
}

// Инструменты для модели: имена, типы и слова — из описания; у изменения —
// поля отдельным объектом, причина и предел; чужого в них нет.
func TestTools(t *testing.T) {
	file := strings.NewReplacer(`"A":"string"`, `"A":{"type":"string","about":"The stage","enum":["NEW","WON"]}`, `"B":"number"`, `"B":"date"`).Replace(small)
	s := New(Config{Description: parse(t, file), Limits: mcpcore.Limits{MaxRows: 7, WindowRows: 50, Window: limits.Window, ActionsPerMinute: 10}}, nil)
	got, _ := json.Marshal(s.Tools())
	for _, want := range []string{
		`{"description":"Read a record of the system. Changes nothing. The answer has these fields: A, B; of a list, at most 7 records, and ` + "`truncated`" + ` when there may be more.","inputSchema":{"additionalProperties":false,"properties":{"id":{"type":"integer"}},"required":["id"],"type":"object"},"name":"get"}`,
		`"fields":{"additionalProperties":false,"description":"The new values, by the names of the fields: only those that must change.","minProperties":1,"properties":{"A":{"description":"The stage","enum":["NEW","WON"],"type":"string"},"B":{"format":"date","type":"string"}},"type":"object"}`,
		`"required":["id","fields","reason"]`,
		"the server reads it with `get`, sends the change once and reads it again",
		"At most 50 records may be changed in 1h0m0s. At most 10 changes a minute",
		`"name":"actions"`,
	} {
		if !strings.Contains(string(got), want) {
			t.Errorf("no %s\nin %s", want, got)
		}
	}
	if strings.Contains(string(got), "token") || strings.Contains(string(got), "deals/") {
		t.Errorf("the tools name the key or the address: %s", got)
	}
	if info := s.Info(); info.Name != "evidencestore-esmcp-http/crm" || strings.Join(info.ActionTools, " ") != "set" || strings.Join(info.WriteTools, " ") != "set" {
		t.Errorf("the server: %+v", info)
	}
	if text := strings.Join(s.d.Text(), "\n"); !strings.Contains(text, `set (id integer): changes A string, B date with PATCH deals/{id} {"a":"{fields.A}","b":"{fields.B}"}; made when /id is {id}; checked with get`) ||
		!strings.Contains(text, "get (id integer): reads GET deals/{id}, and the agent sees A, B") || !strings.Contains(text, s.d.Sum()) {
		t.Errorf("the description in words:\n%s", text)
	}
}
