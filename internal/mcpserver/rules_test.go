package mcpserver

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/llmgate"
	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpcore"
	"github.com/Nikolay1994Kaz/evidencestore/internal/pgwire"
)

// Правила в адаптере PostgreSQL (DECISIONS, п. 118): инструменты — по правилу
// агента, пределы — правила, а не настроек, и на каждый вызов свои; отказ по
// правилу — квитанция с тем, что агент пытался сделать (SQL и причина из
// аргументов), номером правила и отпечатком файла.
func TestRulesInTheAdapter(t *testing.T) {
	db := &fakeDB{}
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	g := mcpcore.Grant{Version: strings.Repeat("ab", 32), Rule: 3, Limits: mcpcore.Limits{MaxRows: 7}}
	cfg := Config{Agent: "support-bot", Version: "test", MaxRows: 1, StatementTimeout: time.Second,
		Dial:  func(map[string]string) (DB, error) { return db, nil },
		Rules: func() mcpcore.Grant { return g }}
	gatewayOn(&cfg, path)
	s := New(cfg, nil)
	s.newID = func() string { return "a-1" }

	names := func() []string {
		res := ask(t, s, `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{`+meta+`}}`)["result"].(map[string]any)
		var out []string
		for _, x := range res["tools"].([]any) {
			out = append(out, x.(map[string]any)["name"].(string))
		}
		slices.Sort(out)
		return out
	}
	describe := func(tool string) string {
		for _, x := range s.Tools() {
			if x["name"] == tool {
				d, _ := x["description"].(string)
				return d
			}
		}
		return ""
	}

	// Чтение: ни execute, ни отката; предел строк чтения — правила (7), не
	// настроек (1), и он в описании query и в пределе ответа базы.
	if got := names(); !slices.Equal(got, []string{"actions", "query"}) {
		t.Fatalf("the tools of a rule to read: %q", got)
	}
	if d := describe("query"); !strings.Contains(d, "At most 7 rows come back from one read") {
		t.Fatalf("the description of query: %q", d)
	}
	if text, isErr := callText(t, s, "query", `{"sql":"SELECT id FROM accounts"}`); isErr {
		t.Fatal(text)
	}
	if len(db.keeps) != 1 || !slices.Contains(db.keeps[0], pgwire.Keep{Rows: 7, Bytes: maxResultBytes}) {
		t.Fatalf("the read was not held to the rows of the rule: %+v", db.keeps)
	}
	before := len(db.log)
	text, isErr := callText(t, s, "execute", `{"statements":["UPDATE accounts SET note = 'x'","DELETE FROM docs"],"reason":"tidy up"}`)
	if !isErr || !strings.Contains(text, "refused: rule 3 lets support-bot only read here") {
		t.Fatalf("execute under a rule to read: %v %s", isErr, text)
	}
	if len(db.log) != before {
		t.Fatalf("the refused call reached the database: %q", db.log[before:])
	}
	rs := chain(t, path)
	var last Receipt
	if err := json.Unmarshal(rs[len(rs)-1].Body, &last); err != nil {
		t.Fatal(err)
	}
	if last.Tool != "execute" || last.Outcome != "refused" || last.Cause != mcpcore.CauseReadOnly || last.Reason != "tidy up" ||
		last.SQL != "UPDATE accounts SET note = 'x';\nDELETE FROM docs" || len(last.Statements) != 2 ||
		last.Policy == nil || *last.Policy != (gateway.PolicyRef{Version: g.Version, Rule: 3}) {
		t.Fatalf("the receipt of the refusal: %s", rs[len(rs)-1].Body)
	}
	// Одна команда в sql — она же в квитанции отказа.
	if text, isErr := callText(t, s, "execute", `{"sql":"DELETE FROM docs WHERE id = 7","reason":"one"}`); !isErr || !strings.Contains(text, "only read here") {
		t.Fatalf("execute of one statement under a rule to read: %v %s", isErr, text)
	}
	rs = chain(t, path)
	last = Receipt{}
	if err := json.Unmarshal(rs[len(rs)-1].Body, &last); err != nil || last.SQL != "DELETE FROM docs WHERE id = 7" || len(last.Statements) != 0 || last.Reason != "one" {
		t.Fatalf("the receipt of the refusal of one statement: %s", rs[len(rs)-1].Body)
	}

	// Правило поменялось (файл правил подхвачен): запись с пределами
	// правила — в пределах сервера и в описаниях, без перезапуска.
	g = mcpcore.Grant{Version: strings.Repeat("cd", 32), Rule: 2, Write: true, Limits: mcpcore.Limits{
		MaxRows: 9, RowLimit: 5, WindowRows: 20, Window: 30 * time.Minute, ActionsPerMinute: 3}}
	if got := names(); !slices.Equal(got, []string{"actions", "execute", "query"}) {
		t.Fatalf("the tools of a rule to write: %q", got)
	}
	lim := s.Settings().Limits
	if lim.MaxRows != 9 || lim.RowLimit != 5 || lim.WindowRows != 20 || lim.Window != 30*time.Minute || lim.ActionsPerMinute != 3 ||
		lim.ActionTime != time.Second+dbBackstop {
		t.Fatalf("the limits of the server: %+v", lim)
	}
	if d := describe("execute"); !strings.Contains(d, "One action may change at most 5 rows") ||
		!strings.Contains(d, "at most 20 rows in 30m0s") || !strings.Contains(d, "At most 3 actions a minute") {
		t.Fatalf("the description of execute: %q", d)
	}
	if d := describe("query"); !strings.Contains(d, "At most 9 rows come back from one read") {
		t.Fatalf("the description of query: %q", d)
	}
}

// ⭐ П. 124: за агентом без человека — тот, кто за него отвечает, и он в
// каждой квитанции: намерения, исхода и отказа по правилам.
func TestReceiptsNameTheOwner(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	g := mcpcore.Grant{Version: strings.Repeat("ab", 32), Rule: 2, Write: true, Owner: "ivanov", Limits: mcpcore.Limits{MaxRows: 9}}
	cfg := Config{Agent: "nightly", Version: "test",
		Dial:  func(map[string]string) (DB, error) { return &fakeDB{}, nil },
		Rules: func() mcpcore.Grant { return g }}
	gatewayOn(&cfg, path)
	s := New(cfg, nil)
	if text, isErr := callText(t, s, "execute", `{"sql":"UPDATE accounts SET note = 'x' WHERE id = 1"}`); isErr {
		t.Fatal(text)
	}
	g.Write = false
	if text, isErr := callText(t, s, "execute", `{"sql":"DELETE FROM docs"}`); !isErr {
		t.Fatal(text)
	}
	rs := chain(t, path)
	if len(rs) != 3 {
		t.Fatalf("%d receipts, want an intent, its outcome and a refusal", len(rs))
	}
	for i, r := range rs {
		var b Receipt
		if err := json.Unmarshal(r.Body, &b); err != nil || b.Agent != "nightly" || b.Owner != "ivanov" {
			t.Errorf("receipt %d: %s; want the agent nightly and its owner ivanov", i, r.Body)
		}
	}
}

// ⭐ П. 126: номер действия из ответа сервера — успешного, отказанного и
// сломавшегося, действия и отката — находит шлюз перед моделью
// (llmgate.ActionsIn) и только его: ни список прежних действий, ни сверка
// отката, ни прочитанные строки за действие не сойдут. Поменяются слова
// ответа — упадёт здесь, а не потеряется связь запроса с базой.
func TestGatewayFindsTheActionNumber(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	db := &fakeDB{answers: undoAnswers, fail: map[string]error{"DELETE FROM nope": errors.New("no such table")}}
	s := serverOn(t, db, path, nil)
	n := 0
	id := func(i int) string { return fmt.Sprintf("20261222T101530Z-%012x", i) }
	s.newID = func() string { n++; return id(n) }
	s.cfg.Fetch = func(uint32) ([][]byte, error) { return [][]byte{journalLineOf(id(1))}, nil }
	look := func(name, args string, refused bool, want ...string) string {
		t.Helper()
		text, isErr := callText(t, s, name, args)
		raw, _ := json.Marshal(text)
		if got := llmgate.ActionsIn(raw); isErr != refused || !slices.Equal(got, want) {
			t.Errorf("%s %s: error %v, the gateway finds %q, want %q\n%s", name, args, isErr, got, want, text)
		}
		return text
	}
	look("execute", `{"sql":"UPDATE accounts SET note = 'b'"}`, false, id(1))
	look("execute", `{"sql":"DELETE FROM nope"}`, true, id(2))
	if list := look("actions", `{}`, false); !strings.Contains(list, id(1)) {
		t.Errorf("the list does not name the action: %s", list)
	}
	if pv := look("undo_preview", `{"action_id":"`+id(1)+`"}`, false); !strings.Contains(pv, id(1)) {
		t.Errorf("the preview does not name the action: %s", pv)
	}
	look("undo_apply", `{"action_id":"`+id(1)+`"}`, false, id(3))
	s.cfg.RowLimit = 1
	look("undo_apply", `{"action_id":"`+id(1)+`"}`, true, id(4))
	s.cfg.ActionsPerMinute = 1
	look("execute", `{"sql":"UPDATE accounts SET note = 'c'"}`, true, id(5))
	look("undo_apply", `{"action_id":"`+id(1)+`"}`, true, id(6))
}
