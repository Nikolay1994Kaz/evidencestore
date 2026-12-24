package mcpserver

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpcore"
	"github.com/Nikolay1994Kaz/evidencestore/internal/pgwire"
)

// ⭐ П. 141 у PostgreSQL: квитанция чтения несёт запрос, строки и байты ответа;
// за пределом ответа нет; ошибка базы с данными — агенту и в счёт, а в
// квитанцию её текст не идёт; предел назван в описании инструмента; о чтении,
// вышедшем из своей транзакции, квитанция одна.
func TestReadsInTheAdapter(t *testing.T) {
	a, b := "+77010000001", "+77010000002"
	db := &fakeDB{answers: func(sql string) ([]pgwire.Result, bool) {
		if strings.Contains(sql, "phone") {
			return []pgwire.Result{{Columns: []string{"phone"}, Rows: [][]*string{{&a}, {&b}}, Tag: "SELECT 2"}}, true
		}
		return nil, false
	}, fail: map[string]error{"CAST": &pgwire.PgError{Severity: "ERROR", Code: "22P02", Message: `invalid input syntax for type integer: "` + a + `"`}}}
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	g := mcpcore.Grant{Version: strings.Repeat("ab", 32), Rule: 3, Limits: mcpcore.Limits{MaxRows: 7, LogReads: true, ReadRows: 5, Window: time.Hour}}
	cfg := Config{Agent: "support-bot", Version: "test", StatementTimeout: time.Second,
		Dial: func(map[string]string) (DB, error) { return db, nil }, Rules: func() mcpcore.Grant { return g }}
	gatewayOn(&cfg, path)
	s := New(cfg, nil)
	last := func() Receipt {
		t.Helper()
		rs := chain(t, path)
		var rc Receipt
		if err := json.Unmarshal(rs[len(rs)-1].Body, &rc); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(rs[len(rs)-1].Body), "+7701") {
			t.Fatalf("the receipt holds the data: %s", rs[len(rs)-1].Body)
		}
		return rc
	}

	text, isErr := callText(t, s, "query", `{"sql":"SELECT phone FROM customers"}`)
	if isErr || !strings.Contains(text, b) {
		t.Fatal(text)
	}
	if rc := last(); rc.Outcome != mcpcore.OutcomeRead || rc.SQL != "SELECT phone FROM customers" || rc.Read == nil || rc.Read.Rows != 2 || rc.Read.Bytes != int64(len(text)) || rc.Policy.Rule != 3 {
		t.Fatalf("the receipt of a read: %+v, answer of %d bytes", rc, len(text))
	}
	text, isErr = callText(t, s, "query", `{"sql":"SELECT CAST(tel AS int) FROM customers"}`)
	if !isErr || !strings.Contains(text, a) {
		t.Fatal(text)
	}
	if rc := last(); rc.Outcome != "failed" || rc.Read == nil || rc.Read.Bytes == 0 || rc.SQL == "" {
		t.Fatalf("the receipt of a failed read: %+v", rc)
	}
	if text, isErr = callText(t, s, "query", `{"sql":"SELECT phone FROM customers"}`); isErr {
		t.Fatal(text)
	}
	if text, isErr = callText(t, s, "query", `{"sql":"SELECT phone FROM customers"}`); !isErr || strings.Contains(text, "+7701") || !strings.Contains(text, "the limit is 5 rows in 1h") {
		t.Fatalf("over the limit: %v %s", isErr, text)
	}
	if rc := last(); rc.Outcome != "refused" || rc.Cause != mcpcore.CauseReadLimit || !rc.Alerted {
		t.Fatalf("the receipt of the refusal: %+v", rc)
	}
	for _, x := range s.Tools() {
		if d, _ := x["description"].(string); x["name"] == "query" && !strings.Contains(d, "All reads together give at most 5 rows in 1h") {
			t.Errorf("the description of query: %s", d)
		}
	}

	g.Limits.ReadRows = 0
	n := len(chain(t, path))
	s.cfg.Dial = nil
	if err := s.escapedQuery("SELECT 1"); !errors.Is(err, errEscaped) {
		t.Fatal(err)
	}
	if got := len(chain(t, path)); got != n+1 {
		t.Fatalf("%d receipts of a read that left its transaction", got-n)
	}
}

// Роль сервера не своя: о чтении — одна квитанция, причина role, и с
// квитанциями чтений тоже.
func TestAReadByASharedRoleIsNotedOnce(t *testing.T) {
	db := &fakeDB{roleCheck: func(string) ([]pgwire.Result, error) {
		me, yes, v := "postgres", "true", "140000"
		return []pgwire.Result{{Tag: "BEGIN"}, {Tag: "SET"}, {Columns: []string{"current_user", "rolsuper", "members", "rights", "version"},
			Rows: [][]*string{{&me, &yes, nil, nil, &v}}, Tag: "SELECT 1"}, {Tag: "COMMIT"}}, nil
	}}
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	cfg := Config{Agent: "bot", Dial: func(map[string]string) (DB, error) { return db, nil },
		Rules: func() mcpcore.Grant {
			return mcpcore.Grant{Rule: 1, Limits: mcpcore.Limits{MaxRows: 7, LogReads: true}}
		}}
	gatewayOn(&cfg, path)
	if text, isErr := callText(t, New(cfg, nil), "query", `{"sql":"SELECT 1"}`); !isErr {
		t.Fatal(text)
	}
	rs := chain(t, path)
	var rc Receipt
	json.Unmarshal(rs[0].Body, &rc)
	if len(rs) != 1 || rc.Cause != CauseRole || rc.Outcome != "failed" || rc.Read != nil {
		t.Fatalf("%d receipts, %+v", len(rs), rc)
	}
}
