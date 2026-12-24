package mcpserver

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpcore"
	"github.com/Nikolay1994Kaz/evidencestore/internal/pgwire"
)

const secretPhone = "+77010000001"

// leaky — ошибка базы, пересказавшая данные всем, чем может.
func leaky(code string) *pgwire.PgError {
	return &pgwire.PgError{Severity: "ERROR", Code: code, Message: `value "` + secretPhone + `" is wrong`, Detail: "Key (phone)=(" + secretPhone + ") already exists.",
		Hint: "Try " + secretPhone, Schema: "public", Table: "clients", Constraint: "clients_phone_key"}
}

// dataServer — сервер под правилом lim на базе db; ответы и файл квитанций.
func dataServer(t *testing.T, db *fakeDB, lim mcpcore.Limits) (s *Server, file func() string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	cfg := Config{Agent: "support-bot", Version: "test", StatementTimeout: time.Second, Dial: func(map[string]string) (DB, error) { return db, nil },
		Rules: func() mcpcore.Grant {
			return mcpcore.Grant{Version: strings.Repeat("ab", 32), Rule: 1, Write: true, Undo: true, Limits: lim}
		}}
	gatewayOn(&cfg, path)
	s = New(cfg, nil)
	return s, func() string {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
}

// ⭐ P-1056. Команда агента уже исполнялась — от ошибки базы остаются код, его
// имя и имена из справочника: и агенту, и в квитанции, и в actions; на любой
// стадии после разбора — сама команда, отложенное ограничение, COMMIT. При
// разборе таблиц ещё никто не читал, и ошибка — слова самого агента — целиком.
func TestTheErrorOfAnActionHoldsNoData(t *testing.T) {
	const kind = `postgres: ERROR: unique_violation (constraint "clients_phone_key", table "public.clients") (SQLSTATE 23505)`
	for _, c := range []struct{ name, at, sql, want string }{
		{"the statement", "a = 1", `{"sql":"UPDATE accounts SET a = 1"}`, kind},
		{"the second statement", "a = 2", `{"statements":["UPDATE accounts SET a = 1","UPDATE accounts SET a = 2"]}`, "statement 2: " + kind},
		{"a deferred constraint", "SET CONSTRAINTS ALL IMMEDIATE", `{"sql":"UPDATE accounts SET a = 1"}`, "a deferred constraint or trigger of the tables failed at the end of the action: " + kind},
		{"COMMIT", "COMMIT", `{"sql":"UPDATE accounts SET a = 1"}`, kind},
	} {
		// Без предела чтений — так же: данные не должны лечь в хранилище.
		for _, lim := range []mcpcore.Limits{{}, {LogReads: true, ReadBytes: 1 << 20, Window: time.Hour}} {
			db := &fakeDB{failRun: map[string]error{c.at: leaky("23505")}}
			if strings.ToUpper(c.at) == c.at {
				db = &fakeDB{fail: map[string]error{c.at: leaky("23505")}} // команда самого сервера
			}
			s, file := dataServer(t, db, lim)
			text, isErr := callText(t, s, "execute", c.sql)
			if !isErr || !strings.HasSuffix(text, "failed and was rolled back: "+c.want) {
				t.Errorf("%s: %v %s", c.name, isErr, text)
			}
			list, _ := callText(t, s, "actions", `{}`)
			if strings.Contains(text+list+file(), secretPhone) {
				t.Errorf("%s: the data went to the agent or to the receipt: %s\n%s", c.name, text, list)
			}
			var got struct{ Actions []Receipt }
			if json.Unmarshal([]byte(list), &got); len(got.Actions) != 1 || got.Actions[0].Error != c.want || got.Actions[0].Told != 0 {
				t.Errorf("%s: actions: %s", c.name, list)
			}
		}
	}
	db := &fakeDB{fail: map[string]error{"acounts": &pgwire.PgError{Severity: "ERROR", Code: "42P01", Message: `relation "acounts" does not exist`}}}
	s, _ := dataServer(t, db, mcpcore.Limits{})
	if text, isErr := callText(t, s, "execute", `{"sql":"UPDATE acounts SET a = 1"}`); !isErr || !strings.Contains(text, `relation "acounts" does not exist`) {
		t.Errorf("a slip of the agent's own: %s", text)
	}
}

// Отказ функции или триггера компании агенту нужен словами: они идут в счёт
// чтений, а в квитанцию — нет. Предел выбран — слов нет, код остаётся. Длинные —
// обрезаны.
func TestTheWordsOfATriggerAreCounted(t *testing.T) {
	said := "order " + strings.Repeat("5", 280) + " is shipped"
	db := &fakeDB{failRun: map[string]error{"a = 1": &pgwire.PgError{Severity: "ERROR", Code: "P0001", Message: said, Detail: secretPhone}}}
	s, file := dataServer(t, db, mcpcore.Limits{LogReads: true, ReadBytes: 900, Window: time.Hour})
	const bare = "postgres: ERROR: raise_exception (SQLSTATE P0001)"
	for i := range 5 {
		text, isErr := callText(t, s, "execute", `{"sql":"UPDATE accounts SET a = 1"}`)
		if want := bare + ": " + said; i < 3 && (!isErr || !strings.HasSuffix(text, want)) {
			t.Errorf("action %d: %s", i+1, text)
		}
		if i >= 3 && (!isErr || !strings.HasSuffix(text, bare)) {
			t.Errorf("action %d is past the limit of reads: %s", i+1, text)
		}
	}
	if strings.Contains(file(), "is shipped") || strings.Contains(file(), secretPhone) {
		t.Error("the words are in the receipt")
	}
	if strings.Count(file(), `"told":297`) != 3 || strings.Count(file(), `"untold":true`) != 2 {
		t.Errorf("the count: %d and %d", strings.Count(file(), `"told":297`), strings.Count(file(), `"untold":true`))
	}
	if text, isErr := callText(t, s, "query", `{"sql":"SELECT id FROM accounts"}`); !isErr || !strings.Contains(text, "refused: the reads of this agent gave 0 rows and 1 KB") {
		t.Errorf("a read after the words: %v %s", isErr, text)
	}

	db.failRun["a = 1"] = &pgwire.PgError{Severity: "ERROR", Code: "P0001", Message: strings.Repeat("ы", 400)}
	s, _ = dataServer(t, db, mcpcore.Limits{})
	if text, _ := callText(t, s, "execute", `{"sql":"UPDATE accounts SET a = 1"}`); !strings.HasSuffix(text, bare+": "+strings.Repeat("ы", 150)+"…") {
		t.Errorf("long words: %s", text)
	}
}

// Число строк у команды — в счёт чтений; у SELECT его нет вовсе. У действия,
// которое не зафиксировано, actions чисел не показывает: в ответе их не было.
func TestNumbersOfRowsAreCounted(t *testing.T) {
	db := &fakeDB{answers: func(sql string) ([]pgwire.Result, bool) {
		switch sql {
		case "UPDATE accounts SET a = 1":
			return []pgwire.Result{{Tag: "UPDATE 7", Described: true}}, true
		case "SELECT 1":
			return []pgwire.Result{{Tag: "SELECT 7010000001", Described: true}}, true
		}
		return nil, false
	}}
	s, file := dataServer(t, db, mcpcore.Limits{LogReads: true, ReadBytes: 20, Window: time.Hour})
	const call = `{"statements":["UPDATE accounts SET a = 1","SELECT 1"]}`
	if text, isErr := callText(t, s, "execute", call); isErr || !strings.Contains(text, `"statements":["UPDATE 7","SELECT"]`) {
		t.Fatalf("%v %s", isErr, text)
	}
	if !strings.Contains(file(), `"told":14`) || strings.Contains(file(), "SELECT 7010000001") {
		t.Error("the receipt of the numbers")
	}
	text, isErr := callText(t, s, "execute", call)
	if isErr || strings.Contains(text, "UPDATE") || !strings.Contains(text, `"outcome":"committed"`) || !strings.Contains(text, "the limit of reads of this agent (1 KB in 1h) is used up") {
		t.Errorf("past the limit of reads: %v %s", isErr, text)
	}
	if text, _ = callText(t, s, "actions", `{"limit":1}`); strings.Contains(text, "UPDATE 7") || !strings.Contains(text, `"untold":true`) {
		t.Errorf("actions tells what the answer did not: %s", text)
	}
	if text, _ = callText(t, s, "actions", `{"limit":2}`); strings.Count(text, "UPDATE 7") != 1 {
		t.Errorf("actions: %s", text)
	}

	db.failRun = map[string]error{"SELECT 1": leaky("23505")}
	s, file = dataServer(t, db, mcpcore.Limits{})
	callText(t, s, "execute", call)
	if text, _ = callText(t, s, "actions", `{}`); strings.Contains(text, "UPDATE 7") || !strings.Contains(file(), "UPDATE 7") {
		t.Errorf("a failed action: %s", text)
	}
}

// Сверка отката — чтение: в расхождениях прежние и нынешние значения строк. С
// учётом чтений о ней квитанция без данных, и она в том же пределе. undo_apply
// значений не отдаёт, а отказ базы при откате их не пересказывает.
func TestTheUndoCountsAsAReadAndHoldsNoData(t *testing.T) {
	text := func(s string) *string { return &s }
	db := &fakeDB{}
	db.answers = func(sql string) ([]pgwire.Result, bool) {
		if strings.HasPrefix(sql, "SELECT w.step") {
			return []pgwire.Result{{Rows: [][]*string{{text("1"), text("ok"), nil}, {text("2"), text("changed"), text(`{"id":6,"note":"` + secretPhone + `"}`)}}}}, true
		}
		return undoAnswers(sql)
	}
	s, file := dataServer(t, db, mcpcore.Limits{LogReads: true, ReadRows: 2, ReadBytes: 1 << 20, Window: time.Hour})
	s.cfg.Fetch = func(uint32) ([][]byte, error) { return [][]byte{journalLine()}, nil }
	s.newID = func() string { return "a-1" }
	if out, isErr := callText(t, s, "execute", `{"sql":"UPDATE accounts SET note = 'b'"}`); isErr {
		t.Fatal(out)
	}
	n := 0
	s.newID = func() string { n++; return "r-" + string(rune('0'+n)) }
	last := func() (rc Receipt) {
		lines := strings.Split(strings.TrimSpace(file()), "\n")
		r, err := gateway.ParseReceipt([]byte(lines[len(lines)-1]))
		if err != nil || json.Unmarshal(r.Body, &rc) != nil {
			t.Fatal(err)
		}
		return rc
	}
	for i := range 2 {
		out, isErr := callText(t, s, "undo_preview", `{"action_id":"a-1"}`)
		if isErr || !strings.Contains(out, secretPhone) {
			t.Fatalf("preview %d: %v %s", i+1, isErr, out)
		}
		if rc := last(); rc.Tool != "undo_preview" || rc.Outcome != mcpcore.OutcomeRead || rc.Undoes != "a-1" || rc.Read == nil || rc.Read.Rows != 1 || rc.Read.Bytes != int64(len(out)) {
			t.Fatalf("the receipt of a preview: %+v", rc)
		}
	}
	if out, isErr := callText(t, s, "undo_preview", `{"action_id":"a-1"}`); !isErr || strings.Contains(out, secretPhone) || !strings.Contains(out, "the limit is 2 rows") {
		t.Fatalf("the third preview is past the limit: %v %s", isErr, out)
	}
	if rc := last(); rc.Outcome != "refused" || rc.Cause != mcpcore.CauseReadLimit {
		t.Fatalf("the receipt of the refusal: %+v", rc)
	}
	// Сверка упёрлась в чужую блокировку: почему — словами базы, и они в счёте.
	fresh, held := dataServer(t, &fakeDB{answers: undoAnswers, fail: map[string]error{}}, mcpcore.Limits{LogReads: true, Window: time.Hour})
	fresh.cfg.Fetch = s.cfg.Fetch
	fresh.newID = func() string { return "a-1" }
	callText(t, fresh, "execute", `{"sql":"UPDATE accounts SET note = 'b'"}`)
	fresh.db.(*fakeDB).answers = func(sql string) ([]pgwire.Result, bool) {
		if strings.HasPrefix(sql, "SELECT w.step") {
			return nil, false
		}
		return undoAnswers(sql)
	}
	fresh.db.(*fakeDB).fail["SELECT w.step"] = &pgwire.PgError{Severity: "ERROR", Code: "55P03", Message: "canceling statement due to lock timeout"}
	fresh.newID = func() string { return "p-1" }
	if out, isErr := callText(t, fresh, "undo_preview", `{"action_id":"a-1"}`); !isErr || !strings.HasSuffix(out, "lock_not_available (SQLSTATE 55P03): canceling statement due to lock timeout") || strings.Contains(held(), "lock timeout") {
		t.Errorf("a preview behind a lock: %v %s", isErr, out)
	}
	db.fail = map[string]error{`UPDATE "public"."accounts" t SET`: leaky("22P02")}
	db.answers = func(sql string) ([]pgwire.Result, bool) {
		if strings.HasPrefix(sql, `UPDATE "public"."accounts" t SET`) {
			return nil, false
		}
		if strings.HasPrefix(sql, "SELECT w.step") {
			return []pgwire.Result{{Rows: [][]*string{{text("1"), text("ok"), nil}, {text("2"), text("changed"), text(`{"id":6,"note":"` + secretPhone + `"}`)}}}}, true
		}
		return undoAnswers(sql)
	}
	out, isErr := callText(t, s, "undo_apply", `{"action_id":"a-1","reason":"wrong rows"}`)
	if !isErr || !strings.Contains(out, "invalid_text_representation") || strings.Contains(out+file(), secretPhone) {
		t.Errorf("the database refused the undo: %v %s", isErr, out)
	}
	applied := db.answers
	db.fail, db.answers = nil, func(sql string) ([]pgwire.Result, bool) {
		if strings.HasPrefix(sql, `UPDATE "public"."accounts" t SET`) {
			return []pgwire.Result{{Tag: "UPDATE 1"}}, true
		}
		return applied(sql)
	}
	out, isErr = callText(t, s, "undo_apply", `{"action_id":"a-1","reason":"wrong rows"}`)
	if isErr || strings.Contains(out, secretPhone) || !strings.Contains(out, `"key":"id=6"`) || !strings.Contains(out, "undo_preview shows them") {
		t.Errorf("the answer of undo_apply: %v %s", isErr, out)
	}
}

// Ошибка не базы (связь, таймаут) — как есть; код, которого в списке нет, — без
// имени; имена — без кавычек и управляющих символов.
func TestNoData(t *testing.T) {
	lost := errors.New("connection reset by peer")
	if got := noData(lost); got != lost {
		t.Errorf("%v", got)
	}
	got := noData(&pgwire.PgError{Severity: "ERROR", Code: "ZZ001", Message: secretPhone, Table: "a\"b\nc", Column: "x"})
	if got.Error() != `postgres: ERROR: an error with a code of its own (column "x", table "abc") (SQLSTATE ZZ001)` {
		t.Errorf("%v", got)
	}
	for code, message := range map[string]string{"57014": "canceling statement due to statement timeout", "55P03": "canceling statement due to lock timeout", "42501": "permission denied for table clients"} {
		var w *mcpcore.Words
		if err := noData(&pgwire.PgError{Severity: "ERROR", Code: code, Message: message}); !errors.As(err, &w) || w.Said != message || strings.Contains(err.Error(), message) {
			t.Errorf("%s: %v, %+v", code, err, w)
		}
	}
	if again := noData(got); again != got {
		t.Errorf("twice: %v", again)
	}
}
