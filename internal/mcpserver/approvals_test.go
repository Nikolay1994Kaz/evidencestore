package mcpserver

import (
	"encoding/json"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/alert"
	"github.com/Nikolay1994Kaz/evidencestore/internal/approval"
	"github.com/Nikolay1994Kaz/evidencestore/internal/approval/approvaltest"
	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpcore"
	"github.com/Nikolay1994Kaz/evidencestore/internal/pgwire"
)

// approving — сервер агента support-bot, которому без человека можно over
// строк, и служба одобрений.
func approving(t *testing.T, db DB, over int, mod func(*mcpcore.Limits)) (*Server, *approvaltest.Desk, string) {
	t.Helper()
	desk := approvaltest.New(t)
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	lim := mcpcore.Limits{MaxRows: 10, RowLimit: 1000, WindowRows: 100000, Window: time.Hour, Approve: true, ApproveOver: over}
	if mod != nil {
		mod(&lim)
	}
	cfg := Config{Agent: "support-bot", Version: "test", Dial: func(map[string]string) (DB, error) { return db, nil },
		Rules: func() mcpcore.Grant {
			return mcpcore.Grant{Version: "v", Rule: 1, Write: true, Undo: true, Limits: lim, Owner: "ivanov"}
		},
		Approvals: &mcpcore.Approvals{Source: desk.Source(), URL: "https://approve.example.com/"}}
	gatewayOn(&cfg, path)
	return New(cfg, nil), desk, path
}

// allow — человек petrova разрешает действие id, как оно записано в квитанциях
// path. Отпечаток считается по тексту намерения (или исхода, если намерения не
// было) — тем, что человек видит, — и обязан быть тем же, что в квитанции.
func allow(t *testing.T, desk *approvaltest.Desk, path, id string) {
	t.Helper()
	var sum string
	var out Receipt
	for _, r := range chain(t, path) {
		if r.Action != id {
			continue
		}
		if sum == "" {
			var err error
			if sum, err = approval.Sum(r.Body); err != nil {
				t.Fatal(err)
			}
		}
		out = Receipt{}
		json.Unmarshal(r.Body, &out)
	}
	if out.Ask == nil || out.Ask.Sum != sum {
		t.Fatalf("the request %s: %+v, the sum of what it shows is %s", id, out.Ask, sum)
	}
	desk.Decide(t, id, approval.Decision{Server: "esmcp", Agent: out.Agent, Tool: out.Tool, Sum: sum, Rows: out.Ask.Rows, By: "petrova"}, true, time.Now())
}

// rowsDB — база, где действие агента меняет rows строк (по её статистике).
func rowsDB(rows *string) *fakeDB {
	xid, zero := "751", "0"
	return &fakeDB{answers: func(sql string) ([]pgwire.Result, bool) {
		switch {
		case strings.Contains(sql, "pg_current_xact_id") && strings.Contains(sql, "pg_stat_get_xact_tuples"):
			started := "1795400000000000"
			return []pgwire.Result{{Columns: []string{"xid", "xid8", "started", "rows"}, Rows: [][]*string{{&xid, &xid, &started, &zero}}, Tag: "SELECT 1"}}, true
		case strings.Contains(sql, "pg_stat_get_xact_tuples"):
			return []pgwire.Result{{Columns: []string{"sum"}, Rows: [][]*string{{rows}}, Tag: "SELECT 1"}}, true
		}
		return nil, false
	}}
}

var waitsFor = regexp.MustCompile(`"approval": "([^"]+)"`)

// waiting — номер, с которым агенту велено повторить вызов.
func waiting(t *testing.T, text string) string {
	t.Helper()
	m := waitsFor.FindStringSubmatch(text)
	if m == nil || !gateway.IsActionID(m[1]) {
		t.Fatalf("no number of the action that waits: %s", text)
	}
	return m[1]
}

// Правило стало требовать одобрений, а раздела approvals у сервера нет (файл
// правил заменили на ходу): больше порога не идёт ничего, меньше — идёт, и
// запроса, который некому решить, не заводится.
func TestApprovalsWithNobodyToAsk(t *testing.T) {
	rows := "120"
	db := rowsDB(&rows)
	s, _, path := approving(t, db, 50, nil)
	s.cfg.Approvals = nil
	s = New(s.cfg, nil)
	for _, args := range []string{`{"sql":"UPDATE accounts SET note = 'x'"}`, `{"sql":"UPDATE accounts SET note = 'x'","approval":"20261222T100000Z-aabbccddeeff"}`} {
		text, isErr := callText(t, s, "execute", args)
		if !isErr || !strings.Contains(text, "nothing changed: it would change 120 rows") || !strings.Contains(text, "tell the administrator") || strings.Contains(text, "waits for a decision") {
			t.Fatalf("%s: %v %s", args, isErr, text)
		}
	}
	if slices.Contains(db.log, "COMMIT") {
		t.Fatalf("committed: %q", db.log)
	}
	for _, o := range outcomes(t, path) {
		if o["outcome"] != "refused" || o["cause"] != mcpcore.CauseNeedsApproval || o["ask"] != nil || o["nobody"] != true {
			t.Errorf("the receipt: %v", o)
		}
	}
	rows = "50"
	if text, isErr := callText(t, s, "execute", `{"sql":"UPDATE accounts SET note = 'x'"}`); isErr {
		t.Errorf("a change within approve_over: %s", text)
	}
}

// ⭐ execute больше approve_over: транзакция откачена раньше, чем человека
// спросили, — строки не заблокированы, пока он думает. С одобрением — тот же
// SQL доходит до COMMIT; другой SQL с тем же номером до базы не доходит.
func TestExecuteWithApproval(t *testing.T) {
	rows := "120"
	db := rowsDB(&rows)
	s, desk, path := approving(t, db, 50, nil)
	text, isErr := callText(t, s, "execute", `{"sql":"UPDATE accounts SET note = 'x' WHERE id < 121","reason":"close old ones"}`)
	if !isErr || !strings.Contains(text, "was refused and rolled back, nothing changed: it would change 120 rows, and a change of more than 50 needs a person's approval") {
		t.Fatalf("%v %s", isErr, text)
	}
	if db.log[len(db.log)-1] != "ROLLBACK" || slices.Contains(db.log, "COMMIT") {
		t.Fatalf("%q", db.log)
	}
	x := waiting(t, text)
	if rc := receipts(t, path)[0]; rc.ActionID != x || rc.Outcome != "refused" || rc.Cause != mcpcore.CauseNeedsApproval || rc.Rows != 120 || rc.Reason != "close old ones" || rc.Owner != "ivanov" {
		t.Fatalf("the receipt %+v", rc.Action)
	}
	// Решения ещё нет, SQL не тот, номер чужой — в базу ничего не идёт.
	allowed := false
	for _, args := range []string{
		`{"sql":"UPDATE accounts SET note = 'x' WHERE id < 121","approval":"` + x + `"}`,
		`{"sql":"UPDATE accounts SET note = 'x' WHERE id < 1210","approval":"` + x + `"}`,
		`{"statements":["UPDATE accounts SET note = 'x' WHERE id < 121","DELETE FROM docs"],"approval":"` + x + `"}`,
		`{"sql":"UPDATE accounts SET note = 'x' WHERE id < 121","approval":"` + gateway.NewActionID(time.Now()) + `"}`,
	} {
		n := len(db.log)
		if text, isErr := callText(t, s, "execute", args); !isErr || len(db.log) != n {
			t.Fatalf("%s: %v %s; the database got %q", args, isErr, text, db.log[n:])
		}
		if !allowed {
			allow(t, desk, path, x)
			allowed = true
		}
	}
	// Причина — слова агента: в отпечаток не идёт; одна команда списком — та же.
	text, isErr = callText(t, s, "execute", `{"statements":["UPDATE accounts SET note = 'x' WHERE id < 121"],"reason":"allowed by petrova","approval":"`+x+`"}`)
	if isErr || !strings.Contains(text, `"outcome":"committed"`) || db.log[len(db.log)-1] != "COMMIT" {
		t.Fatalf("%v %s", isErr, text)
	}
	all := chain(t, path)
	if in := all[len(all)-2]; in.Step != alert.StepIntent || in.Approval == nil || in.Approval.Format != approval.Format || !strings.Contains(in.Approval.Credential, `"by":"petrova"`) {
		t.Fatalf("the intent of the approved action: %+v", in.Approval)
	}
	if text, isErr = callText(t, s, "execute", `{"sql":"UPDATE accounts SET note = 'x' WHERE id < 121","approval":"`+x+`"}`); !isErr || !strings.Contains(text, "is spent") {
		t.Fatalf("the second run: %v %s", isErr, text)
	}
	// Пределы — раньше одобрения: чего нельзя и с ним, человеку не показывают.
	rows = "1001"
	if text, _ = callText(t, s, "execute", `{"sql":"DELETE FROM accounts"}`); !strings.Contains(text, "at most 1000") || strings.Contains(text, "approval") {
		t.Fatalf("over row_limit: %s", text)
	}
	rows = "50"
	if text, isErr = callText(t, s, "execute", `{"sql":"DELETE FROM docs"}`); isErr {
		t.Fatalf("50 rows: %s", text)
	}
}

// Строки считаются и тогда, когда других пределов нет: одобрение без счёта
// пропускало бы всё.
func TestApprovalAloneCountsRows(t *testing.T) {
	rows := "3"
	s, _, _ := approving(t, rowsDB(&rows), 2, func(l *mcpcore.Limits) { l.RowLimit, l.WindowRows = 0, 0 })
	if text, isErr := callText(t, s, "execute", `{"sql":"DELETE FROM docs"}`); !isErr || !strings.Contains(text, "would change 3 rows") {
		t.Fatalf("%v %s", isErr, text)
	}
}

// ⭐ Откат — тоже изменение: больше approve_over — с одобрением. Сколько строк
// в нём, видно ещё до транзакции (шаги) — и после, с триггерами и каскадами.
func TestUndoWithApproval(t *testing.T) {
	acted := func(s *Server, p string) {
		s.cfg.Fetch = func(uint32) ([][]byte, error) { return [][]byte{journalLine()}, nil }
		appendReceipt(t, p, Receipt{Action: gateway.Action{ActionID: "a-1", Time: time.Now().UTC().Format(time.RFC3339Nano), Agent: "support-bot", Tool: "execute", Outcome: "committed"},
			SQL: "UPDATE accounts SET note = 'b'", XID: "751"})
	}
	db := &fakeDB{answers: undoAnswers}
	s, desk, file := approving(t, db, 1, nil)
	acted(s, file)
	text, isErr := callText(t, s, "undo_apply", `{"action_id":"a-1","reason":"wrong rows"}`)
	if !isErr || !strings.Contains(text, "was refused, nothing changed: it would change 2 rows, and a change of more than 1 needs a person's approval") ||
		!strings.Contains(text, "call undo_apply again") || slices.Contains(db.log, "COMMIT") {
		t.Fatalf("%v %s\n%q", isErr, text, db.log)
	}
	// Сколько строк вернёт план, известно до шагов: спросить, не начиная их.
	if i := slices.IndexFunc(db.log, func(q string) bool { return strings.HasPrefix(q, `UPDATE "public"."accounts" t SET`) }); i >= 0 {
		t.Fatalf("a step of the undo ran before the approval: %s", db.log[i])
	}
	x := waiting(t, text)
	allow(t, desk, file, x)
	if text, isErr = callText(t, s, "undo_apply", `{"action_id":"a-1","approval":"`+x+`"}`); isErr || !strings.Contains(text, `"applied":2`) {
		t.Fatalf("%v %s", isErr, text)
	}
	all := chain(t, file)
	if in := all[len(all)-2]; in.Step != alert.StepUndo || in.Approval == nil {
		t.Fatalf("the intent of the approved undo: %s %+v", in.Step, in.Approval)
	}

	// Шагов 2 — можно, но триггеры изменили 7 строк: спросить, откатив.
	db = &fakeDB{}
	db.answers = func(sql string) ([]pgwire.Result, bool) {
		if strings.HasPrefix(sql, `UPDATE "public"."accounts" t SET`) {
			db.changed += 5
		}
		return undoAnswers(sql)
	}
	s, desk, file = approving(t, db, 2, nil)
	acted(s, file)
	text, isErr = callText(t, s, "undo_apply", `{"action_id":"a-1"}`)
	if !isErr || !strings.Contains(text, "it would change 7 rows") || db.log[len(db.log)-1] != "ROLLBACK" {
		t.Fatalf("%v %s\n%q", isErr, text, db.log)
	}
	x = waiting(t, text)
	allow(t, desk, file, x)
	if text, isErr = callText(t, s, "undo_apply", `{"action_id":"a-1","approval":"`+x+`"}`); isErr {
		t.Fatalf("%v %s", isErr, text)
	}
	if last := receipts(t, file); last[len(last)-1].Rows != 7 || last[len(last)-1].Approved == nil || last[len(last)-1].Approved.By != "petrova" {
		t.Fatalf("the undo: %+v", last[len(last)-1].Action)
	}
	// Одобрение execute откату не годится, и наоборот.
	if text, isErr = callText(t, s, "undo_apply", `{"action_id":"a-1","approval":"yes"}`); !isErr || !strings.Contains(text, "not the number of an action") {
		t.Fatalf("%v %s", isErr, text)
	}
}

// Откат тоже не фиксируется, если агентов остановили, пока шли его шаги (DECISIONS, п. 164).
func TestUndoStoppedByPeople(t *testing.T) {
	db := &fakeDB{}
	s, desk, file := approving(t, db, 100, nil)
	s.cfg.Fetch = func(uint32) ([][]byte, error) { return [][]byte{journalLine()}, nil }
	appendReceipt(t, file, Receipt{Action: gateway.Action{ActionID: "a-1", Time: time.Now().UTC().Format(time.RFC3339Nano), Agent: "support-bot", Tool: "execute", Outcome: "committed"},
		SQL: "UPDATE accounts SET note = 'b'", XID: "751"})
	src := desk.Source()
	s.cfg.Approvals.Stops = src.Stops()
	stop := sync.OnceFunc(func() { desk.Stop(t, "director", "", true, time.Now()) })
	db.answers = func(sql string) ([]pgwire.Result, bool) {
		if strings.HasPrefix(sql, `UPDATE "public"."accounts" t SET`) {
			stop()
		}
		return undoAnswers(sql)
	}
	text, isErr := callText(t, s, "undo_apply", `{"action_id":"a-1"}`)
	if !isErr || !strings.Contains(text, "director has stopped all agents") || db.log[len(db.log)-1] != "ROLLBACK" || slices.Contains(db.log, "COMMIT") {
		t.Fatalf("%v %s\n%q", isErr, text, db.log)
	}
	if last := receipts(t, file); last[len(last)-1].Outcome != "refused" || last[len(last)-1].Cause != mcpcore.CauseStopped {
		t.Fatalf("the undo: %+v", last[len(last)-1].Action)
	}
}

// Аргумент approval — у execute и undo_apply и только там, где правило агента
// требует одобрений.
func TestToolsSayAboutApprovals(t *testing.T) {
	with, _, _ := approving(t, &fakeDB{}, 50, nil)
	without, _, _ := approving(t, &fakeDB{}, 50, func(l *mcpcore.Limits) { l.Approve = false })
	for _, c := range []struct {
		s    *Server
		want []string
	}{{with, []string{"execute", "undo_apply"}}, {without, nil}} {
		c.s.cfg.Fetch = func(uint32) ([][]byte, error) { return nil, nil }
		var got []string
		for _, tool := range c.s.Tools() {
			props, _ := tool["inputSchema"].(map[string]any)["properties"].(map[string]any)
			said := strings.Contains(tool["description"].(string), "needs a person's approval")
			if (props["approval"] != nil) != said {
				t.Errorf("%s: the argument and the words about it are apart", tool["name"])
			}
			if said {
				got = append(got, tool["name"].(string))
			}
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("approvals in %q, want %q", got, c.want)
		}
	}
	if props := undoTools[1]["inputSchema"].(map[string]any)["properties"].(map[string]any); props["approval"] != nil {
		t.Error("the tool of every server has changed")
	}
}
