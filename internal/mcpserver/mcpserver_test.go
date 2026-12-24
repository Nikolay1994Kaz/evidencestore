package mcpserver

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/llmgate"
	"github.com/Nikolay1994Kaz/evidencestore/internal/pgundo"
	"github.com/Nikolay1994Kaz/evidencestore/internal/pgwire"
)

// fakeDB записывает запросы и отвечает по подстроке.
type fakeDB struct {
	log     []string
	fail    map[string]error
	answers func(sql string) ([]pgwire.Result, bool)
	tx      byte // состояние транзакции, как его сказала бы база
	// prepared — команды агента по именам PREPARE: EXECUTE отвечает за них.
	prepared map[string]string
	// changed — строк, которые изменили команды отката (по их тегам): это
	// отвечает статистика транзакции (pgundo.XactRows) вне execute. noStats —
	// статистика молчит (track_counts = off): всегда 0.
	changed int
	noStats bool
	// roleCheck — свой ответ на проверку роли (checkRole); nil — «роль своя».
	roleCheck func(sql string) ([]pgwire.Result, error)
	// keeps — пределы ответа, с которыми сервер исполнял пачки (Pipeline).
	keeps [][]pgwire.Keep
	// fence — свой ответ на забор номера транзакции (pgundo.Fence); nil —
	// забор стоит, номер его транзакции больше любого в тестах. fences —
	// сколько заборов было.
	fence  func(sql string) ([]pgwire.Result, error)
	fences int
	// failRun — как fail, но команда агента падает не при разборе (PREPARE), а
	// когда исполняется (EXECUTE).
	failRun map[string]error
}

// fenceAnswer — ответ базы на забор: его транзакция — номер f.
func fenceAnswer(f string) []pgwire.Result {
	lsn := "0/1000000"
	return []pgwire.Result{{Tag: "BEGIN"}, {Tag: "SET"}, {Columns: []string{"pg_current_xact_id", "pg_logical_emit_message"},
		Rows: [][]*string{{&f, &lsn}}, Tag: "SELECT 1"}, {Tag: "COMMIT"}}
}

func (d *fakeDB) Query(sql string) ([]pgwire.Result, error) {
	// Проверка роли на каждом новом соединении (checkRole): поддельная база
	// отвечает «роль своя» и в журнал запросов её не пишет — тесты смотрят
	// на запросы действий. Саму проверку — TestCheckRole и TestLiveMCP.
	if strings.Contains(sql, RoleCheck) {
		if d.roleCheck != nil {
			return d.roleCheck(sql)
		}
		me, no, v := "esmcp_bot", "false", "140000"
		return []pgwire.Result{{Tag: "BEGIN"}, {Tag: "SET"}, {Columns: []string{"current_user", "rolsuper", "members", "rights", "version"},
			Rows: [][]*string{{&me, &no, nil, nil, &v}}, Tag: "SELECT 1"}, {Tag: "COMMIT"}}, nil
	}
	// Забор номера транзакции (pgundo.Fence) идёт вторым соединением сервера:
	// в журнал запросов и в состояние транзакции первого он не пишется.
	if strings.Contains(sql, pgundo.FenceMark) {
		d.fences++
		if d.fence != nil {
			return d.fence(sql)
		}
		return fenceAnswer("9000000000000000000"), nil
	}
	d.log = append(d.log, sql)
	res, err := d.answer(sql)
	d.track(sql, err)
	return res, err
}

// track ведёт состояние транзакции: BEGIN открывает, COMMIT и ROLLBACK
// закрывают, ошибка внутри ломает.
func (d *fakeDB) track(sql string, err error) {
	switch {
	case strings.HasPrefix(sql, "BEGIN") && strings.HasSuffix(sql, "; COMMIT") && err == nil:
		d.tx = pgwire.TxIdle // своя транзакция сервера одним запросом
	case strings.HasPrefix(sql, "BEGIN") && err == nil:
		d.tx = pgwire.TxOpen
	case sql == "COMMIT" || sql == "ROLLBACK":
		d.tx = pgwire.TxIdle
	case err != nil && d.tx == pgwire.TxOpen:
		d.tx = pgwire.TxFailed
	}
}

// Pipeline — пачка, как её исполнила бы база: PREPARE запоминает команду
// (или отвергает её, если в тексте есть подстрока из fail), EXECUTE отвечает
// за неё; первая ошибка останавливает пачку. Предел ответа (keep) — как у
// pgwire: строки сверх него не отдаются, ответ помечен More.
func (d *fakeDB) Pipeline(sqls []string, keep []pgwire.Keep) ([]pgwire.Result, error) {
	d.keeps = append(d.keeps, keep)
	var out []pgwire.Result
	for i, sql := range sqls {
		d.log = append(d.log, sql)
		res, err := d.step(sql)
		if err != nil {
			if d.tx == pgwire.TxOpen {
				d.tx = pgwire.TxFailed
			}
			return out, err
		}
		for _, r := range res {
			if i < len(keep) {
				r = kept(r, keep[i])
			}
			// Как pgwire: ответ со столбцами база описала.
			r.Described = r.Described || r.Columns != nil
			out = append(out, r)
		}
	}
	return out, nil
}

// kept — ответ r под пределом k, как его отдал бы pgwire.Pipeline: длина
// строки — как у сообщения базы (2 байта, и по 4 байта и значению на колонку).
func kept(r pgwire.Result, k pgwire.Keep) pgwire.Result {
	all, bytes := r.Rows, 0
	r.Rows = nil
	for _, row := range all {
		n := 2
		for _, v := range row {
			n += 4
			if v != nil {
				n += len(*v)
			}
		}
		if (k.Rows >= 0 && len(r.Rows) >= k.Rows) || (k.Bytes >= 0 && bytes+n > k.Bytes) {
			r.More = true
			break
		}
		r.Rows, bytes = append(r.Rows, row), bytes+n
	}
	return r
}

func (d *fakeDB) step(sql string) ([]pgwire.Result, error) {
	rest, isPrepare := strings.CutPrefix(sql, "PREPARE ")
	if !isPrepare {
		if name, ok := strings.CutPrefix(sql, "EXECUTE "); ok {
			for sub, err := range d.failRun {
				if strings.Contains(d.prepared[name], sub) {
					return nil, err
				}
			}
			return d.answer(d.prepared[name])
		}
		return d.answer(sql)
	}
	for sub, err := range d.fail {
		if strings.Contains(sql, sub) {
			return nil, err
		}
	}
	name, body, _ := strings.Cut(rest, " AS ")
	if d.prepared == nil {
		d.prepared = map[string]string{}
	}
	d.prepared[name] = body
	return []pgwire.Result{{Tag: "PREPARE"}}, nil
}

func (d *fakeDB) TxStatus() byte {
	if d.tx == 0 {
		return pgwire.TxIdle
	}
	return d.tx
}

func (d *fakeDB) answer(sql string) ([]pgwire.Result, error) {
	if d.answers != nil {
		if res, ok := d.answers(sql); ok {
			if len(res) == 1 && (strings.HasPrefix(sql, `UPDATE "`) || strings.HasPrefix(sql, `INSERT INTO "`) || strings.HasPrefix(sql, `DELETE FROM "`)) {
				if f := strings.Fields(res[0].Tag); len(f) > 0 {
					n, _ := strconv.Atoi(f[len(f)-1])
					d.changed += n
				}
			}
			return res, nil
		}
	}
	if sql == "SELECT "+xactRows {
		v := strconv.Itoa(d.changed)
		if d.noStats {
			v = "0"
		}
		return []pgwire.Result{{Columns: []string{"int8"}, Rows: [][]*string{{&v}}, Tag: "SELECT 1"}}, nil
	}
	for sub, err := range d.fail {
		if strings.Contains(sql, sub) {
			return nil, err
		}
	}
	v := "751"
	switch {
	case strings.Contains(sql, "pg_current_xact_id()::xid::text, pg_current_xact_id()::text"):
		// Номер транзакции (32 бита и с эпохой), при пределах — счёт строк до SQL агента.
		started := "1795400000000000"
		cols, row := []string{"xid", "xid8", "started"}, []*string{&v, &v, &started}
		if strings.Contains(sql, "pg_stat_get_xact_tuples") {
			zero := "0"
			cols, row = append(cols, "rows"), append(row, &zero)
		}
		if strings.Contains(sql, "pg_walfile_name") { // линия времени — последней колонкой
			line := "3"
			cols, row = append(cols, "timeline"), append(row, &line)
		}
		return []pgwire.Result{{Columns: cols, Rows: [][]*string{row}, Tag: "SELECT 1"}}, nil
	case strings.Contains(sql, "pg_current_xact_id"):
		return []pgwire.Result{{Columns: []string{"xid"}, Rows: [][]*string{{&v}}, Tag: "SELECT 1"}}, nil
	case strings.HasPrefix(sql, "SELECT id"):
		a, b := "1", "2"
		return []pgwire.Result{{Columns: []string{"id", "note"}, Rows: [][]*string{{&a, nil}, {&b, &a}}, Tag: "SELECT 2"}}, nil
	case strings.HasPrefix(sql, "UPDATE"):
		return []pgwire.Result{{Tag: "UPDATE 3"}}, nil
	}
	return []pgwire.Result{{Tag: strings.Fields(sql)[0]}}, nil
}

func newServer(t *testing.T, db *fakeDB) (*Server, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	cfg := Config{Agent: "support-bot", Version: "test", MaxRows: 1, Dial: func(map[string]string) (DB, error) { return db, nil }}
	gatewayOn(&cfg, path)
	s := New(cfg, nil)
	s.newID = func() string { return "a-1" }
	return s, path
}

func ask(t *testing.T, s *Server, msg string) map[string]any {
	t.Helper()
	out := s.Handle([]byte(msg))
	if out == nil {
		t.Fatalf("no answer to %s", msg)
	}
	if bytes.ContainsRune(out, '\n') {
		t.Fatalf("an answer with a newline inside: %q", out)
	}
	var m map[string]any
	if err := json.Unmarshal(out, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// Имена протокола, которые тесты сервера видят в ответах ядра (mcpcore).
const (
	modernVersion = "2026-07-28"
	metaServer    = "io.modelcontextprotocol/serverInfo"
)

const meta = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"c","version":"1"}}`

func callText(t *testing.T, s *Server, name, args string) (string, bool) {
	t.Helper()
	m := ask(t, s, `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"`+name+`","arguments":`+args+`,`+meta+`}}`)
	res, ok := m["result"].(map[string]any)
	if !ok {
		t.Fatalf("no result: %v", m)
	}
	return res["content"].([]any)[0].(map[string]any)["text"].(string), res["isError"].(bool)
}

func TestModernDiscoverAndList(t *testing.T) {
	s, _ := newServer(t, &fakeDB{})
	m := ask(t, s, `{"jsonrpc":"2.0","id":"d1","method":"server/discover","params":{`+meta+`}}`)
	res := m["result"].(map[string]any)
	if m["id"] != "d1" || res["resultType"] != "complete" || res["supportedVersions"].([]any)[0] != "2026-07-28" ||
		res["capabilities"].(map[string]any)["tools"] == nil || res["_meta"].(map[string]any)[metaServer] == nil {
		t.Fatalf("%v", m)
	}
	res = ask(t, s, `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{`+meta+`}}`)["result"].(map[string]any)
	if len(res["tools"].([]any)) != 3 || res["resultType"] != "complete" || res["cacheScope"] != "public" || res["ttlMs"] == nil {
		t.Fatalf("%v", res)
	}
	// В ревизии 2026-07-28 ping нет.
	if e := ask(t, s, `{"jsonrpc":"2.0","id":3,"method":"ping","params":{`+meta+`}}`)["error"].(map[string]any); e["code"] != float64(-32601) {
		t.Fatalf("%v", e)
	}
}

func TestUnsupportedVersionNamesTheSupported(t *testing.T) {
	s, _ := newServer(t, &fakeDB{})
	m := ask(t, s, `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"1900-01-01"}}}`)
	e := m["error"].(map[string]any)
	data := e["data"].(map[string]any)
	if e["code"] != float64(-32022) || data["requested"] != "1900-01-01" || data["supported"].([]any)[0] != "2026-07-28" {
		t.Fatalf("%v", m)
	}
}

func TestLegacyHandshake(t *testing.T) {
	s, _ := newServer(t, &fakeDB{})
	res := ask(t, s, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"old","version":"0"}}}`)["result"].(map[string]any)
	if res["protocolVersion"] != "2025-06-18" || res["serverInfo"] == nil || res["resultType"] != nil {
		t.Fatalf("%v", res)
	}
	// Незнакомую версию не повторяем: предлагаем свою последнюю прежней эпохи.
	res = ask(t, s, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2020-01-01"}}`)["result"].(map[string]any)
	if res["protocolVersion"] != "2025-11-25" {
		t.Fatalf("%v", res)
	}
	if out := s.Handle([]byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)); out != nil {
		t.Fatalf("a notification was answered: %s", out)
	}
	if r := ask(t, s, `{"jsonrpc":"2.0","id":2,"method":"ping"}`)["result"]; r == nil {
		t.Fatal("legacy ping not answered")
	}
	res = ask(t, s, `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`)["result"].(map[string]any)
	if len(res["tools"].([]any)) != 3 || res["resultType"] != nil {
		t.Fatalf("%v", res)
	}
}

func TestExecuteKeepsItsReceipts(t *testing.T) {
	db := &fakeDB{}
	s, path := newServer(t, db)
	text, isErr := callText(t, s, "execute", `{"sql":"UPDATE accounts SET note = 'it''s' WHERE id = 6","reason":"cleanup"}`)
	if isErr {
		t.Fatal(text)
	}
	var out map[string]any
	json.Unmarshal([]byte(text), &out)
	if out["action_id"] != "a-1" || out["xid"] != "751" || out["outcome"] != "committed" || out["statements"].([]any)[0] != "UPDATE 3" {
		t.Fatalf("%v", out)
	}
	// Порядок: чистый сеанс, транзакция, свои настройки сеанса, номер
	// транзакции (и намерение в файл квитанций); пачка — путь агента, команда
	// агента подготовкой и исполнением, отложенное — сразу, свои настройки
	// снова; фиксация. В журнал базы сервер от себя ничего не пишет.
	if len(db.log) != 13 || db.log[0] != "DISCARD ALL" || db.log[1] != "BEGIN" || !strings.HasPrefix(db.log[2], "SET LOCAL search_path = pg_catalog, pg_temp; ") ||
		db.log[3] != "SELECT pg_current_xact_id()::xid::text, pg_current_xact_id()::text, "+pgundo.StartedSQL+", "+pgundo.TimelineSQL || db.log[4] != "SET LOCAL search_path TO DEFAULT" ||
		db.log[5] != "PREPARE es_agent_0 AS UPDATE accounts SET note = 'it''s' WHERE id = 6" || db.log[6] != "EXECUTE es_agent_0" ||
		db.log[7] != "SET CONSTRAINTS ALL IMMEDIATE" || db.log[8] != "SET LOCAL search_path = pg_catalog, pg_temp" || db.log[11] != ownTimeouts || db.log[12] != "COMMIT" {
		t.Fatalf("%q", db.log)
	}
	if c := chain(t, path); len(c) != 2 || c[0].Step != "intent" || c[0].Refs[0].Subject != "751" || c[1].Step != "outcome" {
		t.Fatalf("%+v", c)
	}
	rcs := receipts(t, path)
	if rc := rcs[0]; len(rcs) != 1 || rc.ActionID != "a-1" || rc.XID != "751" || rc.Outcome != "committed" || rc.Reason != "cleanup" || !strings.Contains(string(rc.Client), `"name":"c"`) {
		t.Fatalf("%+v", rcs)
	}
	list, _ := callText(t, s, "actions", `{}`)
	if !strings.Contains(list, `"action_id":"a-1"`) {
		t.Fatal(list)
	}
}

func TestExecuteFailureRollsBackAndIsRecorded(t *testing.T) {
	db := &fakeDB{fail: map[string]error{"TRUNCATE": &pgwire.PgError{Severity: "ERROR", Code: "42501", Message: "permission denied for table accounts"}}}
	s, path := newServer(t, db)
	text, isErr := callText(t, s, "execute", `{"sql":"TRUNCATE accounts"}`)
	if !isErr || !strings.Contains(text, "permission denied") || !strings.Contains(text, "rolled back") {
		t.Fatalf("%v %s", isErr, text)
	}
	if db.log[len(db.log)-1] != "ROLLBACK" {
		t.Fatalf("%q", db.log)
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), `"outcome":"failed"`) || !strings.Contains(string(data), "42501") {
		t.Fatalf("%s", data)
	}
}

// ⭐ P-724: SELECT … INTO — это CREATE TABLE AS, и PREPARE его берёт. База
// отвечает на него тегом «SELECT n» без описания строк: действие не
// фиксируется, исход — failed. SELECT, который строки отдаёт, — как раньше.
func TestAgentAnswersOfSelectIntoAreRefused(t *testing.T) {
	db := &fakeDB{}
	db.answers = func(sql string) ([]pgwire.Result, bool) {
		if strings.Contains(sql, " into temp accounts ") {
			return []pgwire.Result{{Tag: "SELECT 3"}}, true
		}
		return nil, false
	}
	s, path := newServer(t, db)
	text, isErr := callText(t, s, "execute", `{"statements":["select id, note into temp accounts from public.accounts","UPDATE accounts SET note = 'x'"]}`)
	if !isErr || !strings.Contains(text, "statement 1 of 2 is SELECT … INTO") || !strings.Contains(text, "rolled back") {
		t.Fatalf("%v %s", isErr, text)
	}
	if db.log[len(db.log)-1] != "ROLLBACK" || slices.Contains(db.log, "COMMIT") {
		t.Fatalf("%q", db.log)
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), `"outcome":"failed"`) || strings.Contains(string(data), `"outcome":"committed"`) {
		t.Fatalf("%s", data)
	}
	// SELECT среди команд действия, который отдаёт строки, и SELECT без
	// столбцов (описание есть, столбцов нет) — не создание таблицы.
	db.answers = func(sql string) ([]pgwire.Result, bool) {
		if sql == "select from accounts" {
			return []pgwire.Result{{Described: true, Tag: "SELECT 2"}}, true
		}
		return nil, false
	}
	if text, isErr := callText(t, s, "execute", `{"statements":["UPDATE accounts SET note = 'a'","SELECT id, note FROM accounts","select from accounts"]}`); isErr {
		t.Fatalf("a SELECT that returns rows was refused: %s", text)
	}
	if db.log[len(db.log)-1] != "COMMIT" {
		t.Fatalf("%q", db.log)
	}
}

func TestQueryIsReadOnlyAndBounded(t *testing.T) {
	db := &fakeDB{}
	s, path := newServer(t, db)
	text, isErr := callText(t, s, "query", `{"sql":"SELECT id, note FROM accounts"}`)
	if isErr || text != `{"columns":["id","note"],"rows":[["1",null]],"truncated":true}` {
		t.Fatalf("%v %s", isErr, text)
	}
	if db.log[0] != "DISCARD ALL" || db.log[1] != "BEGIN TRANSACTION READ ONLY" || !strings.HasPrefix(db.log[2], "SET LOCAL search_path = pg_catalog, pg_temp; ") ||
		db.log[3] != "SET LOCAL search_path TO DEFAULT" || db.log[4] != "PREPARE es_agent_0 AS SELECT id, note FROM accounts" ||
		db.log[5] != "EXECUTE es_agent_0" || db.log[len(db.log)-1] != "ROLLBACK" || slices.Contains(db.log, "SET CONSTRAINTS ALL IMMEDIATE") {
		t.Fatalf("%q", db.log)
	}
	if data, _ := os.ReadFile(path); len(data) != 0 {
		t.Fatal("a read left a receipt")
	}
	if text, isErr := callText(t, s, "query", `{"sql":"UPDATE accounts SET note = 'x'"}`); !isErr || !strings.Contains(text, "execute") {
		t.Fatalf("%v %s", isErr, text)
	}
}

func TestBrokenConnectionIsReopened(t *testing.T) {
	db := &fakeDB{fail: map[string]error{"BEGIN": errors.New("broken pipe")}}
	dials := 0
	s := New(Config{Agent: "a", Dial: func(map[string]string) (DB, error) { dials++; return db, nil }}, nil)
	s.fdb = &fakeDB{} // второе соединение (забор номера) открыто: счёт — соединениям действий
	s.execute([]string{"UPDATE t SET a = 1"}, "", "")
	db.fail = nil
	if _, err := s.execute([]string{"UPDATE t SET a = 1"}, "", ""); err != nil || dials != 2 {
		t.Fatalf("%v, dials %d", err, dials)
	}
}

func TestBadInput(t *testing.T) {
	s, _ := newServer(t, &fakeDB{})
	for msg, code := range map[string]float64{
		`not json`: -32700,
		`{"jsonrpc":"2.0","id":1,"method":"nope"}`:                                                          -32601,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"drop_everything","arguments":{}}}`: -32602,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}}`:                                        -32602,
	} {
		if e, _ := ask(t, s, msg)["error"].(map[string]any); e == nil || e["code"] != code {
			t.Errorf("%s: %v", msg, e)
		}
	}
	if text, isErr := callText(t, s, "execute", `{"sql":"  "}`); !isErr || !strings.Contains(text, "empty") {
		t.Fatalf("%v %s", isErr, text)
	}
}

func TestServeAnswersLineByLine(t *testing.T) {
	s, _ := newServer(t, &fakeDB{})
	in := strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}` + "\n\n" + `{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n" + `{"jsonrpc":"2.0","id":2,"method":"ping"}`)
	var out bytes.Buffer
	if err := s.Serve(in, &out); err != nil {
		t.Fatal(err)
	}
	if lines := strings.Split(strings.TrimSpace(out.String()), "\n"); len(lines) != 2 || !strings.Contains(lines[1], `"id":2`) {
		t.Fatalf("%q", out.String())
	}
}

// journalLine — транзакция 751 одной записью сборщика: строка 6 была "a", стала
// "b"; сборщик взял её по намерению действия a-1 шлюза esmcp.
func journalLine() []byte { return journalLineOf("a-1") }

// journalLineOf — она же, взятая по намерению действия id.
func journalLineOf(id string) []byte {
	stream := `{"t":"H","v":2,"xid":751,"action":{"id":"` + id + `","gateway":"esmcp","seq":1,"hash":"` + strings.Repeat("ab", 32) + `","step":"intent","agent":"support-bot","tool":"execute"}}
{"t":"R","id":1,"schema":"public","table":"accounts","identity":"f","columns":["id","note"],"types":["integer","text"],"pk":["id"]}
{"t":"U","r":1,"old":["6","a"],"new":["6","b"]}
{"t":"U","r":1,"old":["7","a"],"new":["7","b"]}
{"t":"C","changes":2}
`
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	gz.Write([]byte(stream))
	gz.Close()
	return fmt.Appendf(nil, `{"xid":751,"part":1,"last":true,"gz":"%s"}`, base64.StdEncoding.EncodeToString(buf.Bytes()))
}

func TestUndoPreviewAndApply(t *testing.T) {
	text := func(s string) *string { return &s }
	db := &fakeDB{}
	s, path := newServer(t, db)
	s.cfg.ReceiptsPath = path
	s.cfg.UndoSearchPath = []string{"app"} // путь отката — из настроек (pgundo.Settings)
	fetched := 0
	s.cfg.Fetch = func(xid uint32) ([][]byte, error) {
		fetched++
		if xid != 751 {
			return nil, errors.New("wrong xid")
		}
		return [][]byte{journalLine()}, nil
	}
	// Без настройки хранилища инструментов отката нет вовсе.
	if n := len(ask(t, New(Config{Agent: "a"}, nil), `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)["result"].(map[string]any)["tools"].([]any)); n != 3 {
		t.Fatalf("%d tools without a store", n)
	}
	if n := len(ask(t, s, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)["result"].(map[string]any)["tools"].([]any)); n != 5 {
		t.Fatalf("%d tools", n)
	}
	if _, isErr := callText(t, s, "execute", `{"sql":"UPDATE accounts SET note = 'b'"}`); isErr {
		t.Fatal("execute failed")
	}
	// База: строка 7 всё ещё такая, какой её оставило действие; строку 6 потом поправил человек.
	db.answers = func(sql string) ([]pgwire.Result, bool) {
		switch {
		case strings.Contains(sql, "pg_attribute"):
			return []pgwire.Result{{Rows: [][]*string{{text("id"), text("")}, {text("note"), text("")}}}}, true
		case strings.HasPrefix(sql, "SELECT count(*) FILTER"):
			// Сверка после отката: строка на месте, но note в ней переписал триггер таблицы.
			return []pgwire.Result{{Rows: [][]*string{{text("0"), text("0"), text("1")}}}}, true
		case strings.HasPrefix(sql, "SELECT w.step"):
			return []pgwire.Result{{Rows: [][]*string{{text("1"), text("ok"), nil}, {text("2"), text("changed"), text(`{"id":6,"note":"human"}`)}}}}, true
		case strings.HasPrefix(sql, `UPDATE "public"."accounts" t SET`):
			return []pgwire.Result{{Tag: "UPDATE 1"}}, true
		}
		return nil, false
	}
	out, isErr := callText(t, s, "undo_preview", `{"action_id":"a-1"}`)
	if isErr {
		t.Fatal(out)
	}
	var pv map[string]any
	json.Unmarshal([]byte(out), &pv)
	c := pv["conflicts"].([]any)[0].(map[string]any)
	if pv["to_apply"] != float64(1) || pv["conflicts_total"] != float64(1) || c["key"] != "id=6" || c["state"] != "changed" ||
		c["columns"].([]any)[0].(map[string]any)["now"] != "human" {
		t.Fatalf("%s", out)
	}
	before := len(db.log)
	s.newID = func() string { return "u-1" }
	out, isErr = callText(t, s, "undo_apply", `{"action_id":"a-1","reason":"wrong rows"}`)
	if isErr || !strings.Contains(out, `"undo_action_id":"u-1"`) || !strings.Contains(out, `"applied":1`) ||
		!strings.Contains(out, `"differs_from_before":[{"table":"public.accounts","column":"note","rows":1}]`) {
		t.Fatalf("%v %s", isErr, out)
	}
	// Откат — намерение шагом undo с номером своего действия, тем, что он
	// возвращает, и его транзакцией; одна команда на годный шаг.
	var update string
	for _, q := range db.log[before:] {
		if strings.HasPrefix(q, "UPDATE") {
			update = q
		}
	}
	var undo *gateway.Receipt
	for _, r := range chain(t, path) {
		if r.Step == "undo" {
			undo = &r
		}
	}
	var ub Receipt
	if undo != nil {
		json.Unmarshal(undo.Body, &ub)
	}
	if undo == nil || undo.Action != "u-1" || ub.Undoes != "a-1" || ub.Tool != "undo_apply" || len(undo.Refs) != 1 || undo.Refs[0].Subject != "751" ||
		!strings.Contains(update, "(1, '7'::integer") || strings.Contains(update, "'6'") {
		t.Fatalf("undo %+v %+v\nupdate %s", undo, ub, update)
	}
	// Сверка и откат — с чистого сеанса и pg_catalog первым в пути: функции и
	// операторы под системными именами из схем роли агента их не подменят.
	// Схемы после него — из настроек сервера.
	// Путь ставится на транзакцию, первым делом в ней: и у сверки (только для
	// чтения), и у отката (P-393).
	var path0, catalog int = -1, -1
	for i, q := range db.log[before:] {
		if q == "DISCARD ALL" && path0 < 0 {
			path0 = i
		}
		if q == `SELECT pg_catalog.set_config('search_path', 'pg_catalog, "app", pg_temp', true)` && catalog < 0 {
			catalog = i
		}
	}
	if path0 < 0 || catalog < path0 || db.log[before+path0+1] != "BEGIN TRANSACTION READ ONLY" || !strings.Contains(db.log[before+catalog+1], "pg_attribute") {
		t.Fatalf("the session of the undo: %q", db.log[before:])
	}
	if strings.Contains(strings.Join(db.log[before:], "\n"), ", false)") {
		t.Fatalf("the undo leaves a setting to the session: %q", db.log[before:])
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), `"tool":"undo_apply"`) || !strings.Contains(string(data), `"undoes":"a-1"`) || fetched != 2 {
		t.Fatalf("fetched %d\n%s", fetched, data)
	}
	// Чужое и несостоявшееся действие откатить нельзя.
	if out, isErr := callText(t, s, "undo_apply", `{"action_id":"nope"}`); !isErr || !strings.Contains(out, "not in this server's receipts") {
		t.Fatalf("%v %s", isErr, out)
	}
}

// limited — сервер с пределом строк на действие; stat — что база отвечает на
// вопрос, сколько строк изменила транзакция (после SQL агента; до него — 0).
func limited(t *testing.T, limit int, stat string) (*Server, *fakeDB, string) {
	t.Helper()
	return limitedFrom(t, limit, "0", stat)
}

// limitedFrom — то же, но до SQL агента статистика сеанса уже показывает
// before строк: изменения прошлых транзакций, не сброшенные базой.
func limitedFrom(t *testing.T, limit int, before, stat string) (*Server, *fakeDB, string) {
	t.Helper()
	xid := "751"
	db := &fakeDB{answers: func(sql string) ([]pgwire.Result, bool) {
		switch {
		case stat == "":
		case strings.Contains(sql, "pg_current_xact_id") && strings.Contains(sql, "pg_stat_get_xact_tuples"):
			started := "1795400000000000"
			return []pgwire.Result{{Columns: []string{"xid", "xid8", "started", "rows"}, Rows: [][]*string{{&xid, &xid, &started, &before}}, Tag: "SELECT 1"}}, true
		case strings.Contains(sql, "pg_stat_get_xact_tuples"):
			return []pgwire.Result{{Columns: []string{"sum"}, Rows: [][]*string{{&stat}}, Tag: "SELECT 1"}}, true
		}
		return nil, false
	}}
	s, path := newServer(t, db)
	s.cfg.RowLimit = limit
	return s, db, path
}

// Ответ агенту называет, сколько строк изменила транзакция: триггеры и каскады
// меняют больше, чем видно в тегах, и агент говорил человеку «остальное прежнее».
func TestExecuteTellsRowsBeyondItsStatements(t *testing.T) {
	const sql = `{"sql":"UPDATE accounts SET balance = 0 WHERE id < 4","reason":"close"}`
	for _, c := range []struct {
		stat string
		rows any
		note bool
	}{
		{"3", 3.0, false}, // столько же, сколько сказали команды
		{"6", 6.0, true},  // ещё три строки изменил триггер
	} {
		s, _, _ := limited(t, 500, c.stat)
		s.newID = func() string { return "20261222T101530Z-000000000001" }
		text, isErr := callText(t, s, "execute", sql)
		var out map[string]any
		if isErr || json.Unmarshal([]byte(text), &out) != nil {
			t.Fatalf("%s: %s", c.stat, text)
		}
		note, _ := out["note"].(string)
		if out["rows"] != c.rows || (note != "") != c.note || c.note && !strings.Contains(note, "changed 6 rows, and the statements report 3") {
			t.Errorf("%s rows: %s", c.stat, text)
		}
		// Шлюз узнаёт номер действия и в ответе с note (п. 126).
		raw, _ := json.Marshal(text)
		if ids := llmgate.ActionsIn(raw); len(ids) != 1 || ids[0] != out["action_id"] {
			t.Errorf("the gateway finds %q in %s", ids, text)
		}
	}
	// Пределов нет — строки не считались, и числа в ответе нет.
	s, _ := newServer(t, &fakeDB{})
	if text, isErr := callText(t, s, "execute", sql); isErr || strings.Contains(text, `"rows"`) {
		t.Errorf("without limits: %s", text)
	}
	if n := tagRows([]string{"INSERT 0 3", "UPDATE 2", "DELETE 1", "MERGE 4", "SELECT 50", "SET", ""}); n != 10 {
		t.Errorf("tagRows: %d", n)
	}
}

// Предохранитель: действие, которое меняет больше строк, чем разрешено,
// откатывается до фиксации. Агент получает отказ, в журнале базы остаётся
// отметка для тревоги, в квитанциях — исход refused.
func TestRowLimitRefusesBeforeCommit(t *testing.T) {
	s, db, path := limited(t, 500, "700")
	text, isErr := callText(t, s, "execute", `{"sql":"UPDATE accounts SET balance = 0","reason":"close inactive accounts"}`)
	if !isErr {
		t.Fatalf("an action over the limit went through: %s", text)
	}
	for _, want := range []string{"action a-1 was refused and rolled back, nothing changed", "would change 700 rows", "at most 500", "Do not split"} {
		if !strings.Contains(text, want) {
			t.Fatalf("the refusal lacks %q: %s", want, text)
		}
	}
	// Порядок: изменения, счёт строк, откат. Фиксации нет.
	n := len(db.log)
	if db.log[n-3] != ownTimeouts || !strings.Contains(db.log[n-2], "pg_stat_get_xact_tuples") || db.log[n-1] != "ROLLBACK" || slices.Contains(db.log, "COMMIT") {
		t.Fatalf("%q", db.log)
	}
	// Отказ — в квитанции исхода, с тем, что скажет тревога.
	o := outcomes(t, path)
	if len(o) != 1 || o[0]["action_id"] != "a-1" || o[0]["agent"] != "support-bot" || o[0]["rows"] != float64(700) || o[0]["limit"] != float64(500) ||
		o[0]["reason"] != "close inactive accounts" || o[0]["cause"] != CauseRowLimit {
		t.Fatalf("the refusal: %v", o)
	}
	rc := receipts(t, path)[0]
	if rc.Outcome != "refused" || rc.Rows != 700 || !strings.Contains(rc.Error, "at most 500") || rc.Tags[0] != "UPDATE 3" {
		t.Fatalf("receipt %+v", rc)
	}
	// Отменять нечего: действие не зафиксировано.
	s.cfg.Fetch = func(uint32) ([][]byte, error) { return nil, errors.New("must not be asked") }
	if text, isErr := callText(t, s, "undo_preview", `{"action_id":"a-1"}`); !isErr || !strings.Contains(text, "did not commit (refused)") {
		t.Fatalf("%v %s", isErr, text)
	}
}

func TestRowLimitLetsSmallActionsThrough(t *testing.T) {
	s, db, path := limited(t, 500, "500") // ровно предел — можно
	text, isErr := callText(t, s, "execute", `{"sql":"UPDATE accounts SET note = 'x' WHERE id < 501"}`)
	if isErr || !strings.Contains(text, `"outcome":"committed"`) {
		t.Fatalf("%v %s", isErr, text)
	}
	if db.log[len(db.log)-1] != "COMMIT" || receipts(t, path)[0].Cause != "" {
		t.Fatalf("%q", db.log)
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), `"rows":500`) {
		t.Fatalf("%s", data)
	}
	// Агент узнаёт о пределе из описания инструмента, а не из первого отказа.
	list := ask(t, s, `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`)
	raw, _ := json.Marshal(list)
	if !strings.Contains(string(raw), "at most 500 rows") {
		t.Fatalf("the tool description does not name the limit: %s", raw)
	}
	plain, _ := newServer(t, &fakeDB{})
	raw, _ = json.Marshal(ask(t, plain, `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`))
	if strings.Contains(string(raw), "at most") {
		t.Fatal("a server without a limit names one")
	}
}

// Статистика в базе выключена и говорит «ноль»: тогда считают ответы на
// операторы. А если сосчитать нельзя вовсе, действие не фиксируется.
func TestRowLimitDoesNotFailOpen(t *testing.T) {
	s, db, _ := limited(t, 2, "0")
	if text, isErr := callText(t, s, "execute", `{"sql":"UPDATE accounts SET note = 'x'"}`); !isErr || !strings.Contains(text, "would change 3 rows") {
		t.Fatalf("%v %s", isErr, text)
	}
	if db.log[len(db.log)-1] != "ROLLBACK" {
		t.Fatalf("%q", db.log)
	}

	s, db, path := limited(t, 2, "")
	db.fail = map[string]error{"pg_stat_get_xact_tuples": &pgwire.PgError{Severity: "ERROR", Code: "42501", Message: "permission denied for view pg_stat_xact_user_tables"}}
	text, isErr := callText(t, s, "execute", `{"sql":"UPDATE accounts SET note = 'x'"}`)
	if !isErr || !strings.Contains(text, "could not be counted") || !strings.Contains(text, "rolled back") {
		t.Fatalf("%v %s", isErr, text)
	}
	if db.log[len(db.log)-1] != "ROLLBACK" || strings.Contains(strings.Join(db.log, "\n"), "COMMIT") {
		t.Fatalf("%q", db.log)
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), `"outcome":"failed"`) {
		t.Fatalf("%s", data)
	}
}

// Статистика сеанса держит изменения прошлых транзакций, пока база их не
// сбросит: правка одной строки вслед за правкой сорока — это одна строка, а не
// сорок одна. До исправления P-240 действие отказывалось чужими строками.
func TestRowCountIsTheActionsOwn(t *testing.T) {
	s, db, path := limitedFrom(t, 5, "40", "41")
	text, isErr := callText(t, s, "execute", `{"sql":"UPDATE accounts SET note = 'x' WHERE id = 1"}`)
	if isErr || !strings.Contains(text, `"outcome":"committed"`) {
		t.Fatalf("%v %s", isErr, text)
	}
	// Счёт «до» — в одном запросе с номером транзакции, лишнего обмена нет.
	if !strings.Contains(db.log[3], "pg_current_xact_id") || !strings.Contains(db.log[3], "pg_stat_get_xact_tuples") {
		t.Fatalf("%q", db.log)
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), `"rows":3`) { // 41 − 40 = 1, но ответ на оператор — UPDATE 3: берётся большее
		t.Fatalf("%s", data)
	}
	// И наоборот: своих строк больше предела — отказ, как раньше.
	s, _, _ = limitedFrom(t, 5, "40", "50")
	if text, isErr := callText(t, s, "execute", `{"sql":"UPDATE accounts SET note = 'x'"}`); !isErr || !strings.Contains(text, "would change 10 rows") {
		t.Fatalf("%v %s", isErr, text)
	}
}

// Роль сервера проверяется на каждом новом соединении (R1-4, R2-5, T-2, T-3):
// чужая роль — ни одного запроса действия, агенту — причина; база вернулась
// после недоступности — проверка идёт тогда.
func TestCheckRoleOnEveryConnection(t *testing.T) {
	str := func(v string) *string { return &v }
	// Ответ проверки: суперпользователь, кто ещё станет ролью, сверх выданного,
	// версия; params — ответ о параметрах (PostgreSQL 15+).
	row := func(super string, members, rights *string, version string, params *string) func(string) ([]pgwire.Result, error) {
		return func(sql string) ([]pgwire.Result, error) {
			if strings.Contains(sql, "pg_parameter_acl") {
				return []pgwire.Result{{Tag: "BEGIN"}, {Tag: "SET"}, {Columns: []string{"x"}, Rows: [][]*string{{params}}, Tag: "SELECT 1"}, {Tag: "COMMIT"}}, nil
			}
			return []pgwire.Result{{Tag: "BEGIN"}, {Tag: "SET"}, {Columns: []string{"a", "b", "c", "d", "e"},
				Rows: [][]*string{{str("esmcp_bot"), str(super), members, rights, str(version)}}, Tag: "SELECT 1"}, {Tag: "COMMIT"}}, nil
		}
	}
	for name, c := range map[string]struct {
		answer func(string) ([]pgwire.Result, error)
		want   string
	}{
		"superuser":     {row("true", nil, nil, "160000", nil), "esmcp_bot is a superuser"},
		"agent inside":  {row("false", str("agent_bot"), nil, "160000", nil), "agent_bot can become esmcp_bot"},
		"a membership":  {row("false", nil, str("esmcp_bot is a member of dba"), "160000", nil), "esmcp_bot is a member of dba"},
		"may terminate": {row("false", nil, str("esmcp_bot can call pg_terminate_backend(integer,bigint)"), "140000", nil), "can call pg_terminate_backend(integer,bigint)"},
		"a parameter":   {row("false", nil, nil, "160000", str("esmcp_bot can SET parameter track_counts")), "esmcp_bot can SET parameter track_counts"},
		"no answer":     {func(string) ([]pgwire.Result, error) { return []pgwire.Result{{Tag: "BEGIN"}, {Tag: "COMMIT"}}, nil }, "the check of the role gave no answer"},
	} {
		db := &fakeDB{roleCheck: c.answer}
		s, _ := newServer(t, db)
		if err := s.CheckRole(); !errors.Is(err, ErrSharedRole) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: CheckRole: %v", name, err)
		}
		text, isErr := callText(t, s, "execute", `{"sql":"UPDATE accounts SET note = 'x' WHERE id = 6","reason":"r"}`)
		if !isErr || !strings.Contains(text, c.want) || len(db.log) != 0 {
			t.Errorf("%s: execute: %v %s; queries %q", name, isErr, text, db.log)
		}
	}
	// Роль своя, версия 16: обе проверки прошли — действие идёт.
	db := &fakeDB{roleCheck: row("false", nil, nil, "160000", nil)}
	s, _ := newServer(t, db)
	if text, isErr := callText(t, s, "execute", `{"sql":"UPDATE accounts SET note = 'x' WHERE id = 6","reason":"r"}`); isErr {
		t.Fatalf("an own role: %s", text)
	}
	// База недоступна при запуске: проверка — при первом соединении.
	db, up := &fakeDB{roleCheck: row("false", str("agent_bot"), nil, "140000", nil)}, false
	s = New(Config{Agent: "a", Dial: func(map[string]string) (DB, error) {
		if !up {
			return nil, errors.New("connection refused")
		}
		return db, nil
	}}, nil)
	if err := s.CheckRole(); err == nil || errors.Is(err, ErrSharedRole) {
		t.Fatalf("unreachable: %v", err)
	}
	up = true
	if text, isErr := callText(t, s, "query", `{"sql":"SELECT 1"}`); !isErr || !strings.Contains(text, "agent_bot can become esmcp_bot") || len(db.log) != 0 {
		t.Fatalf("after the database is back: %v %s; queries %q", isErr, text, db.log)
	}
}

// Из ответа базы на команду агента сервер держит в памяти только то, что
// отдаст (P-462): у чтения — max_rows строк и maxResultBytes байт, у действия
// — ничего, от него нужны теги. Ответы на свои команды сервера — целиком.
func TestAgentAnswersAreKeptWithinLimits(t *testing.T) {
	all := pgwire.KeepAll
	db := &fakeDB{}
	s, _ := newServer(t, db)
	if text, isErr := callText(t, s, "query", `{"sql":"SELECT id, note FROM accounts"}`); isErr {
		t.Fatal(text)
	}
	read := pgwire.Keep{Rows: 1, Bytes: maxResultBytes} // MaxRows у newServer — 1
	// Путь агента, PREPARE, EXECUTE, свои настройки и пределы времени.
	if len(db.keeps) != 1 || !slices.Equal(db.keeps[0][:3], []pgwire.Keep{all, all, read}) || len(db.keeps[0]) != len(db.log)-4 ||
		slices.Contains(db.keeps[0][3:], read) {
		t.Fatalf("a read: %+v for %q", db.keeps, db.log)
	}
	db.keeps = nil
	if text, isErr := callText(t, s, "execute", `{"statements":["UPDATE accounts SET note = 'a' RETURNING *","SELECT id, note FROM accounts"]}`); isErr {
		t.Fatal(text)
	}
	none := pgwire.Keep{}
	if len(db.keeps) != 1 || !slices.Equal(db.keeps[0][:5], []pgwire.Keep{all, all, all, none, none}) || slices.Contains(db.keeps[0][5:], none) {
		t.Fatalf("an action: %+v", db.keeps)
	}
	for i, k := range db.keeps[0][5:] {
		if k != all {
			t.Fatalf("the server's own statement %d: %+v", i, k)
		}
	}
}

// Строка длиннее предела байт: ответ без строк, но с пометкой.
func TestQueryRowsPastTheByteLimit(t *testing.T) {
	long := strings.Repeat("x", maxResultBytes)
	one := "1"
	db := &fakeDB{answers: func(sql string) ([]pgwire.Result, bool) {
		if !strings.HasPrefix(sql, "SELECT id") {
			return nil, false
		}
		return []pgwire.Result{{Columns: []string{"id", "note"}, Rows: [][]*string{{&one, &long}, {&one, &one}}, Tag: "SELECT 2"}}, true
	}}
	s, _ := newServer(t, db)
	s.cfg.MaxRows = 10
	if text, isErr := callText(t, s, "query", `{"sql":"SELECT id, note FROM accounts"}`); isErr || text != `{"columns":["id","note"],"rows":[],"truncated":true}` {
		t.Fatalf("%v %.200s", isErr, text)
	}
}
