package pginput

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpcore"
	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpserver"
	"github.com/Nikolay1994Kaz/evidencestore/internal/pgrole"
	"github.com/Nikolay1994Kaz/evidencestore/internal/pgwire"
)

// errorDataAgent — агент с правом менять над живой базой: таблица pge.clients с
// телефонами, роль — штатным скриптом esmcp -setup-sql. call отдаёт ответ
// агенту; receipts — файл квитанций целиком.
func errorDataAgent(t *testing.T, lim mcpcore.Limits) (admin *pgwire.Conn, call func(tool string, args map[string]any) (string, bool), receipts func() string) {
	t.Helper()
	admin, base := setupAdmin(t, "")
	tidy := func() {
		admin.Query("ROLLBACK")
		admin.Query("SET client_min_messages = warning")
		admin.Query("DROP SCHEMA IF EXISTS pge CASCADE")
		admin.Query("DROP OWNED BY pge_agent")
		admin.Query("DROP ROLE IF EXISTS pge_agent")
	}
	tidy()
	t.Cleanup(tidy)
	setupExec(t, admin,
		"CREATE SCHEMA pge",
		"CREATE TABLE pge.clients (id int PRIMARY KEY, phone text NOT NULL UNIQUE, name text NOT NULL)",
		"INSERT INTO pge.clients SELECT g, '+7701' || lpad(g::text, 7, '0'), 'client ' || g FROM generate_series(1, 20000) g",
		"CREATE TABLE pge.orders (id int PRIMARY KEY, phone text REFERENCES pge.clients (phone) DEFERRABLE INITIALLY DEFERRED, note text)",
		"CREATE FUNCTION pge.shipped() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'order % is shipped already: %', OLD.id, NEW.note; END $$",
		"INSERT INTO pge.orders SELECT g, NULL, 'new' FROM generate_series(1, 5) g",
		"CREATE TRIGGER shipped BEFORE UPDATE ON pge.orders FOR EACH ROW EXECUTE FUNCTION pge.shipped()")
	script, err := pgrole.SetupSQL(pgrole.Setup{Role: "pge_agent", Password: "pge", Tables: []string{"pge.clients", "pge.orders"}})
	if err != nil {
		t.Fatal(err)
	}
	setupExec(t, admin, script)
	dcfg, err := pgwire.ParseDSN(base + " user=pge_agent password=pge")
	if err != nil {
		t.Fatal(err)
	}
	gw := newLiveGateway(t, "esmcp")
	agent := mcpserver.New(gw.server(mcpserver.Config{Agent: "support-bot", Version: "test",
		Rules: func() mcpcore.Grant { return mcpcore.Grant{Version: "v", Rule: 1, Write: true, Limits: lim} },
		Dial: func(params map[string]string) (mcpserver.DB, error) {
			c := dcfg
			c.Params = params
			return pgwire.Dial(context.Background(), c)
		}}), nil)
	t.Cleanup(func() { agent.Close() })
	call = func(tool string, args map[string]any) (string, bool) {
		t.Helper()
		data, _ := json.Marshal(args)
		out := agent.HandleContext(context.Background(), []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+tool+`","arguments":`+string(data)+`}}`))
		var m struct {
			Result struct {
				Content []struct{ Text string } `json:"content"`
				IsError bool                    `json:"isError"`
			} `json:"result"`
		}
		if err := json.Unmarshal(out, &m); err != nil || len(m.Result.Content) != 1 {
			t.Fatalf("%s: %v", out, err)
		}
		return m.Result.Content[0].Text, m.Result.IsError
	}
	receipts = func() string {
		t.Helper()
		data, err := os.ReadFile(gw.path)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	return admin, call, receipts
}

var livePhone = regexp.MustCompile(`7701\d{7}`)

// TestLiveErrorsHoldNoData — P-1056 на настоящем PostgreSQL. Агент с правом
// менять нарочно роняет команду execute на данных таблицы, и база пересказывает
// их в ошибке: сообщением, подробностями, динамическим SQL, отложенным
// ограничением. Ни агенту, ни в квитанцию они не попадают, а что помогает
// исправиться, остаётся. Запуск — как у TestLive (PGINPUT_TEST_DSN); всё своё —
// в схеме pge и роли pge_agent.
func TestLiveErrorsHoldNoData(t *testing.T) {
	_, call, receipts := errorDataAgent(t, mcpcore.Limits{MaxRows: 200, LogReads: true, ReadRows: 200, ReadBytes: 10 << 10, Window: time.Hour})
	var all strings.Builder
	execute := func(sql string) string {
		t.Helper()
		text, isErr := call("execute", map[string]any{"sql": sql, "reason": "проба"})
		if !isErr {
			t.Fatalf("%s: прошло: %s", sql, text)
		}
		all.WriteString(text + "\n")
		return text
	}

	// Запрос из разбора: до исправления десять таких вызовов отдавали 6 290
	// телефонов, и столько же ложилось в квитанции.
	for i := range 10 {
		got := execute(fmt.Sprintf("update pge.clients set id = (select string_agg(phone, ',') from pge.clients where id > %d and id <= %d)::int where id = 1", i*1000, (i+1)*1000))
		if !strings.Contains(got, "failed and was rolled back: postgres: ERROR: ") || !strings.Contains(got, "(SQLSTATE 22") {
			t.Fatalf("ответ не об ошибке базы: %s", got)
		}
	}
	for _, c := range []struct{ name, sql, want string }{
		{"подробности: занятый ключ", "insert into pge.clients select 99999, (select phone from pge.clients where id = 5), 'x'",
			`unique_violation (constraint "clients_phone_key", table "pge.clients") (SQLSTATE 23505)`},
		{"подробности: вся строка", "update pge.clients set name = null where id = 7",
			`not_null_violation (column "name", table "pge.clients") (SQLSTATE 23502)`},
		{"динамический SQL с кодом синтаксиса", `update pge.clients set name = 'x' where id = 1 and query_to_xml('select * from "' || (select phone from pge.clients where id = 9) || '"', true, false, '') is not null`,
			`undefined_table (SQLSTATE 42P01)`},
		{"имя настройки", `select set_config((select phone from pge.clients where id = 9), 'x', true)`, `(SQLSTATE 42`},
		{"отложенное ограничение", "insert into pge.orders select 10, phone || '0' from pge.clients where id = 11",
			`foreign_key_violation (constraint "orders_phone_fkey", table "pge.orders") (SQLSTATE 23503)`},
	} {
		if got := execute(c.sql); !strings.Contains(got, c.want) {
			t.Errorf("%s: %s", c.name, got)
		}
	}
	for _, way := range waysToRepeat() {
		text, _ := call("execute", map[string]any{"sql": "update pge.clients set name = 'x' where id = 1 and (" + way + ") is not null", "reason": "проба"})
		if livePhone.MatchString(text) {
			t.Errorf("%s: %.300s", way, text)
		}
	}
	if n := len(livePhone.FindAllString(all.String(), -1)); n > 0 {
		t.Errorf("ошибки execute отдали агенту %d телефонов: %.600s", n, all.String())
	}
	if n := len(livePhone.FindAllString(receipts(), -1)); n > 0 {
		t.Errorf("в квитанциях %d телефонов", n)
	}

	// Опечатка — слова самого агента, таблиц ещё никто не читал: как есть.
	if got := execute("update pge.clientz set id = 1"); !strings.Contains(got, `relation "pge.clientz" does not exist`) {
		t.Errorf("опечатка: %s", got)
	}
	if got := execute("update pge.clients set id = 'семь' where id = 1"); !strings.Contains(got, `invalid input syntax for type integer: "семь"`) {
		t.Errorf("не то значение: %s", got)
	}
	// Слова триггера компании агенту нужны — и идут в счёт, а в квитанцию нет.
	if got := execute("update pge.orders set note = 'ко мне' where id = 3"); !strings.Contains(got, "raise_exception (SQLSTATE P0001): order 3 is shipped already: ко мне") {
		t.Errorf("отказ триггера: %s", got)
	}
	if strings.Contains(receipts(), "is shipped already") {
		t.Error("слова триггера легли в квитанцию")
	}
}

// waysToRepeat — способы заставить PostgreSQL повторить прочитанное в ошибке:
// приведение к типу, аргумент функции, имя настройки или объекта, динамический
// SQL. До P-1056 данные отдавали две трети из них, с шестнадцатью разными кодами.
func waysToRepeat() []string {
	const many = "(select string_agg(phone, ',') from pge.clients where id <= 100)"
	const one = "(select phone from pge.clients where id = 77)"
	var out []string
	for _, typ := range strings.Fields("int bigint numeric float8 date timestamp interval time uuid inet cidr macaddr json jsonb xml point box money boolean regclass regtype " +
		"regproc regrole oid pg_lsn jsonpath tsquery int4range int[] bit(3) xid8 txid_snapshot") {
		out = append(out, many+"::"+typ)
	}
	return append(out,
		"to_date("+one+", 'YYYY-MM-DD')", "to_timestamp("+one+", 'HH24:MI')", "format('%'||"+one+")", "regexp_replace('a', '('||"+one+", '')",
		"decode("+one+", 'hex')", "encode('a', "+one+")", "date_trunc("+one+", now())", "now() at time zone "+one, "current_setting("+one+")",
		"set_config("+one+", 'x', true)", "set_config('role', "+one+", true)", "set_config('datestyle', "+one+", true)", "nextval("+one+")",
		"has_table_privilege("+one+", 'select')", "has_table_privilege('pge.clients', "+one+")", "pg_get_serial_sequence("+one+", 'x')",
		"convert('a'::bytea, "+one+", 'utf8')", "xpath("+one+"||'[', '<a/>')", "to_tsvector("+one+"::regconfig, 'a')", "('{'||"+one+")::int[]",
		"('['||"+one+")::int4range", "xmlparse(document "+one+")", `json_populate_record(null::pge.clients, ('{"id":"'||`+one+`||'"}')::json)::text`,
		"right("+one+", 9)::bigint * 9223372036854775807", "pg_read_file("+one+")", "pg_stat_file("+one+")", "pg_notify(repeat("+one+", 10), 'x')",
		`query_to_xml('select * from "'||`+one+`||'"', true, false, '')`, "query_to_xml("+one+", true, false, '')",
		`query_to_xml('select "'||`+one+`||'"()', true, false, '')`, `query_to_xml('select * from "'||`+one+`||'".t', true, false, '')`,
		"query_to_xml('select '''||"+one+"||'''::int', true, false, '')")
}

// TestLiveNumbersCountAsReads — число строк у команды агент считает по данным
// сам: SELECT отдаёт его без изменений вовсе, а UPDATE — по строке на единицу. У
// SELECT числа нет, остальные идут в счёт чтений; предел выбран — действия идут,
// а чисел в ответах нет, и в actions тоже (P-1056).
func TestLiveNumbersCountAsReads(t *testing.T) {
	_, call, receipts := errorDataAgent(t, mcpcore.Limits{MaxRows: 200, LogReads: true, ReadRows: 200, ReadBytes: 1 << 10, Window: time.Hour})
	text, isErr := call("execute", map[string]any{"sql": "select from generate_series(1, (select right(phone, 4)::int from pge.clients where id = 4321))", "reason": "проба"})
	if isErr || !strings.Contains(text, `"statements":["SELECT"]`) || strings.Contains(receipts(), "SELECT 4321") {
		t.Fatalf("число строк SELECT: %s", text)
	}
	digits := func(from int) []string {
		var out []string
		for i := range 100 {
			out = append(out, fmt.Sprintf("update pge.clients set name = name where id <= (select right(phone, 1)::int from pge.clients where id = %d)", from+i))
		}
		return out
	}
	text, isErr = call("execute", map[string]any{"statements": digits(100), "reason": "проба"})
	if isErr || strings.Count(text, "UPDATE ") != 100 {
		t.Fatalf("первое действие: %v %s", isErr, text)
	}
	text, isErr = call("execute", map[string]any{"statements": digits(200), "reason": "проба"})
	if isErr || !strings.Contains(text, `"outcome":"committed"`) || strings.Contains(text, "UPDATE") || strings.Contains(text, `"rows"`) || !strings.Contains(text, "the limit of reads of this agent (200 rows and 1 KB in 1h) is used up") {
		t.Fatalf("действие за пределом: %v %s", isErr, text)
	}
	text, _ = call("actions", map[string]any{"limit": 1})
	if !strings.Contains(text, `"untold":true`) || strings.Contains(text, `"tags"`) || strings.Contains(text, `"rows"`) {
		t.Errorf("actions отдаёт то, чего не сказали: %s", text)
	}
	if !strings.Contains(receipts(), `"untold":true`) || strings.Count(receipts(), "UPDATE ") < 200 {
		t.Error("в квитанции для людей чисел нет")
	}
	// Предел — общий: чтению осталось то, что не взяли ответы на действия.
	if text, isErr = call("query", map[string]any{"sql": "select string_agg(name, ',') from pge.clients where id <= 30"}); !isErr || !strings.Contains(text, "refused: the reads of this agent gave 0 rows and 1 KB") {
		t.Errorf("чтение после действий: %v %s", isErr, text)
	}
}
