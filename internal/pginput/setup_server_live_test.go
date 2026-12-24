package pginput

// Роль MCP-сервера, которую заводит сам сервер (esmcp -setup-sql,
// pgrole.SetupSQL), — на живой базе. Здесь, а не в pgrole: оба скрипта
// снимают у PUBLIC одни и те же функции, и два пакета тестов, идущие разом,
// мешали бы друг другу («tuple concurrently updated»).

import (
	"context"
	"strings"
	"testing"

	"github.com/Nikolay1994Kaz/evidencestore/internal/pgrole"
	"github.com/Nikolay1994Kaz/evidencestore/internal/pgwire"
)

// serverSetup — таблицы srv_* и уборка за тестом.
func serverSetup(t *testing.T) (admin *pgwire.Conn, enter func(role, password string) (*pgwire.Conn, error)) {
	t.Helper()
	admin, base := setupAdmin(t, "")
	tidy := func() {
		admin.Query("ROLLBACK")
		admin.Query("SET client_min_messages = warning")
		admin.Query("DROP TABLE IF EXISTS public.srv_orders, public.srv_pay")
		for _, r := range []string{"srv_mcp", "srv_boss"} {
			admin.Query("DROP OWNED BY " + r)
			admin.Query("DROP ROLE IF EXISTS " + r)
		}
	}
	tidy()
	t.Cleanup(tidy)
	setupExec(t, admin,
		// Как в базе, которой SQL роли ещё не касался: права на функции живут в
		// самой базе, и от прошлого прогона они остались снятыми.
		"GRANT EXECUTE ON FUNCTION pg_terminate_backend(integer, bigint), pg_cancel_backend(integer) TO PUBLIC",
		"CREATE TABLE public.srv_orders (id serial PRIMARY KEY, status text)",
		"INSERT INTO public.srv_orders (status) SELECT 'new' FROM generate_series(1, 5)",
		"CREATE TABLE public.srv_pay (person text, amount int)",
	)
	return admin, func(role, password string) (*pgwire.Conn, error) {
		cfg, err := pgwire.ParseDSN(base + " user=" + role + " password=" + password)
		if err != nil {
			t.Fatal(err)
		}
		return pgwire.Dial(context.Background(), cfg)
	}
}

func TestLiveServerSetupGivesTheNamedTables(t *testing.T) {
	admin, enter := serverSetup(t)
	sql, err := pgrole.SetupSQL(pgrole.Setup{Role: "srv_mcp", Password: "first-one", Tables: []string{"public.srv_orders"}})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 { // запускают и повторно
		if _, err := admin.Query(sql); err != nil {
			t.Fatalf("setup: %v", err)
		}
	}
	mcp, err := enter("srv_mcp", "first-one")
	if err != nil {
		t.Fatal(err)
	}
	defer mcp.Close()
	setupExec(t, mcp,
		"SELECT * FROM public.srv_orders",
		"INSERT INTO public.srv_orders (status) VALUES ('mine')", // номер — из счётчика serial
		"UPDATE public.srv_orders SET status = 'paid' WHERE id = 1",
		"DELETE FROM public.srv_orders WHERE id = 2",
	)
	for _, no := range []string{
		"SELECT * FROM public.srv_pay", "TRUNCATE public.srv_orders", "SELECT setval('public.srv_orders_id_seq', 1000)",
		"SELECT pg_terminate_backend(1)", "CREATE TABLE public.srv_new (id int)",
	} {
		if _, err := mcp.Query(no); err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Errorf("роль сервера может: %s (%v)", no, err)
		}
	}
	// То же, что сервер проверяет на каждом соединении: иначе он отказал бы на
	// первом же вызове.
	if rows, err := mcp.Query(pgrole.Rights("current_user")); err != nil || len(rows) != 1 || len(rows[0].Rows) != 0 {
		t.Errorf("проверка роли сервера: %+v, %v", rows, err)
	}
	// Пароль в базе — тот, что в настройках сервера: по нему сервер и входит.
	row, _, err := admin.QueryRow("SELECT rolpassword FROM pg_authid WHERE rolname = 'srv_mcp'")
	if err != nil || row[0] == nil || !strings.HasPrefix(*row[0], "SCRAM-SHA-256$4096:") || strings.Contains(*row[0], "first-one") {
		t.Errorf("пароль роли в базе: %v, %v", row, err)
	}
}

func TestLiveServerSetupReadOnly(t *testing.T) {
	admin, enter := serverSetup(t)
	sql, err := pgrole.SetupSQL(pgrole.Setup{Role: "srv_mcp", Password: "p", Tables: []string{"public.srv_orders"}, ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Query(sql); err != nil {
		t.Fatalf("setup: %v", err)
	}
	mcp, err := enter("srv_mcp", "p")
	if err != nil {
		t.Fatal(err)
	}
	defer mcp.Close()
	setupExec(t, mcp, "SELECT * FROM public.srv_orders")
	for _, no := range []string{"UPDATE public.srv_orders SET status = 'x'", "INSERT INTO public.srv_orders (status) VALUES ('x')", "DELETE FROM public.srv_orders",
		"SELECT nextval('public.srv_orders_id_seq')"} {
		if _, err := mcp.Query(no); err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Errorf("роль для чтения может: %s (%v)", no, err)
		}
	}
}

// Роль с этим именем уже есть и может больше, чем строки названных таблиц:
// отказ называет чем, и в базе не остаётся ничего — ни прав, ни пароля.
func TestLiveServerSetupRefusesARoleWithMore(t *testing.T) {
	admin, _ := serverSetup(t)
	setupExec(t, admin, "CREATE ROLE srv_boss NOLOGIN", "GRANT ALL ON public.srv_pay TO srv_boss", "CREATE ROLE srv_mcp LOGIN", "GRANT srv_boss TO srv_mcp")
	sql, err := pgrole.SetupSQL(pgrole.Setup{Role: "srv_mcp", Password: "p", Tables: []string{"public.srv_orders"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Query(sql); err == nil || !strings.Contains(err.Error(), "srv_mcp is a member of srv_boss") {
		t.Fatalf("роль с чужими правами принята: %v", err)
	}
	admin.Query("ROLLBACK")
	row, _, err := admin.QueryRow("SELECT (SELECT rolpassword IS NULL FROM pg_authid WHERE rolname = 'srv_mcp')::text || ' ' || has_table_privilege('srv_mcp', 'public.srv_orders', 'SELECT')::text")
	if err != nil || row[0] == nil || *row[0] != "true false" {
		t.Errorf("после отказа в базе осталось сделанное: %v, %v", row, err)
	}
}
