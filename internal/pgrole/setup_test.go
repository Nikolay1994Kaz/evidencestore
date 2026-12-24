package pgrole

import (
	"strings"
	"testing"
)

// Отказы -setup-sql: SQL с дырой в правах или с ошибкой в имени хуже, чем
// никакого. Что он делает в базе — живые тесты internal/pginput
// (TestLiveServerSetup…).
func TestSetupSQLRefuses(t *testing.T) {
	good := Setup{Role: "esmcp_shop", Password: "p4ss-word", Tables: []string{"public.orders"}}
	for _, c := range []struct {
		name string
		edit func(*Setup)
		want string
	}{
		{"нет роли", func(s *Setup) { s.Role = "" }, "the role of the server"},
		{"имя длиннее 63 байт: PostgreSQL обрежет его молча", func(s *Setup) { s.Role = strings.Repeat("r", 64) }, "1 to 63 bytes"},
		{"нет таблиц", func(s *Setup) { s.Tables = nil }, "name the tables"},
		{"таблица без схемы", func(s *Setup) { s.Tables = []string{"orders"} }, `table "orders": write it as schema.table`},
		{"три части", func(s *Setup) { s.Tables = []string{"shop.public.orders"} }, "schema.table"},
		{"пустая схема", func(s *Setup) { s.Tables = []string{".orders"} }, "schema.table"},
		{"пустая таблица", func(s *Setup) { s.Tables = []string{"public."} }, "schema.table"},
		{"дважды", func(s *Setup) { s.Tables = []string{"public.orders", "public.orders"} }, "named twice"},
		{"нет пароля", func(s *Setup) { s.Password = "" }, "password of the role"},
		{"пароль не ASCII", func(s *Setup) { s.Password = "пароль" }, "printable ASCII"},
	} {
		s := good
		c.edit(&s)
		if sql, err := SetupSQL(s); err == nil || !strings.Contains(err.Error(), c.want) || sql != "" {
			t.Errorf("%s: %q, %v; ждали отказ со словами %q", c.name, sql, err, c.want)
		}
	}
	if _, err := SetupSQL(Setup{Role: strings.Repeat("r", 63), Password: "p", Tables: good.Tables}); err != nil {
		t.Errorf("имя в 63 байта: %v", err)
	}
}

func TestSetupSQLText(t *testing.T) {
	const password = "s3cret-of-the-role"
	s := Setup{Role: `es"mcp`, Password: password, Tables: []string{"public.orders", `public.Order's "list"`, "crm.deals"}}
	sql, err := SetupSQL(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"BEGIN;\n", `CREATE ROLE "es""mcp"`, "PASSWORD 'SCRAM-SHA-256$4096:",
		`GRANT USAGE ON SCHEMA "public", "crm" TO "es""mcp";`,
		`GRANT SELECT, INSERT, UPDATE, DELETE ON "public"."orders", "public"."Order's ""list""", "crm"."deals" TO "es""mcp";`,
		`'"public"."Order''s ""list"""'::regclass`,
		"GRANT USAGE ON SEQUENCE", "pg_terminate_backend",
	} {
		if !strings.Contains(sql, want) {
			t.Errorf("в SQL нет %q", want)
		}
	}
	// Файл с SQL уходит администратору базы: самого пароля в нём нет.
	if strings.Contains(sql, password) {
		t.Error("пароль роли — в SQL открытым текстом")
	}
	// Одна транзакция: отказ проверки прав в конце не оставляет ничего.
	if !strings.HasSuffix(sql, "COMMIT;\n") || strings.Count(sql, "COMMIT;") != 1 || strings.Index(sql, "BEGIN;\n") > strings.Index(sql, "CREATE ROLE") {
		t.Error("SQL — не одна транзакция")
	}
	s.ReadOnly = true
	sql, err = SetupSQL(s)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sql, `GRANT SELECT ON "public"."orders"`) || strings.Contains(sql, "INSERT") || strings.Contains(sql, "SEQUENCE") {
		t.Errorf("роль только для чтения получает лишнее:\n%s", sql)
	}
}
