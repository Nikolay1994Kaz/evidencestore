package main

import (
	"strings"
	"testing"
)

// -setup-sql берёт роль и пароль из dsn настроек, имена таблиц — через
// запятую, как их пишет человек.
func TestSetupSQLFromTheConfig(t *testing.T) {
	t.Setenv("PGPASSWORD", "the password of the administrator")
	cfg := &Config{System: "postgres", DSN: "host=127.0.0.1 port=5432 user=esmcp_shop password=secret dbname=shop"}
	sql, err := setupSQL(cfg, " public.customers, public.orders,", false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sql, `CREATE ROLE "esmcp_shop"`) || !strings.Contains(sql, `ON "public"."customers", "public"."orders" TO "esmcp_shop"`) || strings.Contains(sql, "secret") {
		t.Errorf("SQL роли не тот:\n%s", sql)
	}
	if !strings.Contains(sql, "INSERT") {
		t.Errorf("роль без -read-only не меняет строк:\n%s", sql)
	}
	if sql, err = setupSQL(cfg, "public.customers", true); err != nil || strings.Contains(sql, "INSERT") {
		t.Errorf("роль с -read-only меняет строки: %v\n%s", err, sql)
	}
	for _, c := range []struct {
		cfg    Config
		tables string
		want   string
	}{
		{Config{System: "1c"}, "public.orders", "the config is of another system"},
		{Config{System: "postgres", DSN: "host=127.0.0.1 user=esmcp_shop dbname=shop"}, "public.orders", "give the role a password"},
		{Config{System: "postgres", DSN: "host=127.0.0.1 user=esmcp_shop password=p dbname=shop"}, " , ", "name the tables"},
	} {
		if _, err := setupSQL(&c.cfg, c.tables, false); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: %v; ждали %q", c.cfg, err, c.want)
		}
	}
}
