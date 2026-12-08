//go:build unix

package collector

// Вход «postgres» есть только на Unix (postgres_unix.go) — и тесты, в чьих
// настройках он есть, тоже.

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/pginput"
)

func TestInputConfig(t *testing.T) {
	pg := func() *pginput.Config {
		return &pginput.Config{DSN: "host=db user=tap dbname=shop", MCPRoles: []string{"esmcp"}, Roles: []string{"agent"}, Tables: []string{"public.accounts"}}
	}
	base := Config{Server: "https://x", CA: "ca", Cert: "c", Key: "k", SpoolDir: "/s", StoreKey: anyKey}
	good := base
	good.Postgres = pg()
	if err := good.validate(); err != nil {
		t.Fatal(err)
	}
	if good.Postgres.Dir != "/s" || good.Postgres.Slot != "evidence_tap" || good.Postgres.Publication != "evidence_pub" || good.Postgres.StatusEvery.D() != 5*time.Second {
		t.Fatalf("умолчания: %+v", good.Postgres)
	}
	both, start, noRoles, badTable := base, base, base, base
	both.Postgres, both.File = pg(), "/a.log"
	start.Postgres, start.FromStart = pg(), true
	noRoles.Postgres = pg()
	noRoles.Postgres.MCPRoles = nil // роль агента необязательна, роль сервера — да
	badTable.Postgres = pg()
	badTable.Postgres.Tables = []string{"accounts"}
	for name, c := range map[string]Config{"postgres и file": both, "from_start без файлов": start, "без ролей": noRoles, "таблица без схемы": badTable} {
		if err := c.validate(); err == nil {
			t.Errorf("%s: принято", name)
		}
	}
}

// Несколько источников в одном файле настроек: общее — наверху, своё — у
// каждого, и своё перекрывает общее.
func TestLoadConfigsWithSeveralSources(t *testing.T) {
	dir := t.TempDir()
	write := func(body string) string {
		p := filepath.Join(dir, "collector.json")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cfgs, err := LoadConfigs(write(`{"server": "https://store:8443", "ca": "ca.crt", "store_key": "` + anyKey + `", "batch": 64,
		"sources": [
			{"cert": "app.crt", "key": "app.key", "spool_dir": "spool-app", "file": "/var/log/app.log", "batch": 8},
			{"cert": "pg.crt", "key": "pg.key", "spool_dir": "spool-pg",
			 "postgres": {"dsn": "host=db user=tap dbname=shop", "mcp_roles": ["esmcp"], "roles": ["agent"], "tables": ["public.accounts"], "dir": "pg"}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfgs) != 2 {
		t.Fatalf("%d источников", len(cfgs))
	}
	app, pg := cfgs[0], cfgs[1]
	if app.Server != "https://store:8443" || app.CA != filepath.Join(dir, "ca.crt") || app.Batch != 8 || app.File != "/var/log/app.log" || app.Postgres != nil {
		t.Fatalf("первый источник: %+v", app)
	}
	if pg.Batch != 64 || pg.File != "" || pg.Postgres == nil || pg.Postgres.Dir != filepath.Join(dir, "pg") || pg.SpoolDir != filepath.Join(dir, "spool-pg") {
		t.Fatalf("второй источник: %+v %+v", pg, pg.Postgres)
	}
	// Один источник, по-старому, — тоже список из одного.
	one, err := LoadConfigs(write(`{"server": "https://store:8443", "ca": "ca.crt", "store_key": "` + anyKey + `",
		"cert": "app.crt", "key": "app.key", "spool_dir": "spool", "file": "app.log"}`))
	if err != nil || len(one) != 1 || one[0].File != filepath.Join(dir, "app.log") {
		t.Fatalf("%v %+v", err, one)
	}
	// Журнал сборщика (шаг 3.1) — от каталога настроек, наверху — общий.
	logged, err := LoadConfigs(write(`{"server": "https://store:8443", "ca": "ca.crt", "store_key": "` + anyKey + `", "log": "log/escollect.log",
		"sources": [{"cert": "a.crt", "key": "a.key", "spool_dir": "spool-a", "file": "/a.log"}, {"cert": "b.crt", "key": "b.key", "spool_dir": "spool-b", "file": "/b.log"}]}`))
	if err != nil || len(logged) != 2 || logged[0].Log != filepath.Join(dir, "log", "escollect.log") || logged[1].Log != logged[0].Log {
		t.Fatalf("log: %v %+v", err, logged)
	}
	for name, body := range map[string]string{
		"общий spool_dir": `{"server": "https://s", "ca": "ca", "store_key": "` + anyKey + `", "cert": "c", "key": "k", "spool_dir": "one",
			"sources": [{"file": "/a.log"}, {"file": "/b.log"}]}`,
		"пустой список":      `{"server": "https://s", "sources": []}`,
		"незнакомое поле":    `{"server": "https://s", "ca": "ca", "store_key": "` + anyKey + `", "sources": [{"cert": "c", "key": "k", "spool_dir": "s", "file": "/a.log", "fiel": 1}]}`,
		"источник без входа": `{"server": "https://s", "ca": "ca", "store_key": "` + anyKey + `", "sources": [{"cert": "c", "key": "k", "spool_dir": "s"}]}`,
	} {
		if _, err := LoadConfigs(write(body)); err == nil {
			t.Errorf("%s: принято", name)
		}
	}
}
