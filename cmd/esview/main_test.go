package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const testKey = "271704270ccdd12b385c08e2b17395b6e896921ec57de723e4bda52a71e4a81c"

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "view.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// Страница показывает тексты сотрудников: не на петле — только с TLS.
func TestConfigChecks(t *testing.T) {
	tok := strings.Repeat("a", 64)
	for name, c := range map[string]struct {
		body, err string
	}{
		"plain http outside loopback": {`{"listen":"0.0.0.0:8096","receipts":["r/gate.jsonl"],"gateway_key":"` + testKey + `","token_sha256":"` + tok + `"}`, "not a loopback address"},
		"no gateway key":              {`{"listen":"127.0.0.1:8096","receipts":["r/gate.jsonl"],"token_sha256":"` + tok + `"}`, "gateway_key"},
		"both key forms":              {`{"listen":"127.0.0.1:8096","receipts":["r/gate.jsonl"],"gateway_key":"` + testKey + `","gateway_keys":["` + testKey + `"],"token_sha256":"` + tok + `"}`, "one or the other"},
		"no token":                    {`{"listen":"127.0.0.1:8096","receipts":["r/gate.jsonl"],"gateway_key":"` + testKey + `"}`, "token_sha256"},
		"no receipts":                 {`{"listen":"127.0.0.1:8096","gateway_key":"` + testKey + `","token_sha256":"` + tok + `"}`, "receipts"},
		"a typo":                      {`{"listen":"127.0.0.1:8096","receipt":["r/gate.jsonl"],"gateway_key":"` + testKey + `","token_sha256":"` + tok + `"}`, "unknown field"},
	} {
		if _, _, err := loadConfig(writeConfig(t, c.body)); err == nil || !strings.Contains(err.Error(), c.err) {
			t.Errorf("%s: %v, want an error naming %q", name, err, c.err)
		}
	}
	p := writeConfig(t, `{"listen":"127.0.0.1:8096","receipts":["r/gate.jsonl*"],"gateway_key":"`+testKey+`","token_sha256":"`+tok+`"}`)
	cfg, keys, err := loadConfig(p)
	if err != nil || keys == nil || cfg.Receipts[0] != filepath.Join(filepath.Dir(p), "r", "gate.jsonl*") {
		t.Fatalf("a good config: %v, %+v", err, cfg)
	}
}

// Список в Postgres: в базу идут тексты сотрудников — не на петле и не через
// сокет только с TLS; keep_days — только у базы, max_entries — только у
// памяти; относительный sslrootcert — от каталога настроек.
func TestConfigPostgres(t *testing.T) {
	tok := strings.Repeat("a", 64)
	base := `"listen":"127.0.0.1:8096","receipts":["r/gate.jsonl"],"gateway_key":"` + testKey + `","token_sha256":"` + tok + `"`
	for name, c := range map[string]struct {
		body, err string
	}{
		"plain connection to another host": {`{` + base + `,"postgres":"host=db01 user=esview dbname=esview"}`, "sslmode=verify-full"},
		"keep_days without postgres":       {`{` + base + `,"keep_days":30}`, "keep_days is for the list in postgres"},
		"max_entries with postgres":        {`{` + base + `,"postgres":"host=127.0.0.1 user=esview","max_entries":10}`, "max_entries is for the list in memory"},
		"keep_days below zero":             {`{` + base + `,"postgres":"host=127.0.0.1 user=esview","keep_days":-1}`, "keep_days"},
		// Шаг 2.4: база — ещё одна копия всего, что спрашивали сотрудники:
		// срок у неё обязателен, а сто лет в днях — предел time.Duration.
		"no keep_days":            {`{` + base + `,"postgres":"host=127.0.0.1 user=esview"}`, "keep_days: how many days"},
		"keep_days zero":          {`{` + base + `,"postgres":"host=127.0.0.1 user=esview","keep_days":0}`, "keep_days: how many days"},
		"keep_days too long":      {`{` + base + `,"postgres":"host=127.0.0.1 user=esview","keep_days":36501}`, "keep_days: how many days"},
		"a bad connection string": {`{` + base + `,"postgres":"host=127.0.0.1 user=esview colour=red"}`, "unknown connection parameter"},
	} {
		if _, _, err := loadConfig(writeConfig(t, c.body)); err == nil || !strings.Contains(err.Error(), c.err) {
			t.Errorf("%s: %v, want an error naming %q", name, err, c.err)
		}
	}
	for _, dsn := range []string{"host=127.0.0.1 user=esview", "host=/var/run/postgresql user=esview", "host=db01 user=esview sslmode=verify-full sslrootcert=ca.pem"} {
		p := writeConfig(t, `{`+base+`,"postgres":"`+dsn+`","keep_days":365}`)
		cfg, _, err := loadConfig(p)
		if err != nil || cfg.KeepDays != 365 {
			t.Fatalf("%s: %v", dsn, err)
		}
		for _, days := range []int{1, 36500} {
			if cfg, _, err := loadConfig(writeConfig(t, `{`+base+`,"postgres":"`+dsn+`","keep_days":`+strconv.Itoa(days)+`}`)); err != nil || cfg.KeepDays != days {
				t.Fatalf("keep_days %d: %v", days, err)
			}
		}
		if strings.Contains(dsn, "ca.pem") && cfg.db.SSLRootCert != filepath.Join(filepath.Dir(p), "ca.pem") {
			t.Errorf("sslrootcert: %q", cfg.db.SSLRootCert)
		}
	}
}

// TestConfigUsersFile — личные токены руководителей (шаг 2.3): users_file
// вместо общего token_sha256, а не вместе с ним; service — только со
// списком, "view" по умолчанию; пути списка и журнала просмотров — от
// каталога настроек.
func TestConfigUsersFile(t *testing.T) {
	tok := strings.Repeat("a", 64)
	base := `"listen":"127.0.0.1:8096","receipts":["r/gate.jsonl"],"gateway_key":"` + testKey + `"`
	for name, c := range map[string]struct{ body, err string }{
		"both":            {`{` + base + `,"token_sha256":"` + tok + `","users_file":"users.json"}`, "one or the other"},
		"service alone":   {`{` + base + `,"token_sha256":"` + tok + `","service":"view"}`, "service is the name of the page"},
		"bad service":     {`{` + base + `,"users_file":"users.json","service":"the view"}`, `service "the view"`},
		"neither of them": {`{` + base + `}`, "users_file for personal tokens"},
	} {
		if _, _, err := loadConfig(writeConfig(t, c.body)); err == nil || !strings.Contains(err.Error(), c.err) {
			t.Errorf("%s: %v, want an error naming %q", name, err, c.err)
		}
	}
	// Кто молчит: имя шлюза в том же списке и срок (п. 126).
	for body, err := range map[string]string{
		`,"token_sha256":"` + tok + `","silent_days":3`:         "they need users_file",
		`,"token_sha256":"` + tok + `","gateway_service":"llm"`: "they need users_file",
		`,"users_file":"users.json","gateway_service":"a b"`:    `gateway_service "a b"`,
		`,"users_file":"users.json","silent_days":-1`:           "silent_days -1: from 1 to 365",
		`,"users_file":"users.json","silent_days":366`:          "silent_days 366: from 1 to 365",
		`,"token_sha256":"` + tok + `","own_journal":true`:      "own_journal opens the page to the people on the users file",
	} {
		if _, _, got := loadConfig(writeConfig(t, `{`+base+body+`}`)); got == nil || !strings.Contains(got.Error(), err) {
			t.Errorf("%s: %v, want an error naming %q", body, got, err)
		}
	}
	if cfg, _, err := loadConfig(writeConfig(t, `{`+base+`,"users_file":"users.json","gateway_service":"models","silent_days":30,"own_journal":true}`)); err != nil || cfg.GatewayService != "models" || cfg.SilentDays != 30 || !cfg.OwnJournal {
		t.Errorf("gateway_service, silent_days and own_journal: %v, %+v", err, cfg)
	}
	p := writeConfig(t, `{`+base+`,"users_file":"users.json","view_log":"log/views.jsonl"}`)
	cfg, _, err := loadConfig(p)
	dir := filepath.Dir(p)
	if err != nil || cfg.Service != "view" || cfg.GatewayService != "llm" || cfg.SilentDays != 7 || cfg.UsersFile != filepath.Join(dir, "users.json") || cfg.ViewLog != filepath.Join(dir, "log", "views.jsonl") {
		t.Fatalf("a good config: %v, %+v", err, cfg)
	}
}

// Шаг 3.2: предел одновременных запросов API страницы.
func TestConfigMaxRequests(t *testing.T) {
	tok := strings.Repeat("a", 64)
	base := `"listen":"127.0.0.1:8096","receipts":["r/gate.jsonl"],"gateway_key":"` + testKey + `","token_sha256":"` + tok + `"`
	for body, want := range map[string]int{``: 64, `,"max_requests":1`: 1, `,"max_requests":4096`: 4096} {
		cfg, _, err := loadConfig(writeConfig(t, `{`+base+body+`}`))
		if err != nil {
			t.Errorf("%q: %v", body, err)
			continue
		}
		if cfg.MaxRequests != want {
			t.Errorf("%q: max_requests %d", body, cfg.MaxRequests)
		}
	}
	for _, body := range []string{`,"max_requests":-1`, `,"max_requests":4097`} {
		if _, _, err := loadConfig(writeConfig(t, `{`+base+body+`}`)); err == nil || !strings.Contains(err.Error(), "max_requests") {
			t.Errorf("%q: %v", body, err)
		}
	}
}

// Источники действий в базах ("actions", п. 95): у каждого имя, файлы и ключ
// своего сервера; относительные пути — от каталога настроек; ошибка называет
// источник.
func TestConfigActions(t *testing.T) {
	tok := strings.Repeat("a", 64)
	base := `"listen":"127.0.0.1:8096","receipts":["r/gate.jsonl"],"gateway_key":"` + testKey + `","token_sha256":"` + tok + `"`
	src := func(name, rest string) string { return `{"name":"` + name + `"` + rest + `}` }
	key := `,"gateway_key":"` + testKey + `"`
	files := `,"receipts":["../esmcp/receipts.jsonl"]`
	for name, c := range map[string]struct{ actions, err string }{
		"no name":               {src("", files+key), `actions[0]: name ""`},
		"a name with spaces":    {src(" pg ", files+key), `actions[0]: name " pg "`},
		"a long name":           {src(strings.Repeat("я", 65), files+key), "1 to 64 characters"},
		"a name twice":          {src("pg", files+key) + "," + src("pg", files+key), `actions[1]: name "pg" twice`},
		"no receipts":           {src("pg", key), "actions[0] (pg): receipts"},
		"no key":                {src("pg", files), "actions[0] (pg): gateway_key: the server's public key (esmcp -pubkey)"},
		"both key forms":        {src("pg", files+key+`,"gateway_keys":["`+testKey+`"]`), "actions[0] (pg): gateway_key and gateway_keys"},
		"a bad key":             {src("pg", files+`,"gateway_key":"abc"`), "actions[0] (pg): gateway keys"},
		"a typo":                {src("pg", files+key+`,"file":"x"`), "unknown field"},
		"the second is the bad": {src("pg", files+key) + "," + src("1c", files), "actions[1] (1c): gateway_key"},
	} {
		if _, _, err := loadConfig(writeConfig(t, `{`+base+`,"actions":[`+c.actions+`]}`)); err == nil || !strings.Contains(err.Error(), c.err) {
			t.Errorf("%s: %v, want an error naming %q", name, err, c.err)
		}
	}
	// Полный путь — этой системы: «/var/lib/…» под Windows не полный.
	abs := filepath.Join(t.TempDir(), "esmcp-1c", "receipts.jsonl*")
	p := writeConfig(t, `{`+base+`,"actions":[`+src("Склад (PostgreSQL)", files+key)+`,`+src("1С Торговля", `,"receipts":[`+strconv.Quote(abs)+`],"gateway_keys":["`+testKey+`"]`)+`]}`)
	cfg, _, err := loadConfig(p)
	if err != nil || len(cfg.actions) != 2 {
		t.Fatalf("a good config: %v, %+v", err, cfg)
	}
	if a := cfg.actions[0]; a.Name != "Склад (PostgreSQL)" || a.Files[0] != filepath.Join(filepath.Dir(filepath.Dir(p)), "esmcp", "receipts.jsonl") || a.Keys == nil || a.Keys.Len() != 1 {
		t.Errorf("the first source: %+v", a)
	}
	if a := cfg.actions[1]; a.Name != "1С Торговля" || a.Files[0] != abs || a.Keys == nil {
		t.Errorf("the second source: %+v", a)
	}
	if cfg, _, err := loadConfig(writeConfig(t, `{`+base+`}`)); err != nil || len(cfg.actions) != 0 {
		t.Errorf("no actions: %v", err)
	}
}
