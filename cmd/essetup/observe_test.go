package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Nikolay1994Kaz/evidencestore/internal/clientsetup"
)

// ⭐ Только наблюдение поверх прежней настройки через шлюз: файл Claude Code
// без адреса шлюза и без allowedProviders, журнал — на шлюз; у Codex
// поставщика esgate больше нет (поставщик человека настройка через шлюз
// заменила раньше — он в config.toml.bak, а без строки Codex идёт к OpenAI
// и так), а в config.toml — своя таблица [otel] с токеном; переменная
// ES_TOKEN убирается. Удаление оставляет только написанное человеком.
func TestObserve(t *testing.T) {
	s := newStand(t)
	s.file("ivanov", "pg-shop:8444")
	codex := filepath.Join(s.home, ".codex", "config.toml")
	os.MkdirAll(filepath.Dir(codex), 0o755)
	mine := "# мой файл\nmodel_provider = \"openai\"\n"
	os.WriteFile(codex, []byte(mine), 0o644)
	// Сначала — через шлюз, как ставили до сих пор.
	if code, out, errs := s.run(); code != 0 || s.m.token != testToken {
		t.Fatalf("gateway mode: %d\n%s\n%s", code, out, errs)
	}

	code, out, errs := s.run("-observe")
	if code != 0 || errs != "" {
		t.Fatalf("exit %d\n%s\n%s", code, out, errs)
	}
	cc := s.read(s.m.claude)
	for _, want := range []string{`"OTEL_EXPORTER_OTLP_LOGS_ENDPOINT": "https://gate.office.example:8443/otel/v1/logs"`, `"OTEL_EXPORTER_OTLP_HEADERS": "x-es-token=` + testToken, `"pg-shop"`} {
		if !strings.Contains(cc, want) {
			t.Errorf("no %q in the settings of Claude Code:\n%s", want, cc)
		}
	}
	if strings.Contains(cc, "allowedProviders") || strings.Contains(cc, "ANTHROPIC_BASE_URL") {
		t.Fatalf("the settings of Claude Code in observation:\n%s", cc)
	}
	toml := s.read(codex)
	for _, want := range []string{"# мой файл", "[otel]", `"x-es-token" = "` + testToken, "[mcp_servers.pg-shop]", "Bearer " + testToken} {
		if !strings.Contains(toml, want) {
			t.Errorf("no %q in config.toml:\n%s", want, toml)
		}
	}
	if strings.Contains(toml, "esgate") || strings.Contains(toml, "model_provider") || strings.Contains(toml, clientsetup.TokenEnv) {
		t.Fatalf("the gateway's provider stays:\n%s", toml)
	}
	if s.m.token != "" {
		t.Fatal("ES_TOKEN stays in the environment")
	}
	for _, want := range []string{"go to their models themselves", "keep working", "removed the environment variable ES_TOKEN", "sends its log to https://gate.office.example:8443/otel/v1/logs"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, testToken) {
		t.Fatalf("the token is on the screen:\n%s", out)
	}
	// Повтор — тот же файл.
	if code, _, _ := s.run("-observe"); code != 0 || s.read(codex) != toml {
		t.Fatalf("a second run changes config.toml:\n%s", s.read(codex))
	}

	if code, out, errs := s.run("-remove"); code != 0 || errs != "" {
		t.Fatalf("removal: %d\n%s\n%s", code, out, errs)
	}
	if _, err := os.Stat(s.m.claude); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the settings of Claude Code stay")
	}
	if left := s.read(codex); left != "# мой файл\n" {
		t.Fatalf("config.toml after the removal:\n%s", left)
	}
}

// Сразу наблюдение: поставщик человека остаётся и после удаления.
func TestObserveKeepsTheProvider(t *testing.T) {
	s := newStand(t)
	s.file("ivanov")
	codex := filepath.Join(s.home, ".codex", "config.toml")
	os.MkdirAll(filepath.Dir(codex), 0o755)
	mine := "# мой файл\nmodel_provider = \"openai\"\n"
	os.WriteFile(codex, []byte(mine), 0o644)
	if code, out, errs := s.run("-observe"); code != 0 || !strings.Contains(s.read(codex), `model_provider = "openai"`) {
		t.Fatalf("exit %d\n%s\n%s\n%s", code, out, errs, s.read(codex))
	}
	if code, _, errs := s.run("-remove"); code != 0 || s.read(codex) != mine {
		t.Fatalf("removal: %s\n%s", errs, s.read(codex))
	}
}

// Режим — из файла сотрудника (esgate users add -observe), а шлюз не
// отвечает: настройка записана, и слова говорят, что агенты работают, а
// журнала нет.
func TestObserveFromTheFile(t *testing.T) {
	s := newStand(t)
	ca, _ := testCA(t)
	set := &clientsetup.Setup{Gateway: "https://gate.office.example:8443", Name: "petrov", Token: testToken, CA: ca, Mode: clientsetup.ModeObserve}
	if err := set.Write(filepath.Join(s.dir, "petrov"+clientsetup.Ext)); err != nil {
		t.Fatal(err)
	}
	s.probeErr = errors.New("connection refused")
	code, out, errs := s.run()
	if code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, out, errs)
	}
	if cc := s.read(s.m.claude); !strings.Contains(cc, "OTEL_LOGS_EXPORTER") || strings.Contains(cc, "allowedProviders") {
		t.Fatalf("the mode of the file is not taken:\n%s", cc)
	}
	if !strings.Contains(errs, "nothing stops them") || !strings.Contains(out, "the agents work without the journal") {
		t.Fatalf("the words when the gateway is down:\n%s\n%s", out, errs)
	}
}

// Своя таблица [otel] человека в config.toml: наблюдение не ставится вовсе —
// ни корня, ни файла Claude Code (машина не настроена наполовину).
func TestObserveRefusesAForeignOtel(t *testing.T) {
	s := newStand(t)
	_, der := s.file("ivanov")
	codex := filepath.Join(s.home, ".codex", "config.toml")
	os.MkdirAll(filepath.Dir(codex), 0o755)
	own := "[otel]\nenvironment = \"dev\"\nexporter = { otlp-http = { endpoint = \"https://collector.example/v1/logs\", protocol = \"json\" } }\n"
	os.WriteFile(codex, []byte(own), 0o644)
	code, out, errs := s.run("-observe")
	if code == 0 || !strings.Contains(errs, "an [otel] table of its own") {
		t.Fatalf("exit %d\n%s\n%s", code, out, errs)
	}
	if _, err := os.Stat(s.m.claude); !errors.Is(err, os.ErrNotExist) || s.m.roots[string(der)] {
		t.Fatal("the machine is set up halfway")
	}
	if s.read(codex) != own {
		t.Fatal("the person's config.toml is changed")
	}
	// С -no-codex — можно.
	if code, out, errs := s.run("-observe", "-no-codex"); code != 0 {
		t.Fatalf("-no-codex: %d\n%s\n%s", code, out, errs)
	}
}
