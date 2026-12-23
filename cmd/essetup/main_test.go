package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/clientsetup"
)

const testToken = "estk_0123456789abcdefghijklmnopqrstuvwxyzABCDEFG"

// fakeMachine — машина в тесте: корни, переменная и права — в памяти, файл
// Claude Code — во временной папке.
type fakeMachine struct {
	elevated   bool
	decline    bool
	relaunched [][]string
	claude     string
	roots      map[string]bool // DER → положен настройкой
	token      string
	own        bool
	// Как на Linux: токен — в config.toml, файлы профиля отдаются владельцу.
	inline   bool
	private  []string
	modes    map[string]os.FileMode
	forOwner []string
	note     string
	home     string // профиль последней настройки (Owner)
}

func (m *fakeMachine) Elevated() bool { return m.elevated }
func (m *fakeMachine) Elevate(args []string) error {
	if m.decline {
		return errors.New("the request of Windows was declined")
	}
	m.relaunched = append(m.relaunched, args)
	return nil
}
func (m *fakeMachine) ClaudeFile() string { return m.claude }
func (m *fakeMachine) AddRoot(der []byte) (bool, error) {
	if _, there := m.roots[string(der)]; there {
		return false, nil
	}
	m.roots[string(der)] = true
	return true, nil
}
func (m *fakeMachine) RemoveRoots() ([]string, error) {
	var out []string
	for der, ours := range m.roots {
		if ours {
			delete(m.roots, der)
			out = append(out, "office CA")
		}
	}
	return out, nil
}
func (m *fakeMachine) HasToken() bool              { return m.token != "" }
func (m *fakeMachine) SetToken(token string) error { m.token = token; return nil }
func (m *fakeMachine) OwnConsole() bool            { return m.own }
func (m *fakeMachine) Rights() (string, string) {
	return "Administrator rights are needed: the settings go where a user of the machine cannot change them. Windows asks for them now.",
		"administrator rights were not given (%v): start the program again and answer Yes, or ask your administrator to start it"
}
func (m *fakeMachine) InlineToken() bool { return m.inline }
func (m *fakeMachine) Owner(home string) (owner, error) {
	m.home = home
	fi, err := os.Stat(home)
	if err != nil {
		return owner{}, fmt.Errorf("the profile %s: %w", home, err)
	}
	if !fi.IsDir() {
		return owner{}, fmt.Errorf("the profile %s is not a folder", home)
	}
	return owner{}, nil
}
func (m *fakeMachine) Give(f *os.File, name string, o owner, mode os.FileMode) error {
	m.private = append(m.private, name)
	if m.modes == nil {
		m.modes = map[string]os.FileMode{}
	}
	m.modes[name] = mode
	return nil
}
func (m *fakeMachine) ForOwner(f *os.File, name string, o owner) error {
	m.forOwner = append(m.forOwner, name)
	return nil
}
func (m *fakeMachine) Readable(fi os.FileInfo, o owner) bool { return fi.Mode().IsRegular() }

// Owns — как от root на Linux: пустая .codex, которую программа только что
// завела, — администратора, и её надо отдать; остальное — владельца.
func (m *fakeMachine) Owns(fi os.FileInfo, o owner) bool {
	if !fi.IsDir() {
		return true
	}
	entries, err := os.ReadDir(filepath.Join(m.home, ".codex"))
	return err != nil || len(entries) > 0
}
func (m *fakeMachine) Fresh(fi, profile os.FileInfo) bool { return true }
func (m *fakeMachine) ProfileNote(home string) string     { return m.note }

// stand — папка программы, профиль сотрудника и машина с правами
// администратора.
type stand struct {
	t        *testing.T
	m        *fakeMachine
	dir      string
	home     string
	probed   []string
	probeErr error
	stdin    string
	// fetch и exe — расширение браузера (browser.go); fetch nil — без него.
	fetch func(url string) ([]byte, error)
	exe   string
}

func newStand(t *testing.T) *stand {
	root := t.TempDir()
	s := &stand{t: t, dir: filepath.Join(root, "Downloads"), home: filepath.Join(root, "Users", "ivanov")}
	s.m = &fakeMachine{elevated: true, claude: filepath.Join(root, "Program Files", "ClaudeCode", "managed-settings.d", "evidencestore.json"), roots: map[string]bool{}}
	for _, d := range []string{s.dir, s.home} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func (s *stand) run(args ...string) (int, string, string) {
	s.t.Helper()
	var out, errb bytes.Buffer
	code := run(args, env{m: s.m, dir: s.dir, home: s.home, stdin: strings.NewReader(s.stdin), stdout: &out, stderr: &errb,
		probe: func(url string) (string, error) {
			s.probed = append(s.probed, url)
			return "ok", s.probeErr
		}, fetch: s.fetch, exe: s.exe})
	return code, out.String(), errb.String()
}

func (s *stand) read(path string) string {
	s.t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		s.t.Fatal(err)
	}
	return string(raw)
}

func testCA(t *testing.T) (string, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "office CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), der
}

// file кладёт файл сотрудника рядом с программой.
func (s *stand) file(name string, mcp ...string) (string, []byte) {
	s.t.Helper()
	ca, der := testCA(s.t)
	path := filepath.Join(s.dir, name+clientsetup.Ext)
	set := &clientsetup.Setup{Gateway: "https://gate.office.example:8443", Name: name, Token: testToken, CA: ca, Mcp: mcp}
	if err := set.Write(path); err != nil {
		s.t.Fatal(err)
	}
	return path, der
}

// ⭐ Двойной щелчок рядом с файлом сотрудника, права администратора уже есть:
// корень в доверенных, файл Claude Code, поставщик у Codex в профиле
// сотрудника, токен в среде машины, проба шлюза и серверов — и слова, чем
// кончилось и что удалить.
func TestSetupFromTheFileNextToTheProgram(t *testing.T) {
	s := newStand(t)
	path, der := s.file("ivanov", "pg-shop:8444")
	codex := filepath.Join(s.home, ".codex", "config.toml")
	os.MkdirAll(filepath.Dir(codex), 0o755)
	os.WriteFile(codex, []byte("# мой файл\nmodel_provider = \"openai\"\n"), 0o644)

	code, out, errs := s.run()
	if code != 0 || errs != "" {
		t.Fatalf("exit %d\n%s\n%s", code, out, errs)
	}
	if !s.m.roots[string(der)] {
		t.Fatal("the CA is not among the trusted roots")
	}
	if cc := s.read(s.m.claude); !strings.Contains(cc, `"ANTHROPIC_BASE_URL": "https://gate.office.example:8443/anthropic"`) || !strings.Contains(cc, "x-es-token: "+testToken) || !strings.Contains(cc, `"pg-shop"`) {
		t.Fatalf("the settings of Claude Code:\n%s", cc)
	}
	toml := s.read(codex)
	if !strings.HasPrefix(toml, "model_provider = \"esgate\"\n# мой файл\n") || !strings.Contains(toml, "[mcp_servers.pg-shop]") || strings.Contains(toml, `"openai"`) {
		t.Fatalf("config.toml:\n%s", toml)
	}
	if bak := s.read(codex + ".bak"); bak != "# мой файл\nmodel_provider = \"openai\"\n" {
		t.Fatalf("config.toml.bak:\n%s", bak)
	}
	if s.m.token != testToken {
		t.Fatalf("the token in the environment: %q", s.m.token)
	}
	if !slices.Equal(s.probed, []string{"https://gate.office.example:8443/healthz", "https://gate.office.example:8444/healthz"}) {
		t.Fatalf("probed %v", s.probed)
	}
	// Токен у Codex — в среде машины: без перезагрузки он работает без него
	// (P-916).
	for _, want := range []string{"the gateway answers: ok", "the MCP server pg-shop answers: ok", "as ivanov", "Delete " + path, "thumbprint", "Restart the computer before you use Codex", "The Code tab of the Claude desktop app refuses"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, testToken) {
		t.Fatalf("the token is on the screen:\n%s", out)
	}
	if len(s.m.relaunched) != 0 {
		t.Fatal("a program that has the rights asked for them")
	}

	// Второй запуск: тот же файл настроек, корень уже на месте.
	again, out, _ := s.run()
	if again != 0 || s.read(codex) != toml || !strings.Contains(out, "among the trusted roots already") {
		t.Fatalf("a second run: %d\n%s", again, out)
	}
}

// ⭐ Без прав администратора программа ничего не пишет, а запускает себя с
// правами — с полным путём файла и профилем того, кто щёлкнул: копия может
// идти под учётной записью администратора и из другой папки.
func TestAsksForAdministratorRights(t *testing.T) {
	s := newStand(t)
	path, _ := s.file("ivanov")
	s.m.elevated = false
	code, out, errs := s.run()
	if code != 0 || errs != "" || !strings.Contains(out, "Administrator rights are needed") {
		t.Fatalf("exit %d\n%s\n%s", code, out, errs)
	}
	want := []string{"-user-home", s.home, "-file", path}
	if len(s.m.relaunched) != 1 || !slices.Equal(s.m.relaunched[0], want) {
		t.Fatalf("started again with %v, want %v", s.m.relaunched, want)
	}
	if _, err := os.Stat(s.m.claude); err == nil || s.m.token != "" || len(s.m.roots) != 0 || len(s.probed) != 0 {
		t.Fatal("the program without the rights touched the machine")
	}

	// Параметрами: те же параметры копии, сертификат — полным путём.
	ca, _ := testCA(t)
	os.WriteFile(filepath.Join(s.dir, "office-ca.crt"), []byte(ca), 0o644)
	t.Chdir(s.dir)
	s.m.relaunched = nil
	code, _, errs = s.run("-gateway", "https://gate.office.example:8443", "-token", testToken, "-ca-cert", "office-ca.crt", "-mcp", "pg-shop:8444", "-codex-route", "openai", "-no-codex", "-no-pause")
	abs, _ := filepath.Abs("office-ca.crt")
	want = []string{"-user-home", s.home, "-gateway", "https://gate.office.example:8443", "-token", testToken, "-ca-cert", abs, "-mcp", "pg-shop:8444", "-codex-route", "openai", "-no-codex", "-no-pause"}
	if code != 0 || len(s.m.relaunched) != 1 || !slices.Equal(s.m.relaunched[0], want) {
		t.Fatalf("exit %d %s: started again with %v, want %v", code, errs, s.m.relaunched, want)
	}
	s.m.relaunched = nil
	if code, _, _ = s.run("-remove", "-user-home", `C:\Users\petrova`); code != 0 || !slices.Equal(s.m.relaunched[0], []string{"-user-home", `C:\Users\petrova`, "-remove"}) {
		t.Fatalf("-remove: %d, %v", code, s.m.relaunched)
	}

	// Человек ответил «Нет»: отказ со словами, что делать, и ничего не тронуто.
	s.m.decline = true
	code, _, errs = s.run()
	if code != 1 || !strings.Contains(errs, "administrator rights were not given") || !strings.Contains(errs, "answer Yes") {
		t.Fatalf("declined: %d %s", code, errs)
	}
}

// ⭐ Какой файл брать: один рядом с программой — его; ни одного или два —
// отказ со словами, что сделать; файл и параметры вместе — отказ. Отказ — до
// запроса прав: окно с вопросом Windows не появляется зря.
func TestWhichFile(t *testing.T) {
	s := newStand(t)
	s.m.elevated = false
	code, _, errs := s.run()
	if code != 1 || !strings.Contains(errs, "no employee's file") || !strings.Contains(errs, "next to the program") {
		t.Fatalf("no file: %d %s", code, errs)
	}
	s.file("ivanov")
	s.file("petrova")
	code, _, errs = s.run()
	if code != 1 || !strings.Contains(errs, "2 employee's files") || !strings.Contains(errs, "ivanov.essetup, petrova.essetup") {
		t.Fatalf("two files: %d %s", code, errs)
	}
	if code, _, _ := s.run("-file", filepath.Join(s.dir, "petrova.essetup")); code != 0 || len(s.m.relaunched) != 1 {
		t.Fatalf("-file with two files next to the program: %d", code)
	}
	for name, args := range map[string][]string{
		"a file and a gateway":   {"-file", filepath.Join(s.dir, "ivanov.essetup"), "-gateway", "https://gate.office.example:8443", "-token", testToken},
		"servers with a file":    {"-file", filepath.Join(s.dir, "ivanov.essetup"), "-mcp", "pg-shop:8444"},
		"a gateway and no token": {"-gateway", "https://gate.office.example:8443"},
		"http":                   {"-gateway", "http://gate.office.example:8443", "-token", testToken},
		"no such file":           {"-file", filepath.Join(s.dir, "kim.essetup")},
		"no such certificate":    {"-gateway", "https://gate.office.example:8443", "-token", testToken, "-ca-cert", filepath.Join(s.dir, "no.crt")},
	} {
		if code, _, errs := s.run(args...); code != 1 || errs == "" {
			t.Errorf("%s: exit %d %q", name, code, errs)
		}
	}
	if len(s.m.relaunched) != 1 {
		t.Fatalf("Windows was asked for the rights %d times, want 1", len(s.m.relaunched))
	}
	if code, _, _ := s.run("extra"); code != 2 {
		t.Fatalf("an unexpected word: exit %d", code)
	}
	if code, _, _ := s.run("-no-such-flag"); code != 2 {
		t.Fatalf("an unknown flag: exit %d", code)
	}
}

// ⭐ Удаление убирает своё и только своё: файл Claude Code, переменную,
// поставщика и серверы с ES_TOKEN в config.toml, корень с именем настройки.
// Корень, который был и до неё, и остальное в config.toml остаются.
func TestRemove(t *testing.T) {
	s := newStand(t)
	_, der := s.file("ivanov", "pg-shop:8444")
	s.m.roots["a root of the office"] = false
	codex := filepath.Join(s.home, ".codex", "config.toml")
	os.MkdirAll(filepath.Dir(codex), 0o755)
	os.WriteFile(codex, []byte("# мой файл\n\n[mcp_servers.own]\nurl = \"https://own.example/mcp\"\nbearer_token_env_var = \"OWN_TOKEN\"\n"), 0o644)
	if code, _, errs := s.run(); code != 0 {
		t.Fatal(errs)
	}

	code, out, errs := s.run("-remove")
	if code != 0 || errs != "" {
		t.Fatalf("exit %d\n%s\n%s", code, out, errs)
	}
	if _, err := os.Stat(s.m.claude); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the settings of Claude Code stay")
	}
	if s.m.token != "" {
		t.Fatal("the token stays in the environment")
	}
	if _, there := s.m.roots[string(der)]; there || len(s.m.roots) != 1 {
		t.Fatalf("the roots after the removal: %d", len(s.m.roots))
	}
	if toml := s.read(codex); toml != "# мой файл\n\n[mcp_servers.own]\nurl = \"https://own.example/mcp\"\nbearer_token_env_var = \"OWN_TOKEN\"\n" {
		t.Fatalf("config.toml after the removal:\n%s", toml)
	}
	for _, want := range []string{"removed " + s.m.claude, "removed the environment variable ES_TOKEN", "removed the provider esgate", "removed the CA office CA"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
	// На машине, где ничего нет, удаление — не ошибка.
	if code, out, errs := s.run("-remove"); code != 0 || errs != "" || strings.Contains(out, "removed") {
		t.Fatalf("a second removal: %d\n%s\n%s", code, out, errs)
	}
}

// -no-claude-code и -no-codex оставляют одного из двоих в покое; без Codex
// токен в среду машины не кладётся.
func TestOneOfTheTwo(t *testing.T) {
	s := newStand(t)
	s.file("ivanov")
	if code, _, errs := s.run("-no-codex"); code != 0 {
		t.Fatal(errs)
	}
	if _, err := os.Stat(filepath.Join(s.home, ".codex")); err == nil || s.m.token != "" {
		t.Fatal("-no-codex touched Codex")
	}
	os.Remove(s.m.claude)
	// Профиля, которого нет, программа не заводит: это опечатка в
	// -user-home, и ничего не пишется (P-869).
	if code, _, errs := s.run("-no-claude-code", "-user-home", filepath.Join(s.home, "other")); code == 0 || !strings.Contains(errs, "the profile") {
		t.Fatalf("a profile that is not there: %d %s", code, errs)
	}
	if _, err := os.Stat(filepath.Join(s.home, "other")); err == nil {
		t.Fatal("a profile that was not there is made")
	}
	os.Mkdir(filepath.Join(s.home, "other"), 0o755)
	if code, _, errs := s.run("-no-claude-code", "-user-home", filepath.Join(s.home, "other")); code != 0 {
		t.Fatal(errs)
	}
	if _, err := os.Stat(s.m.claude); err == nil {
		t.Fatal("-no-claude-code wrote the settings of Claude Code")
	}
	if _, err := os.Stat(filepath.Join(s.home, "other", ".codex", "config.toml")); err != nil || s.m.token != testToken {
		t.Fatalf("-user-home: %v, token %q", err, s.m.token)
	}
}

// ⭐ Шлюз не ответил: настройки записаны, но об этом сказано прямо — и в
// предупреждении, и в итоге. Окно, открытое двойным щелчком, ждёт Enter;
// из окна, которое было и до программы, и с -no-pause — нет.
func TestTheGatewayDoesNotAnswerAndTheWindowWaits(t *testing.T) {
	s := newStand(t)
	s.file("ivanov")
	s.probeErr = errors.New("x509: certificate signed by unknown authority")
	s.m.own, s.stdin = true, "\n"
	code, out, errs := s.run()
	if code != 0 || !strings.Contains(errs, "warning: the gateway did not answer over TLS") || !strings.Contains(errs, "unknown authority") {
		t.Fatalf("exit %d\n%s", code, errs)
	}
	if !strings.Contains(out, "A service did not answer") || !strings.HasSuffix(out, "Press Enter to close this window. ") {
		t.Fatalf("the end of the output:\n%s", out)
	}
	if _, out, _ = s.run("-no-pause"); strings.Contains(out, "Press Enter") {
		t.Fatal("-no-pause waits")
	}
	s.m.own = false
	if _, out, _ = s.run(); strings.Contains(out, "Press Enter") {
		t.Fatal("a program started from a window that stays waits for Enter")
	}
	// Отказ в окне двойного щелчка тоже ждёт: иначе его не прочесть.
	s.m.own = true
	os.Remove(filepath.Join(s.dir, "ivanov.essetup"))
	if code, out, _ := s.run(); code != 1 || !strings.Contains(out, "Press Enter") {
		t.Fatalf("an error in a window of its own: %d %q", code, out)
	}
}

// ⭐ Как на Linux (п. 115): токен — в самом config.toml у Codex, в заголовке
// поставщика и в заголовке каждого сервера MCP, а не в среде машины; файлы,
// заведённые в профиле человека, отдаются ему, файл Claude Code — читать ему
// одному. Новый токен без серверов убирает прежние таблицы серверов: в них
// токен, который больше не подходит. Удаление убирает своё и с таким токеном.
func TestTheTokenInTheFileOfCodex(t *testing.T) {
	s := newStand(t)
	s.m.inline = true
	s.m.note = "the profile is root's own"
	s.file("ivanov", "pg-shop:8444")
	codex := filepath.Join(s.home, ".codex", "config.toml")

	code, out, errs := s.run()
	if code != 0 || !strings.Contains(errs, "warning: the profile is root's own") {
		t.Fatalf("exit %d\n%s\n%s", code, out, errs)
	}
	toml := s.read(codex)
	for _, want := range []string{`http_headers = { "x-es-token" = "` + testToken + `" }`, "[mcp_servers.pg-shop]", `http_headers = { "Authorization" = "Bearer ` + testToken + `", "x-es-wait" = "600" }`, "tool_timeout_sec = 900"} {
		if !strings.Contains(toml, want) {
			t.Fatalf("no %q in config.toml:\n%s", want, toml)
		}
	}
	if strings.Contains(toml, clientsetup.TokenEnv) || s.m.token != "" {
		t.Fatalf("the token went to the environment (%q) or the file reads it from there:\n%s", s.m.token, toml)
	}
	if strings.Contains(out, testToken) || !strings.Contains(out, "with the token in it") || strings.Contains(out, "Restart the computer") {
		t.Fatalf("the screen:\n%s", out)
	}
	// Папки .codex не было: и она, и файл — владельцу профиля; прежнего файла
	// не было — нет и копии.
	if !slices.Equal(s.m.private, []string{filepath.Dir(codex), codex}) || !slices.Equal(s.m.forOwner, []string{s.m.claude}) {
		t.Fatalf("given to the owner: %v; for the owner to read: %v", s.m.private, s.m.forOwner)
	}
	// Папка — 0700, файл с токеном — 0600: так лежит и auth.json самого Codex.
	if s.m.modes[filepath.Dir(codex)] != 0o700 || s.m.modes[codex] != 0o600 {
		t.Fatalf("the rights given: %v", s.m.modes)
	}

	// Новый токен, серверов в файле сотрудника нет: прежняя таблица сервера
	// ушла, свой сервер человека с чужим токеном остался, копия — владельцу.
	own := "\n[mcp_servers.mine]\nurl = \"https://mcp.example/mcp\"\nhttp_headers = { \"Authorization\" = \"Bearer other-token\" }\n"
	os.WriteFile(codex, []byte(toml+own), 0o600)
	os.Remove(filepath.Join(s.dir, "ivanov.essetup"))
	next := strings.Replace(testToken, "0123", "9999", 1)
	set := clientsetup.Setup{Gateway: "https://gate.office.example:8443", Name: "ivanov", Token: next}
	if err := set.Write(filepath.Join(s.dir, "ivanov.essetup")); err != nil {
		t.Fatal(err)
	}
	s.m.private = nil
	if code, out, errs = s.run(); code != 0 {
		t.Fatalf("a new token: %d\n%s\n%s", code, out, errs)
	}
	toml = s.read(codex)
	if strings.Contains(toml, testToken) || strings.Contains(toml, "pg-shop") || !strings.Contains(toml, `"x-es-token" = "`+next+`"`) || !strings.Contains(toml, "[mcp_servers.mine]") || !strings.Contains(toml, "other-token") {
		t.Fatalf("config.toml after a new token:\n%s", toml)
	}
	if !slices.Equal(s.m.private, []string{codex + ".bak", codex}) {
		t.Fatalf("given to the owner: %v", s.m.private)
	}

	bak := s.read(codex + ".bak")
	if code, out, errs = s.run("-remove"); code != 0 {
		t.Fatalf("-remove: %d\n%s\n%s", code, out, errs)
	}
	// -remove копии не пишет: в ней был бы файл с токеном.
	if s.read(codex+".bak") != bak {
		t.Fatal("-remove wrote config.toml.bak")
	}
	if toml = s.read(codex); strings.Contains(toml, "esgate") || strings.Contains(toml, next) || !strings.Contains(toml, "[mcp_servers.mine]") {
		t.Fatalf("config.toml after -remove:\n%s", toml)
	}
	// Переменной с токеном на такой машине нет — и экран её не называет.
	if !strings.Contains(out, "with the gateway's token") || strings.Contains(out, clientsetup.TokenEnv) {
		t.Fatalf("the screen of -remove:\n%s", out)
	}
}

// ⭐ Профиль, которого нет (опечатка в -user-home), — отказ до любой
// перемены на машине: ни корня УЦ, ни файла Claude Code, ни переменной с
// токеном (P-869).
func TestAProfileThatIsNotThereChangesNothing(t *testing.T) {
	s := newStand(t)
	s.file("ivanov")
	code, out, errs := s.run("-user-home", filepath.Join(s.home, "ivnaov"))
	if code == 0 || !strings.Contains(errs, "the profile") {
		t.Fatalf("exit %d\n%s\n%s", code, out, errs)
	}
	if len(s.m.roots) != 0 || s.m.token != "" || len(s.m.forOwner) != 0 {
		t.Fatalf("the machine is changed for a profile that is not there: roots %d, token %q, files %v", len(s.m.roots), s.m.token, s.m.forOwner)
	}
	if _, err := os.Lstat(s.m.claude); err == nil {
		t.Fatal("the settings of Claude Code are written")
	}
	// И без Codex: профиль сверяется сам, а не только при записи в него.
	code, out, errs = s.run("-no-codex", "-user-home", filepath.Join(s.home, "ivnaov"))
	if code == 0 || !strings.Contains(errs, "the profile") || len(s.m.roots) != 0 {
		t.Fatalf("-no-codex: exit %d, roots %d\n%s\n%s", code, len(s.m.roots), out, errs)
	}
	if _, err := os.Lstat(s.m.claude); err == nil {
		t.Fatal("the settings of Claude Code are written with -no-codex")
	}
}

// ⭐ Новый config.toml — новый файл, а не прежний, переписанный на месте
// (P-870): кто держал прежний открытым, нового токена через него не
// прочтёт. Рядом не остаётся недописанных файлов. На Windows открытый файл не
// дал бы его заменить — проверка только там, где замена идёт.
func TestTheNewSettingsAreANewFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("an open file is not replaced on Windows")
	}
	s := newStand(t)
	s.file("ivanov")
	codex := filepath.Join(s.home, ".codex", "config.toml")
	os.MkdirAll(filepath.Dir(codex), 0o700)
	os.WriteFile(codex, []byte("# mine\n"), 0o644)
	held, err := os.Open(codex)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	s.m.inline = true
	if code, out, errs := s.run(); code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, out, errs)
	}
	raw, _ := io.ReadAll(held)
	if strings.Contains(string(raw), testToken) {
		t.Fatalf("the token is read through the file held open before:\n%s", raw)
	}
	if now := s.read(codex); !strings.Contains(now, testToken) {
		t.Fatalf("config.toml has no token:\n%s", now)
	}
	left, _ := os.ReadDir(filepath.Dir(codex))
	for _, e := range left {
		if strings.Contains(e.Name(), ".essetup-") {
			t.Fatalf("a file being written is left: %s", e.Name())
		}
	}
}

// ⭐ Отказ по .codex — до любой перемены на машине (P-869): ни корня УЦ, ни
// файла Claude Code, ни переменной с токеном. Здесь — config.toml.bak,
// который оказался папкой: прежний файл некуда положить, и сказано, что
// сделать.
func TestACodexRefusalChangesNothing(t *testing.T) {
	s := newStand(t)
	s.file("ivanov")
	codex := filepath.Join(s.home, ".codex", "config.toml")
	os.MkdirAll(codex+".bak", 0o700)
	os.WriteFile(codex, []byte("# mine\n"), 0o600)
	code, out, errs := s.run()
	if code == 0 || !strings.Contains(errs, "config.toml.bak is a folder") || !strings.Contains(errs, "take the folder away") {
		t.Fatalf("exit %d\n%s\n%s", code, out, errs)
	}
	if len(s.m.roots) != 0 || s.m.token != "" || len(s.m.forOwner) != 0 {
		t.Fatalf("the machine is changed before the refusal: roots %d, token %q, files %v", len(s.m.roots), s.m.token, s.m.forOwner)
	}
	if _, err := os.Lstat(s.m.claude); err == nil {
		t.Fatal("the settings of Claude Code are written before the refusal")
	}
	if s.read(codex) != "# mine\n" {
		t.Fatal("config.toml is changed")
	}
}

// ⭐ -remove убирает всё, что может: отказ по .codex (ссылка из профиля) не
// оставляет корень УЦ и файл Claude Code на месте, а называется в конце. И
// папки .codex, которой не было, -remove не заводит.
func TestRemoveGoesOnAfterACodexRefusal(t *testing.T) {
	s := newStand(t)
	_, der := s.file("ivanov")
	if code, _, errs := s.run(); code != 0 {
		t.Fatal(errs)
	}
	codex := filepath.Join(s.home, ".codex")
	outside := filepath.Join(filepath.Dir(s.home), "elsewhere")
	os.MkdirAll(outside, 0o700)
	os.RemoveAll(codex)
	if err := os.Symlink(outside, codex); err != nil {
		t.Skipf("no symbolic link here: %v", err)
	}
	code, out, errs := s.run("-remove")
	if code == 0 || !strings.Contains(errs, "Codex: ") || !strings.Contains(errs, "is not a folder of the profile") {
		t.Fatalf("exit %d\n%s\n%s", code, out, errs)
	}
	if _, there := s.m.roots[string(der)]; there {
		t.Fatal("the CA stays among the trusted roots after a refusal about Codex")
	}
	if _, err := os.Lstat(s.m.claude); err == nil || s.m.token != "" {
		t.Fatal("the settings of Claude Code or the token stay")
	}
	if !strings.Contains(out, "removed the CA office CA") {
		t.Fatalf("the screen:\n%s", out)
	}

	s = newStand(t)
	s.file("ivanov")
	if code, out, errs := s.run("-remove"); code != 0 {
		t.Fatalf("-remove on a clean profile: %d\n%s\n%s", code, out, errs)
	}
	if _, err := os.Lstat(filepath.Join(s.home, ".codex")); err == nil {
		t.Fatal("-remove made .codex")
	}
}

// ⭐ Прежний config.toml, подменённый между проверкой и чтением, не читается
// (P-864): тот ли это файл, сверяется по открытому.
func TestTheOldFileChangedWhileRead(t *testing.T) {
	s := newStand(t)
	s.file("ivanov")
	s.m.inline = true
	codex := filepath.Join(s.home, ".codex", "config.toml")
	os.MkdirAll(filepath.Dir(codex), 0o700)
	os.WriteFile(codex, []byte("# mine\n"), 0o600)
	other := filepath.Join(s.home, "other.toml")
	beforeOpen = func(name string) {
		if name != "config.toml" {
			return
		}
		os.WriteFile(other, []byte("# another file\n"), 0o600)
		if err := os.Rename(other, codex); err != nil {
			t.Error(err)
		}
	}
	defer func() { beforeOpen = nil }()
	code, out, errs := s.run()
	if code == 0 || !strings.Contains(errs, "changed while it was read") {
		t.Fatalf("exit %d\n%s\n%s", code, out, errs)
	}
	if now := s.read(codex); now != "# another file\n" {
		t.Fatalf("config.toml is written:\n%s", now)
	}
}

// ⭐ Прежний config.toml больше 4 МиБ — не файл настроек Codex: не читается
// и не меняется.
func TestTooLargeAnOldFile(t *testing.T) {
	s := newStand(t)
	s.file("ivanov")
	codex := filepath.Join(s.home, ".codex", "config.toml")
	os.MkdirAll(filepath.Dir(codex), 0o700)
	big := strings.Repeat("#", maxProfileFile+1)
	os.WriteFile(codex, []byte(big), 0o600)
	code, out, errs := s.run()
	if code == 0 || !strings.Contains(errs, "is larger than") {
		t.Fatalf("exit %d\n%s", code, errs)
	}
	if s.read(codex) != big {
		t.Fatal("config.toml is changed")
	}
	_ = out
	// Ровно 4 МиБ — ещё файл настроек.
	os.WriteFile(codex, []byte(big[1:]), 0o600)
	if code, _, errs := s.run(); code != 0 {
		t.Fatalf("a file of 4 MiB exactly: %s", errs)
	}
}

// ⭐ .codex — ссылка на свою папку внутри профиля (dotfiles: stow делает
// .codex -> dotfiles/codex): настройка и удаление идут в ту папку, ссылка
// остаётся.
func TestCodexLinkedInsideTheProfile(t *testing.T) {
	s := newStand(t)
	s.file("ivanov")
	s.m.inline = true
	target := filepath.Join(s.home, "dotfiles", "codex")
	os.MkdirAll(target, 0o700)
	os.WriteFile(filepath.Join(target, "config.toml"), []byte("# mine\n"), 0o600)
	if err := os.Symlink(filepath.Join("dotfiles", "codex"), filepath.Join(s.home, ".codex")); err != nil {
		t.Skipf("no symbolic link here: %v", err)
	}
	if code, out, errs := s.run(); code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, out, errs)
	}
	if now := s.read(filepath.Join(target, "config.toml")); !strings.Contains(now, testToken) || !strings.Contains(now, "# mine\n") {
		t.Fatalf("config.toml in the folder of the link:\n%s", now)
	}
	if fi, err := os.Lstat(filepath.Join(s.home, ".codex")); err != nil || fi.Mode().Type() != os.ModeSymlink {
		t.Fatal("the link is gone")
	}
	if code, out, errs := s.run("-remove"); code != 0 {
		t.Fatalf("-remove: %d\n%s\n%s", code, out, errs)
	}
	if now := s.read(filepath.Join(target, "config.toml")); strings.Contains(now, testToken) {
		t.Fatalf("config.toml after -remove:\n%s", now)
	}
}

// ⭐ Папка .codex, подменённая между проверкой и открытием, не берётся: всё
// пишется через открытую папку, и та ли она, сверяется (P-864). На Windows
// открытую папку не переименовать — проверка там, где подмена идёт.
func TestCodexFolderChangedWhileOpened(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("an open folder is not renamed on Windows")
	}
	s := newStand(t)
	s.file("ivanov")
	s.m.inline = true
	codex := filepath.Join(s.home, ".codex")
	os.MkdirAll(codex, 0o700)
	os.WriteFile(filepath.Join(codex, "config.toml"), []byte("# mine\n"), 0o600)
	other := filepath.Join(s.home, "other")
	os.MkdirAll(other, 0o700)
	os.WriteFile(filepath.Join(other, "config.toml"), []byte("# another folder\n"), 0o600)
	beforeOpen = func(name string) {
		if name != ".codex" {
			return
		}
		os.Rename(codex, filepath.Join(s.home, "was"))
		if err := os.Rename(other, codex); err != nil {
			t.Error(err)
		}
	}
	defer func() { beforeOpen = nil }()
	code, out, errs := s.run()
	if code == 0 || !strings.Contains(errs, "changed while it was opened") {
		t.Fatalf("exit %d\n%s\n%s", code, out, errs)
	}
	if now := s.read(filepath.Join(codex, "config.toml")); now != "# another folder\n" {
		t.Fatalf("written into the folder put in place:\n%s", now)
	}
}
