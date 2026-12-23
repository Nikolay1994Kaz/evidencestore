package clientsetup

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpcore"
)

const testToken = "estk_0123456789abcdefghijklmnopqrstuvwxyzABCDEFG"

// testCA — самоподписанный сертификат УЦ: PEM и DER.
func testCA(t *testing.T) (string, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "office CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), der
}

func good() *Setup {
	return &Setup{Gateway: "https://gate.office.example:8443", Name: "ivanov", Token: testToken}
}

// ⭐ Файл сотрудника с тем, с чем машину не настроить, — отказ с названным
// полем: адрес не https или с путём, токен не токен (перевод строки добавил
// бы заголовок), маршрут и сервер не те, сертификат не сертификат.
func TestSetupCheck(t *testing.T) {
	if err := good().Check(); err != nil {
		t.Fatalf("a good setup is refused: %v", err)
	}
	ca, _ := testCA(t)
	ok := good()
	ok.Gateway, ok.CA, ok.CodexRoute, ok.Mcp = "https://10.0.0.5:8443/", ca, "openai", []string{"pg-shop:8444", "1c-trade:8445"}
	if err := ok.Check(); err != nil {
		t.Fatalf("a full setup is refused: %v", err)
	}
	for name, tc := range map[string]struct {
		change func(*Setup)
		want   string
	}{
		"http":            {func(s *Setup) { s.Gateway = "http://gate.office.example:8443" }, "gateway"},
		"a path":          {func(s *Setup) { s.Gateway = "https://gate.office.example:8443/anthropic" }, "gateway"},
		"a query":         {func(s *Setup) { s.Gateway = "https://gate.office.example:8443/?a=1" }, "gateway"},
		"a login":         {func(s *Setup) { s.Gateway = "https://u:p@gate.office.example:8443" }, "gateway"},
		"no gateway":      {func(s *Setup) { s.Gateway = "" }, "gateway"},
		"no token":        {func(s *Setup) { s.Token = "" }, "token"},
		"a short token":   {func(s *Setup) { s.Token = "estk_short" }, "token"},
		"a token and \\n": {func(s *Setup) { s.Token = testToken + "\nx-es-user: director" }, "token"},
		"a route":         {func(s *Setup) { s.CodexRoute = "anthropic" }, "codex_route"},
		"a server":        {func(s *Setup) { s.Mcp = []string{"pg-shop"} }, "mcp"},
		"a port":          {func(s *Setup) { s.Mcp = []string{"pg-shop:70000"} }, "mcp"},
		"a server twice":  {func(s *Setup) { s.Mcp = []string{"pg-shop:8444", "pg-shop:8445"} }, "twice"},
		"not a cert":      {func(s *Setup) { s.CA = "office-ca.crt" }, "ca"},
		"a key":           {func(s *Setup) { s.CA = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n" }, "ca"},
		"a cert and junk": {func(s *Setup) { s.CA = ca + "junk" }, "ca"},
	} {
		s := good()
		tc.change(s)
		if err := s.Check(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want an error naming %q", name, err, tc.want)
		}
	}
}

// ⭐ Файл сотрудника: записан — прочитан тем же; читать его может только
// хозяин (в нём токен); лишнее поле и испорченный файл — отказ, а не
// настройка наполовину.
func TestSetupFile(t *testing.T) {
	ca, der := testCA(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "ivanov"+Ext)
	s := good()
	s.CA, s.Mcp = ca, []string{"pg-shop:8444"}
	if err := s.Write(path); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
			t.Fatalf("the file with the token is %v, want 0600", fi.Mode().Perm())
		}
	}
	got, err := Read(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Gateway != s.Gateway || got.Token != s.Token || got.CA != ca || got.Name != "ivanov" || len(got.Mcp) != 1 {
		t.Fatalf("read back %+v", got)
	}
	roots, err := got.Roots()
	if err != nil || len(roots) != 1 || string(roots[0].DER) != string(der) || !strings.Contains(roots[0].Subject, "office CA") || len(roots[0].Thumbprint) != 40 {
		t.Fatalf("roots %+v, %v", roots, err)
	}
	// Новый токен — тот же файл заново.
	s.Token = strings.Replace(testToken, "0", "Z", 1)
	if err := s.Write(path); err != nil {
		t.Fatal(err)
	}
	if got, _ := Read(path); got == nil || got.Token != s.Token {
		t.Fatal("the file is not replaced by the new one")
	}

	raw, _ := os.ReadFile(path)
	for name, text := range map[string]string{
		"an unknown key": strings.Replace(string(raw), `"name"`, `"nam"`, 1),
		"half a file":    string(raw[:len(raw)/2]),
		"two values":     string(raw) + "{}",
		"a bad token":    strings.Replace(string(raw), s.Token, "estk_x", 1),
	} {
		bad := filepath.Join(dir, "bad"+Ext)
		os.WriteFile(bad, []byte(text), 0o600)
		if _, err := Read(bad); err == nil {
			t.Errorf("%s: the file is taken", name)
		}
	}
	// Блокнот Windows ставит метку порядка байтов: она пропускается.
	os.WriteFile(path, append([]byte("\xef\xbb\xbf"), raw...), 0o600)
	if _, err := Read(path); err != nil {
		t.Fatalf("a file with a byte order mark: %v", err)
	}
}

// Сертификат в DER (так его сохраняет мастер экспорта Windows) — тот же, что
// в PEM.
func TestCertPEM(t *testing.T) {
	ca, der := testCA(t)
	if got, err := CertPEM(der); err != nil || got != ca {
		t.Fatalf("DER: %q, %v", got, err)
	}
	if got, err := CertPEM([]byte(ca)); err != nil || got != ca {
		t.Fatalf("PEM: %q, %v", got, err)
	}
	if _, err := CertPEM([]byte("not a certificate")); err == nil {
		t.Fatal("junk is taken for a certificate")
	}
}

// ⭐ Управляемые настройки Claude Code: шлюз — единственный поставщик, адрес
// с /anthropic, токен в x-es-token; серверы MCP — в названном порядке, с
// токеном в Authorization; без серверов ключа нет вовсе (пустой объект Claude
// Code понял бы как «серверов организации нет, свои запрещены»).
func TestClaudeSettings(t *testing.T) {
	s := good()
	raw := ClaudeSettings(s)
	if raw[0] != '{' || raw[len(raw)-1] != '\n' {
		t.Fatalf("the file starts with %q and ends with %q", raw[0], raw[len(raw)-1])
	}
	var v struct {
		AllowedProviders []string                   `json:"allowedProviders"`
		Env              map[string]string          `json:"env"`
		Managed          map[string]json.RawMessage `json:"managedMcpServers"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.AllowedProviders) != 1 || v.AllowedProviders[0] != "customEndpoint" {
		t.Fatalf("allowedProviders %v", v.AllowedProviders)
	}
	if v.Env["ANTHROPIC_BASE_URL"] != "https://gate.office.example:8443/anthropic" || v.Env["ANTHROPIC_CUSTOM_HEADERS"] != "x-es-token: "+testToken || v.Env["CLAUDE_CODE_GATEWAY_HINT_HEADERS"] != "1" {
		t.Fatalf("env %v", v.Env)
	}
	if strings.Contains(string(raw), "managedMcpServers") {
		t.Fatal("managedMcpServers without servers")
	}

	s.Gateway, s.Mcp = "https://gate.office.example:8443/", []string{"pg-shop:8444", "1c-trade:8445"}
	text := string(ClaudeSettings(s))
	if !strings.Contains(text, `"ANTHROPIC_BASE_URL": "https://gate.office.example:8443/anthropic"`) {
		t.Fatalf("the address with a slash at the end:\n%s", text)
	}
	pg, onec := strings.Index(text, `"pg-shop"`), strings.Index(text, `"1c-trade"`)
	if pg < 0 || onec < pg {
		t.Fatalf("the servers are not in the order they were named:\n%s", text)
	}
	for _, want := range []string{`"url": "https://gate.office.example:8444/mcp"`, `"url": "https://gate.office.example:8445/mcp"`, `"type": "http"`, `"Authorization": "Bearer ` + testToken + `"`} {
		if !strings.Contains(text, want) {
			t.Errorf("no %s in\n%s", want, text)
		}
	}
}

const personsToml = `# мой файл
model = "gpt-5.2"
model_provider = "openai"

[profiles.fast]
model_provider = "openai"

[mcp_servers.own]
url = "https://own.example/mcp"
bearer_token_env_var = "OWN_TOKEN"

[mcp_servers.old]
url = "https://old.example:8444/mcp"
bearer_token_env_var = "ES_TOKEN"
`

// ⭐ config.toml у Codex: меняется только своё. Поставщик esgate становится
// поставщиком верхнего уровня, прежний model_provider верхнего уровня
// уходит, тот же ключ внутри таблицы человека остаётся; комментарии, его
// таблицы и его сервер MCP со своим входом — как были. Повторный запуск
// пишет тот же файл.
func TestCodexConfig(t *testing.T) {
	s := good()
	fresh := CodexConfig("", s, false)
	want := `model_provider = "esgate"

[model_providers.esgate]
name = "esgate"
base_url = "https://gate.office.example:8443/chatgpt"
wire_api = "responses"
requires_openai_auth = true
env_http_headers = { "x-es-token" = "ES_TOKEN" }
`
	if fresh != want {
		t.Fatalf("a new file:\n%s\nwant:\n%s", fresh, want)
	}
	if again := CodexConfig(fresh, s, false); again != fresh {
		t.Fatalf("a second run changes the file:\n%s", again)
	}

	got := CodexConfig(personsToml, s, false)
	if !strings.HasPrefix(got, "model_provider = \"esgate\"\n# мой файл\nmodel = \"gpt-5.2\"\n\n[profiles.fast]\nmodel_provider = \"openai\"\n") {
		t.Fatalf("the top of the file:\n%s", got)
	}
	if strings.Count(got, `model_provider = "openai"`) != 1 || strings.Count(got, "[model_providers.esgate]") != 1 {
		t.Fatalf("the providers:\n%s", got)
	}
	// Без серверов в настройке прежние серверы, и с ES_TOKEN тоже, остаются.
	if !strings.Contains(got, "[mcp_servers.own]") || !strings.Contains(got, "[mcp_servers.old]") {
		t.Fatalf("a run without servers took a server away:\n%s", got)
	}
	if again := CodexConfig(got, s, false); again != got {
		t.Fatalf("a second run changes the person's file:\n%s", again)
	}

	// С серверами: прежний сервер с ES_TOKEN заменён названными, сервер
	// человека со своим входом остаётся.
	s.Mcp, s.CodexRoute = []string{"pg-shop:8444", "1c-trade:8445"}, "openai"
	with := CodexConfig(got, s, false)
	for _, want := range []string{
		"[mcp_servers.pg-shop]\nurl = \"https://gate.office.example:8444/mcp\"\nbearer_token_env_var = \"ES_TOKEN\"\nhttp_headers = { \"x-es-wait\" = \"600\" }\ntool_timeout_sec = 900\n",
		"[mcp_servers.1c-trade]\nurl = \"https://gate.office.example:8445/mcp\"\nbearer_token_env_var = \"ES_TOKEN\"\nhttp_headers = { \"x-es-wait\" = \"600\" }\ntool_timeout_sec = 900\n",
		"[mcp_servers.own]\nurl = \"https://own.example/mcp\"\nbearer_token_env_var = \"OWN_TOKEN\"\n",
		`base_url = "https://gate.office.example:8443/openai"`,
		"# мой файл",
	} {
		if !strings.Contains(with, want) {
			t.Errorf("no %q in\n%s", want, with)
		}
	}
	if strings.Contains(with, "mcp_servers.old") || strings.Count(with, "[model_providers.esgate]") != 1 {
		t.Fatalf("the previous server of ES_TOKEN stays, or the provider is there twice:\n%s", with)
	}
	if again := CodexConfig(with, s, false); again != with {
		t.Fatalf("a second run with servers changes the file:\n%s", again)
	}
	// Таблица поставщика — последняя: запуск без серверов пишет тот же файл.
	s.Mcp = nil
	if plain := CodexConfig(with, s, false); plain != with {
		t.Fatalf("a run without servers after one with them changes the file:\n%s", plain)
	}
}

// Файл, как его пишут в Windows: переводы строк CRLF, метка порядка байтов,
// кавычки и пробелы в заголовке таблицы, подтаблица поставщика.
func TestCodexConfigWindowsFile(t *testing.T) {
	old := "\xef\xbb\xbfmodel_provider = 'esgate'\r\nmodel = \"gpt-5.2\"\r\n\r\n[ model_providers.\"esgate\" ]\r\nname = \"esgate\"\r\nbase_url = \"https://old.example/chatgpt\"\r\n\r\n[model_providers.esgate.query_params]\r\na = \"1\"\r\n\r\n[profiles.fast]\r\nmodel = \"gpt-5.2-mini\"\r\n"
	got := CodexConfig(old, good(), false)
	if strings.Contains(got, "\r") || strings.Contains(got, "\xef\xbb\xbf") {
		t.Fatalf("CR or a byte order mark stays:\n%q", got)
	}
	if strings.Contains(got, "old.example") || strings.Contains(got, "query_params") || strings.Count(got, "[model_providers.esgate]") != 1 {
		t.Fatalf("the previous provider's table stays:\n%s", got)
	}
	if !strings.HasPrefix(got, "model_provider = \"esgate\"\nmodel = \"gpt-5.2\"\n\n[profiles.fast]\nmodel = \"gpt-5.2-mini\"\n\n[model_providers.esgate]\n") {
		t.Fatalf("the file:\n%s", got)
	}
}

// ⭐ Удаление: уходят поставщик esgate, его ключ верхнего уровня и серверы
// MCP с токеном из ES_TOKEN; всё остальное — как было, и чужой
// model_provider тоже. Файл без своего не трогается.
func TestCodexWithout(t *testing.T) {
	s := good()
	s.Mcp = []string{"pg-shop:8444"}
	set := CodexConfig(personsToml, s, false)
	got, changed := CodexWithout(set)
	if !changed {
		t.Fatal("nothing to remove from a file that was set up")
	}
	if strings.Contains(got, "esgate") || strings.Contains(got, "ES_TOKEN") || strings.Contains(got, "pg-shop") {
		t.Fatalf("something of ours stays:\n%s", got)
	}
	for _, want := range []string{"# мой файл", "model = \"gpt-5.2\"", "[profiles.fast]\nmodel_provider = \"openai\"", "[mcp_servers.own]\nurl = \"https://own.example/mcp\"\nbearer_token_env_var = \"OWN_TOKEN\"\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
	if _, changed := CodexWithout(got); changed {
		t.Fatal("a second removal changes the file")
	}
	// Человек после настройки сам сменил поставщика: его выбор остаётся.
	other := "model_provider = \"azure\"\n\n[model_providers.azure]\nname = \"azure\"\n"
	if text, changed := CodexWithout(other); changed || text != other {
		t.Fatalf("a file without ours is changed:\n%s", text)
	}
}

// ⭐ Токен в самом файле (Linux, п. 115): заголовок поставщика и заголовок
// каждого сервера несут токен, ES_TOKEN не упоминается; повторный вызов даёт
// тот же текст; новый токен заменяет прежний везде, а без серверов прежние
// свои таблицы уходят (в них старый токен). Сервер человека с чужим токеном в
// таком же заголовке остаётся — и при настройке, и при удалении.
func TestCodexConfigWithTheTokenInTheFile(t *testing.T) {
	s := good()
	s.Mcp = []string{"pg-shop:8444", "1c-trade:8445"}
	mine := "[mcp_servers.mine]\nurl = \"https://mcp.example/mcp\"\nhttp_headers = { \"Authorization\" = \"Bearer sk-other\" }\n"
	got := CodexConfig(mine, s, true)
	for _, want := range []string{
		"model_provider = \"esgate\"\n",
		`http_headers = { "x-es-token" = "` + s.Token + `" }`,
		"[mcp_servers.pg-shop]\nurl = \"https://gate.office.example:8444/mcp\"\nhttp_headers = { \"Authorization\" = \"Bearer " + s.Token + "\", \"x-es-wait\" = \"600\" }\ntool_timeout_sec = 900\n",
		"[mcp_servers.1c-trade]\n",
		mine,
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("no %q in\n%s", want, got)
		}
	}
	if strings.Contains(got, TokenEnv) || strings.Contains(got, "env_http_headers") {
		t.Fatalf("the file reads the token from the environment:\n%s", got)
	}
	if again := CodexConfig(got, s, true); again != got {
		t.Fatalf("a second call changed the file:\n%s", again)
	}

	// Таблицы прежних версий — без x-es-wait и без предела вызова (п. 128) —
	// тоже свои: их заменяют.
	before := strings.NewReplacer(`, "x-es-wait" = "600"`, "", "tool_timeout_sec = 900\n", "").Replace(got)
	if strings.Contains(before, "x-es-wait") || strings.Contains(before, "tool_timeout_sec") || CodexConfig(before, s, true) != got {
		t.Fatalf("the tables of an earlier version:\n%s", CodexConfig(before, s, true))
	}
	// Сколько ждать, сервер узнаёт по этому заголовку, и Codex ждёт дольше.
	if !strings.EqualFold(waitHeader, mcpcore.WaitHeader) {
		t.Errorf("the servers read %s, and the file has %s", mcpcore.WaitHeader, waitHeader)
	}

	next := *s
	next.Token = strings.Replace(s.Token, "A", "B", 1)
	next.Mcp = nil
	renewed := CodexConfig(got, &next, true)
	if strings.Contains(renewed, s.Token) || strings.Contains(renewed, "pg-shop") || strings.Contains(renewed, "1c-trade") || !strings.Contains(renewed, mine) || !strings.Contains(renewed, next.Token) {
		t.Fatalf("after a new token without servers:\n%s", renewed)
	}
	// Из переменной — в файл и обратно: таблицы прежнего способа заменяются.
	env := CodexConfig(mine, s, false)
	if moved := CodexConfig(env, s, true); moved != got {
		t.Fatalf("from the environment to the file:\n%s\nwant\n%s", moved, got)
	}
	if back := CodexConfig(got, s, false); back != env {
		t.Fatalf("from the file to the environment:\n%s\nwant\n%s", back, env)
	}

	left, changed := CodexWithout(got)
	if !changed || left != mine {
		t.Fatalf("CodexWithout: %v\n%s", changed, left)
	}
}
