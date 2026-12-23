// Package clientsetup — что кладётся на машину сотрудника, чтобы его Claude
// Code и Codex ходили через шлюз: файл сотрудника (адрес шлюза, токен,
// сертификат УЦ), управляемые настройки Claude Code и правка config.toml у
// Codex. Здесь только тексты и проверки; саму машину (доверенные корни,
// переменная среды, права администратора) трогает cmd/essetup.
//
// Тексты — те же, что пишет deploy/windows/setup-client.ps1: программа и
// скрипт настраивают машину одинаково, и -Remove одного убирает сделанное
// другим.
package clientsetup

import (
	"bytes"
	"crypto/sha1"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// Ext — расширение файла сотрудника: essetup берёт единственный такой файл
// из своей папки.
const Ext = ".essetup"

// Provider — имя поставщика моделей в config.toml у Codex.
const Provider = "esgate"

// TokenEnv — переменная среды машины с токеном: её читает Codex.
const TokenEnv = "ES_TOKEN"

// RootName — имя, которым помечен корень, положенный в доверенные: по нему
// удаление убирает только свои.
const RootName = "evidencestore gateway CA"

// Режимы настройки (Setup.Mode).
const (
	// ModeGateway — запросы Claude Code и Codex идут через шлюз: он пишет
	// каждый, проверяет личное и может увести к своей модели; шлюз лежит —
	// запросы не идут.
	ModeGateway = "gateway"
	// ModeObserve — только наблюдение (DECISIONS п. 119): клиенты ходят к
	// модели сами, а шлюзу шлют свой журнал по OpenTelemetry; шлюз лежит —
	// работа идёт, без записи. Ограничения поставщиков (allowedProviders)
	// нет: и вкладка Code приложения Claude работает.
	ModeObserve = "observe"
)

// TelemetryPath — путь приёма журнала клиентов у шлюза (llmgate.TelemetryLogs).
const TelemetryPath = "/otel/v1/logs"

// Setup — файл сотрудника: всё, что нужно его машине.
type Setup struct {
	// Gateway — адрес шлюза без пути: https://gate.office.example:8443.
	Gateway string `json:"gateway"`
	// Name — чей токен; только для сообщений.
	Name string `json:"name,omitempty"`
	// Token — личный токен сотрудника.
	Token string `json:"token"`
	// CA — сертификат УЦ, выпустившего сертификат шлюза (PEM); пусто —
	// машины офиса доверяют этому УЦ и так.
	CA string `json:"ca,omitempty"`
	// CodexRoute — маршрут шлюза для Codex: chatgpt (вход ChatGPT) или
	// openai (ключ API); пусто — chatgpt.
	CodexRoute string `json:"codex_route,omitempty"`
	// Mcp — серверы MCP офисного сервера: имя:порт каждого.
	Mcp []string `json:"mcp,omitempty"`
	// Mode — ModeGateway или ModeObserve; пусто — ModeGateway.
	Mode string `json:"mode,omitempty"`
	// Esme — журнал для себя: служба esme на этой же машине (п. 135). Её
	// журнал лежит под EsmePath: так esme отличает свою настройку от шлюза
	// офиса, хотя бы и на этой машине.
	Esme bool `json:"-"`
}

// Observe — настройка только наблюдения (ModeObserve).
func (s *Setup) Observe() bool { return s.Mode == ModeObserve }

// Telemetry — адрес, куда клиенты шлют журнал в режиме наблюдения.
func (s *Setup) Telemetry() string {
	if s.Esme {
		return s.Base() + EsmePath + TelemetryPath
	}
	return s.Base() + TelemetryPath
}

// EsmePath — начало адресов службы esme: её журнал клиентов — под ним.
const EsmePath = "/esme"

// Server — сервер MCP: имя и адрес.
type Server struct{ Name, URL string }

// tokenPrefix — начало личного токена шлюза (users.TokenPrefix).
const tokenPrefix = "estk_"

var (
	tokenRe  = regexp.MustCompile(`^` + tokenPrefix + `[A-Za-z0-9_-]{43}$`)
	serverRe = regexp.MustCompile(`^([a-z0-9][a-z0-9_-]{0,47}):(\d{1,5})$`)
)

// Check — отказ, если с этим файлом машину не настроить. Токен идёт в
// заголовок и в файлы настроек: ничего, кроме знаков токена.
func (s *Setup) Check() error {
	u, err := url.Parse(s.Gateway)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Hostname() == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return fmt.Errorf("gateway %q: the gateway's https address without a path, such as https://gate.office.example:8443", s.Gateway)
	}
	if !tokenRe.MatchString(s.Token) {
		return errors.New("token: the person's token, estk_ and 43 letters, digits, '-' and '_' (esgate users add prints it)")
	}
	switch s.CodexRoute {
	case "", "chatgpt", "openai":
	default:
		return fmt.Errorf("codex_route %q: chatgpt (a ChatGPT sign-in in Codex) or openai (an API key)", s.CodexRoute)
	}
	switch s.Mode {
	case "", ModeGateway, ModeObserve:
	default:
		return fmt.Errorf("mode %q: %s (requests go through the gateway) or %s (the clients go to the model themselves and send their log to the gateway)", s.Mode, ModeGateway, ModeObserve)
	}
	seen := map[string]bool{}
	for _, m := range s.Mcp {
		g := serverRe.FindStringSubmatch(m)
		port := 0
		if g != nil {
			port, _ = strconv.Atoi(g[2])
		}
		if g == nil || port < 1 || port > 65535 {
			return fmt.Errorf("mcp %q: the server's name and port, such as pg-shop:8444", m)
		}
		if seen[g[1]] {
			return fmt.Errorf("mcp: the server %s twice", g[1])
		}
		seen[g[1]] = true
	}
	if s.CA != "" {
		if _, err := s.Roots(); err != nil {
			return err
		}
	}
	return nil
}

// Base — адрес шлюза без косой черты в конце.
func (s *Setup) Base() string {
	u, _ := url.Parse(s.Gateway)
	return u.Scheme + "://" + u.Host
}

// Route — маршрут шлюза для Codex.
func (s *Setup) Route() string {
	if s.CodexRoute == "" {
		return "chatgpt"
	}
	return s.CodexRoute
}

// Servers — серверы MCP по порядку файла: они на имени шлюза, по TLS.
func (s *Setup) Servers() []Server {
	u, _ := url.Parse(s.Gateway)
	host := u.Hostname()
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	var out []Server
	for _, m := range s.Mcp {
		g := serverRe.FindStringSubmatch(m)
		out = append(out, Server{Name: g[1], URL: "https://" + host + ":" + g[2] + "/mcp"})
	}
	return out
}

// Root — сертификат УЦ: как он лежит в хранилище (DER), его субъект и
// отпечаток SHA-1, каким его показывает Windows.
type Root struct {
	DER        []byte
	Subject    string
	Thumbprint string
}

// Roots — сертификаты из CA: то, что идёт в доверенные корни машины.
func (s *Setup) Roots() ([]Root, error) {
	var out []Root
	rest := []byte(s.CA)
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("ca: a %s where a certificate is expected", b.Type)
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, fmt.Errorf("ca: %w", err)
		}
		sum := sha1.Sum(b.Bytes)
		out = append(out, Root{DER: b.Bytes, Subject: c.Subject.String(), Thumbprint: strings.ToUpper(hex.EncodeToString(sum[:]))})
	}
	if len(out) == 0 || len(bytes.TrimSpace(rest)) > 0 {
		return nil, errors.New("ca: one or more certificates in PEM are expected")
	}
	return out, nil
}

// CertPEM — сертификат из файла как PEM: файл в PEM — как есть, в DER —
// обёрнутым.
func CertPEM(raw []byte) (string, error) {
	if b, _ := pem.Decode(raw); b != nil {
		return string(raw), nil
	}
	if _, err := x509.ParseCertificate(raw); err != nil {
		return "", errors.New("a certificate in PEM or DER is expected")
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw})), nil
}

// Read — файл сотрудника; отказ, если машину с ним не настроить.
func Read(path string) (*Setup, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	raw = bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf"))
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	var s Setup
	if err := d.Decode(&s); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if d.More() {
		return nil, fmt.Errorf("%s: something after the settings", path)
	}
	if err := s.Check(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &s, nil
}

// Write — файл сотрудника, читаемый только тем, кто его сделал: в нём токен.
// Прежний файл заменяется: новый токен отменяет прежний.
func (s *Setup) Write(path string) error {
	if err := s.Check(); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err = f.Write(append(raw, '\n')); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// ClaudeSettings — управляемые настройки Claude Code: адрес шлюза, токен в
// заголовке x-es-token, шлюз — единственный поставщик (allowedProviders,
// Claude Code 2.1.285 и новее). Серверы MCP организации — managedMcpServers
// (2.1.259 и новее): только https, значения как есть.
//
// В режиме наблюдения (ModeObserve) — ни адреса шлюза, ни allowedProviders:
// Claude Code ходит к модели сам, а журнал OpenTelemetry шлёт шлюзу (OTLP/HTTP
// в JSON, токен в заголовке x-es-token): вопросы, вызовы инструментов с
// аргументами, ответы и тела запросов к модели — по ним шлюз проверяет личное.
// Набор переменных проверен на Claude Code 2.1.282 (21.12).
func ClaudeSettings(s *Setup) []byte {
	type server struct {
		Type    string            `json:"type"`
		URL     string            `json:"url"`
		Headers map[string]string `json:"headers"`
	}
	type env struct {
		BaseURL string `json:"ANTHROPIC_BASE_URL"`
		Headers string `json:"ANTHROPIC_CUSTOM_HEADERS"`
		Hints   string `json:"CLAUDE_CODE_GATEWAY_HINT_HEADERS"`
	}
	type observeEnv struct {
		Telemetry string `json:"CLAUDE_CODE_ENABLE_TELEMETRY"`
		Logs      string `json:"OTEL_LOGS_EXPORTER"`
		Metrics   string `json:"OTEL_METRICS_EXPORTER"`
		Protocol  string `json:"OTEL_EXPORTER_OTLP_LOGS_PROTOCOL"`
		Endpoint  string `json:"OTEL_EXPORTER_OTLP_LOGS_ENDPOINT"`
		Headers   string `json:"OTEL_EXPORTER_OTLP_HEADERS"`
		Prompts   string `json:"OTEL_LOG_USER_PROMPTS"`
		Tools     string `json:"OTEL_LOG_TOOL_DETAILS"`
		Answers   string `json:"OTEL_LOG_ASSISTANT_RESPONSES"`
		Bodies    string `json:"OTEL_LOG_RAW_API_BODIES"`
	}
	v := struct {
		AllowedProviders []string `json:"allowedProviders,omitempty"`
		Env              any      `json:"env"`
		Managed          any      `json:"managedMcpServers,omitempty"`
	}{
		AllowedProviders: []string{"customEndpoint"},
		Env:              env{BaseURL: s.Base() + "/anthropic", Headers: "x-es-token: " + s.Token, Hints: "1"},
	}
	if s.Observe() {
		v.AllowedProviders = nil
		v.Env = observeEnv{Telemetry: "1", Logs: "otlp", Metrics: "none", Protocol: "http/json",
			Endpoint: s.Telemetry(), Headers: "x-es-token=" + s.Token,
			Prompts: "1", Tools: "1", Answers: "1", Bodies: "1"}
	}
	if servers := s.Servers(); len(servers) > 0 {
		// Порядок серверов в файле — как назван: объект собирается руками.
		var b bytes.Buffer
		b.WriteByte('{')
		for i, m := range servers {
			if i > 0 {
				b.WriteByte(',')
			}
			name, _ := json.Marshal(m.Name)
			one, _ := json.Marshal(server{Type: "http", URL: m.URL, Headers: map[string]string{"Authorization": "Bearer " + s.Token}})
			b.Write(name)
			b.WriteByte(':')
			b.Write(one)
		}
		b.WriteByte('}')
		v.Managed = json.RawMessage(b.Bytes())
	}
	raw, _ := json.Marshal(v)
	var out bytes.Buffer
	json.Indent(&out, raw, "", "  ")
	out.WriteByte('\n')
	return out.Bytes()
}
