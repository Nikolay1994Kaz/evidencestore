package main

// "system": "http" — система с HTTP API: CRM, учёт, трекер задач
// (internal/mcphttp, DECISIONS, п. 130). Вместо dsn — раздел "http": файл
// описания системы (что есть у агента), её адрес и файлы с ключами. Квитанции,
// правила, токены, одобрение и сетевой режим — те же.

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/config"
	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpcore"
	"github.com/Nikolay1994Kaz/evidencestore/internal/mcphttp"
	"github.com/Nikolay1994Kaz/evidencestore/internal/policy"
	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
	"github.com/Nikolay1994Kaz/evidencestore/internal/version"
	"github.com/Nikolay1994Kaz/evidencestore/internal/winacl"
)

// HTTPSystem — раздел "http": система с HTTP API.
type HTTPSystem struct {
	// Description — файл описания системы: инструменты агента, запросы за ними,
	// поля, которые он видит и может менять (готовые — configs/systems). Это
	// права агента: файл закрывают, как настройки. Путь — от файла настроек.
	Description string `json:"description"`
	// BaseURL — корень API: https://example.amocrm.ru. Ключ, который система
	// ждёт в адресе (вебхук Битрикс24), — {имя} из secrets:
	// https://example.bitrix24.kz/rest/1/{webhook}.
	BaseURL string `json:"base_url"`
	// Secrets — имя из описания или адреса → файл с ключом: он читается на
	// каждый запрос, и новый ключ действует без перезапуска. Values — то же для
	// значений, которые не тайна (номер организации).
	Secrets map[string]string `json:"secrets"`
	Values  map[string]string `json:"values"`
	// CA — сертификаты, которым верить у системы (PEM), если она не под
	// общеизвестным центром.
	CA string `json:"ca"`
	// ReplyTimeout — сколько ждать ответа на чтение, ActionTimeout — на
	// изменение, SettleWait — сколько после изменения без ясного ответа
	// смотреть, не появилось ли оно в записи. По умолчанию 30s, 1m и 20s.
	ReplyTimeout  *config.Duration `json:"reply_timeout"`
	ActionTimeout *config.Duration `json:"action_timeout"`
	SettleWait    *config.Duration `json:"settle_wait"`

	description *mcphttp.Description // разобранное
}

func (h *HTTPSystem) address() mcphttp.Address {
	return mcphttp.Address{BaseURL: h.BaseURL, Secrets: h.Secrets, Values: h.Values}
}

// httpSystem проверяет настройки системы с HTTP API (System "http"): раздел
// есть, описание разобрано, у каждого имени из него есть значение, настроек
// PostgreSQL и 1С нет.
func (c *Config) httpSystem(dir string) []error {
	var errs []error
	if c.OneC != nil {
		errs = append(errs, errors.New(`1c is for "system": "1c"`))
	}
	if c.DSN != "" || c.Pooler || c.PoolerActions != nil || c.MaxConnections != nil || c.PGSource != "" || c.Undo != nil || c.StatementTimeout != nil || c.LockTimeout != nil || c.ReplyTimeout != nil {
		errs = append(errs, errors.New("dsn, pooler, pooler_actions, max_connections, pg_source, undo, statement_timeout, lock_timeout and reply_timeout are for PostgreSQL: with \"system\": \"http\" the timeouts are in the section http"))
	}
	h := c.HTTP
	if h == nil {
		return append(errs, errors.New(`"system": "http" needs the section http: description (the file that describes the system), base_url and secrets`))
	}
	abs := func(p string) string {
		if p != "" && !filepath.IsAbs(p) {
			return filepath.Join(dir, p)
		}
		return p
	}
	h.Description, h.CA = abs(h.Description), abs(h.CA)
	for name, p := range h.Secrets {
		if p == "" {
			errs = append(errs, fmt.Errorf("http.secrets.%s: name the file with it", name))
		}
		h.Secrets[name] = abs(p)
	}
	for _, d := range []struct {
		name string
		v    *config.Duration
	}{{"reply_timeout", h.ReplyTimeout}, {"action_timeout", h.ActionTimeout}, {"settle_wait", h.SettleWait}} {
		if d.v != nil && d.v.D() <= 0 {
			errs = append(errs, fmt.Errorf("http.%s must be positive", d.name))
		}
	}
	if h.Description == "" {
		return append(errs, errors.New("http.description: name the file that describes the system (ready ones are in configs/systems of the repository)"))
	}
	raw, err := os.ReadFile(h.Description)
	if err != nil {
		return append(errs, fmt.Errorf("http.description: %w", err))
	}
	if h.description, err = mcphttp.Parse(raw); err != nil {
		return append(errs, fmt.Errorf("http.description %s:\n%w", h.Description, err))
	}
	if err := h.address().Check(h.description); err != nil {
		errs = append(errs, fmt.Errorf("http: %w", err))
	}
	return errs
}

// ready — файлы раздела годны: ключи читаются, а под Windows файлы закрыты от
// других пользователей: кто меняет описание, тот раздаёт права в системе, а кто
// читает ключ, тот в ней — этот сервер (под Unix права не проверяются, как у
// файла настроек).
func (h *HTTPSystem) ready() error {
	errs := []error{winacl.CheckConfig(h.Description)}
	for _, name := range slices.Sorted(maps.Keys(h.Secrets)) {
		err := mcphttp.CheckSecret(h.Secrets[name])
		if err == nil {
			err = winacl.Check(h.Secrets[name], "whoever reads it works in the system as this server")
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("http.secrets.%s: %w", name, err))
		}
	}
	if _, err := transport("http.ca", h.CA); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// transport — соединения к системе: свои сертификаты центров (path), если
// заданы. field — имя настройки для ошибки.
func transport(field, path string) (*http.Transport, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if path == "" {
		return tr, nil
	}
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", field, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("%s %s: no certificates in it", field, path)
	}
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}
	return tr, nil
}

// timeouts ставит серверу сроки из настроек; которых в них нет, те — обычные
// (mcphttp).
func (h *HTTPSystem) timeouts(mc *mcphttp.Config) {
	for to, from := range map[*time.Duration]*config.Duration{&mc.ReplyTimeout: h.ReplyTimeout, &mc.ActionTimeout: h.ActionTimeout, &mc.SettleWait: h.SettleWait} {
		if from != nil {
			*to = from.D()
		}
	}
}

// serveHTTPSystem — сервер для системы с HTTP API (System "http"): по stdio или
// в сетевом режиме; people — список сотрудников (nil — нет), grant — что
// правила дают агенту, approvals — где решения людей (nil — одобрений нет),
// bell — тревоги людям (nil — нет).
func serveHTTPSystem(cfg *Config, key ed25519.PrivateKey, people *users.List, grant func(agent string) func() mcpcore.Grant, approvals *mcpcore.Approvals, bell *alerts, log *slog.Logger) {
	h := cfg.HTTP
	fail(h.ready())
	tr, err := transport("http.ca", h.CA)
	fail(err)
	mc := mcphttp.Config{Description: h.description, Address: h.address(), Transport: tr, Approvals: approvals, Kept: bell.kept(cfg), Stats: cfg.stats,
		ReceiptsPath: cfg.Receipts, HeadPath: cfg.Head, Key: key, Gateway: cfg.Gateway, Version: version.String("esmcp")}
	h.timeouts(&mc)
	server := func(agent string) *mcphttp.Server {
		c := mc
		c.Agent, c.Rules = agent, grant(agent)
		return mcphttp.New(c, log)
	}
	first := cfg.Agent
	if cfg.Listen != "" {
		first = "esmcp"
		if len(cfg.agents) > 0 {
			first = cfg.agents[0].Name
		}
	}
	srv := server(first)
	// Цепочка квитанций — этой системы: сервер другой на том же файле — отказ
	// при запуске, а не на действии агента (P-675).
	fail(srv.Core().CheckChain())
	log.Info("the system of this server", "name", h.description.Name, "description", h.Description, "sha256", h.description.Sum())
	// Изменения, оборвавшиеся без квитанции исхода (прежний запуск убит или
	// упал посреди), — что стало с записью, скажет система: в фоне.
	settleAtStart(startAgents(cfg, first), cutOff(cfg, func() *mcpcore.Core { return server(first).Core() }), func(name string) (*mcpcore.Core, func()) {
		s := server(name)
		return s.Core(), s.Close
	}, log)
	grace := mcphttp.ActionTime(mc.ReplyTimeout, mc.ActionTimeout, mc.SettleWait) + 30*time.Second
	if cfg.Listen == "" {
		err := serveStdio(srv.Core(), os.Stdin, os.Stdout, stopSignals(), grace, bell.exit, log)
		bell.Close()
		fail(err)
		return
	}
	serveNetwork(func(ctx context.Context) error {
		defer bell.Close()
		return serveHTTP(ctx, cfg, people, func(agent string) *mcpcore.Core { return server(agent).Core() }, grace, log)
	}, grace)
}

// uselessWords — слова правил этого сервера, которые у системы с HTTP API и у
// 1С ничего не делают, хотя написавший их ждёт другого: отката у системы нет, а
// у HTTP API один вызов меняет одну запись, поэтому approve_over больше нуля
// никого ни о чём не спросит.
func uselessWords(cfg *Config, rules *policy.Rules) []string {
	if cfg.System != "http" && cfg.System != "1c" {
		return nil
	}
	var out []string
	for _, r := range rules.Own() {
		if cfg.System == "http" && r.Grant.Approve && r.Grant.ApproveOver > 0 {
			out = append(out, fmt.Sprintf("rule %d: approve_over %d asks nobody here: one call changes one record. Set approve_over to 0, and every change waits for a person", r.N, r.Grant.ApproveOver))
		}
		if r.Grant.Undo {
			out = append(out, fmt.Sprintf("rule %d: undo does nothing here: the changes of this system are not rolled back by the server", r.N))
		}
	}
	return out
}

// checkHTTPSystem — esmcp -check для системы с HTTP API: что агент сможет
// прочесть и изменить, где система и откуда ключи; самих ключей в выводе нет.
// Код выхода — как у checkRules.
func checkHTTPSystem(cfg *Config, stdout, stderr io.Writer) int {
	h := cfg.HTTP
	for _, line := range h.description.Text() {
		fmt.Fprintln(stdout, line)
	}
	addr, raw := h.address().Text()
	fmt.Fprintf(stdout, "  address %s\n", addr)
	if raw {
		fmt.Fprintln(stdout, "note: http.base_url has something like a key written right in it: put the key into a file, name the file in http.secrets, and write {its name} here instead")
	}
	for _, name := range slices.Sorted(maps.Keys(h.Values)) {
		fmt.Fprintf(stdout, "  %s is %s\n", name, h.Values[name])
	}
	for _, name := range slices.Sorted(maps.Keys(h.Secrets)) {
		fmt.Fprintf(stdout, "  %s is read from %s\n", name, h.Secrets[name])
	}
	if err := h.ready(); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	return 0
}

// keptBy — кому ядро говорит о записанных исходах (mcpcore.Config.Kept).
type keptBy = func(mcpcore.Entry, gateway.Receipt)
