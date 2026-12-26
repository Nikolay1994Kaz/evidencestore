// esview — страница и API для руководителя: кто из сотрудников что спрашивал
// у моделей и что получил, по квитанциям шлюза esgate. Читает файлы
// квитанций шлюза по мере записи и сверяет их подписи и цепочку открытым
// ключом шлюза: ни хранилище, ни его ключи, ни закрытый ключ шлюза не нужны.
// Список — в памяти или, с "postgres" в настройках, в базе: история без
// предела памяти, поиск по всему тексту, отчёты SQL-ом (DECISIONS, п. 56).
//
//	esview -config view.json
//	esview -config view.json -check   проверить настройки, как при запуске, и выйти
//	esview -new-token     новый токен доступа и его хэш для настроек
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/metrics"
	"github.com/Nikolay1994Kaz/evidencestore/internal/pgwire"
	"github.com/Nikolay1994Kaz/evidencestore/internal/tlsreload"
	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
	"github.com/Nikolay1994Kaz/evidencestore/internal/utf8file"
	"github.com/Nikolay1994Kaz/evidencestore/internal/version"
	"github.com/Nikolay1994Kaz/evidencestore/internal/view"
	"github.com/Nikolay1994Kaz/evidencestore/internal/winacl"
)

const defaultLog = "esview.log"

// defaultService — имя страницы в access списка сотрудников,
// defaultGatewayService — имя шлюза там же.
const (
	defaultService        = users.View
	defaultGatewayService = "llm"
)

// defaultMaxRequests, maxMaxRequests — сколько запросов API страница отвечает
// одновременно (шаг 3.2): по умолчанию и не больше.
const (
	defaultMaxRequests = 64
	maxMaxRequests     = 4096
)

// Config — настройки esview (JSON). Относительные пути — от каталога файла
// настроек.
type Config struct {
	// Listen — адрес страницы и API. Не на петле — только с TLS: страница
	// показывает тексты сотрудников.
	Listen string `json:"listen"`
	// Receipts — файлы квитанций шлюза или маски: текущий и повёрнутые.
	Receipts []string `json:"receipts"`
	// GatewayKey — открытый ключ шлюза (64 hex, esgate -pubkey); или
	// GatewayKeys — ключи со сроками, как gateway_keys источника хранилища.
	GatewayKey  string             `json:"gateway_key"`
	GatewayKeys []gateway.KeyEntry `json:"gateway_keys"`
	// TokenSHA256 — SHA-256 общего токена страницы (esview -new-token): кто с
	// ним, видит всех. Или UsersFile — список сотрудников (internal/users):
	// личные токены тех, у кого в access есть Service ("view" по умолчанию),
	// и их отделы — каждый видит запросы своих отделов (шаг 2.3). Одно из
	// двух.
	TokenSHA256 string `json:"token_sha256"`
	UsersFile   string `json:"users_file"`
	Service     string `json:"service"`
	// GatewayService — имя шлюза в access того же списка ("llm" по умолчанию,
	// как у esgate): от кого ждать запросов. SilentDays — сколько дней без
	// них — уже молчание: такие названы на странице (п. 133); по умолчанию 7,
	// от 1 до 365.
	GatewayService string `json:"gateway_service"`
	SilentDays     int    `json:"silent_days"`
	// OwnJournal — страницу открывает и личный токен любого, кому можно к
	// шлюзу, и показывает ему только его запросы (п. 134). Без неё страница —
	// тех, у кого в access есть Service.
	OwnJournal bool `json:"own_journal"`
	// ViewLog — журнал просмотров: кто что смотрел, строка JSON на просмотр
	// (view.ViewLog); пусто — строки идут в журнал esview.
	ViewLog string `json:"view_log"`
	// TLSCert, TLSKey — сертификат и ключ страницы (PEM); продлённую пару
	// esview берёт без перезапуска (internal/tlsreload).
	TLSCert string `json:"tls_cert"`
	TLSKey  string `json:"tls_key"`
	// Log — журнал esview; пусто — stderr (у службы Windows — esview.log
	// рядом с настройками).
	Log string `json:"log"`
	// MaxEntries — сколько последних запросов держать в списке в памяти.
	MaxEntries int `json:"max_entries"`
	// MaxRequests — сколько запросов API страница отвечает одновременно;
	// сверх — 503 с Retry-After. По умолчанию 64, от 1 до 4096.
	MaxRequests int `json:"max_requests"`
	// MetricsListen — адрес страницы /metrics в формате Prometheus, например
	// "127.0.0.1:9467" (DECISIONS, п. 85). Пусто — страницы нет.
	MetricsListen string `json:"metrics_listen"`
	// Postgres — строка подключения к базе (как у escollect: host, port,
	// user, password, dbname, sslmode, sslrootcert): список — в ней, а не в
	// памяти. Пароля в строке нет — берётся PGPASSWORD. Не на петле и не
	// через сокет — только с sslmode require или verify-full: в базу идут
	// тексты сотрудников.
	Postgres string `json:"postgres"`
	// KeepDays — сколько дней база держит запросы, от 1 до 36500;
	// обязателен с Postgres: база — ещё одна копия всего, что спрашивали
	// сотрудники, и срок у неё должен быть (шаг 2.4).
	KeepDays int `json:"keep_days"`
	// Actions — действия агентов в базах для вкладки страницы: серверы esmcp
	// (PostgreSQL, 1С) и esundo, чьи квитанции esview читает с этой машины.
	// Список действий — всегда в памяти (и с Postgres).
	Actions []ActionsSource `json:"actions"`

	db      pgwire.Config
	actions []view.ActionSource
}

// ActionsSource — один сервер действий: имя на странице, файлы его квитанций
// (или маски) и его открытый ключ (esmcp -pubkey) — или ключи со сроками.
type ActionsSource struct {
	Name        string             `json:"name"`
	Receipts    []string           `json:"receipts"`
	GatewayKey  string             `json:"gateway_key"`
	GatewayKeys []gateway.KeyEntry `json:"gateway_keys"`
}

func main() {
	configPath := flag.String("config", "view.json", "esview config")
	check := flag.Bool("check", false, "check the settings as a start does, print whose receipts the page reads and who sees them, and exit: 1 if something is wrong")
	newToken := flag.Bool("new-token", false, "print a new access token and the token_sha256 to put in the config, and exit")
	showVersion := flag.Bool("version", false, "print the version and the commit it was built from")
	flag.Parse()
	switch {
	case *showVersion:
		fmt.Println(version.String("esview"))
		return
	case *newToken:
		tok, sum, err := view.NewToken()
		if err != nil {
			fail(err)
		}
		fmt.Printf("token (give it to whoever opens the page; it is shown only now): %s\ntoken_sha256 (put it in the config):                             %s\n", tok, sum)
		return
	}
	service, err := isService()
	if err != nil {
		fail(err)
	}
	asService = service
	cfg, keys, err := loadConfig(*configPath)
	if err != nil {
		if service {
			// Служба без настроек пишет отказ в журнал по умолчанию: её
			// stderr не видит никто (P-429).
			openLog(filepath.Join(filepath.Dir(*configPath), defaultLog))
		}
		fail(err)
	}
	if *check {
		fail(checkSettings(*configPath, cfg, keys, os.Stdout))
		fmt.Println("ok: the page starts with these settings")
		return
	}
	logPath := cfg.Log
	if logPath == "" && service {
		logPath = filepath.Join(filepath.Dir(*configPath), defaultLog)
	}
	log, err := openLog(logPath)
	if err != nil {
		fail(err)
	}
	fail(checkFiles(*configPath, cfg))
	// Сертификат TLS — до базы и до того, как esview начнёт слушать; замену
	// файлов он берёт на тех же условиях, что при запуске (P-475).
	var cert *tlsreload.Cert
	if cfg.TLSCert != "" {
		cert, err = tlsreload.Load(cfg.TLSCert, cfg.TLSKey, tlsreload.Options{
			Check: func(*tls.Certificate) error { return winacl.Check(cfg.TLSKey, tlsKeyWhy) },
			Log:   log,
		})
		if err != nil {
			fail(err)
		}
	}
	var list lister
	if cfg.Postgres != "" {
		pg, err := view.NewPG(view.PGConfig{Files: cfg.Receipts, Keys: keys, DB: cfg.db, KeepDays: cfg.KeepDays, Log: log})
		if err != nil {
			fail(err)
		}
		defer pg.Close()
		list = pg
	} else {
		ix, err := view.New(view.Config{Files: cfg.Receipts, Keys: keys, MaxEntries: cfg.MaxEntries})
		if err != nil {
			fail(err)
		}
		list = ix
	}
	var people *users.List
	if cfg.UsersFile != "" {
		people, err = users.Load(cfg.UsersFile, users.Options{
			Service: cfg.Service,
			Check:   func([]users.Entry) error { return winacl.CheckConfig(cfg.UsersFile) },
			Log:     log,
		})
		if err != nil {
			fail(err)
		}
	}
	views, err := view.OpenViewLog(cfg.ViewLog, log)
	if err != nil {
		fail(err)
	}
	defer views.Close()
	var acts *view.Actions
	if len(cfg.actions) > 0 {
		if acts, err = view.NewActions(view.ActionsConfig{Sources: cfg.actions}); err != nil {
			fail(err)
		}
		list = withActions{list, acts}
	}
	srv, err := view.NewServerWith(list, view.ServerConfig{TokenSHA256: cfg.TokenSHA256, Users: people, Views: views, Log: log, MaxRequests: cfg.MaxRequests, Actions: acts,
		GatewayService: cfg.GatewayService, SilentDays: cfg.SilentDays, OwnJournal: cfg.OwnJournal})
	if err != nil {
		fail(err)
	}
	run := func(ctx context.Context) error { return serve(ctx, cfg, cert, list, srv, log) }
	if service {
		err = runService(run)
	} else {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		err = run(ctx)
	}
	if err != nil {
		if fileLog == nil {
			log.Error("esview stopped", "err", err)
		}
		fail(err)
	}
}

// checkFiles — настройки, каталог с ними и ключ TLS закрыты от других
// пользователей машины (P-430, P-432). Под Windows режимы ничего не
// закрывают: открытое всем — отказ (internal/winacl); под Unix — ничего.
func checkFiles(configPath string, cfg *Config) error {
	if err := winacl.CheckConfig(configPath); err != nil {
		return err
	}
	if cfg.TLSKey != "" {
		return winacl.Check(cfg.TLSKey, tlsKeyWhy)
	}
	return nil
}

// tlsKeyWhy — чем опасен ключ TLS, открытый всем: отказ при запуске и при
// замене сертификата.
const tlsKeyWhy = "whoever reads it can pose as this page to the manager's browser and take the access token"

// lister — список запросов: в памяти (view.Index) или в базе (view.PG).
type lister interface {
	view.Source
	Poll() error
}

// withActions — список запросов и действия в базах: читаются вместе. Ошибка
// одного другому не мешает.
type withActions struct {
	lister
	acts *view.Actions
}

func (w withActions) Poll() error { return errors.Join(w.lister.Poll(), w.acts.Poll()) }

// serve отдаёт страницу и API, пока ctx жив, и читает квитанции: сразу всё
// (страница открывается и до конца первого чтения, сводка показывает, сколько
// прочитано), потом раз в 2 с новое. Ошибка чтения — в журнал, когда она
// новая (база недоступна час — одна строка, а не тысяча), и строка о том,
// что чтение пошло снова. cert — сертификат TLS; nil — без TLS.
func serve(ctx context.Context, cfg *Config, cert *tlsreload.Cert, list lister, h http.Handler, log *slog.Logger) error {
	// readErrors — неудачные чтения квитанций (esview_read_errors_total).
	var readErrors atomic.Int64
	if cfg.MetricsListen != "" {
		stop, addr, err := startMetrics(cfg.MetricsListen, func() []metrics.Family {
			var fams []metrics.Family
			if m, ok := h.(interface{ Metrics() []metrics.Family }); ok {
				fams = m.Metrics()
			}
			return append(fams, metrics.One("esview_read_errors_total", "failed reads of the receipts files or of the database", metrics.Counter, float64(readErrors.Load())))
		})
		if err != nil {
			return fmt.Errorf("metrics_listen: %w", err)
		}
		defer stop()
		log.Info("metrics", "listen", addr)
	}
	go func() {
		var last string
		poll := func() {
			err := list.Poll()
			if err != nil {
				readErrors.Add(1)
			}
			switch {
			case err != nil && err.Error() != last:
				log.Warn("reading the receipts", "err", err)
				last = err.Error()
			case err == nil && last != "":
				log.Info("the receipts are read again")
				last = ""
			}
		}
		start := time.Now()
		poll()
		if st, err := list.Summary(); err == nil {
			log.Info("receipts read", "store", st.Store, "files", len(st.Files), "receipts", st.Receipts, "requests", st.Requests, "not_intact", st.NotIntact, "took", time.Since(start).Round(time.Millisecond))
		}
		if w, ok := list.(withActions); ok {
			for _, s := range w.acts.Status().Sources {
				log.Info("actions read", "source", s.Name, "files", len(s.Files), "receipts", s.Receipts, "actions", s.Actions, "not_intact", s.NotIntact)
			}
		}
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				poll()
			}
		}
	}()
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if cert != nil {
		tc.GetCertificate = cert.GetCertificate
	}
	srv := &http.Server{
		Addr: cfg.Listen, Handler: h,
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: time.Minute, IdleTimeout: 2 * time.Minute,
		TLSConfig: tc,
		ErrorLog:  slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}
	errc := make(chan error, 1)
	go func() {
		if cert != nil {
			// Пути пусты: сертификат даёт tc.GetCertificate. С путями
			// net/http прочёл бы файлы один раз (P-475).
			errc <- srv.ListenAndServeTLS("", "")
		} else {
			errc <- srv.ListenAndServe()
		}
	}()
	log.Info("esview is listening", "addr", cfg.Listen, "tls", cert != nil, "version", version.String("esview"))
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return srv.Shutdown(sctx)
}

// startMetrics — страница /metrics на адресе addr; stop закрывает её, bound —
// адрес, на котором она слушает.
func startMetrics(addr string, collect func() []metrics.Family) (stop func(), bound string, err error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, "", err
	}
	srv := &http.Server{Handler: metrics.Handler(collect), ReadHeaderTimeout: 10 * time.Second}
	go srv.Serve(ln)
	return func() { _ = srv.Close() }, ln.Addr().String(), nil
}

// loadConfig читает и проверяет настройки.
func loadConfig(path string) (*Config, *gateway.KeySet, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	if data, err = utf8file.Text(data); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", path, err)
	}
	var c Config
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", path, err)
	}
	dir := filepath.Dir(path)
	for _, p := range []*string{&c.TLSCert, &c.TLSKey, &c.Log, &c.UsersFile, &c.ViewLog} {
		if *p != "" && !filepath.IsAbs(*p) {
			*p = filepath.Join(dir, *p)
		}
	}
	for i, p := range c.Receipts {
		if !filepath.IsAbs(p) {
			c.Receipts[i] = filepath.Join(dir, p)
		}
	}
	var errs []error
	host, _, err := net.SplitHostPort(c.Listen)
	switch {
	case err != nil:
		errs = append(errs, fmt.Errorf("listen %q: %v", c.Listen, err))
	case (c.TLSCert == "") != (c.TLSKey == ""):
		errs = append(errs, errors.New("tls_cert and tls_key go together"))
	case c.TLSCert == "" && !loopback(host):
		errs = append(errs, fmt.Errorf("listen %s is not a loopback address: the page shows what employees asked, so it needs tls_cert and tls_key (or listen on 127.0.0.1 behind your own TLS proxy)", c.Listen))
	}
	if len(c.Receipts) == 0 {
		errs = append(errs, errors.New("receipts: name the gateway's receipts files"))
	}
	switch {
	case c.UsersFile != "" && c.TokenSHA256 != "":
		errs = append(errs, errors.New("token_sha256 and users_file: one or the other (with a users file each manager has a personal token)"))
	case c.UsersFile != "":
		if c.Service == "" {
			c.Service = defaultService
		}
		if !users.ValidService(c.Service) {
			errs = append(errs, fmt.Errorf("service %q: 1 to 64 letters, digits and . _ -", c.Service))
		}
		if c.GatewayService == "" {
			c.GatewayService = defaultGatewayService
		}
		if !users.ValidService(c.GatewayService) {
			errs = append(errs, fmt.Errorf("gateway_service %q: 1 to 64 letters, digits and . _ -: the name of the gateway in the access lists of the users file", c.GatewayService))
		}
		if c.SilentDays == 0 {
			c.SilentDays = view.DefaultSilentDays
		}
		if c.SilentDays < 1 || c.SilentDays > view.MaxSilentDays {
			errs = append(errs, fmt.Errorf("silent_days %d: from 1 to %d, after how many days without a request a person is named as silent", c.SilentDays, view.MaxSilentDays))
		}
	case c.GatewayService != "" || c.SilentDays != 0:
		errs = append(errs, errors.New("gateway_service and silent_days say who on the users file is expected to send requests: they need users_file"))
	case c.OwnJournal:
		errs = append(errs, errors.New("own_journal opens the page to the people on the users file, each with their own requests: it needs users_file"))
	case c.Service != "":
		errs = append(errs, errors.New("service is the name of the page in the users file: it needs users_file"))
	case len(c.TokenSHA256) != 64:
		errs = append(errs, errors.New("token_sha256: 64 hex characters (esview -new-token prints one), or users_file for personal tokens"))
	}
	entries := c.GatewayKeys
	switch {
	case c.GatewayKey != "" && len(entries) > 0:
		errs = append(errs, errors.New("gateway_key and gateway_keys: one or the other"))
	case c.GatewayKey != "":
		entries = []gateway.KeyEntry{{Key: c.GatewayKey}}
	case len(entries) == 0:
		errs = append(errs, errors.New("gateway_key: the gateway's public key (esgate -pubkey), to check its receipts"))
	}
	var keys *gateway.KeySet
	if len(entries) > 0 {
		if keys, err = gateway.ParseKeySet(entries); err != nil {
			errs = append(errs, fmt.Errorf("gateway keys: %w", err))
		}
	}
	if c.MetricsListen != "" {
		if _, _, err := net.SplitHostPort(c.MetricsListen); err != nil {
			errs = append(errs, fmt.Errorf("metrics_listen %q: %w", c.MetricsListen, err))
		}
	}
	switch {
	case c.MaxRequests == 0:
		c.MaxRequests = defaultMaxRequests
	case c.MaxRequests < 0 || c.MaxRequests > maxMaxRequests:
		errs = append(errs, fmt.Errorf("max_requests %d: from 1 to %d, how many API requests the page answers at once", c.MaxRequests, maxMaxRequests))
	}
	switch {
	case c.Postgres == "" && c.KeepDays != 0:
		errs = append(errs, errors.New("keep_days is for the list in postgres; in memory the list keeps max_entries"))
	case c.Postgres == "":
	default:
		if c.MaxEntries != 0 {
			errs = append(errs, errors.New("max_entries is for the list in memory; in postgres the list keeps keep_days"))
		}
		if c.KeepDays < 1 || c.KeepDays > view.MaxKeepDays {
			errs = append(errs, fmt.Errorf("keep_days: how many days the database keeps requests, from 1 to %d; the list in postgres is one more copy of everything employees asked, so it needs a term", view.MaxKeepDays))
		}
		db, err := pgwire.ParseDSN(c.Postgres)
		switch {
		case err != nil:
			errs = append(errs, fmt.Errorf("postgres: %w", err))
		case db.Network != "unix" && !loopback(db.Host) && db.SSLMode == "disable":
			errs = append(errs, fmt.Errorf("postgres: %s is not a loopback address: what employees asked goes to the database, so it needs sslmode=verify-full (or require)", db.Host))
		}
		if db.SSLRootCert != "" && !filepath.IsAbs(db.SSLRootCert) {
			db.SSLRootCert = filepath.Join(dir, db.SSLRootCert)
		}
		c.db = db
	}
	seen := map[string]bool{}
	for i, a := range c.Actions {
		at := fmt.Sprintf("actions[%d]", i)
		name := strings.TrimSpace(a.Name)
		switch {
		case name == "" || name != a.Name || utf8.RuneCountInString(name) > 64 || strings.ContainsFunc(name, unicode.IsControl):
			errs = append(errs, fmt.Errorf("%s: name %q: how the page calls this server, 1 to 64 characters, such as \"Склад (PostgreSQL)\"", at, a.Name))
			continue
		case seen[name]:
			errs = append(errs, fmt.Errorf("%s: name %q twice", at, name))
			continue
		}
		seen[name] = true
		at += " (" + name + ")"
		if len(a.Receipts) == 0 {
			errs = append(errs, fmt.Errorf("%s: receipts: name the receipts files of the server (\"receipts\" of its esmcp settings)", at))
		}
		src := view.ActionSource{Name: name}
		for _, p := range a.Receipts {
			if !filepath.IsAbs(p) {
				p = filepath.Join(dir, p)
			}
			src.Files = append(src.Files, p)
		}
		own := a.GatewayKeys
		switch {
		case a.GatewayKey != "" && len(own) > 0:
			errs = append(errs, fmt.Errorf("%s: gateway_key and gateway_keys: one or the other", at))
			continue
		case a.GatewayKey != "":
			own = []gateway.KeyEntry{{Key: a.GatewayKey}}
		case len(own) == 0:
			errs = append(errs, fmt.Errorf("%s: gateway_key: the server's public key (esmcp -pubkey), to check its receipts", at))
			continue
		}
		if src.Keys, err = gateway.ParseKeySet(own); err != nil {
			errs = append(errs, fmt.Errorf("%s: gateway keys: %w", at, err))
			continue
		}
		c.actions = append(c.actions, src)
	}
	if len(errs) > 0 {
		return nil, nil, fmt.Errorf("%s: %w", path, errors.Join(errs...))
	}
	return &c, keys, nil
}

func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// fileLog — журнал, когда он в файле: туда же — отказ, с которым esview
// останавливается (fail), иначе у службы его не увидит никто (P-429).
var fileLog *slog.Logger

// logFile — файл этого журнала (тестам — закрыть его).
var logFile *os.File

// asService — esview запустил диспетчер служб Windows.
var asService bool

// openLog — журнал: в файл path (дописывается) или, без него, в stderr.
// Под Windows новый каталог журнала — со своим списком доступа, открытый
// всем — отказ (P-432), записанный в тот же журнал.
func openLog(path string) (*slog.Logger, error) {
	if path == "" {
		return slog.New(slog.NewTextHandler(os.Stderr, nil)), nil
	}
	if err := winacl.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o640)
	if err != nil {
		return nil, err
	}
	fileLog, logFile = slog.New(slog.NewTextHandler(f, nil)), f
	if err := winacl.Check(filepath.Dir(path), "whoever reads it sees who asked the models and when"); err != nil {
		return nil, err
	}
	return fileLog, nil
}

func fail(err error) {
	if err == nil {
		return
	}
	if fileLog != nil {
		fileLog.Error("esview stops", "err", err)
		// И строкой как есть: в записи выше кавычки и \ экранированы, а
		// команду из отказа (icacls) человек копирует отсюда.
		if logFile != nil {
			fmt.Fprintln(logFile, "error:", err)
		}
	} else if asService {
		eventLogError(err)
	}
	fmt.Fprintln(os.Stderr, "esview:", err)
	os.Exit(1)
}
