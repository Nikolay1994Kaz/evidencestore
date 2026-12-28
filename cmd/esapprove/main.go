// esapprove — служба одобрений (DECISIONS, п. 127): страница, где человек
// видит, что ИИ-агент просит выполнить в базе или в 1С, и решает, можно ли.
// Запросы она берёт из квитанций серверов esmcp этой машины (действия больше
// approve_over их правил), решения подписывает своим ключом в своей цепочке
// квитанций, а esmcp читает их и сверяет сам.
//
//	esapprove -config approve.json
//	esapprove -config approve.json -pubkey   открытый ключ — в approvals.gateway_key у esmcp
//	esapprove -config approve.json -check    прочесть всё, что читает запуск, и сказать, кто решает
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Nikolay1994Kaz/evidencestore/internal/approval"
	"github.com/Nikolay1994Kaz/evidencestore/internal/approver"
	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/metrics"
	"github.com/Nikolay1994Kaz/evidencestore/internal/quietlog"
	"github.com/Nikolay1994Kaz/evidencestore/internal/tlsreload"
	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
	"github.com/Nikolay1994Kaz/evidencestore/internal/utf8file"
	"github.com/Nikolay1994Kaz/evidencestore/internal/version"
	"github.com/Nikolay1994Kaz/evidencestore/internal/view"
	"github.com/Nikolay1994Kaz/evidencestore/internal/winacl"
)

const (
	defaultLog = "esapprove.log"
	// defaultService — имя службы в access списка сотрудников: кто решает.
	defaultService = users.Approve
)

// Config — настройки esapprove (JSON). Относительные пути — от каталога файла
// настроек.
type Config struct {
	// Listen — адрес страницы. Не на петле — только с TLS: по сети идут токены
	// тех, кто решает, и тексты действий.
	Listen  string `json:"listen"`
	TLSCert string `json:"tls_cert"`
	TLSKey  string `json:"tls_key"`
	// MetricsListen — адрес страницы /metrics для Prometheus (хост:порт). Без
	// пароля и без TLS, поэтому на петле. Пусто — страницы нет.
	MetricsListen string `json:"metrics_listen"`
	// UsersFile — общий список сотрудников (internal/users): решает тот, у
	// кого в access есть Service ("approve" по умолчанию), о запросах тех, чьи
	// отделы в его sees. Общего токена нет: решение — чьё-то.
	UsersFile string `json:"users_file"`
	Service   string `json:"service"`
	// Key — ключ службы (PKCS#8 PEM, Ed25519; esreceipt keygen): им подписано
	// каждое решение. Свой, не ключ esmcp.
	Key string `json:"key"`
	// Receipts — файл решений (receipt/v2): esmcp читает его, хранилище берёт
	// источником, как квитанции шлюзов. Gateway — имя цепочки, по умолчанию
	// "esapprove". Head — голова цепочки; по умолчанию рядом с ключом.
	Receipts string `json:"receipts"`
	Gateway  string `json:"gateway"`
	Head     string `json:"head"`
	// Servers — серверы esmcp, чьи действия здесь одобряют.
	Servers []Server `json:"servers"`
	// ViewLog — кто какой запрос открывал, строка JSON на просмотр; пусто — в
	// журнал службы.
	ViewLog string `json:"view_log"`
	// Log — журнал службы; пусто — stderr (у службы Windows — esapprove.log
	// рядом с настройками).
	Log string `json:"log"`

	servers []view.ActionSource
}

// Server — один сервер esmcp: имя на странице, файлы его квитанций (или
// маски) и его открытый ключ (esmcp -pubkey) — или ключи со сроками.
type Server struct {
	Name        string             `json:"name"`
	Receipts    []string           `json:"receipts"`
	GatewayKey  string             `json:"gateway_key"`
	GatewayKeys []gateway.KeyEntry `json:"gateway_keys"`
}

func main() {
	configPath := flag.String("config", "approve.json", "esapprove config")
	showPub := flag.Bool("pubkey", false, "print the public key of the service (64 hex) and exit: it goes to approvals.gateway_key of esmcp and to gateway_key of the store")
	check := flag.Bool("check", false, "read the settings, the key, the users file and the receipts of the servers as a start does, print the servers and who decides, and exit (code 0 when they are good, 1 when not)")
	showVersion := flag.Bool("version", false, "print the version and the commit it was built from")
	flag.Parse()
	if *showVersion {
		fmt.Println(version.String("esapprove"))
		return
	}
	service, err := isService()
	fail(err)
	asService = service
	cfg, err := loadConfig(*configPath)
	if err != nil && service {
		// Служба без настроек пишет отказ в журнал по умолчанию: её stderr не
		// видит никто.
		openLog(filepath.Join(filepath.Dir(*configPath), defaultLog))
	}
	fail(err)
	if *showPub {
		key, err := gateway.LoadKey(cfg.Key)
		fail(err)
		fmt.Println(hex.EncodeToString(key.Public().(ed25519.PublicKey)))
		return
	}
	if *check {
		fail(checkSettings(*configPath, cfg, os.Stdout))
		return
	}
	logPath := cfg.Log
	if logPath == "" && service {
		logPath = filepath.Join(filepath.Dir(*configPath), defaultLog)
	}
	log, err := openLog(logPath)
	fail(err)
	fail(checkFiles(*configPath, cfg))
	var cert *tlsreload.Cert
	if cfg.TLSCert != "" {
		cert, err = tlsreload.Load(cfg.TLSCert, cfg.TLSKey, tlsreload.Options{
			Check: func(*tls.Certificate) error { return winacl.Check(cfg.TLSKey, tlsKeyWhy) }, Log: log})
		fail(err)
	}
	srv, acts, closeAll, err := newServer(cfg, log)
	fail(err)
	defer closeAll()
	run := func(ctx context.Context) error { return serve(ctx, cfg, cert, acts, srv, log) }
	if service {
		err = runService(run)
	} else {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		err = run(ctx)
	}
	fail(err)
}

// newServer собирает службу по настройкам: ключ, список сотрудников, свои
// решения и чтение квитанций серверов.
func newServer(cfg *Config, log *slog.Logger) (http.Handler, *view.Actions, func(), error) {
	key, err := gateway.LoadKey(cfg.Key)
	if err != nil {
		return nil, nil, nil, err
	}
	pub := key.Public().(ed25519.PublicKey)
	if err := notServers(cfg, pub); err != nil {
		return nil, nil, nil, err
	}
	people, err := users.Load(cfg.UsersFile, users.Options{Service: cfg.Service, Log: log,
		Check: func([]users.Entry) error { return winacl.CheckConfig(cfg.UsersFile) }})
	if err != nil {
		return nil, nil, nil, err
	}
	if len(deciders(people.People(), cfg.Service, log)) == 0 {
		log.Warn("nobody can decide: give people the service in access and departments in sees of the users list", "service", cfg.Service, "file", cfg.UsersFile)
	}
	acts, err := view.NewActions(view.ActionsConfig{Sources: cfg.servers})
	if err != nil {
		return nil, nil, nil, err
	}
	views, err := view.OpenViewLog(cfg.ViewLog, log)
	if err != nil {
		return nil, nil, nil, err
	}
	srv, err := approver.New(approver.Config{Actions: acts, Users: people, Views: views, Log: log, Keys: gateway.OneKey(pub),
		Chain: gateway.Chain{Path: cfg.Receipts, Head: cfg.Head, Key: key, Name: cfg.Gateway}})
	if err != nil {
		views.Close()
		return nil, nil, nil, err
	}
	return srv, acts, func() { views.Close() }, nil
}

// deciders — люди списка, чьи решения служба примет (approval.Decides) и кто
// видит хоть чьих-то агентов. Кому то или другое дано зря — в log; о тех, чей
// срок вышел, говорит сам список (users.List).
func deciders(people []users.Entry, service string, log *slog.Logger) []users.Entry {
	var out []users.Entry
	for _, p := range people {
		switch {
		case p.Allowed && (p.Owner != "" || p.Vouches != ""):
			log.Warn("access has this service, but the entry is not a person's: its token cannot decide", "name", p.Name, "service", service)
		case !approval.Decides(p, service):
		case len(p.Sees) == 0:
			log.Warn("a person may decide, but sees nobody's requests: name departments in sees of the users list", "name", p.Name)
		default:
			out = append(out, p)
		}
	}
	return out
}

// checkSettings — -check: всё, что читает запуск, прочитано так же и тем же
// пользователем, а серверы и те, кто решает, — в out. Установщики зовут её до
// запуска службы: отказ — на экране, а не в журнале.
func checkSettings(configPath string, cfg *Config, out io.Writer) error {
	log := slog.New(slog.NewTextHandler(out, &slog.HandlerOptions{Level: slog.LevelWarn, ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
		if a.Key == slog.TimeKey {
			return slog.Attr{}
		}
		return a
	}}))
	if err := checkFiles(configPath, cfg); err != nil {
		return err
	}
	if cfg.TLSCert != "" {
		if _, err := tls.LoadX509KeyPair(cfg.TLSCert, cfg.TLSKey); err != nil {
			return fmt.Errorf("tls_cert, tls_key: %w", err)
		}
	}
	if err := ownKey(cfg); err != nil {
		return err
	}
	people, err := users.Load(cfg.UsersFile, users.Options{Service: cfg.Service, Log: log,
		Check: func([]users.Entry) error { return winacl.CheckConfig(cfg.UsersFile) }})
	if err != nil {
		return err
	}
	var errs []error
	for _, s := range cfg.servers {
		n, err := s.Readable()
		if err != nil {
			errs = append(errs, fmt.Errorf("the receipts of the server %q cannot be read: %w", s.Name, err))
			continue
		}
		fmt.Fprintf(out, "server %q: files of receipts: %d\n", s.Name, n)
	}
	who := deciders(people.People(), cfg.Service, log)
	for _, p := range who {
		about := "the agents of " + strings.Join(p.Sees, ", ")
		if slices.Contains(p.Sees, "*") {
			about = "all agents"
		}
		fmt.Fprintf(out, "%s decides about %s\n", p.Name, about)
	}
	if len(who) == 0 {
		fmt.Fprintf(out, "nobody decides yet: a person needs %s in access and departments (or \"*\") in sees of %s\n", cfg.Service, cfg.UsersFile)
	}
	return errors.Join(errs...)
}

// ownKey — ключ службы читается, и он не ключ одного из серверов: иначе сервер
// мог бы одобрять за людей.
func ownKey(cfg *Config) error {
	key, err := gateway.LoadKey(cfg.Key)
	if err != nil {
		return err
	}
	return notServers(cfg, key.Public().(ed25519.PublicKey))
}

func notServers(cfg *Config, pub ed25519.PublicKey) error {
	for _, s := range cfg.servers {
		for _, k := range s.Keys.Keys() {
			if k.Pub.Equal(pub) {
				return fmt.Errorf("key: it is the key of the server %q too: give esapprove a key of its own (esreceipt keygen), or the server could approve for people", s.Name)
			}
		}
	}
	return nil
}

// checkFiles — настройки и ключ TLS закрыты от других пользователей машины
// (Windows: internal/winacl), каталог решений есть, и голову цепочки служба
// сможет вести — узнать это при запуске, а не на первом решении.
func checkFiles(configPath string, cfg *Config) error {
	if err := winacl.CheckConfig(configPath); err != nil {
		return err
	}
	if cfg.TLSKey != "" {
		if err := winacl.Check(cfg.TLSKey, tlsKeyWhy); err != nil {
			return err
		}
	}
	dir := filepath.Dir(cfg.Receipts)
	if err := winacl.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	if err := winacl.Check(dir, "whoever changes a file there can hide a decision of a person"); err != nil {
		return err
	}
	return gateway.CheckHead(cfg.Head, cfg.Receipts)
}

// tlsKeyWhy — чем опасен ключ TLS, открытый всем.
const tlsKeyWhy = "whoever reads it can pose as this page to the people who approve and take their tokens"

// serve отдаёт страницу, пока ctx жив, и читает квитанции серверов: сразу всё,
// потом раз в 2 с новое. Ошибка чтения — в журнал, когда она новая.
func serve(ctx context.Context, cfg *Config, cert *tlsreload.Cert, acts *view.Actions, h http.Handler, log *slog.Logger) error {
	// readErrors — неудачные чтения квитанций (esapprove_read_errors_total).
	var readErrors atomic.Int64
	if cfg.MetricsListen != "" {
		stop, addr, err := metrics.Listen(cfg.MetricsListen, func() []metrics.Family {
			var fams []metrics.Family
			if m, ok := h.(interface{ Metrics() []metrics.Family }); ok {
				fams = m.Metrics()
			}
			return append(fams, metrics.One("esapprove_read_errors_total", "failed reads of the servers' receipts: a new request may not be on the page", metrics.Counter, float64(readErrors.Load())))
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
			err := acts.Poll()
			if err != nil {
				readErrors.Add(1)
			}
			switch {
			case err != nil && err.Error() != last:
				log.Warn("reading the receipts of the servers", "err", err)
				last = err.Error()
			case err == nil && last != "":
				log.Info("the receipts are read again")
				last = ""
			}
		}
		poll()
		for _, s := range acts.Status().Sources {
			log.Info("receipts read", "server", s.Name, "files", len(s.Files), "receipts", s.Receipts, "actions", s.Actions, "not_intact", s.NotIntact)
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
	srv := &http.Server{Handler: h, TLSConfig: tc,
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: time.Minute, IdleTimeout: 2 * time.Minute,
		ErrorLog: quietlog.Server(log)}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	errc := make(chan error, 1)
	go func() {
		if cert != nil {
			errc <- srv.ServeTLS(ln, "", "") // сертификат даёт tc.GetCertificate
		} else {
			errc <- srv.Serve(ln)
		}
	}()
	log.Info("esapprove is listening", "addr", ln.Addr().String(), "tls", cert != nil, "servers", len(cfg.servers), "version", version.String("esapprove"))
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return srv.Shutdown(sctx)
}

// loadConfig читает и проверяет настройки.
func loadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if data, err = utf8file.Text(data); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	var c Config
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	dir := filepath.Dir(path)
	for _, p := range []*string{&c.TLSCert, &c.TLSKey, &c.Log, &c.UsersFile, &c.ViewLog, &c.Key, &c.Receipts, &c.Head} {
		if *p != "" && !filepath.IsAbs(*p) {
			*p = filepath.Join(dir, *p)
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
		errs = append(errs, fmt.Errorf("listen %s is not a loopback address: the tokens of the people who approve go over it, so it needs tls_cert and tls_key (or listen on 127.0.0.1 behind your own TLS proxy)", c.Listen))
	}
	if c.MetricsListen != "" {
		if err := metrics.CheckAddr(c.MetricsListen); err != nil {
			errs = append(errs, fmt.Errorf("metrics_listen %q: %w", c.MetricsListen, err))
		}
	}
	if c.UsersFile == "" {
		errs = append(errs, errors.New("users_file: name the list of people (the gateway's, such as /etc/evidencestore/users.json): a decision is somebody's, so there is no shared token"))
	}
	if c.Service == "" {
		c.Service = defaultService
	}
	if !users.ValidService(c.Service) {
		errs = append(errs, fmt.Errorf("service %q: the name of this page in access of users_file, 1 to 64 letters, digits and . _ -", c.Service))
	}
	if c.Key == "" {
		errs = append(errs, errors.New("key: name the key of the service (esreceipt keygen -key FILE writes one): every decision is signed with it"))
	}
	if c.Receipts == "" {
		errs = append(errs, errors.New("receipts: name the file of the decisions: esmcp reads it"))
	}
	if c.Gateway == "" {
		c.Gateway = approval.DefaultGateway
	}
	if !gateway.ValidName(c.Gateway) {
		errs = append(errs, fmt.Errorf("gateway %q: 1 to %d letters, digits and . _ : -", c.Gateway, gateway.MaxGatewayName))
	}
	if c.Head == "" && c.Key != "" && c.Receipts != "" {
		c.Head = gateway.DefaultHead(c.Key, c.Receipts, c.Gateway)
	}
	if len(c.Servers) == 0 {
		errs = append(errs, errors.New("servers: name the esmcp servers whose changes are approved here: name, receipts and gateway_key of each"))
	}
	seen := map[string]bool{}
	for i, x := range c.Servers {
		at := fmt.Sprintf("servers[%d]", i)
		name := strings.TrimSpace(x.Name)
		switch {
		case name == "" || name != x.Name || utf8.RuneCountInString(name) > 64 || strings.ContainsFunc(name, unicode.IsControl):
			errs = append(errs, fmt.Errorf("%s: name %q: how the page calls this server, 1 to 64 characters, such as \"Магазин (PostgreSQL)\"", at, x.Name))
			continue
		case seen[name]:
			errs = append(errs, fmt.Errorf("%s: name %q twice", at, name))
			continue
		}
		seen[name] = true
		at += " (" + name + ")"
		src := view.ActionSource{Name: name}
		for _, p := range x.Receipts {
			if !filepath.IsAbs(p) {
				p = filepath.Join(dir, p)
			}
			src.Files = append(src.Files, p)
		}
		if len(src.Files) == 0 {
			errs = append(errs, fmt.Errorf("%s: receipts: name the receipts files of the server (\"receipts\" of its esmcp settings)", at))
		}
		entries := x.GatewayKeys
		switch {
		case x.GatewayKey != "" && len(entries) > 0:
			errs = append(errs, fmt.Errorf("%s: gateway_key and gateway_keys: one or the other", at))
			continue
		case x.GatewayKey != "":
			entries = []gateway.KeyEntry{{Key: x.GatewayKey}}
		case len(entries) == 0:
			errs = append(errs, fmt.Errorf("%s: gateway_key: the server's public key (esmcp -pubkey), to check its receipts", at))
			continue
		}
		if src.Keys, err = gateway.ParseKeySet(entries); err != nil {
			errs = append(errs, fmt.Errorf("%s: gateway keys: %w", at, err))
			continue
		}
		c.servers = append(c.servers, src)
	}
	if len(errs) > 0 {
		return nil, fmt.Errorf("%s: %w", path, errors.Join(errs...))
	}
	return &c, nil
}

func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// fileLog — журнал, когда он в файле: туда же — отказ, с которым служба
// останавливается (fail). logFile — его файл (тестам — закрыть).
var (
	fileLog *slog.Logger
	logFile *os.File
)

// asService — esapprove запустил диспетчер служб Windows.
var asService bool

// openLog — журнал: в файл path (дописывается) или, без него, в stderr. Под
// Windows новый каталог журнала — со своим списком доступа, открытый всем —
// отказ.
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
	if err := winacl.Check(filepath.Dir(path), "whoever reads it sees who approved what"); err != nil {
		return nil, err
	}
	return fileLog, nil
}

func fail(err error) {
	if err == nil {
		return
	}
	if fileLog != nil {
		fileLog.Error("esapprove stops", "err", err)
		if logFile != nil {
			fmt.Fprintln(logFile, "error:", err) // команду из отказа (icacls) человек копирует отсюда
		}
	} else if asService {
		eventLogError(err)
	}
	fmt.Fprintln(os.Stderr, "esapprove:", err)
	os.Exit(1)
}
