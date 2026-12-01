// esview — страница и API для руководителя: кто из сотрудников что спрашивал
// у моделей и что получил, по квитанциям шлюза esgate. Читает файлы
// квитанций шлюза по мере записи и сверяет их подписи и цепочку открытым
// ключом шлюза: ни хранилище, ни его ключи, ни закрытый ключ шлюза не нужны.
//
//	esview -config view.json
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
	"syscall"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/version"
	"github.com/Nikolay1994Kaz/evidencestore/internal/view"
)

const defaultLog = "esview.log"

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
	// TokenSHA256 — SHA-256 токена доступа (esview -new-token).
	TokenSHA256 string `json:"token_sha256"`
	TLSCert     string `json:"tls_cert"`
	TLSKey      string `json:"tls_key"`
	// Log — журнал esview; пусто — stderr (у службы Windows — esview.log
	// рядом с настройками).
	Log string `json:"log"`
	// MaxEntries — сколько последних запросов держать в списке.
	MaxEntries int `json:"max_entries"`
}

func main() {
	configPath := flag.String("config", "view.json", "esview config")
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
	cfg, keys, err := loadConfig(*configPath)
	if err != nil {
		fail(err)
	}
	logPath := cfg.Log
	if logPath == "" && service {
		logPath = filepath.Join(filepath.Dir(*configPath), defaultLog)
	}
	log, err := openLog(logPath)
	if err != nil {
		fail(err)
	}
	ix, err := view.New(view.Config{Files: cfg.Receipts, Keys: keys, MaxEntries: cfg.MaxEntries})
	if err != nil {
		fail(err)
	}
	srv, err := view.NewServer(ix, cfg.TokenSHA256, log)
	if err != nil {
		fail(err)
	}
	run := func(ctx context.Context) error { return serve(ctx, cfg, ix, srv, log) }
	if service {
		err = runService(run)
	} else {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		err = run(ctx)
	}
	if err != nil {
		log.Error("esview stopped", "err", err)
		fail(err)
	}
}

// serve отдаёт страницу и API, пока ctx жив, и читает квитанции: сразу всё
// (страница открывается и до конца первого чтения, сводка показывает, сколько
// прочитано), потом раз в 2 с новое.
func serve(ctx context.Context, cfg *Config, ix *view.Index, h http.Handler, log *slog.Logger) error {
	go func() {
		start := time.Now()
		if err := ix.Poll(); err != nil {
			log.Warn("reading the receipts", "err", err)
		}
		st := ix.Status()
		log.Info("receipts read", "files", len(st.Files), "receipts", st.Receipts, "requests", st.Requests, "not_intact", st.NotIntact, "took", time.Since(start).Round(time.Millisecond))
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if err := ix.Poll(); err != nil {
					log.Warn("reading the receipts", "err", err)
				}
			}
		}
	}()
	srv := &http.Server{
		Addr: cfg.Listen, Handler: h,
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: time.Minute, IdleTimeout: 2 * time.Minute,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		ErrorLog:  slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}
	errc := make(chan error, 1)
	go func() {
		if cfg.TLSCert != "" {
			errc <- srv.ListenAndServeTLS(cfg.TLSCert, cfg.TLSKey)
		} else {
			errc <- srv.ListenAndServe()
		}
	}()
	log.Info("esview is listening", "addr", cfg.Listen, "tls", cfg.TLSCert != "", "version", version.String("esview"))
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
func loadConfig(path string) (*Config, *gateway.KeySet, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	var c Config
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", path, err)
	}
	dir := filepath.Dir(path)
	for _, p := range []*string{&c.TLSCert, &c.TLSKey, &c.Log} {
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
	if len(c.TokenSHA256) != 64 {
		errs = append(errs, errors.New("token_sha256: 64 hex characters (esview -new-token prints one)"))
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

// openLog — журнал: в файл path (дописывается) или, без него, в stderr.
func openLog(path string) (*slog.Logger, error) {
	if path == "" {
		return slog.New(slog.NewTextHandler(os.Stderr, nil)), nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o640)
	if err != nil {
		return nil, err
	}
	return slog.New(slog.NewTextHandler(f, nil)), nil
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "esview:", err)
	os.Exit(1)
}
