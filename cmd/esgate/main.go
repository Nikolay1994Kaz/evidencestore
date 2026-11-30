//go:build unix

// esgate — шлюз между клиентом ИИ (Claude Code) и API модели
// (internal/llmgate): пропускает запросы как есть и на каждый пишет две
// квитанции шлюза (receipt/v2) — запрос до передачи и ответ после. Файл
// квитанций читает escollect и отдаёт хранилищу, как у esmcp.
//
//	esgate -config gate.json
//	esgate -config gate.json -pubkey   # открытый ключ шлюза: в gateway_key источника хранилища
//
// Клиенту адрес шлюза и имя отправителя задают управляемые настройки Claude
// Code: ANTHROPIC_BASE_URL и ANTHROPIC_CUSTOM_HEADERS (docs/llm-gateway.md).
// В каждом запросе клиента — его ключ или токен входа: шлюз слушает по TLS, а
// без TLS — только на адресе этой же машины (проба).
//
// Правил и отказов по содержимому в этой версии нет (DECISIONS, п. 53).
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/llmgate"
	"github.com/Nikolay1994Kaz/evidencestore/internal/version"
)

// Config — настройки шлюза.
type Config struct {
	// Listen — адрес, на котором шлюз слушает клиентов: "0.0.0.0:8443".
	Listen string `json:"listen"`
	// TLSCert, TLSKey — сертификат и ключ шлюза (PEM). Машины клиентов должны
	// сертификату верить: он от УЦ, которому они верят и так. Без них шлюз
	// слушает только адрес своей машины.
	TLSCert string `json:"tls_cert"`
	TLSKey  string `json:"tls_key"`
	// Upstream — API модели; по умолчанию https://api.anthropic.com. По http —
	// только к адресу своей машины.
	Upstream string `json:"upstream"`
	// UserHeader — заголовок с именем отправителя; по умолчанию x-es-user.
	UserHeader string `json:"user_header"`
	// Receipts — файл квитанций шлюза (receipt/v2); его читает escollect.
	Receipts string `json:"receipts"`
	// Key — ключ шлюза (PKCS#8 PEM, Ed25519; esreceipt keygen).
	Key string `json:"key"`
	// Gateway — имя цепочки квитанций; по умолчанию "esgate".
	Gateway string `json:"gateway"`
	// Head — где шлюз держит голову своей цепочки квитанций; по умолчанию —
	// рядом с ключом (не в каталоге квитанций: gateway.CheckHead).
	Head string `json:"head"`
	// MaxText — сколько байт текста отправителя и текста ответа класть в
	// квитанцию; по умолчанию 65536, не больше 131072.
	MaxText int `json:"max_text"`

	upstream *url.URL
}

const (
	defaultUpstream   = "https://api.anthropic.com"
	defaultUserHeader = "x-es-user"
	defaultGateway    = "esgate"
)

func loadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	dir := filepath.Dir(path)
	rel := func(p *string) {
		if *p != "" && !filepath.IsAbs(*p) {
			*p = filepath.Join(dir, *p)
		}
	}
	var errs []error
	if c.Listen == "" {
		errs = append(errs, errors.New("listen: name the address the gateway listens on, such as \"0.0.0.0:8443\""))
	} else if _, _, err := net.SplitHostPort(c.Listen); err != nil {
		errs = append(errs, fmt.Errorf("listen %q: %w", c.Listen, err))
	}
	rel(&c.TLSCert)
	rel(&c.TLSKey)
	switch {
	case (c.TLSCert == "") != (c.TLSKey == ""):
		errs = append(errs, errors.New("tls_cert and tls_key go together"))
	case c.TLSCert == "" && c.Listen != "" && !loopbackAddr(c.Listen):
		errs = append(errs, fmt.Errorf("listen %q without tls_cert and tls_key: every request carries the client's API key or login token, so the gateway serves plain HTTP on a loopback address only", c.Listen))
	}
	if c.Upstream == "" {
		c.Upstream = defaultUpstream
	}
	if u, err := url.Parse(c.Upstream); err != nil {
		errs = append(errs, fmt.Errorf("upstream %q: %w", c.Upstream, err))
	} else {
		switch {
		case u.Host == "" || (u.Scheme != "https" && u.Scheme != "http"):
			errs = append(errs, fmt.Errorf("upstream %q: an https:// address of the model API", c.Upstream))
		case u.Scheme == "http" && !loopbackHost(u.Hostname()):
			errs = append(errs, fmt.Errorf("upstream %q: plain HTTP only to a loopback address; requests carry prompts and the client's credentials", c.Upstream))
		}
		c.upstream = u
	}
	if c.UserHeader == "" {
		c.UserHeader = defaultUserHeader
	}
	if c.Receipts == "" {
		errs = append(errs, errors.New("receipts: name the receipts file"))
	}
	rel(&c.Receipts)
	if c.Key == "" {
		errs = append(errs, errors.New("key: name the gateway key (esreceipt keygen -key FILE writes one): every receipt is signed with it"))
	}
	rel(&c.Key)
	if c.Gateway == "" {
		c.Gateway = defaultGateway
	}
	if !gateway.ValidName(c.Gateway) {
		errs = append(errs, fmt.Errorf("gateway %q: 1 to %d letters, digits and . _ : -", c.Gateway, gateway.MaxGatewayName))
	}
	rel(&c.Head)
	if c.Head == "" && c.Key != "" && c.Receipts != "" {
		c.Head = gateway.DefaultHead(c.Key, c.Receipts, c.Gateway)
	}
	if c.MaxText < 0 {
		errs = append(errs, errors.New("max_text is negative"))
	}
	if err := errors.Join(errs...); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, nil
}

// loopbackAddr — адрес "хост:порт" этой же машины.
func loopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	return err == nil && loopbackHost(host)
}

func loopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func main() {
	path := flag.String("config", "gate.json", "gateway config")
	showVersion := flag.Bool("version", false, "print the version and the commit it was built from")
	showPub := flag.Bool("pubkey", false, "print the gateway's public key (64 hex) and exit: it goes to gateway_key of the store's source")
	flag.Parse()
	if *showVersion {
		fmt.Println(version.String("esgate"))
		return
	}
	cfg, err := loadConfig(*path)
	fail(err)
	key, err := gateway.LoadKey(cfg.Key)
	fail(err)
	if *showPub {
		fmt.Println(hex.EncodeToString(key.Public().(ed25519.PublicKey)))
		return
	}
	fail(os.MkdirAll(filepath.Dir(cfg.Receipts), 0o700))
	fail(gateway.CheckHead(cfg.Head, cfg.Receipts))

	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	g, err := llmgate.New(llmgate.Config{
		Upstream: cfg.upstream, UserHeader: cfg.UserHeader,
		ReceiptsPath: cfg.Receipts, HeadPath: cfg.Head, Key: key, Gateway: cfg.Gateway,
		MaxText: cfg.MaxText,
	}, log)
	fail(err)

	mux := http.NewServeMux()
	mux.Handle("/", g)
	// Проба живости для мониторинга: ничего не говорит и ничего не пишет.
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "ok") })
	srv := &http.Server{
		Addr:    cfg.Listen,
		Handler: mux,
		// Сроков на чтение тела и запись ответа у сервера нет: ответ модели —
		// поток на минуты. Тело запроса ограничивает сам шлюз.
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12},
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}

	errc := make(chan error, 1)
	go func() {
		if cfg.TLSCert != "" {
			errc <- srv.ListenAndServeTLS(cfg.TLSCert, cfg.TLSKey)
		} else {
			errc <- srv.ListenAndServe()
		}
	}()
	log.Info("esgate is listening", "addr", cfg.Listen, "tls", cfg.TLSCert != "", "upstream", cfg.upstream.String(),
		"gateway", cfg.Gateway, "receipts", cfg.Receipts, "version", version.String("esgate"))

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	select {
	case err := <-errc:
		fail(err)
	case sig := <-stop:
		// Идущим ответам — полминуты дойти: их квитанции ответа лягут и при
		// обрыве, с пометкой, что ответ не дошёл до конца.
		log.Info("stopping", "signal", sig.String())
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			_ = srv.Close()
		}
		// Соединения закрыты, а квитанции ответа оборванных запросов ещё
		// пишутся: дождаться их, но не дольше нескольких секунд.
		done := make(chan struct{})
		go func() { g.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			log.Warn("some requests were still in flight at exit: their response receipts may be missing")
		}
	}
}

func fail(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
