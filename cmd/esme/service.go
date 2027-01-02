package main

// Служба: приём журнала клиентов и страница — в одном процессе, на петле, на
// одном порту. Запускает её команда esme или хук клиента, когда её нет: после
// перезагрузки она поднимается вместе с первым разговором.

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/clientsetup"
	"github.com/Nikolay1994Kaz/evidencestore/internal/fileundo"
	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/llmgate"
	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
	"github.com/Nikolay1994Kaz/evidencestore/internal/version"
	"github.com/Nikolay1994Kaz/evidencestore/internal/view"
)

const (
	pollEvery = time.Second
	tidyEvery = time.Hour
)

// cmdRun — esme run: служба в этом окне. Её запускает сама программа.
func cmdRun(args []string, e env) error {
	if _, err := flags("run", &e, args, nil); err != nil {
		return err
	}
	m, err := load(e.dir)
	if err != nil {
		return err
	}
	log, done, err := m.logTo()
	if err != nil {
		return err
	}
	defer done()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := serve(ctx, m, e, log); err != nil {
		log.Error("esme stopped", "err", err)
		return err
	}
	return nil
}

// serve работает, пока не отменят ctx или не попросят остановиться (stop).
func serve(ctx context.Context, m *me, e env, log *slog.Logger) error {
	key, err := gateway.LoadKey(m.path("key"))
	if err != nil {
		return err
	}
	people, err := users.Load(m.path("users.json"), users.Options{Service: "llm"})
	if err != nil {
		return err
	}
	// Страница и приём читают один список, но каждый — под своим именем службы.
	viewers, err := users.Load(m.path("users.json"), users.Options{Service: "view"})
	if err != nil {
		return err
	}
	gate := m.path("receipts", "gate.jsonl")
	g, err := llmgate.New(llmgate.Config{ObserveOnly: true, UserHeader: "x-es-user", TokenHeader: "x-es-token", Users: people,
		ReceiptsPath: gate, HeadPath: gateway.DefaultHead(m.path("key"), gate, gateName), Key: key, Gateway: gateName}, log)
	if err != nil {
		return err
	}
	keys := gateway.OneKey(key.Public().(ed25519.PublicKey))
	list, err := view.New(view.Config{Files: []string{gate + "*"}, Keys: keys})
	if err != nil {
		return err
	}
	acts, err := view.NewActions(view.ActionsConfig{Sources: []view.ActionSource{{Name: "files", Files: []string{m.path("receipts", "files.jsonl") + "*"}, Keys: keys}}})
	if err != nil {
		return err
	}
	page, err := view.NewServerWith(list, view.ServerConfig{Users: viewers, Actions: acts, Personal: true, Log: log})
	if err != nil {
		return err
	}
	ln, err := m.listen()
	if ln == nil {
		return err
	}
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	mux := http.NewServeMux()
	mux.Handle("/", page)
	mux.Handle(clientsetup.EsmePath+llmgate.TelemetryPrefix, http.StripPrefix(clientsetup.EsmePath, http.HandlerFunc(g.Telemetry)))
	mux.HandleFunc("GET /esme/hello", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(hello{Proof: m.proof(r.URL.Query().Get("n")), Version: version.String("esme")})
	})
	mux.HandleFunc("POST /esme/stop", m.own(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "stopping"); stop() }))
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute, ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelWarn)}
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	log.Info("esme is running", "address", m.address(), "folder", m.dir, "version", version.String("esme"))
	go m.poll(ctx, stop, log, list, acts)
	go m.tidy(ctx, log, e.home)
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(sctx)
	// Порт свободен, когда кончился Serve. Остановка бывает раньше, чем он начался (poll), и
	// Shutdown тогда о порте не знает (P-1214).
	<-errc
	g.Wait() // вопросы, о конце которых ещё не сказано, — в журнал
	log.Info("esme stopped")
	return nil
}

// listen занимает порт. nil без ошибки — служба уже работает: два хука запустили
// её разом. Миг, пока порт проверял хук (free), — не отказ.
func (m *me) listen() (net.Listener, error) {
	for try := 0; ; try++ {
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", m.cfg.Port))
		if err == nil {
			return ln, nil
		}
		if _, ok, _ := m.running(); ok {
			return nil, nil
		}
		if try == 20 {
			return nil, err
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// poll дочитывает журнал для страницы. Папку убрали — службе больше нечего
// показывать; esme выключили, пока хук её запускал, — остановить её было нельзя:
// она кончается сама.
func (m *me) poll(ctx context.Context, stop func(), log *slog.Logger, sources ...interface{ Poll() error }) {
	last := ""
	for {
		if now, err := load(m.dir); errors.Is(err, errOff) || err == nil && now.cfg.Off {
			stop()
			return
		}
		var errs []error
		for _, s := range sources {
			errs = append(errs, s.Poll())
		}
		text := ""
		if err := errors.Join(errs...); err != nil {
			text = err.Error()
		}
		if text != "" && text != last {
			log.Warn("reading the journal", "err", text)
		}
		last = text
		select {
		case <-ctx.Done():
			return
		case <-time.After(pollEvery):
		}
	}
}

// tidy убирает старые копии файлов, раз в час.
func (m *me) tidy(ctx context.Context, log *slog.Logger, home string) {
	for {
		s, err := m.store(home)
		if err == nil {
			_, err = s.Tidy(fileundo.DefaultKeep)
		}
		if err != nil {
			log.Warn("cleaning out old copies of files", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(tidyEvery):
		}
	}
}

// own пускает только с токеном этого журнала.
func (m *me) own(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+m.token {
			http.Error(w, "not yours", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

// hello — ответ службы на вопрос, она ли это. Proof доказывает, что токен она
// знает, а самого токена вопрос не несёт: порт мог занять кто угодно.
type hello struct {
	Proof   string `json:"proof"`
	Version string `json:"version"`
}

func (m *me) proof(nonce string) string {
	h := hmac.New(sha256.New, []byte(m.token))
	h.Write([]byte("esme " + nonce))
	return hex.EncodeToString(h.Sum(nil))
}

// local — запросы к своей службе: мимо прокси из среды и без перенаправлений.
var local = &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// errOther — порт занят другой программой (или службой с другим токеном).
var errOther = errors.New("another program is using esme's port")

// running — какая служба работает; ok false — никакая, errOther — на её порту
// кто-то другой.
func (m *me) running() (ver string, ok bool, err error) {
	nonce := rand.Text()
	resp, err := local.Get(m.address() + "/esme/hello?n=" + nonce)
	if err != nil {
		return "", false, nil
	}
	defer resp.Body.Close()
	var h hello
	if json.NewDecoder(io.LimitReader(resp.Body, 4<<10)).Decode(&h) != nil || !hmac.Equal([]byte(h.Proof), []byte(m.proof(nonce))) {
		return "", false, errOther
	}
	return h.Version, true, nil
}

// start запускает службу, если её нет, и ждёт, пока она ответит. Порт занят
// чужой программой — берётся другой, и настройки клиентов пойдут с ним.
func (m *me) start(e env, exe string) error {
	ver, ok, err := m.running()
	if ok && ver == version.String("esme") {
		return nil
	}
	if ok { // прежняя версия
		if err := m.stop(); err != nil {
			return err
		}
	}
	if err != nil || !free(m.cfg.Port) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return err
		}
		m.cfg.Port = ln.Addr().(*net.TCPAddr).Port
		ln.Close()
		if err := m.save(); err != nil {
			return err
		}
	}
	if err := e.spawn(exe, []string{"run", "-dir", m.dir}, m.path("esme.log")); err != nil {
		return err
	}
	for range 200 {
		if _, ok, _ := m.running(); ok {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("the journal did not start in 10 seconds: %s says why", m.path("esme.log"))
}

func free(port int) bool {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return false
	}
	ln.Close()
	return true
}

// stop останавливает работающую службу и ждёт, пока порт освободится.
func (m *me) stop() error {
	req, err := http.NewRequest(http.MethodPost, m.address()+"/esme/stop", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+m.token)
	// Обрыв — ещё не отказ: служба могла кончиться сама (poll) в тот же миг.
	resp, err := local.Do(req)
	if err == nil {
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return errOther
		}
		err = errors.New("the journal did not stop in 10 seconds")
	}
	for range 200 {
		if free(m.cfg.Port) {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return err
}
