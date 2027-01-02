package showcase

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
	"github.com/Nikolay1994Kaz/evidencestore/internal/view"
)

// Site — страница руководителя над журналом офиса: сервер страницы — тот же, что в esview.
type Site struct {
	mu     sync.Mutex
	office *Office
	index  *view.Index
	acts   *view.Actions
	server *view.Server
	now    func() time.Time
	read   time.Time
}

// NewSite открывает офис в папке dir и читает его журнал.
func NewSite(dir string, now func() time.Time, english bool) (*Site, error) {
	o, err := Open(dir, now(), english)
	if err != nil {
		return nil, err
	}
	s := &Site{office: o, now: now}
	quiet := slog.New(slog.DiscardHandler)
	cfg := o.Index()
	cfg.Now = now
	if s.index, err = view.New(cfg); err != nil {
		return nil, err
	}
	if s.acts, err = view.NewActions(view.ActionsConfig{Sources: o.Actions(), Now: now}); err != nil {
		return nil, err
	}
	list, err := users.Load(o.Users(), users.Options{Service: "view", Log: quiet})
	if err != nil {
		return nil, err
	}
	if s.server, err = view.NewServerWith(s.index, view.ServerConfig{Users: list, Actions: s.acts, GatewayService: "llm", OwnJournal: true, Log: quiet}); err != nil {
		return nil, err
	}
	return s, s.poll()
}

// poll дописывает в журнал то, что в офисе уже случилось, и читает новое.
func (s *Site) poll() error {
	s.read = s.now()
	return errors.Join(s.office.Advance(s.read), s.index.Poll(), s.acts.Poll())
}

// ServeHTTP отвечает как esview: перед ответом читает новое, но не чаще раза в секунду.
func (s *Site) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	if s.now().Sub(s.read) >= time.Second {
		if err := s.poll(); err != nil {
			s.mu.Unlock()
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}
	s.mu.Unlock()
	s.server.ServeHTTP(w, r)
}

// Forge подменяет запись: в файле шлюза появляется новый вопрос, в котором после подписи
// изменили слова. Отдаёт номер запроса.
func (s *Site) Forge() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	o, now := s.office, s.now()
	if err := o.Advance(now); err != nil {
		return "", err
	}
	o.n++
	req := fmt.Sprintf("f0%014x", o.n)
	was, now2 := o.say(tr{"Отправь клиенту прайс со скидкой 5 %", "Send the customer the price list with a 5% discount"}), o.say(tr{"Отправь клиенту прайс со скидкой 50 %", "Send the customer the price list with a 50% discount"})
	body, err := json.Marshal(m{"req": req, "token_id": sum("showcase ivanov")[:12], "client": m{"name": claude.client, "version": claude.version}, "route": claude.route, "api": claude.api, "upstream": claude.upstream,
		"path": "/v1/messages", "model": claude.model, "stream": true, "prompt": was, "messages": 1, "bytes": 4100, "sha256": sum(req), "checked": true})
	if err != nil {
		return "", err
	}
	line, err := o.gate.s.Sign(gateway.Draft{Time: now, Action: "ivanov", Step: "request", Body: body})
	if err != nil {
		return "", err
	}
	changed := bytes.Replace(line, []byte(was), []byte(now2), 1)
	if bytes.Equal(changed, line) {
		return "", errors.New("showcase: nothing to forge in the line")
	}
	f, err := os.OpenFile(o.gate.file, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return "", err
	}
	_, err = f.Write(append(changed, '\n'))
	return req, errors.Join(err, f.Close(), s.index.Poll())
}
