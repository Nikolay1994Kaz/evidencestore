package llmgate

// СОЕДИНЕНИЕ С МОДЕЛЬЮ: ОДИН ПОВТОР И ТОЧНОЕ СЛОВО О НЕУДАЧЕ.
//
// Транспорт Go на все случаи отвечает одной ошибкой, а шлюзу надо знать, чья
// она (fault):
//   - noConnection — соединения с моделью нет: имя, порт, TLS, прокси. Это видно
//     по одному запросу, и со всяким другим будет то же;
//   - brokeOff — соединение было, а ответа нет: оборвалось раньше заголовков, или
//     вышел срок попытки (limit). О сети это не говорит ничего: соединение могло
//     быть старше её беды;
//   - notSent — запрос не ушёл, и дело в нём самом: заголовок с негодным знаком,
//     заголовки длиннее, чем берёт модель, отказ посредника. О модели такая
//     неудача не говорит ничего.
//
// ПОВТОР. API закрывает простаивающее соединение, когда ему нужно, и запрос,
// попавший на этот миг, теряется при живом API (P-1067). Оборвалось на
// соединении из запаса раньше первого байта ответа — запрос уходит ещё раз, по
// новому соединению. Один раз: сам транспорт Go, если сказать ему, что запрос
// можно повторять, шлёт его по каждому соединению из запаса, пока не кончатся,
// — до 65 раз на один вопрос (P-1092). Запрос, который HTTP/2 не принял
// (GOAWAY, REFUSED_STREAM), транспорт повторяет сам: для этого ему нужен
// GetBody (pass).
//
// Бывает, что соединение умерло раньше, чем запрос по нему ушёл (P-1131):
// HTTP/1.1 — закрытие пришло тем же мигом, HTTP/2 — соединение открыли для того,
// кто не дождался, и закрылось оно ни разу не послужив: Go отдаёт такое
// следующему запросу нарочно. Говорит транспорт об этом десятком разных ошибок,
// поэтому узнаём обратное — негодный запрос (crooked), остальное — обрыв.
//
// УШЁЛ ЛИ ЗАПРОС (exchange.left; P-1068) — вопрос другой: fault говорит о последнем
// соединении, а личное могло уйти и по первому. Начали писать запрос хоть в одно —
// он мог дойти.

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync/atomic"
)

// fault — почему на запрос не пришло и заголовков ответа.
type fault int

const (
	notSent fault = iota
	noConnection
	brokeOff
)

// wireError — отказ транспорта с тем, чей он.
type wireError struct {
	err   error
	fault fault
}

func (e *wireError) Error() string { return e.err.Error() }
func (e *wireError) Unwrap() error { return e.err }

// faultOf — чей отказ err. Ошибка не от транспорта — посредника (ReverseProxy):
// запрос не ушёл.
func faultOf(err error) fault {
	if e := (*wireError)(nil); errors.As(err, &e) {
		return e.fault
	}
	return notSent
}

// wire — транспорт шлюза к моделям: облаку и своей.
type wire struct {
	pool http.RoundTripper
	// fresh — тот же транспорт, но каждый запрос — по новому соединению; nil —
	// транспорт чужой (тесты): повторять нечем.
	fresh http.RoundTripper
	log   *slog.Logger
}

func newWire(t http.RoundTripper, log *slog.Logger) *wire {
	w := &wire{pool: t, log: log}
	if tr, ok := t.(*http.Transport); ok {
		fresh := tr.Clone()
		fresh.DisableKeepAlives = true
		w.fresh = fresh
	}
	return w
}

// RoundTrip — запрос к модели, с одним повтором. Отказ — всегда *wireError.
func (w *wire) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, stale, err := send(w.pool, req)
	if err == nil || !stale || w.fresh == nil || req.Context().Err() != nil {
		return resp, err
	}
	again := req.Clone(req.Context())
	if req.Body != nil && req.Body != http.NoBody {
		if req.GetBody == nil {
			return nil, err
		}
		body, bodyErr := req.GetBody()
		if bodyErr != nil {
			return nil, err
		}
		again.Body = body
	}
	w.log.Info("a connection to a model closed under a request: it is sent once more over a new one", "host", req.URL.Host, "err", err)
	resp, _, err = send(w.fresh, again)
	return resp, err
}

// send — одна попытка. stale — отказало соединение из запаса, и ни байта ответа
// по нему не пришло.
func send(t http.RoundTripper, req *http.Request) (resp *http.Response, stale bool, err error) {
	var sought, dialed, got, old, two, wrote, left, answered atomic.Bool
	ctx := httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
		// Транспорт берёт соединение и ещё раз: в счёт идёт последнее. HTTP/1.1 —
		// когда по первому не ушло ни байта; HTTP/2 — и когда запрос ушёл, а сервер
		// вернул его непринятым: дойти он успел.
		GetConn: func(string) {
			if two.Load() && wrote.Load() {
				left.Store(true)
			}
			sought.Store(true)
			dialed.Store(false)
			got.Store(false)
			wrote.Store(false)
			answered.Store(false)
		},
		ConnectStart: func(string, string) { dialed.Store(true) },
		// Reused — «по нему уже ходил запрос»: открытое для другого и ни разу не
		// послужившее — тоже из запаса.
		GotConn: func(i httptrace.GotConnInfo) {
			got.Store(true)
			old.Store(i.Reused || !dialed.Load())
			c, _ := i.Conn.(*tls.Conn)
			two.Store(c != nil && c.ConnectionState().NegotiatedProtocol == "h2")
		},
		WroteHeaders:         func() { wrote.Store(true) },
		GotFirstResponseByte: func() { answered.Store(true) },
	})
	ex, _ := ctx.Value(exchangeKey{}).(*exchange)
	if ex != nil {
		ex.tries++
	}
	resp, err = t.RoundTrip(req.WithContext(ctx))
	if ex != nil && (err == nil || left.Load() || wrote.Load()) {
		ex.left = true
	}
	if err == nil {
		return resp, false, nil
	}
	f := notSent
	switch {
	case wrote.Load():
		f = brokeOff
	case sought.Load() && !got.Load():
		f = noConnection
	case context.Cause(ctx) == errTrial: // срок вышел раньше, чем нашлось место в общем соединении
		f = brokeOff
	case got.Load() && ctx.Err() == nil && !crooked(err): // соединение умерло раньше
		f = brokeOff
	}
	return nil, f == brokeOff && old.Load() && !answered.Load(), &wireError{err, f}
}

// crooked — запрос не ушёл, потому что негоден сам: HTTP/2 не взялся писать его
// заголовки. Своего типа у этих ошибок нет, только слова.
func crooked(err error) bool {
	s := err.Error()
	return strings.HasPrefix(s, "http2: invalid ") || strings.HasPrefix(s, "http2: request header list larger ")
}

// reach — есть ли соединение с адресом u: HEAD по новому соединению, без данных,
// ключей и имени отправителя, тем же транспортом (через тот же прокси), что и
// запросы. Открылось — есть, и ответа на HEAD шлюз не ждёт: бывает API, которое
// на него молчит, а на вопросы отвечает.
func (w *wire) reach(ctx context.Context, u *url.URL) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var got atomic.Bool
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) {
		got.Store(true)
		cancel()
	}})
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, u.Scheme+"://"+u.Host+"/", nil)
	if err != nil {
		return err
	}
	t := w.fresh
	if t == nil {
		t = w.pool
	}
	resp, err := t.RoundTrip(req)
	if err == nil {
		resp.Body.Close()
		return nil
	}
	if got.Load() {
		return nil
	}
	return err
}
