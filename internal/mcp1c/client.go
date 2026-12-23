package mcp1c

// Вызовы HTTP-сервиса расширения «Улики» в 1С (experiments/1c-journal/ext,
// HTTPServices/Ули_Агент; DECISIONS, п. 73): /self, /schema, /query,
// /action, /status/{id}, /fence/{id}. Ответы — JSON; ошибка 1С — {"error"}.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"time"
)

// maxAnswer — больше стольких байт ответа 1С сервер не читает: строки query
// ограничены пределом, а ответ без предела — память сервера.
const maxAnswer = 16 << 20

// lostError — до 1С не дошли или её ответа нет: сеть, тайм-аут, ответ не
// JSON (обрыв сеанса, перегрузка веб-сервера). Что сделано с посланным,
// отсюда не известно, кроме одного: unsent — соединения с 1С не было вовсе, и
// запрос не ушёл.
type lostError struct {
	err    error
	unsent bool
}

func (e *lostError) Error() string { return e.err.Error() }
func (e *lostError) Unwrap() error { return e.err }

// client — HTTP-сервис расширения одной базы 1С.
type client struct {
	base           string // корень сервиса (…/hs/es), без «/» в конце
	user, password string
	http           *http.Client
}

// call — запрос method к path сервиса с телом body (nil — без тела), ответ —
// в out. Ошибка 1С с кодом 4xx (400, 401, 403 с {"error"}) — обычная ошибка с
// её текстом; 404 и 409 — ответ в out, как 200; код — первым значением.
// Ответа сервиса нет или он не его (не JSON, 5xx, не прочитан целиком, не
// разобрать) — lostError.
func (c *client) call(ctx context.Context, timeout time.Duration, method, path string, body, out any) (int, error) {
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	var rd io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		rd = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rd)
	if err != nil {
		return 0, err
	}
	req.SetBasicAuth(c.user, c.password)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
	}
	connected := false
	req = req.WithContext(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { connected = true }}))
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, &lostError{fmt.Errorf("1C did not answer: %w", err), !connected}
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusSwitchingProtocols {
		// Вместо тела net/http отдаёт само соединение, и срок запроса на его
		// чтение не действует: вызов висел бы вечно, а с ним — замок действий
		// агента и остановка сервера (P-955).
		return resp.StatusCode, &lostError{err: errors.New("1C answered 101 and went over to another protocol, which is no answer")}
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err != nil {
		return resp.StatusCode, &lostError{err: fmt.Errorf("the answer of 1C broke off: %w", err)}
	}
	if len(data) > maxAnswer {
		// Ответ не прочитан целиком — это не ответ: о действии он мог
		// говорить что угодно (разбор 06.12).
		return resp.StatusCode, &lostError{err: fmt.Errorf("1C answered more than %d bytes, and the answer was not read", maxAnswer)}
	}
	var e struct {
		Error string `json:"error"`
	}
	isJSON := json.Unmarshal(data, &e) == nil
	switch {
	case resp.StatusCode == http.StatusUnauthorized:
		return resp.StatusCode, fmt.Errorf("1C did not accept the server's user %q (401): check user and password in the server's config", c.user)
	case !isJSON:
		// Не JSON — ответил не сервис (веб-сервер, обрыв сеанса 1С, предел
		// соединений): дошло ли до сервиса посланное, не известно.
		return resp.StatusCode, &lostError{err: fmt.Errorf("1C answered %d without the service's JSON: %s", resp.StatusCode, short(data))}
	case resp.StatusCode/100 != 2 && resp.StatusCode/100 != 4:
		// 5xx (и 1xx, 3xx) с JSON — тоже не решение сервиса о посланном:
		// так отвечают API-шлюзы и прокси перед веб-сервером 1С ({"message":
		// "upstream timeout"}), когда 1С ещё работает, а сам сервис на
		// действие 5xx не отвечает. Раньше это шло как ошибка 1С — исход
		// failed без fence, хотя 1С могла зафиксировать (разбор 06.12).
		return resp.StatusCode, &lostError{err: fmt.Errorf("1C answered %d: %s", resp.StatusCode, or(e.Error, short(data)))}
	case resp.StatusCode == http.StatusForbidden:
		return resp.StatusCode, fmt.Errorf("1C refused (403): %s", or(e.Error, "the server's user has no right to this"))
	case resp.StatusCode >= 400 && resp.StatusCode != http.StatusNotFound && resp.StatusCode != http.StatusConflict:
		return resp.StatusCode, fmt.Errorf("1C: %s", or(e.Error, http.StatusText(resp.StatusCode)))
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			// JSON, но не ответ сервиса (иные поля, иные типы): что с
			// посланным, из него не узнать.
			return resp.StatusCode, &lostError{err: fmt.Errorf("1C answered %d with JSON that is not the service's answer: %v", resp.StatusCode, err)}
		}
	}
	return resp.StatusCode, nil
}

// self — кто вошёл в 1С по настройкам сервера и какие уровни событий пишет
// журнал регистрации базы (LogLevels: error, warning, information, note; nil
// — расширение старое и уровни не называет).
type self struct {
	Service     string   `json:"service"`
	Version     string   `json:"version"`
	User        string   `json:"user"`
	Admin       bool     `json:"admin"`
	Interactive bool     `json:"interactive"`
	Roles       []string `json:"roles"`
	LogLevels   []string `json:"log_levels"`
}

func (c *client) self(ctx context.Context, timeout time.Duration) (self, error) {
	var s self
	_, err := c.call(ctx, timeout, http.MethodGet, "/self", nil, &s)
	if err == nil && s.Service != "evidencestore-1c" {
		err = fmt.Errorf("%s is not the service of the evidencestore extension of 1C (service %q)", c.base, s.Service)
	}
	return s, err
}

// Change — что действие изменило в 1С (ответ /action).
type Change struct {
	Op           string `json:"op"`
	Type         string `json:"type"`
	Ref          string `json:"ref"`
	Presentation string `json:"presentation,omitempty"`
}

// answer — ответ /action, /status и /fence: чем кончилось действие.
type answer struct {
	ActionID string   `json:"action_id"`
	Outcome  string   `json:"outcome"` // committed, refused, failed; у /status и /fence — committed, fenced, none
	Rows     int      `json:"rows"`
	Budget   *int     `json:"budget,omitempty"`
	Changes  []Change `json:"changes,omitempty"`
	Error    string   `json:"error,omitempty"`
}

// action — действие одной транзакцией 1С. 409 — номер уже занят (повтор или
// закрыт fence): ответ — чем кончилось то действие.
func (c *client) action(ctx context.Context, timeout time.Duration, req any) (answer, int, error) {
	var a answer
	code, err := c.call(ctx, timeout, http.MethodPost, "/action", req, &a)
	return a, code, err
}

// fence закрывает номер действия: не начавшееся с ним действие уже не
// начнётся. Ответ — чем кончилось действие: committed или fenced (не было и
// не будет).
func (c *client) fence(ctx context.Context, timeout time.Duration, id string) (answer, error) {
	var a answer
	_, err := c.call(ctx, timeout, http.MethodPost, "/fence/"+url.PathEscape(id), nil, &a)
	switch {
	case err != nil:
	case a.ActionID != id:
		err = fmt.Errorf("1C answered the fence of %s about the action %q", id, a.ActionID)
	case a.Outcome != "committed" && a.Outcome != "fenced":
		err = fmt.Errorf("1C answered the fence of %s with the outcome %q", id, a.Outcome)
	}
	return a, err
}

func short(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	return s
}

func or(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// lost — ошибка значит, что ответа 1С нет (lostError).
func lost(err error) bool {
	var l *lostError
	return errors.As(err, &l)
}

// unsent — соединения с 1С не было, и посланное до неё не дошло (lostError).
func unsent(err error) bool {
	var l *lostError
	return errors.As(err, &l) && l.unsent
}
