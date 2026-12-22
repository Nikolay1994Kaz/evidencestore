package mcphttp

// ЗАПРОСЫ К СИСТЕМЕ. Адрес и ключи — только здесь, на сервере: ни агенту, ни в
// квитанцию, ни в журнал они не идут — и тогда, когда их называет ошибка
// net/http (в адресе вебхука Битрикс24 лежит ключ) или сама система в ответе.
//
// Запрос уходит один раз: на своём соединении, без перенаправлений. По
// соединению, которое уже послужило, net/http повторяет часть запросов сам, —
// а повторить изменение значит сделать его дважды.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
)

const (
	// maxAnswer — больше стольких байт ответа сервер не читает: ответ без
	// предела — память сервера.
	maxAnswer = 4 << 20
	// minSecret — ключ короче не берётся: его не вычеркнуть из ответа, не
	// испортив в нём обычных чисел и слов.
	minSecret = 8
	// maxErrorText — знаков из ответа системы в тексте ошибки.
	maxErrorText = 500
)

// Address — система, как её называют настройки сервера: адрес и значения,
// которых в файле описания нет.
type Address struct {
	// BaseURL — корень API: https://example.amocrm.ru. В пути можно назвать
	// ключ: https://example.bitrix24.kz/rest/1/{webhook}.
	BaseURL string
	// Secrets — имя → файл с ключом: читается на каждый запрос, и новый ключ
	// действует без перезапуска. Values — имя → значение, которое не тайна
	// (номер организации).
	Secrets, Values map[string]string
}

// Check сверяет адрес и значения с тем, чего ждёт описание d: https (или этот
// компьютер), подстановки только в пути, каждое имя задано один раз и кому-то
// нужно.
func (a Address) Check(d *Description) error {
	var errs []error
	u, err := url.Parse(hole.ReplaceAllString(a.BaseURL, "x"))
	switch {
	case a.BaseURL == "":
		errs = append(errs, errors.New("base_url: the address of the system's API, such as https://example.amocrm.ru"))
	case err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http":
		errs = append(errs, errors.New("base_url: an address such as https://example.amocrm.ru"))
	case u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(u.Path, "{}"):
		errs = append(errs, errors.New("base_url: no user, no ? and no # in it; a key goes into the path as {name} of a secret, or into a header of the description"))
	case u.Scheme == "http" && !loopback(u.Hostname()):
		errs = append(errs, errors.New("base_url: the key of the system and its data go over it, so it must be https (or an address of this machine)"))
	default:
		if host, _, _ := strings.Cut(strings.SplitN(a.BaseURL, "://", 2)[1], "/"); hole.MatchString(host) {
			errs = append(errs, errors.New("base_url: {name} may stand in the path only, not in the name of the host"))
		}
	}
	needs := slices.Concat(d.needs, holes(a.BaseURL))
	slices.Sort(needs)
	for _, name := range slices.Compact(needs) {
		_, secret := a.Secrets[name]
		_, value := a.Values[name]
		switch {
		case secret && value:
			errs = append(errs, fmt.Errorf("%s is both in secrets and in values: keep one", name))
		case !secret && !value:
			errs = append(errs, fmt.Errorf(`secrets.%s: the description needs it: name the file with it, or put it into values if it is not a secret`, name))
		}
	}
	for _, name := range sortedKeys(a.Secrets) {
		if !slices.Contains(needs, name) {
			errs = append(errs, fmt.Errorf("secrets.%s: neither the description nor base_url uses it", name))
		}
	}
	for _, name := range sortedKeys(a.Values) {
		if !slices.Contains(needs, name) {
			errs = append(errs, fmt.Errorf("values.%s: neither the description nor base_url uses it", name))
		}
		if err := checkHeaderValue(a.Values[name]); err != nil {
			errs = append(errs, fmt.Errorf("values.%s: %w", name, err))
		}
	}
	return errors.Join(errs...)
}

func loopback(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || ip != nil && ip.IsLoopback()
}

// checkHeaderValue — значение годится в заголовок и в адрес.
func checkHeaderValue(s string) error {
	switch {
	case s == "":
		return errors.New("it is empty")
	case strings.ContainsFunc(s, func(c rune) bool { return c < ' ' || c > '~' }):
		return errors.New("it has a line break, a control character or a letter outside ASCII")
	}
	return nil
}

// readSecret — ключ из файла; пробелы и перевод строки по краям (echo, Блокнот)
// — не его часть.
func readSecret(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	s := strings.TrimFunc(strings.TrimPrefix(string(data), "\ufeff"), unicode.IsSpace)
	if err := checkHeaderValue(s); err != nil {
		return "", fmt.Errorf("%s: %w", path, err)
	}
	if len(s) < minSecret {
		return "", fmt.Errorf("%s: %d characters: a key this short cannot be kept out of the answers; if it is not a secret, put it into values", path, len(s))
	}
	return s, nil
}

// CheckSecret — годится ли файл с ключом: читается, не пуст, не короче, чем
// нужно, чтобы вычеркнуть ключ из чужого текста. Самого ключа в ошибке нет.
func CheckSecret(path string) error {
	_, err := readSecret(path)
	return err
}

// client — запросы к одной системе.
type client struct {
	addr  Address
	http  *http.Client
	agent string // User-Agent
	d     *Description

	mu    sync.Mutex
	known []string // ключи, которые сервер читал: их и вычёркивает clean
}

// transport — соединения к системе: своё на каждый запрос и только HTTP/1.1 —
// и тот и другой запрещают net/http повторять запрос самому. tr — настройки
// TLS и прокси того, кто собирает сервер; nil — обычные.
func transport(tr *http.Transport) *http.Client {
	if tr == nil {
		tr = http.DefaultTransport.(*http.Transport)
	}
	tr = tr.Clone()
	tr.DisableKeepAlives = true
	tr.ForceAttemptHTTP2 = false
	tr.Protocols = new(http.Protocols)
	tr.Protocols.SetHTTP1(true)
	return &http.Client{Transport: tr,
		// Перенаправление — не ответ системы: идти за ним — значит унести ключ
		// и изменение туда, куда настройки не велели.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// values — значения подстановок сервера: ключи — из файлов, сейчас.
func (c *client) values() (map[string]string, error) {
	out := map[string]string{}
	for name, v := range c.addr.Values {
		out[name] = v
	}
	for _, name := range sortedKeys(c.addr.Secrets) {
		s, err := readSecret(c.addr.Secrets[name])
		if err != nil {
			return nil, fmt.Errorf("the key of the system (secrets.%s) could not be read: %w", name, err)
		}
		out[name] = s
		c.mu.Lock()
		if !slices.Contains(c.known, s) {
			c.known = append(c.known, s)
		}
		c.mu.Unlock()
	}
	return out, nil
}

// hidden — на месте ключа в чужом тексте.
const hidden = "[hidden: the server's key]"

// clean вычёркивает из текста системы или net/http ключи сервера, в том числе
// записанные как в адресе.
func (c *client) clean(s string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, k := range c.known {
		for _, form := range []string{k, url.PathEscape(k), url.QueryEscape(k)} {
			s = strings.ReplaceAll(s, form, hidden)
		}
	}
	return s
}

// cleanAll — clean для каждой строки ответа, имён полей тоже.
func (c *client) cleanAll(v any) any {
	switch x := v.(type) {
	case string:
		return c.clean(x)
	case map[string]any:
		out := make(map[string]any, len(x))
		for k := range x {
			out[c.clean(k)] = c.cleanAll(x[k])
		}
		return out
	case []any:
		for i := range x {
			x[i] = c.cleanAll(x[i])
		}
	}
	return v
}

// answer — ответ системы: код и разобранный JSON. body == nil и пустой text —
// тела нет; text — начало тела, которое не JSON.
type answer struct {
	code int
	body any
	text string
}

// notSentError — запрос не ушёл: соединения не было, и система о нём не знает.
type notSentError struct{ err error }

func (e *notSentError) Error() string { return e.err.Error() }
func (e *notSentError) Unwrap() error { return e.err }

func notSent(err error) bool {
	var e *notSentError
	return errors.As(err, &e)
}

// do — один запрос инструмента t со значениями in и его ответ, не дольше
// timeout. Ошибка — ответа нет; notSentError — запрос и не ушёл.
func (c *client) do(ctx context.Context, timeout time.Duration, t *tool, in input) (answer, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := c.request(ctx, t, in)
	if err != nil {
		return answer{}, &notSentError{err}
	}
	connected := false
	req = req.WithContext(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { connected = true }}))
	resp, err := c.http.Do(req)
	if err != nil {
		if err = errors.New(c.clean(cause(err))); !connected {
			return answer{}, &notSentError{err}
		}
		return answer{}, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err != nil {
		return answer{}, fmt.Errorf("the answer (%d) broke off: %s", resp.StatusCode, c.clean(cause(err)))
	}
	if len(data) > maxAnswer {
		return answer{}, fmt.Errorf("the answer (%d) is longer than %d bytes, and it was not read", resp.StatusCode, maxAnswer)
	}
	a := answer{code: resp.StatusCode}
	data = bytes.TrimSpace(bytes.TrimPrefix(data, []byte("\ufeff")))
	if len(data) == 0 {
		return a, nil
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&a.body); err != nil || dec.InputOffset() != int64(len(data)) {
		// Сперва вычеркнуть ключ, потом укоротить: иначе обрезанный посередине
		// ключ остался бы в тексте.
		a.body, a.text = nil, oneLine(c.clean(strings.ToValidUTF8(string(data), "\ufffd")))
		return a, nil
	}
	a.body = c.cleanAll(a.body)
	return a, nil
}

// cause — почему нет ответа, без адреса: *url.Error кладёт его в текст
// целиком, а в нём может быть ключ.
func cause(err error) string {
	var u *url.Error
	if errors.As(err, &u) {
		err = u.Err
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "no answer in time"
	}
	return err.Error()
}

// request собирает запрос. Ошибки — о значениях агента или о ключах сервера:
// до системы ничего не дошло.
func (c *client) request(ctx context.Context, t *tool, in input) (*http.Request, error) {
	own, err := c.values()
	if err != nil {
		return nil, err
	}
	path, err := t.fillPath(in)
	if err != nil {
		return nil, err
	}
	q := url.Values{}
	for k, v := range t.request.query {
		if s, _, ok := t.fillText(v, in); ok {
			q.Set(k, s)
		}
	}
	base := hole.ReplaceAllStringFunc(strings.TrimRight(c.addr.BaseURL, "/"), func(h string) string { return url.PathEscape(own[h[1:len(h)-1]]) })
	addr := base + "/" + path
	if len(q) > 0 {
		addr += "?" + q.Encode()
	}
	var body io.Reader = http.NoBody
	if t.request.body != nil {
		filled, _, _ := t.fill(t.request.body, in)
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(filled); err != nil {
			return nil, fmt.Errorf("the body of the request: %w", err)
		}
		body = &b
	}
	req, err := http.NewRequestWithContext(ctx, t.request.method, addr, body)
	if err != nil {
		return nil, errors.New("the address of the request is not a valid one: check base_url of the server and the path of the description")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.agent)
	if t.request.body != nil {
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
	}
	for _, headers := range []map[string]string{c.d.headers, t.request.headers} {
		for k, v := range headers {
			req.Header.Set(k, hole.ReplaceAllStringFunc(v, func(h string) string {
				if name := h[1 : len(h)-1]; name != argVersion {
					return own[name]
				}
				s, _ := text(in.version)
				return s
			}))
		}
	}
	return req, nil
}
