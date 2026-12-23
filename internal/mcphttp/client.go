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
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
)

const (
	// maxAnswer — больше стольких байт ответа сервер не читает: ответ без
	// предела — память сервера. maxValues — и столько значений в нём, не
	// больше: мелкие поля в памяти занимают в десятки раз больше своего
	// текста, и ответ в пять мегабайт занял бы сотни (сжатый — и в шесть
	// килобайт).
	maxAnswer = 4 << 20
	maxValues = 100_000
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

// keyLike — часть пути base_url похожа на ключ: длинная, из букв и цифр
// вперемешку. Ключ, вписанный в адрес прямо, а не именем из secrets, сервер
// работать заставит, но показывать его не станет.
func keyLike(part string) bool {
	return len(part) >= 12 && strings.ContainsFunc(part, unicode.IsDigit) && strings.ContainsFunc(part, unicode.IsLetter)
}

// rawKeys — ключи, вписанные прямо в base_url.
func (a Address) rawKeys() []string {
	_, rest, _ := strings.Cut(a.BaseURL, "://")
	parts := strings.Split(rest, "/")
	return slices.DeleteFunc(parts[1:], func(p string) bool { return !keyLike(p) || hole.MatchString(p) })
}

// Text — адрес для -check: ключ, вписанный прямо в него, закрыт. raw — он там
// есть, и место ему — в файле.
func (a Address) Text() (text string, raw bool) {
	text = a.BaseURL
	for _, k := range a.rawKeys() {
		text, raw = strings.ReplaceAll(text, "/"+k, "/"+hidden), true
	}
	return text, raw
}

// fingerprint — отпечаток того, какая это система: адрес и значения, не ключи.
// По нему оборванное изменение не выясняют у другого портала (settle.go).
func (a Address) fingerprint() string {
	h := sha256.New()
	fmt.Fprintf(h, "%q", strings.TrimRight(a.BaseURL, "/"))
	for _, name := range sortedKeys(a.Values) {
		fmt.Fprintf(h, " %q %q", name, a.Values[name])
	}
	return hex.EncodeToString(h.Sum(nil)[:16])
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
	known []string          // ключи, которые сервер читал, в каждом виде (forms)
	hide  *strings.Replacer // вычёркивает их (clean); nil — ключей ещё не было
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
	// Clone приносит и список протоколов TLS, а в нём h2: сервер, который
	// HTTP/2 умеет, выбрал бы его, и на запрос по HTTP/1.1 пришёл бы ответ
	// кадрами HTTP/2. Умеют его почти все облачные системы.
	if tr.TLSClientConfig == nil {
		tr.TLSClientConfig = new(tls.Config)
	}
	tr.TLSClientConfig.NextProtos = []string{"http/1.1"}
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
		c.remember(s)
	}
	return out, nil
}

// hidden — на месте ключа в чужом тексте.
const hidden = "[hidden: the server's key]"

// remember запоминает ключ, чтобы вычёркивать его из всего, что пришло от
// системы, — и после того, как его сменили: система может помнить прежний.
func (c *client) remember(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if slices.Contains(c.known, key) {
		return
	}
	for _, form := range []string{key, url.PathEscape(key), url.QueryEscape(key)} {
		for _, f := range []string{form, lowerEscapes(form)} {
			if !slices.Contains(c.known, f) {
				c.known = append(c.known, f)
			}
		}
	}
	// Длинный — раньше: у ключа, который начинается с другого, иначе остался бы
	// хвост.
	slices.SortStableFunc(c.known, func(a, b string) int { return len(b) - len(a) })
	var pairs []string
	for _, f := range c.known {
		pairs = append(pairs, f, hidden)
	}
	c.hide = strings.NewReplacer(pairs...)
}

// lowerEscapes — %2F строчными: %2f; так адреса пишет не только Go.
var escapeRE = regexp.MustCompile(`%[0-9A-F]{2}`)

func lowerEscapes(s string) string { return escapeRE.ReplaceAllStringFunc(s, strings.ToLower) }

// clean вычёркивает из текста системы или net/http ключи сервера, в том числе
// записанные как в адресе.
func (c *client) clean(s string) string {
	c.mu.Lock()
	hide := c.hide
	c.mu.Unlock()
	if hide == nil {
		return s
	}
	return hide.Replace(s)
}

// cleanAll — clean для каждого значения ответа: строки, имени поля и числа
// (ключ бывает и из одних цифр).
func (c *client) cleanAll(v any) any {
	switch x := v.(type) {
	case string:
		return c.clean(x)
	case json.Number:
		if s := c.clean(x.String()); s != x.String() {
			return s
		}
	case map[string]any:
		for k, part := range x {
			part = c.cleanAll(part)
			if name := c.clean(k); name != k {
				delete(x, k)
				k = name
			}
			x[k] = part
		}
	case []any:
		for i := range x {
			x[i] = c.cleanAll(x[i])
		}
	}
	return v
}

// answer — ответ системы: код и разобранный JSON. notJSON — сколько байт в
// теле, которое не JSON; само оно никуда не идёт: в странице или в оборванном
// ответе может быть и вся запись, с полями, которых агенту не показывают, и
// ключ в любом виде. body == nil и notJSON == 0 — тела нет.
//
// stranger — ключ не принят, и система ответила как незнакомцу («заголовок:
// значение», key_refused): тело тогда не читается. Пустой список и «такой записи
// нет» в нём значат «тебе её не видно» (P-992).
type answer struct {
	code     int
	body     any
	notJSON  int
	stranger string
}

// stranger — каким заголовком ответа h система сказала, что ключ не принят; ""
// — не сказала.
func (d *Description) stranger(h http.Header) string {
	for _, name := range sortedKeys(d.keyRefused) {
		for _, line := range h.Values(name) {
			for v := range strings.SplitSeq(line, ",") {
				if v = strings.TrimSpace(v); slices.ContainsFunc(d.keyRefused[name], func(x string) bool { return strings.EqualFold(x, v) }) {
					return name + ": " + v
				}
			}
		}
	}
	return ""
}

// notAccepted — слова об ответе незнакомцу (stranger).
func (a answer) notAccepted(system string) error {
	return fmt.Errorf("%s did not accept the key of this server (%s) and answered as to a stranger (%d), so what it said means nothing. Tell the person who runs the server", system, a.stranger, a.code)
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
	if resp.StatusCode == http.StatusSwitchingProtocols {
		// Вместо тела net/http отдаёт само соединение, и срок запроса на его
		// чтение не действует: молчащая система держала бы вызов вечно, а с ним
		// замок действий агента и остановку сервера.
		return answer{}, errors.New("it answered 101 and went over to another protocol, which is no answer")
	}
	if who := c.d.stranger(resp.Header); who != "" {
		return answer{code: resp.StatusCode, stranger: who}, nil
	}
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
	if n := values(data); n > maxValues {
		return answer{}, fmt.Errorf("the answer (%d) has %d values or more, and at most %d are taken", resp.StatusCode, n, maxValues)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&a.body); err != nil || dec.InputOffset() != int64(len(data)) {
		a.body, a.notJSON = nil, len(data)
		return a, nil
	}
	a.body = c.cleanAll(a.body)
	return a, nil
}

// values — сколько значений в тексте JSON, до разбора: запятые и открытые
// скобки вне строк.
func values(data []byte) int {
	n, inString := 1, false
	for i := 0; i < len(data); i++ {
		switch c := data[i]; {
		case inString && c == '\\':
			i++
		case c == '"':
			inString = !inString
		case !inString && (c == ',' || c == '[' || c == '{'):
			n++
		}
	}
	return n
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
		if s, ok := t.fillText(v, in); ok {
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
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(t.fill(t.request.body, in)); err != nil {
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
