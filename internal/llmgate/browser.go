package llmgate

// Что человек отправил в чат ИИ из браузера (ChatGPT, Claude, Gemini,
// DeepSeek, Copilot): расширение браузера (internal/browserext/extension) видит текст и
// приложенные файлы на странице сайта в миг отправки и шлёт их сюда с личным
// токеном человека (DECISIONS, п. 123). Шлюз пишет пару квитанций, как о
// вопросе по телеметрии (telemetry.go): квитанцию запроса — с текстом и
// файлами, квитанцию ответа — сразу, без текста ответа: сайт отвечает
// человеку, а не шлюзу. Остановить или увести такой вопрос шлюз не может —
// только записать и отметить найденное.

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// BrowserPrefix и BrowserSent — где шлюз принимает события расширения.
	BrowserPrefix = "/browser/"
	BrowserSent   = "/browser/v1/sent"
	// BrowserRoute — маршрут шлюза в квитанциях из браузера; маршрутом с этим
	// именем быть не может (CheckRoutes).
	BrowserRoute = "/browser"
	// SeenByBrowser — SeenNote.By у квитанций из браузера.
	SeenByBrowser = "browser"
	// maxBrowserBody — предел события: текст и начала текстовых файлов.
	maxBrowserBody = 8 << 20
	// maxBrowserFiles — файлов в событии не больше.
	maxBrowserFiles = 20
	// maxBrowserTokens — лексем JSON в событии не больше: у настоящего —
	// десяток полей и до 20 файлов по семь, меньше четырёхсот.
	maxBrowserTokens = 1024
	// maxFileText — начало текстового файла, которое шлюз проверяет.
	maxFileText = 256 << 10
)

// browserEvent — событие расширения: что человек отправил на сайте.
type browserEvent struct {
	// Site — сайт (хост страницы): chatgpt.com, claude.ai…
	Site string `json:"site"`
	// Page — путь страницы (разговор), без запроса и якоря.
	Page string `json:"page"`
	// Text — текст, который человек отправил.
	Text  string        `json:"text"`
	Files []browserFile `json:"files"`
	// Version — версия расширения; Browser — браузер и его версия.
	Version string    `json:"version"`
	Browser string    `json:"browser"`
	At      time.Time `json:"at"`
}

// browserFile — приложенный файл: имя, вид, размер, SHA-256 и, у текстового,
// его начало.
type browserFile struct {
	Name   string `json:"name"`
	Type   string `json:"type"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
	Text   string `json:"text,omitempty"`
}

// FileNote — файл в квитанции запроса: имя (найденное в нём скрыто), вид,
// размер, SHA-256; Read — его текст проверен.
type FileNote struct {
	Name   string `json:"name"`
	Type   string `json:"type,omitempty"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256,omitempty"`
	Read   bool   `json:"read,omitempty"`
}

// Browser — приём события расширения браузера. Отправитель — как у запросов
// к модели (личный токен в x-es-token); отказ — с причиной, квитанций нет.
// Расширение шлёт из своего фонового скрипта: шлюз отвечает на CORS только
// страницам расширений.
func (g *Gateway) Browser(w http.ResponseWriter, r *http.Request) {
	g.inflight.Add(1)
	defer g.inflight.Done()
	dropNamedInConnection(r.Header)
	if origin := r.Header.Get("Origin"); strings.HasPrefix(origin, "chrome-extension://") || strings.HasPrefix(origin, "moz-extension://") {
		h := w.Header()
		h.Set("Access-Control-Allow-Origin", origin)
		h.Set("Access-Control-Allow-Methods", "POST")
		h.Set("Access-Control-Allow-Headers", "Content-Type, "+g.cfg.TokenHeader)
		h.Set("Access-Control-Max-Age", "86400")
		h.Add("Vary", "Origin")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
	}
	if r.URL.Path != BrowserSent {
		refuse(w, http.StatusNotFound, "not_found_error", "this gateway takes what the browser extension saw at "+BrowserSent)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		refuse(w, http.StatusMethodNotAllowed, "invalid_request_error", "use POST")
		return
	}
	who, ok := g.sender(w, r)
	if !ok {
		return
	}
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/json" {
		refuse(w, http.StatusUnsupportedMediaType, "invalid_request_error", "the event is JSON")
		return
	}
	// Место — до тела: событие до 8 МиБ и его проверка держат память и
	// процессор (readSlots).
	if !g.reads.take(who.name) {
		g.refuseReading(w, "the extension sends this event again in a minute")
		return
	}
	defer g.reads.release(who.name)
	ev, err := g.browserEvent(w, r)
	if err != nil {
		g.log.Warn("an event of the browser extension was not taken", "user", who.name, "remote", r.RemoteAddr, "why", err.Error())
		refuse(w, http.StatusBadRequest, "invalid_request_error", err.Error())
		return
	}
	if err := g.browserSent(who, ev, g.cfg.Now()); err != nil {
		refuse(w, http.StatusServiceUnavailable, "api_error", "the gateway could not record it: "+err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// browserEvent — событие из тела запроса, проверенное.
func (g *Gateway) browserEvent(w http.ResponseWriter, r *http.Request) (*browserEvent, error) {
	rc := http.NewResponseController(w)
	if rc.SetReadDeadline(time.Now().Add(g.cfg.BodyTimeout)) == nil {
		defer rc.SetReadDeadline(time.Time{})
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBrowserBody))
	if err != nil {
		return nil, fmt.Errorf("the event: %w", err)
	}
	// Лексемы — до разбора: восемь мебибайт пустых объектов ("files":
	// [{},{},…]) разбор держал бы в памяти в сотни мегабайт, и предел
	// maxBrowserFiles отказывал бы только после него (P-971).
	if err := jsonTokensWithin(raw, maxBrowserTokens); err != nil {
		return nil, fmt.Errorf("the event: %w", err)
	}
	var ev browserEvent
	if err := json.Unmarshal(raw, &ev); err != nil {
		return nil, fmt.Errorf("the event is not JSON of the extension: %w", err)
	}
	ev.Site = strings.ToLower(strings.TrimSpace(ev.Site))
	switch {
	case !validHost(ev.Site):
		return nil, errors.New("site: the host of the page, such as chatgpt.com")
	case ev.Text == "" && len(ev.Files) == 0:
		return nil, errors.New("neither text nor files")
	case len(ev.Files) > maxBrowserFiles:
		return nil, fmt.Errorf("%d files, at most %d", len(ev.Files), maxBrowserFiles)
	case !utf8.ValidString(ev.Text):
		return nil, errors.New("the text is not UTF-8")
	}
	if i := strings.IndexAny(ev.Page, "?#"); i >= 0 {
		ev.Page = ev.Page[:i]
	}
	ev.Page = clip(ev.Page, 512)
	ev.Version = clip(token(ev.Version), 32)
	ev.Browser = clip(ev.Browser, 64)
	for i := range ev.Files {
		f := &ev.Files[i]
		f.Name = clip(f.Name, 255)
		f.Type = mimeType(f.Type)
		if len(f.SHA256) != 64 {
			f.SHA256 = ""
		}
		if _, err := hex.DecodeString(f.SHA256); err != nil {
			f.SHA256 = ""
		}
		// Длиннее предела — начало: расширение режет по знакам, а не по
		// байтам, и кириллица в пределе вдвое длиннее латиницы.
		if !utf8.ValidString(f.Text) {
			f.Text = ""
		}
		f.Text = clip(f.Text, maxFileText)
	}
	return &ev, nil
}

// mimeType — вид файла, как его называет браузер (text/csv,
// application/pdf); иное — пусто.
func mimeType(t string) string {
	t = strings.ToLower(strings.TrimSpace(t))
	main, sub, ok := strings.Cut(t, "/")
	if !ok || len(t) > 128 || main == "" || sub == "" {
		return ""
	}
	for _, c := range main + sub {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '+' || c == '-') {
			return ""
		}
	}
	return t
}

// validHost — имя хоста: буквы, цифры, точки и дефисы.
func validHost(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-') {
			return false
		}
	}
	return true
}

// browserSent пишет пару квитанций события.
func (g *Gateway) browserSent(who person, ev *browserEvent, now time.Time) error {
	// Текст и каждый файл — разное, найденное в них складывается (у
	// телеметрии — наибольшее: там каждый запрос к модели повторяет весь
	// разговор, foundIn).
	found := map[string]int{}
	add := func(text string) {
		counts := map[string]int{}
		g.args.count(counts, text, nil)
		for k, n := range counts {
			found[k] += n
		}
	}
	add(ev.Text)
	var files []FileNote
	for _, f := range ev.Files {
		add(f.Name)
		add(f.Text)
		name, _ := g.args.redactClip(f.Name, false, 255, nil)
		files = append(files, FileNote{Name: name, Type: f.Type, Size: f.Size, SHA256: f.SHA256, Read: f.Text != ""})
	}
	text, cut, sum := g.args.redactSum(ev.Text, g.cfg.MaxText)
	req := newRequestID()
	seen := &SeenNote{By: SeenByBrowser, Client: ev.Site, Version: ev.Version, At: ev.At, Found: findCounts(found)}
	// Путь страницы — тоже текст сайта: найденное в нём скрыто, как в имени
	// файла.
	page, _ := g.args.redactClip(ev.Page, false, 512, nil)
	rb := requestBody{
		Req: req, TokenID: who.tokenID, Via: who.via, Email: who.email, Owner: who.owner,
		Route: BrowserRoute, Path: page,
		// Сеанса у сайта шлюз не знает: номер — только из самого текста.
		Ticket: g.tickets.of(who.name, "", req, ev.Text, askedPerson, now),
		Prompt: text, PromptCut: cut, Files: files,
		Bytes: int64(len(ev.Text)), SHA256: sum,
		Seen: seen,
	}
	if written, err := g.receipt(who.name, StepRequest, now, rb); err != nil || !written {
		if err == nil {
			err = errors.New("not written")
		}
		g.log.Error("the receipt of what was sent from the browser was not written", "user", who.name, "site", ev.Site, "err", err)
		return err
	}
	g.stats.forward(BrowserRoute, "cloud")
	for k := range found {
		g.stats.add(&g.stats.exposed, k)
	}
	g.expose(Exposure{At: now, Req: req, User: who.name, Department: who.department, Owner: who.owner, Client: ev.Site, Found: findCounts(found)}, ev.Site+ev.Page)
	g.outcome(&exchange{g: g, req: req, user: who.name}, now, responseBody{
		Req: req, Status: http.StatusOK, Complete: true,
		Seen: &SeenNote{By: SeenByBrowser, Client: ev.Site, Version: ev.Version, Found: findCounts(found)},
	})
	g.log.Info("sent from the browser", "user", who.name, "site", ev.Site, "files", len(files), "found", len(found))
	return nil
}
