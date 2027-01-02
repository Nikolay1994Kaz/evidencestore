package view

// Общее для списка в памяти (Index) и в Postgres (PG): как узнать файл
// квитанций, как сверить строку и как собрать из квитанций строку списка.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/prompttext"
)

// headLen — сколько байт начала файла узнают его вместе с номером файла в
// системе: первая строка квитанции (до перевода строки, но не длиннее).
// В первых килобайтах строки — шлюз, seq, prev и время: у другого файла
// они другие.
const headLen = 4 << 10

// fileState — файл квитанций и сколько из него прочитано. Файл узнаётся по
// номеру в системе (ID: inode или номер файла NTFS), поэтому переименованный
// при повороте файл второй раз не читается; и по началу (Head): номер
// удалённого файла система отдаёт новому, а начало у нового другое.
type fileState struct {
	ID   string
	Head string // SHA-256 начала первой строки; "" — целой строки ещё нет
	Path string
	Off  int64
}

// openReceipts открывает файл квитанций и узнаёт его.
func openReceipts(path string) (f *os.File, id, head string, size int64, err error) {
	f, err = os.Open(path)
	if err != nil {
		return nil, "", "", 0, err
	}
	st, err := f.Stat()
	if err == nil {
		id, err = fileID(f, st)
	}
	if err == nil {
		head, err = headOf(f, st.Size())
	}
	if err != nil {
		f.Close()
		return nil, "", "", 0, fmt.Errorf("%s: %w", path, err)
	}
	return f, id, head, st.Size(), nil
}

// headOf — SHA-256 первой строки файла, но не больше headLen байт; "" —
// строка короче headLen и ещё без перевода строки.
func headOf(f *os.File, size int64) (string, error) {
	buf := make([]byte, min(size, headLen))
	n, err := f.ReadAt(buf, 0)
	if n < len(buf) {
		return "", fmt.Errorf("reading the start of the file: %w", err)
	}
	if i := bytes.IndexByte(buf, '\n'); i >= 0 {
		buf = buf[:i]
	} else if len(buf) < headLen {
		return "", nil
	}
	h := sha256.Sum256(buf)
	return hex.EncodeToString(h[:]), nil
}

// match — известный файл с номером id; nil — файл новый. Начало другое —
// номер достался новому файлу: читать его с начала.
func match(files []*fileState, id, head string) *fileState {
	for _, s := range files {
		if s.ID != id {
			continue
		}
		if s.Head != head {
			if s.Head != "" && head != "" {
				s.Off = 0
			}
			s.Head = head
		}
		return s
	}
	return nil
}

// listFiles — файлы по маскам, от старых к новым (по времени изменения),
// чтобы цепочка шла по порядку.
func listFiles(patterns []string) ([]string, error) {
	seen := map[string]bool{}
	type fi struct {
		path string
		mod  time.Time
	}
	var all []fi
	for _, pat := range patterns {
		matches, err := filepath.Glob(pat)
		if err != nil {
			return nil, fmt.Errorf("view: %s: %w", pat, err)
		}
		for _, m := range matches {
			if seen[m] {
				continue
			}
			seen[m] = true
			st, err := os.Stat(m)
			if err != nil || !st.Mode().IsRegular() {
				continue
			}
			all = append(all, fi{m, st.ModTime()})
		}
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].mod.Before(all[j].mod) })
	out := make([]string, len(all))
	for i, f := range all {
		out[i] = f.path
	}
	return out, nil
}

// checked — строка квитанции после сверки подписи и цепочки.
type checked struct {
	r       gateway.Receipt
	v       gateway.Verdict
	parsed  bool // строка — квитанция шлюза
	intact  bool
	problem string
	// restored — строка — метка: сервер подняли из копии.
	restored *Restore
}

// Restore — сервер, чьи квитанции здесь читаются, подняли из копии (п. 149): At —
// когда подняли, Copied — когда снята копия, LastSeq — на какой квитанции она
// кончается. Записей между копией и поломкой в файлах нет.
type Restore struct {
	Gateway string    `json:"gateway,omitempty"`
	At      time.Time `json:"at"`
	Copied  time.Time `json:"copied"`
	LastSeq uint64    `json:"last_seq,omitempty"`
}

// plain — то же для своего журнала: ни шлюза, ни счёта его квитанций.
func (r *Restore) plain() *Restore {
	if r == nil {
		return nil
	}
	return &Restore{At: r.At, Copied: r.Copied}
}

// check сверяет строку. Метка о сервере, поднятом из копии
// (gateway.RestoredOf), цела, если перед ней ничего не вынуто: её номер
// нарочно не следующий. Копия метки, дописанная позже, — повтор, как и любая.
func check(t *gateway.ReceiptTracker, line []byte) checked {
	r, err := gateway.ParseReceipt(line)
	c := checked{r: r, parsed: err == nil}
	rest, mark := gateway.RestoredOf(r)
	follows := mark && t.Continues(r)
	c.v = t.Check(line, time.Time{})
	signed := err == nil && c.v.Signature == gateway.SigValid
	c.intact = signed && (c.v.Clean() || follows && c.v.Link == gateway.LinkBroken)
	if !c.intact {
		c.problem = describe(c.v, err)
	}
	if mark && signed && c.v.Link != gateway.LinkStale {
		c.restored = &Restore{Gateway: r.Gateway, At: r.Time, Copied: rest.Copied, LastSeq: rest.LastSeq}
	}
	return c
}

// requestOf, responseOf — тело квитанции запроса или ответа.
func requestOf(r gateway.Receipt) (requestBody, bool) {
	var b requestBody
	if r.Step != stepRequest || json.Unmarshal(r.Body, &b) != nil || b.Req == "" {
		return requestBody{}, false
	}
	return b, true
}

func responseOf(r gateway.Receipt) (responseBody, bool) {
	var b responseBody
	if r.Step != stepResponse || json.Unmarshal(r.Body, &b) != nil || b.Req == "" {
		return responseBody{}, false
	}
	return b, true
}

// setRequest — поля запроса из его квитанции, тексты целиком.
func (e *Entry) setRequest(r gateway.Receipt, b requestBody) {
	text := prompttext.Person(b.Prompt)
	e.Req, e.User, e.Gateway, e.Time = b.Req, r.Action, r.Gateway, r.Time
	e.API, e.Path, e.Model, e.Session, e.Class, e.Via = b.API, b.Path, b.Model, b.Session, b.Class, b.Via
	e.Text, e.TextLen, e.PromptCut = text, len(text), b.PromptCut
	e.Messages, e.Unparsed, e.Encoding, e.Waited = b.Messages, b.Unparsed, b.Encoding, b.Waited
	e.ToolResults = 0
	if b.ToolResults != nil {
		e.ToolResults = b.ToolResults.N
	}
	e.Route, e.Upstream, e.Local, e.Found, e.Sticky, e.Policy = "cloud", b.Upstream, "", nil, false, nil
	e.GateRoute, e.Checked = b.Route, b.Checked
	if b.Policy != nil {
		p := *b.Policy
		e.Policy = &p
	}
	if b.Local && b.Private == nil {
		e.Route, e.Local = "local", localRoute
	}
	// Служебный запрос чата у локальной модели маршрута (п. 108). С личным
	// шлюз его так не помечает: тогда причина — найденное.
	if b.Task && !b.Local && b.Private == nil {
		e.Route, e.Local = "local", localTask
	}
	// Облако не отвечало (п. 148). Личное и служебный запрос чата идут к
	// локальной модели и без этого: down у них шлюз не пишет.
	if e.Down = nil; b.Down != nil && b.Private == nil && !b.Task && !b.Local {
		e.Route, e.Local, e.Down = "local", localDown, b.Down
	}
	e.Labelled, e.Withheld = "", false
	if len(b.Labelled) > 0 {
		e.Found = append([]Find(nil), b.Labelled...)
		e.Labelled = kindsOf(e.Found)
	}
	if p := b.Private; p != nil && p.Refused {
		e.Found, e.Withheld = p.Found, true
	} else if p != nil {
		e.Route = "local"
		var why []string
		for _, f := range p.Found {
			why = append(why, f.Kind)
		}
		if p.Sticky {
			why = append(why, "sticky")
		}
		e.Local = strings.Join(why, ",")
		if e.Local == "" {
			e.Local = "private"
		}
		e.Found, e.Sticky = p.Found, p.Sticky
	}
	// Запрос шёл мимо шлюза (п. 119): ушёл в облако сам, шлюз знает о нём по
	// телеметрии клиента.
	e.Seen, e.SeenBy, e.Files, e.Continues = "", "", nil, ""
	if s := b.Seen; s != nil {
		e.Seen = strings.TrimSpace(s.Client + " " + s.Version)
		if e.Seen == "" {
			e.Seen = "telemetry"
		}
		e.SeenBy, e.Continues = s.By, s.Continues
		e.Found = append([]Find(nil), s.Found...)
	}
	if len(b.Files) > 0 {
		e.Files = append([]File(nil), b.Files...)
	}
	// Личное ушло в облако (п. 132): мимо шлюза — всё, что нашлось в вопросе,
	// через шлюз — найденное на маршруте без своей модели.
	e.exposedAsk = ""
	if len(b.Exposed) > 0 {
		e.Found = append([]Find(nil), b.Exposed...)
		e.exposedAsk = kindsOf(e.Found)
	} else if b.Seen != nil {
		e.exposedAsk = kindsOf(e.Found)
	}
	e.setExposed()
	// Программа и субагент — со слов клиента; у запроса мимо шлюза программу
	// называет телеметрия (у отправленного с сайта программы нет: там сайт).
	e.Client, e.ClientVersion, e.AgentID, e.Owner = "", "", b.AgentID, b.Owner
	if e.Ticket = nil; b.Ticket != nil && b.Ticket.ID != "" && len(b.Ticket.ID) <= maxTicketID {
		e.Ticket = b.Ticket
	}
	e.Actions = nil
	if b.ToolResults != nil {
		e.Actions = actionNumbers(b.ToolResults.Actions)
	}
	switch {
	case b.Client != nil:
		e.Client, e.ClientVersion = b.Client.Name, b.Client.Version
	case b.Seen != nil && b.Seen.By != seenByBrowser:
		e.Client, e.ClientVersion = b.Seen.Client, b.Seen.Version
	}
}

// seenByBrowser — seenNote.By у отправленного на сайте ИИ из браузера
// (llmgate.SeenByBrowser).
const seenByBrowser = "browser"

// setResponse — поля ответа из его квитанции, текст целиком.
func (e *Entry) setResponse(r gateway.Receipt, b responseBody) {
	e.Answered, e.AnswerTime, e.Status, e.Error = true, r.Time, b.Status, b.Error
	e.Answer, e.AnswerLen = b.Answer, len(b.Answer)
	e.ToolUses, e.ToolCalls, e.Stop, e.Millis, e.First, e.Complete = b.ToolUses, b.ToolCalls, b.Stop, b.Millis, b.First, b.Complete
	e.AnswerUnparsed, e.AnswerBytes, e.AnswerNote, e.Restored = b.Unparsed, b.Bytes, b.Note, b.Restored
	e.TokensIn, e.TokensOut, e.TokensCache, e.CostMicros = 0, 0, 0, 0
	e.Estimated, e.Uncounted = false, b.Usage == nil && b.Status == http.StatusOK && b.Error == "" && b.Seen == nil
	if b.Usage != nil {
		e.TokensIn, e.TokensOut, e.TokensCache, e.CostMicros = b.Usage.In, b.Usage.Out, b.Usage.CacheRead+b.Usage.CacheWrite, b.Usage.Cost
		e.Estimated = b.Usage.Estimated
	}
	e.SeenFound, e.Calls, e.SeenModel, e.Approval, e.Sandbox, e.ToolsMore = nil, 0, "", "", "", 0
	if s := b.Seen; s != nil {
		e.SeenFound, e.Calls, e.SeenModel = append([]Find(nil), s.Found...), s.Calls, s.Model
		e.Approval, e.Sandbox, e.ToolsMore = s.Approval, s.Sandbox, s.ToolsMore
	}
	if len(b.Exposed) > 0 {
		e.SeenFound = append([]Find(nil), b.Exposed...)
	}
	e.exposedAll = kindsOf(e.SeenFound)
	e.setExposed()
	e.Checked = e.Checked || b.Checked
}

// failed — запрос кончился ошибкой: так считает сводка по сотрудникам.
// Отказ по правилам шлюза (п. 106) — не ошибка: шлюз сделал, что велели
// правила; на странице он — «Отказ».
func failed(b responseBody) bool {
	return b.Error != refusedError && (b.Error != "" || b.Status >= 400)
}
