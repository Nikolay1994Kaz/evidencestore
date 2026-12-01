// Package view — то, что видит руководитель: запросы сотрудников к моделям
// по квитанциям шлюза (esgate), без хранилища и его ключей. Квитанции
// читаются из файлов шлюза по мере записи, подписи и цепочка сверяются
// открытым ключом шлюза: подделанную или выброшенную из середины квитанцию
// видно и здесь. Чего отсюда не видно: обрезанного конца файла — это ловят
// хранилище и его метки времени (docs/llm-gateway.md, «For a manager»).
package view

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
)

// Шаги квитанций шлюза (llmgate.StepRequest, llmgate.StepResponse).
const (
	stepRequest  = "request"
	stepResponse = "response"
)

const (
	// previewLen — сколько байт текста запроса и ответа держится в памяти;
	// целиком текст читается из файла, когда его открывают.
	previewLen = 1 << 10
	// maxProblems — сколько последних сбоев целости помнить.
	maxProblems = 200
)

// Config — что читать и чем сверять.
type Config struct {
	// Files — файлы квитанций шлюза или маски (glob): текущий и
	// повёрнутые. Файл, переименованный при повороте, узнаётся и
	// второй раз не читается.
	Files []string
	// Keys — ключи шлюза: подписи квитанций сверяются ими.
	Keys *gateway.KeySet
	// MaxEntries — сколько последних запросов держать в списке; старые
	// уходят из списка, но остаются в счёте по сотрудникам. 0 — 200 000.
	MaxEntries int
	Now        func() time.Time
}

// Entry — один запрос сотрудника и его исход.
type Entry struct {
	Req         string    `json:"req"`
	User        string    `json:"user"`
	Gateway     string    `json:"gateway"`
	Time        time.Time `json:"time"`
	API         string    `json:"api,omitempty"`
	Path        string    `json:"path,omitempty"`
	Model       string    `json:"model,omitempty"`
	Session     string    `json:"session,omitempty"`
	Class       string    `json:"class,omitempty"`
	Text        string    `json:"text"`     // начало текста человека, без служебных блоков клиента
	TextLen     int       `json:"text_len"` // длина текста человека в квитанции
	PromptCut   bool      `json:"prompt_cut,omitempty"`
	ToolResults int       `json:"tool_results,omitempty"`
	Messages    int       `json:"messages,omitempty"`
	Unparsed    bool      `json:"unparsed,omitempty"`
	Encoding    string    `json:"encoding,omitempty"`

	Answered  bool     `json:"answered"` // квитанция ответа есть
	Status    int      `json:"status,omitempty"`
	Error     string   `json:"error,omitempty"`
	Answer    string   `json:"answer"`
	AnswerLen int      `json:"answer_len"`
	ToolUses  []string `json:"tool_uses,omitempty"`
	Stop      string   `json:"stop,omitempty"`
	TokensIn  int64    `json:"tokens_in,omitempty"`
	TokensOut int64    `json:"tokens_out,omitempty"`
	Millis    int64    `json:"ms,omitempty"`
	Complete  bool     `json:"complete,omitempty"`

	// Intact — подписи и сцепка обеих квитанций целы.
	Intact  bool   `json:"intact"`
	Problem string `json:"problem,omitempty"`

	reqAt, respAt place
}

// place — где в файле лежит строка квитанции: целиком текст читается
// оттуда, когда запрос открывают.
type place struct {
	path string
	off  int64
	n    int
	hash string
}

// Detail — запрос с целыми текстами из квитанций.
type Detail struct {
	Entry
	Prompt string `json:"prompt"` // весь текст запроса, как его записал шлюз
	Full   string `json:"answer_full"`
	Note   string `json:"note,omitempty"` // почему целого текста нет
}

// UserStats — сотрудник за всё прочитанное.
type UserStats struct {
	User      string         `json:"user"`
	Requests  int            `json:"requests"`
	Errors    int            `json:"errors"`
	TokensIn  int64          `json:"tokens_in"`
	TokensOut int64          `json:"tokens_out"`
	First     time.Time      `json:"first"`
	Last      time.Time      `json:"last"`
	Models    map[string]int `json:"models"`
}

// Problem — квитанция, которая не цела.
type Problem struct {
	File    string    `json:"file"`
	Seq     uint64    `json:"seq,omitempty"`
	Gateway string    `json:"gateway,omitempty"`
	Seen    time.Time `json:"seen"`
	What    string    `json:"what"`
}

// Status — сводка: сколько прочитано и цело ли.
type Status struct {
	Files     []string  `json:"files"`
	Receipts  int       `json:"receipts"`
	Requests  int       `json:"requests"`
	NotIntact int       `json:"not_intact"`
	Last      time.Time `json:"last,omitempty"`
	Read      time.Time `json:"read"`
	Problems  []Problem `json:"problems,omitempty"`
}

// Index — запросы из файлов шлюза. Poll дочитывает новое.
type Index struct {
	cfg Config

	mu        sync.RWMutex
	files     []*fileState
	tracker   *gateway.ReceiptTracker
	byReq     map[string]*Entry
	entries   []*Entry
	users     map[string]*UserStats
	receipts  int
	notIntact int
	problems  []Problem
	last      time.Time
	read      time.Time
}

type fileState struct {
	path string
	info os.FileInfo
	off  int64
}

// New — пустой индекс; первое Poll читает файлы с начала.
func New(cfg Config) (*Index, error) {
	if len(cfg.Files) == 0 {
		return nil, errors.New("view: no receipts files")
	}
	if cfg.Keys == nil {
		return nil, errors.New("view: no gateway key: without it the receipts' signatures are not checked")
	}
	if cfg.MaxEntries <= 0 {
		cfg.MaxEntries = 200_000
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Index{cfg: cfg, tracker: gateway.NewReceiptTracker(cfg.Keys), byReq: map[string]*Entry{}, users: map[string]*UserStats{}}, nil
}

// Poll дочитывает файлы: новые строки, новые файлы. Файлы читаются от
// старых к новым, чтобы цепочка шла по порядку.
func (ix *Index) Poll() error {
	paths, err := ix.list()
	if err != nil {
		return err
	}
	var errs []error
	for _, p := range paths {
		if err := ix.pollFile(p); err != nil {
			errs = append(errs, err)
		}
	}
	ix.mu.Lock()
	ix.read = ix.cfg.Now()
	ix.mu.Unlock()
	return errors.Join(errs...)
}

// list — файлы по маскам, от старых к новым (по времени изменения).
func (ix *Index) list() ([]string, error) {
	seen := map[string]bool{}
	type fi struct {
		path string
		mod  time.Time
	}
	var all []fi
	for _, pat := range ix.cfg.Files {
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

// pollFile дочитывает один файл. Файл узнаётся по самому файлу, а не по
// имени: повёрнутый (переименованный) файл второй раз не читается, а
// новый файл под прежним именем читается с начала.
func (ix *Index) pollFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("view: %w", err)
	}
	// Файл не держится открытым: на Windows открытый файл не дал бы шлюзу
	// или администратору его переименовать.
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	ix.mu.Lock()
	var fs *fileState
	for _, s := range ix.files {
		if os.SameFile(s.info, st) {
			fs = s
			break
		}
	}
	if fs == nil {
		fs = &fileState{path: path}
		ix.files = append(ix.files, fs)
	}
	fs.path, fs.info = path, st
	if st.Size() < fs.off { // файл обрезан: дальше — с начала
		fs.off = 0
	}
	from := fs.off
	ix.mu.Unlock()

	// Строки идут в индекс по одной, под замком на строку: начальное чтение
	// большого файла не держит API и не копит строки в памяти.
	done, err := gateway.ReadLines(f, from, st.Size(), func(line []byte, end int64, long bool) {
		ix.mu.Lock()
		defer ix.mu.Unlock()
		if long {
			ix.problem(Problem{File: path, Seen: ix.cfg.Now(), What: "a line longer than any receipt: not a receipt of the gateway"})
			return
		}
		ix.take(line, place{path: path, off: end - int64(len(line)) - 1, n: len(line)})
	})
	ix.mu.Lock()
	fs.off = done
	ix.mu.Unlock()
	if err != nil {
		return fmt.Errorf("view: %s: %w", path, err)
	}
	return nil
}

// take — одна строка: сверка, разбор, запись в индекс. Под ix.mu.
func (ix *Index) take(line []byte, at place) {
	if len(strings.TrimSpace(string(line))) == 0 {
		return
	}
	now := ix.cfg.Now()
	v := ix.tracker.Check(line, time.Time{})
	r, err := gateway.ParseReceipt(line)
	ix.receipts++
	intact := v.Clean() && v.Signature == gateway.SigValid && err == nil
	problem := ""
	if !intact {
		problem = describe(v, err)
		ix.problem(Problem{File: at.path, Seq: v.Seq, Gateway: v.Writer, Seen: now, What: problem})
	}
	if err != nil {
		return
	}
	at.hash = r.Hash
	if r.Time.After(ix.last) {
		ix.last = r.Time
	}
	switch r.Step {
	case stepRequest:
		var b requestBody
		if json.Unmarshal(r.Body, &b) != nil || b.Req == "" {
			return
		}
		e := ix.byReq[b.Req]
		if e == nil {
			e = &Entry{Req: b.Req, Intact: true}
			ix.byReq[b.Req] = e
			ix.entries = append(ix.entries, e)
			ix.trim()
		}
		text := personText(b.Prompt)
		e.User, e.Gateway, e.Time = r.Action, r.Gateway, r.Time
		e.API, e.Path, e.Model, e.Session, e.Class = b.API, b.Path, b.Model, b.Session, b.Class
		e.Text, e.TextLen, e.PromptCut = clip(text, previewLen), len(text), b.PromptCut
		e.Messages, e.Unparsed, e.Encoding = b.Messages, b.Unparsed, b.Encoding
		if b.ToolResults != nil {
			e.ToolResults = b.ToolResults.N
		}
		e.reqAt = at
		ix.mark(e, intact, problem)
		u := ix.user(r.Action, r.Time)
		u.Requests++
		if e.Model != "" {
			u.Models[e.Model]++
		}
	case stepResponse:
		var b responseBody
		if json.Unmarshal(r.Body, &b) != nil || b.Req == "" {
			return
		}
		e := ix.byReq[b.Req]
		if e == nil { // запрос раньше окна чтения или выпал из списка
			ix.user(r.Action, r.Time)
			return
		}
		e.Answered, e.Status, e.Error = true, b.Status, b.Error
		e.Answer, e.AnswerLen = clip(b.Answer, previewLen), len(b.Answer)
		e.ToolUses, e.Stop, e.Millis, e.Complete = b.ToolUses, b.Stop, b.Millis, b.Complete
		if b.Usage != nil {
			e.TokensIn, e.TokensOut = b.Usage.In, b.Usage.Out
		}
		e.respAt = at
		ix.mark(e, intact, problem)
		u := ix.user(r.Action, r.Time)
		u.TokensIn += e.TokensIn
		u.TokensOut += e.TokensOut
		if b.Error != "" || b.Status >= 400 {
			u.Errors++
		}
	}
}

func (ix *Index) mark(e *Entry, intact bool, problem string) {
	if !intact {
		if e.Intact {
			ix.notIntact++
		}
		e.Intact, e.Problem = false, problem
	}
}

func (ix *Index) user(name string, at time.Time) *UserStats {
	u := ix.users[name]
	if u == nil {
		u = &UserStats{User: name, First: at, Models: map[string]int{}}
		ix.users[name] = u
	}
	if at.After(u.Last) {
		u.Last = at
	}
	return u
}

// trim держит в списке не больше MaxEntries запросов. Под ix.mu.
func (ix *Index) trim() {
	if extra := len(ix.entries) - ix.cfg.MaxEntries; extra > 0 {
		for _, e := range ix.entries[:extra] {
			delete(ix.byReq, e.Req)
		}
		ix.entries = append([]*Entry(nil), ix.entries[extra:]...)
	}
}

func (ix *Index) problem(p Problem) {
	ix.problems = append(ix.problems, p)
	if len(ix.problems) > maxProblems {
		ix.problems = ix.problems[len(ix.problems)-maxProblems:]
	}
}

// describe — что не так с квитанцией, человеческими словами.
func describe(v gateway.Verdict, err error) string {
	switch {
	case err != nil:
		return "not a receipt of the gateway: " + err.Error()
	case v.Problem != "":
		return v.Problem
	case v.Signature != gateway.SigValid:
		return "the signature is " + v.Signature + ": the receipt is not the gateway's or was changed"
	case v.Link == gateway.LinkBroken:
		return "the chain is broken before it: receipts are missing, reordered or replaced"
	case v.Link == gateway.LinkStale:
		return "a copy of an earlier receipt, or a second branch of the chain"
	}
	return "not intact"
}

// Query — отбор запросов.
type Query struct {
	User   string
	From   time.Time
	To     time.Time
	Text   string // подстрока текста человека или ответа, без учёта регистра
	Before string // req: запросы раньше этого (страницы)
	Limit  int
}

// Requests — запросы по отбору, новые первыми.
func (ix *Index) Requests(q Query) []Entry {
	if q.Limit <= 0 || q.Limit > 500 {
		q.Limit = 100
	}
	text := strings.ToLower(q.Text)
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	i := len(ix.entries) - 1
	if q.Before != "" {
		for ; i >= 0 && ix.entries[i].Req != q.Before; i-- {
		}
		i--
	}
	out := []Entry{}
	for ; i >= 0 && len(out) < q.Limit; i-- {
		e := ix.entries[i]
		switch {
		case q.User != "" && e.User != q.User,
			!q.From.IsZero() && e.Time.Before(q.From),
			!q.To.IsZero() && !e.Time.Before(q.To),
			text != "" && !strings.Contains(strings.ToLower(e.Text), text) && !strings.Contains(strings.ToLower(e.Answer), text):
			continue
		}
		out = append(out, *e)
	}
	return out
}

// Users — сотрудники, последние по времени первыми.
func (ix *Index) Users() []UserStats {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	out := make([]UserStats, 0, len(ix.users))
	for _, u := range ix.users {
		c := *u
		c.Models = map[string]int{}
		for k, v := range u.Models {
			c.Models[k] = v
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Last.After(out[j].Last) })
	return out
}

// Status — сводка.
func (ix *Index) Status() Status {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	s := Status{Receipts: ix.receipts, Requests: len(ix.entries), NotIntact: ix.notIntact, Last: ix.last, Read: ix.read,
		Problems: append([]Problem(nil), ix.problems...)}
	for _, f := range ix.files {
		s.Files = append(s.Files, f.path)
	}
	return s
}

// Detail — запрос req с целыми текстами: они читаются из файла по месту
// квитанции и сверяются с её хэшем.
func (ix *Index) Detail(req string) (Detail, bool) {
	ix.mu.RLock()
	e, ok := ix.byReq[req]
	var d Detail
	if ok {
		d.Entry = *e
	}
	ix.mu.RUnlock()
	if !ok {
		return Detail{}, false
	}
	var notes []string
	if r, err := readAt(d.reqAt); err != nil {
		notes = append(notes, "the request: "+err.Error())
		d.Prompt = d.Text
	} else {
		var b requestBody
		_ = json.Unmarshal(r.Body, &b)
		d.Prompt = b.Prompt
	}
	if d.Answered {
		if r, err := readAt(d.respAt); err != nil {
			notes = append(notes, "the answer: "+err.Error())
			d.Full = d.Answer
		} else {
			var b responseBody
			_ = json.Unmarshal(r.Body, &b)
			d.Full = b.Answer
		}
	}
	d.Note = strings.Join(notes, "; ")
	return d, true
}

// readAt — квитанция на месте at, если там всё ещё она.
func readAt(at place) (gateway.Receipt, error) {
	if at.path == "" {
		return gateway.Receipt{}, errors.New("its place in the file is not known")
	}
	f, err := os.Open(at.path)
	if err != nil {
		return gateway.Receipt{}, errors.New("the receipts file is no longer there; the beginning of the text is shown")
	}
	defer f.Close()
	buf := make([]byte, at.n)
	if _, err := f.ReadAt(buf, at.off); err != nil {
		return gateway.Receipt{}, errors.New("the receipt is no longer in the file; the beginning of the text is shown")
	}
	r, err := gateway.ParseReceipt(buf)
	if err != nil || r.Hash != at.hash {
		return gateway.Receipt{}, errors.New("the file has changed since it was read; the beginning of the text is shown")
	}
	return r, nil
}

// Тела квитанций шлюза — поля, которые здесь нужны (llmgate requestBody,
// responseBody).
type requestBody struct {
	Req         string `json:"req"`
	API         string `json:"api"`
	Path        string `json:"path"`
	Model       string `json:"model"`
	Session     string `json:"session"`
	Class       string `json:"class"`
	Prompt      string `json:"prompt"`
	PromptCut   bool   `json:"prompt_cut"`
	ToolResults *struct {
		N int `json:"n"`
	} `json:"tool_results"`
	Messages int    `json:"messages"`
	Encoding string `json:"encoding"`
	Unparsed bool   `json:"unparsed"`
}

type responseBody struct {
	Req      string   `json:"req"`
	Status   int      `json:"status"`
	Error    string   `json:"error"`
	Answer   string   `json:"answer"`
	ToolUses []string `json:"tool_uses"`
	Stop     string   `json:"stop"`
	Usage    *struct {
		In  int64 `json:"in"`
		Out int64 `json:"out"`
	} `json:"usage"`
	Millis   int64 `json:"ms"`
	Complete bool  `json:"complete"`
}

// serviceBlock — блоки, которые клиенты кладут рядом с текстом человека:
// напоминания Claude Code, окружение и инструкции Codex. В квитанции они
// остаются (docs/llm-gateway.md, Limits), а руководителю нужен вопрос.
var serviceBlock = regexp.MustCompile(`(?s)<(system-reminder|environment_context|user_instructions|permissions instructions|INSTRUCTIONS)>.*?</(system-reminder|environment_context|user_instructions|permissions instructions|INSTRUCTIONS)>`)

// personText — текст человека: запрос без служебных блоков клиента.
func personText(prompt string) string {
	return strings.TrimSpace(serviceBlock.ReplaceAllString(prompt, ""))
}

// clip — начало строки не длиннее n байт, без половины знака на конце.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
