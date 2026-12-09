package view

// ДЕЙСТВИЯ АГЕНТОВ В БАЗАХ (DECISIONS, п. 95). Страница руководителя до
// 09.12 показывала только запросы к моделям — квитанции шлюза esgate. Что
// агент сделал в PostgreSQL или в 1С, лежало в квитанциях серверов esmcp
// (и esundo — откаты, которые делает человек), и увидеть это можно было
// инструментом actions из сеанса агента или чтением файла.
//
// Actions читает эти файлы так же, как Index — файлы шлюза: по мере записи,
// со сверкой подписи и цепочки открытым ключом сервера. У каждого источника
// (одного сервера) — своя цепочка и свой ключ. Действие — две квитанции:
// намерение (перед COMMIT; у отката шаг undo) и исход. Намерение без исхода
// — действие, чей исход в квитанциях не записан: сервер остановился между
// ними, или это esundo — он исхода не пишет.
//
// Список — в памяти, и со списком запросов в Postgres тоже: действий на
// порядки меньше, чем запросов, а их тексты — SQL и операции, не переписка.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
)

// Шаги квитанций серверов MCP и esundo (alert.StepIntent, StepUndo,
// StepOutcome).
const (
	stepIntent  = "intent"
	stepUndo    = "undo"
	stepOutcome = "outcome"
)

// maxActionChanges — сколько изменений 1С держит строка списка; остальные —
// в карточке.
const maxActionChanges = 20

// ActionSource — один сервер: как его назвать на странице, его файлы
// квитанций (или маски) и ключи.
type ActionSource struct {
	Name  string
	Files []string
	Keys  *gateway.KeySet
}

// ActionsConfig — что читать.
type ActionsConfig struct {
	Sources []ActionSource
	// MaxEntries — сколько последних действий держать; 0 — 50 000.
	MaxEntries int
	Now        func() time.Time
}

// Action — действие агента в базе и его исход.
type Action struct {
	ID      string    `json:"id"`
	Source  string    `json:"source"`
	Gateway string    `json:"gateway"`
	Time    time.Time `json:"time"`
	Agent   string    `json:"agent"`
	Tool    string    `json:"tool"`
	Reason  string    `json:"reason,omitempty"`
	// Kind — что в What: sql (PostgreSQL), query (запрос 1С), ops (операции
	// 1С) или "" — в квитанции ничего из этого нет (откат).
	Kind string `json:"kind,omitempty"`
	// What — начало того, что агент попросил выполнить (у операций 1С — их
	// перечень: opsSummary); WhatLen — длина целого. Целиком — в карточке.
	What    string `json:"what"`
	WhatLen int    `json:"what_len"`
	// Settled — квитанция исхода есть. Outcome — committed, failed, refused,
	// unknown и исходы системы; без исхода — pending.
	Settled     bool      `json:"settled"`
	Outcome     string    `json:"outcome"`
	Cause       string    `json:"cause,omitempty"`
	Error       string    `json:"error,omitempty"`
	Rows        int       `json:"rows,omitempty"`
	RowsUnknown bool      `json:"rows_unknown,omitempty"`
	Ended       time.Time `json:"ended,omitzero"`
	// Undoes — у отката: какое действие он возвращает. Undo — у действия:
	// его откат, если он среди прочитанного (ставится при выдаче).
	Undoes string   `json:"undoes,omitempty"`
	Undo   *UndoRef `json:"undo,omitempty"`
	// XID — номер транзакции PostgreSQL; Tags — что сделала каждая команда.
	XID  string   `json:"xid,omitempty"`
	Tags []string `json:"tags,omitempty"`
	// User1C — пользователь 1С вызова; Changes — что действие изменило в 1С
	// (не больше maxActionChanges, ещё ChangesMore).
	User1C      string         `json:"user_1c,omitempty"`
	Changes     []ActionChange `json:"changes,omitempty"`
	ChangesMore int            `json:"changes_more,omitempty"`
	Client      string         `json:"client,omitempty"` // клиент MCP: имя и версия

	// Intact — подписи и сцепка обеих квитанций целы.
	Intact  bool   `json:"intact"`
	Problem string `json:"problem,omitempty"`

	intentAt, outcomeAt place
}

// UndoRef — откат действия: кто, когда и чем кончился (pending — исхода в
// квитанциях нет: у esundo его не бывает).
type UndoRef struct {
	ID      string    `json:"id"`
	Agent   string    `json:"agent"`
	Tool    string    `json:"tool"`
	Time    time.Time `json:"time"`
	Outcome string    `json:"outcome"`
}

// ActionChange — изменение объекта 1С (mcp1c.Change).
type ActionChange struct {
	Op           string `json:"op"`
	Type         string `json:"type"`
	Ref          string `json:"ref,omitempty"`
	Presentation string `json:"presentation,omitempty"`
}

// ActionDetail — действие с целым текстом из квитанций.
type ActionDetail struct {
	Action
	Full string `json:"full"`           // весь SQL, запрос или операции
	Note string `json:"note,omitempty"` // почему целого текста нет
}

// ActionSourceStatus — источник в сводке.
type ActionSourceStatus struct {
	Name      string    `json:"name"`
	Files     []string  `json:"files"`
	Receipts  int       `json:"receipts"`
	Actions   int       `json:"actions"`
	NotIntact int       `json:"not_intact"`
	Last      time.Time `json:"last,omitzero"`
}

// ActionsStatus — сводка: сколько прочитано и цело ли.
type ActionsStatus struct {
	Sources   []ActionSourceStatus `json:"sources"`
	Receipts  int                  `json:"receipts"`
	Actions   int                  `json:"actions"`
	NotIntact int                  `json:"not_intact"`
	Last      time.Time            `json:"last,omitzero"`
	Read      time.Time            `json:"read"`
	Problems  []Problem            `json:"problems,omitempty"`
}

// ActionQuery — отбор действий.
type ActionQuery struct {
	User string // агент: у сетевого сервера со списком сотрудников — человек
	From time.Time
	To   time.Time
	// Text — подстрока причины, текста действия, ошибки, инструмента, номера
	// действия или транзакции, без учёта регистра.
	Text string
	// Source — имя источника; Outcome — исход (pending — без исхода).
	Source  string
	Outcome string
	Before  string // id: действия раньше этого (страницы)
	Limit   int
	// Only — чьи действия видит тот, кто смотрит: nil — всех (Query.Only).
	Only map[string]bool
}

// actionSource — источник в работе: свои файлы и своя цепочка.
type actionSource struct {
	ActionSource
	files     []*fileState
	tracker   *gateway.ReceiptTracker
	receipts  int
	actions   int
	notIntact int
	last      time.Time
}

// Actions — действия из файлов серверов. Poll дочитывает новое.
type Actions struct {
	cfg ActionsConfig

	mu       sync.RWMutex
	sources  []*actionSource
	byID     map[string]*Action
	entries  []*Action
	undoOf   map[string]string // действие → его откат (последний)
	problems []Problem
	read     time.Time
}

// NewActions — пустой список; первое Poll читает файлы с начала.
func NewActions(cfg ActionsConfig) (*Actions, error) {
	if len(cfg.Sources) == 0 {
		return nil, errors.New("view: no sources of actions")
	}
	if cfg.MaxEntries <= 0 {
		cfg.MaxEntries = 50_000
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	a := &Actions{cfg: cfg, byID: map[string]*Action{}, undoOf: map[string]string{}}
	seen := map[string]bool{}
	for _, s := range cfg.Sources {
		switch {
		case s.Name == "":
			return nil, errors.New("view: a source of actions without a name")
		case seen[s.Name]:
			return nil, fmt.Errorf("view: the source of actions %q twice", s.Name)
		case len(s.Files) == 0:
			return nil, fmt.Errorf("view: the source of actions %q: no receipts files", s.Name)
		case s.Keys == nil:
			return nil, fmt.Errorf("view: the source of actions %q: no key: without it the receipts' signatures are not checked", s.Name)
		}
		seen[s.Name] = true
		a.sources = append(a.sources, &actionSource{ActionSource: s, tracker: gateway.NewReceiptTracker(s.Keys)})
	}
	return a, nil
}

// Poll дочитывает файлы всех источников. Источник, чьи файлы не читаются,
// остальным не мешает.
func (a *Actions) Poll() error {
	var errs []error
	for _, s := range a.sources {
		paths, err := listFiles(s.Files)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, p := range paths {
			// Рядом с квитанциями сервер держит файл замка действий агента
			// (receipts.jsonl.<агент>.lock): под маску «receipts.jsonl*» он
			// подходит, квитанций в нём нет, а пишет его и тот, у кого ключа
			// нет.
			if strings.HasSuffix(p, ".lock") {
				continue
			}
			if err := a.pollFile(s, p); err != nil {
				errs = append(errs, err)
			}
		}
	}
	a.mu.Lock()
	a.read = a.cfg.Now()
	a.mu.Unlock()
	return errors.Join(errs...)
}

// pollFile дочитывает один файл источника (как Index.pollFile).
func (a *Actions) pollFile(s *actionSource, path string) error {
	f, id, head, size, err := openReceipts(path)
	if err != nil {
		return fmt.Errorf("view: actions of %s: %w", s.Name, err)
	}
	defer f.Close()
	a.mu.Lock()
	fs := match(s.files, id, head)
	if fs == nil {
		fs = &fileState{ID: id, Head: head}
		s.files = append(s.files, fs)
	}
	fs.Path = path
	if size < fs.Off {
		fs.Off = 0
	}
	from := fs.Off
	a.mu.Unlock()

	done, err := gateway.ReadLines(f, from, size, func(line []byte, end int64, long bool) {
		a.mu.Lock()
		defer a.mu.Unlock()
		if long {
			s.receipts++
			s.notIntact++
			a.problem(Problem{File: path, Seen: a.cfg.Now(), What: longLine})
			return
		}
		a.take(s, line, place{file: fs, off: end - int64(len(line)) - 1, n: len(line)})
	})
	a.mu.Lock()
	fs.Off = done
	a.mu.Unlock()
	if err != nil {
		return fmt.Errorf("view: actions of %s: %s: %w", s.Name, path, err)
	}
	return nil
}

// actionBody — тело квитанции сервера MCP или esundo: общие поля действия
// (gateway.Action) и поля систем (mcpserver.Receipt, mcp1c.Receipt).
type actionBody struct {
	Time        string          `json:"time"`
	Agent       string          `json:"agent"`
	Tool        string          `json:"tool"`
	Reason      string          `json:"reason"`
	Outcome     string          `json:"outcome"`
	Rows        int             `json:"rows"`
	RowsUnknown bool            `json:"rows_unknown"`
	Cause       string          `json:"cause"`
	Error       string          `json:"error"`
	Undoes      string          `json:"undoes"`
	Client      json.RawMessage `json:"client"`

	SQL     string   `json:"sql"`
	XID     string   `json:"xid"`
	FullXID string   `json:"xid8"`
	Tags    []string `json:"tags"`

	Query       string          `json:"query"`
	Ops         json.RawMessage `json:"ops"`
	User1C      string          `json:"user_1c"`
	Changes     []ActionChange  `json:"changes"`
	ChangesMore int             `json:"changes_more"`
}

// what — что агент попросил выполнить и какого оно вида.
func (b *actionBody) what() (kind, text string) {
	switch {
	case b.SQL != "":
		return "sql", b.SQL
	case b.Query != "":
		return "query", b.Query
	case len(b.Ops) > 0 && string(b.Ops) != "null":
		return "ops", string(b.Ops)
	}
	return "", ""
}

// opsSummary — операции 1С одной строкой для списка: «update
// Справочник.Номенклатура ×40; post Документ.ЗаказКлиента». Подряд идущие
// одинаковые складываются. Сами операции с полями — в карточке. Не массив
// операций — текст как есть.
func opsSummary(raw json.RawMessage) string {
	var ops []struct {
		Op   string `json:"op"`
		Type string `json:"type"`
	}
	if json.Unmarshal(raw, &ops) != nil || len(ops) == 0 {
		return string(raw)
	}
	var parts []string
	for i := 0; i < len(ops); {
		j := i
		for j < len(ops) && ops[j] == ops[i] {
			j++
		}
		part := strings.TrimSpace(ops[i].Op + " " + ops[i].Type)
		if j-i > 1 {
			part += fmt.Sprintf(" ×%d", j-i)
		}
		parts = append(parts, part)
		i = j
	}
	return strings.Join(parts, "; ")
}

// clientOf — клиент MCP одной строкой: «имя версия».
func clientOf(raw json.RawMessage) string {
	var c struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	if len(raw) == 0 || json.Unmarshal(raw, &c) != nil {
		return ""
	}
	return clip(strings.TrimSpace(c.Name+" "+c.Version), 200)
}

// take — одна строка: сверка, разбор, запись в список. Под a.mu. Копия уже
// прочитанной квитанции (тот же хэш) второй раз в список не идёт.
func (a *Actions) take(s *actionSource, line []byte, at place) {
	if len(bytes.TrimSpace(line)) == 0 {
		return
	}
	c := check(s.tracker, line)
	s.receipts++
	if !c.intact {
		s.notIntact++
		a.problem(Problem{File: at.path(), Seq: c.v.Seq, Gateway: c.v.Writer, Seen: a.cfg.Now(), What: c.problem})
	}
	r := c.r
	if !c.parsed || r.Action == "" || (r.Step != stepIntent && r.Step != stepUndo && r.Step != stepOutcome) {
		return
	}
	var b actionBody
	if json.Unmarshal(r.Body, &b) != nil {
		return
	}
	at.hash = r.Hash
	if r.Time.After(s.last) {
		s.last = r.Time
	}
	e := a.byID[r.Action]
	if e != nil && (e.intentAt.hash == r.Hash || e.outcomeAt.hash == r.Hash) {
		return
	}
	if e == nil {
		e = &Action{ID: r.Action, Source: s.Name, Gateway: r.Gateway, Time: r.Time, Outcome: "pending", Intact: true}
		a.byID[r.Action] = e
		a.entries = append(a.entries, e)
		s.actions++
		a.trim()
	}
	if !c.intact {
		e.Intact, e.Problem = false, c.problem
	}
	// Общие поля — из той квитанции, что пришла: в исходе они те же, а у
	// действия, чьё намерение раньше окна чтения, других и нет.
	if b.Agent != "" {
		e.Agent = b.Agent
	}
	if b.Tool != "" {
		e.Tool = b.Tool
	}
	if b.Reason != "" {
		e.Reason = b.Reason
	}
	if t, err := time.Parse(time.RFC3339Nano, b.Time); err == nil {
		e.Time = t
	}
	if b.Undoes != "" {
		e.Undoes = b.Undoes
		a.undoOf[b.Undoes] = e.ID
	}
	if x := b.XID; x != "" {
		e.XID = x
	} else if b.FullXID != "" {
		e.XID = b.FullXID
	}
	if cl := clientOf(b.Client); cl != "" {
		e.Client = cl
	}
	if b.User1C != "" {
		e.User1C = b.User1C
	}
	// Текст действия целиком — в намерении; исход, в который он не
	// поместился, несёт его хэш (sql_sha256, ops_sha256) и текста не стирает.
	if kind, text := b.what(); text != "" {
		e.Kind, e.WhatLen = kind, len(text)
		if kind == "ops" {
			e.What = clip(opsSummary(b.Ops), previewLen)
		} else {
			e.What = clip(text, previewLen)
		}
	}
	if r.Step != stepOutcome {
		e.intentAt = at
		return
	}
	e.outcomeAt = at
	e.Settled, e.Outcome, e.Cause, e.Error, e.Ended = true, b.Outcome, b.Cause, b.Error, r.Time
	e.Rows, e.RowsUnknown, e.Tags = b.Rows, b.RowsUnknown, b.Tags
	e.ChangesMore = b.ChangesMore
	if n := len(b.Changes); n > maxActionChanges {
		e.Changes, e.ChangesMore = b.Changes[:maxActionChanges], b.ChangesMore+n-maxActionChanges
	} else {
		e.Changes = b.Changes
	}
}

// trim держит в списке не больше MaxEntries действий (как Index.trim).
func (a *Actions) trim() {
	if extra := len(a.entries) - a.cfg.MaxEntries; extra > 0 {
		for _, e := range a.entries[:extra] {
			delete(a.byID, e.ID)
			if e.Undoes != "" && a.undoOf[e.Undoes] == e.ID {
				delete(a.undoOf, e.Undoes)
			}
		}
		clear(a.entries[:extra])
		a.entries = a.entries[extra:]
	}
}

func (a *Actions) problem(p Problem) {
	a.problems = append(a.problems, p)
	if len(a.problems) > maxProblems {
		a.problems = a.problems[len(a.problems)-maxProblems:]
	}
}

// matches — действие подходит под отбор q (кроме страницы); text — q.Text
// в нижнем регистре.
func (e *Action) matches(q ActionQuery, text string) bool {
	switch {
	case q.Only != nil && !q.Only[e.Agent],
		q.User != "" && e.Agent != q.User,
		q.Source != "" && e.Source != q.Source,
		q.Outcome != "" && e.Outcome != q.Outcome,
		!q.From.IsZero() && e.Time.Before(q.From),
		!q.To.IsZero() && !e.Time.Before(q.To):
		return false
	}
	if text == "" {
		return true
	}
	for _, s := range []string{e.Reason, e.What, e.Error, e.Tool, e.ID, e.XID, e.Agent} {
		if strings.Contains(strings.ToLower(s), text) {
			return true
		}
	}
	for _, c := range e.Changes {
		if strings.Contains(strings.ToLower(c.Type), text) || strings.Contains(strings.ToLower(c.Presentation), text) {
			return true
		}
	}
	return false
}

// out — копия действия для выдачи, с его откатом. Под a.mu.
func (a *Actions) out(e *Action) Action {
	c := *e
	if u := a.byID[a.undoOf[e.ID]]; u != nil {
		c.Undo = &UndoRef{ID: u.ID, Agent: u.Agent, Tool: u.Tool, Time: u.Time, Outcome: u.Outcome}
	}
	return c
}

// List — действия по отбору, новые первыми. Порядок — по времени действия:
// источники читаются по очереди, и порядок чтения — не порядок событий.
func (a *Actions) List(q ActionQuery) []Action {
	if q.Limit <= 0 || q.Limit > 500 {
		q.Limit = 100
	}
	text := strings.ToLower(q.Text)
	a.mu.RLock()
	defer a.mu.RUnlock()
	sorted := make([]*Action, 0, len(a.entries))
	for _, e := range a.entries {
		if e.matches(q, text) {
			sorted = append(sorted, e)
		}
	}
	sort.SliceStable(sorted, func(i, j int) bool {
		if !sorted[i].Time.Equal(sorted[j].Time) {
			return sorted[i].Time.After(sorted[j].Time)
		}
		return sorted[i].ID > sorted[j].ID
	})
	if q.Before != "" {
		i := 0
		for ; i < len(sorted) && sorted[i].ID != q.Before; i++ {
		}
		if i < len(sorted) {
			sorted = sorted[i+1:]
		} else {
			sorted = nil
		}
	}
	out := []Action{}
	for _, e := range sorted {
		if len(out) == q.Limit {
			break
		}
		out = append(out, a.out(e))
	}
	return out
}

// Status — сводка по источникам.
func (a *Actions) Status() ActionsStatus {
	a.mu.RLock()
	defer a.mu.RUnlock()
	st := ActionsStatus{Sources: []ActionSourceStatus{}, Actions: len(a.entries), Read: a.read, Problems: append([]Problem(nil), a.problems...)}
	for _, s := range a.sources {
		ss := ActionSourceStatus{Name: s.Name, Files: []string{}, Receipts: s.receipts, Actions: s.actions, NotIntact: s.notIntact, Last: s.last}
		for _, f := range s.files {
			ss.Files = append(ss.Files, f.Path)
		}
		st.Sources = append(st.Sources, ss)
		st.Receipts += s.receipts
		st.NotIntact += s.notIntact
		if s.last.After(st.Last) {
			st.Last = s.last
		}
	}
	return st
}

// Agent — чьё действие id; ok false — такого среди прочитанного нет.
func (a *Actions) Agent(id string) (string, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	e, ok := a.byID[id]
	if !ok {
		return "", false
	}
	return e.Agent, true
}

// Detail — действие id с целым текстом: он читается из файла по месту
// квитанции намерения (в исходе длинного текста нет) и сверяется с её хэшем.
func (a *Actions) Detail(id string) (ActionDetail, bool) {
	a.mu.RLock()
	e, ok := a.byID[id]
	var d ActionDetail
	var intentPath, outcomePath string
	if ok {
		d.Action = a.out(e)
		intentPath, outcomePath = e.intentAt.path(), e.outcomeAt.path()
	}
	a.mu.RUnlock()
	if !ok {
		return ActionDetail{}, false
	}
	d.Full = d.What
	whole := d.Kind != "ops" && d.WhatLen <= len(d.What) // строка списка уже держит текст целиком
	var notes []string
	at, path, name := d.intentAt, intentPath, "the intent"
	if path == "" { // намерение раньше окна чтения: текст — какой есть в исходе
		at, path, name = d.outcomeAt, outcomePath, "the outcome"
	}
	if r, err := readAt(at, path); err != nil {
		if !whole {
			notes = append(notes, name+": "+err.Error())
		}
	} else {
		var b actionBody
		_ = json.Unmarshal(r.Body, &b)
		if _, text := b.what(); text != "" {
			d.Full = text
		}
	}
	if d.ChangesMore > 0 && outcomePath != "" {
		if r, err := readAt(d.outcomeAt, outcomePath); err == nil {
			var b actionBody
			_ = json.Unmarshal(r.Body, &b)
			d.Changes, d.ChangesMore = b.Changes, b.ChangesMore
		}
	}
	d.Note = strings.Join(notes, "; ")
	return d, true
}
