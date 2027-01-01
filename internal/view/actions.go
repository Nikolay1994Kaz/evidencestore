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
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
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
	// Ref — номер строки для API: «<номер источника>.<номер действия>».
	// Номер действия один источник другому не указ (P-714): у каждого
	// источника свои действия, и карточка открывается по Ref.
	Ref     string    `json:"ref"`
	ID      string    `json:"id"`
	Source  string    `json:"source"`
	Gateway string    `json:"gateway"`
	Time    time.Time `json:"time"`
	Agent   string    `json:"agent"`
	// Owner — кто отвечает за агента без человека (п. 124).
	Owner string `json:"owner,omitempty"`
	// Via — служба, которая назвала человека: вызов пришёл из чата (п. 156).
	Via string `json:"via,omitempty"`
	// OfPerson — Agent — имя человека: действовал его агент, с его личным
	// токеном или из чата (ofpeople.go). Ставится при выдаче, в квитанции этого нет.
	OfPerson bool   `json:"of_person,omitempty"`
	Tool     string `json:"tool"`
	Reason   string `json:"reason,omitempty"`
	// Kind — что в What: sql (PostgreSQL), query (запрос 1С), ops (операции
	// 1С), files (команда, изменившая файлы: Did) или "" — в квитанции ничего
	// из этого нет (откат).
	Kind string `json:"kind,omitempty"`
	// What — начало того, что агент попросил выполнить (у операций 1С — их
	// перечень: opsSummary; у изменения записи в системе с HTTP API, Kind
	// change, — «было → станет»); WhatLen — длина целого. Целиком — в карточке.
	What    string `json:"what"`
	WhatLen int    `json:"what_len"`
	// Settled — квитанция исхода есть. Outcome — committed, failed, refused,
	// unknown и исходы системы; без исхода — pending.
	Settled bool   `json:"settled"`
	Outcome string `json:"outcome"`
	Cause   string `json:"cause,omitempty"`
	// By — у отказа, за которым стоит человек, — кто: остановил агентов или запретил это
	// изменение (gateway.Action.By).
	By          string    `json:"by,omitempty"`
	Error       string    `json:"error,omitempty"`
	Rows        int       `json:"rows,omitempty"`
	RowsUnknown bool      `json:"rows_unknown,omitempty"`
	Ended       time.Time `json:"ended,omitzero"`
	// Undoes — у отката: какое действие он возвращает; UndoesRef — его
	// строка, если оно среди прочитанного. Undo — у действия: его откат,
	// если он среди прочитанного. Оба ставятся при выдаче.
	Undoes    string   `json:"undoes,omitempty"`
	UndoesRef string   `json:"undoes_ref,omitempty"`
	Undo      *UndoRef `json:"undo,omitempty"`
	// XID — номер транзакции PostgreSQL; Tags — что сделала каждая команда.
	XID  string   `json:"xid,omitempty"`
	Tags []string `json:"tags,omitempty"`
	// User1C — пользователь 1С вызова; Changes — что действие изменило в 1С
	// (не больше maxActionChanges, ещё ChangesMore).
	User1C string `json:"user_1c,omitempty"`
	// Seen — у изменения записи: что она показала, прочтённая после него (new,
	// old, other, unread; mcphttp.Receipt.Seen). SettledBy — исход выяснен не
	// ответом системы, а после: чем (подробность settled квитанции исхода).
	Seen        string         `json:"seen,omitempty"`
	SettledBy   string         `json:"settled_by,omitempty"`
	Changes     []ActionChange `json:"changes,omitempty"`
	ChangesMore int            `json:"changes_more,omitempty"`
	Client      string         `json:"client,omitempty"` // клиент MCP: имя и версия
	// Did — что вызов сделал с файлами человека (esme, п. 135): Kind — files.
	Did *FilesDid `json:"did,omitempty"`
	// Session — в каком разговоре: у файлов — с программой человека, у вызова из
	// чата — с чатом (п. 157).
	Session string `json:"session,omitempty"`
	// Policy — правила, по которым сервер пустил или не пустил вызов
	// (п. 118): версия файла и номер решившего правила (0 — ни одно не
	// подошло); nil — квитанция сервера без правил.
	Policy *gateway.PolicyRef `json:"policy,omitempty"`
	// Ask — действие остановлено до решения человека (п. 127): что одобрять и
	// сколько строк. Approved — действие пошло по его одобрению: номер
	// действия, которое он разрешил, и кто он; ApprovedRef — строка этого
	// действия, если оно среди прочитанного. Ran — у остановленного: действие,
	// которое по одобрению пошло. Последние два ставятся при выдаче.
	Ask         *gateway.Ask      `json:"ask,omitempty"`
	Approved    *gateway.Approved `json:"approved,omitempty"`
	ApprovedRef string            `json:"approved_ref,omitempty"`
	Ran         *UndoRef          `json:"ran,omitempty"`
	// Void — у остановленного до решения: сервер с тех пор подняли из копии, и
	// запрос он забыл (mcpcore, forgetAsks) — одобрение по нему уже не сработает,
	// а выполнили ли его до поломки, здесь не видно.
	Void bool `json:"void,omitempty"`
	// From — запрос, который принёс модели результат этого действия (п. 126);
	// ставит сервер. nil — агент ходил мимо шлюза, или запроса не видно.
	From *Carrier `json:"from,omitempty"`

	// Intact — подписи и сцепка обеих квитанций целы.
	Intact  bool   `json:"intact"`
	Problem string `json:"problem,omitempty"`

	intentAt, outcomeAt place
	src                 *actionSource
	// verified — у действия есть целая квитанция: квитанция не целая его
	// полей больше не меняет, только помечает строку.
	verified bool
}

// UndoRef — другое действие, связанное с этим (откат; пошедшее по
// одобрению): кто, когда и чем кончилось (pending — исхода в
// квитанциях нет: у esundo его не бывает).
type UndoRef struct {
	Ref     string    `json:"ref"`
	ID      string    `json:"id"`
	Source  string    `json:"source"`
	Agent   string    `json:"agent"`
	Tool    string    `json:"tool"`
	Time    time.Time `json:"time"`
	Outcome string    `json:"outcome"`
	// Seen — у изменения записи: что она показала после него (Action.Seen).
	Seen string `json:"seen,omitempty"`
	// OfPerson — как у Action; ставится у отката.
	OfPerson bool `json:"of_person,omitempty"`
}

// ActionChange — изменение объекта 1С (mcp1c.Change).
type ActionChange struct {
	Op           string `json:"op"`
	Type         string `json:"type"`
	Ref          string `json:"ref,omitempty"`
	Presentation string `json:"presentation,omitempty"`
}

// FilesDid — что вызов инструмента сделал с файлами: пишет esme, показывает
// страница.
type FilesDid struct {
	Dir      string       `json:"dir"`
	Deleted  int          `json:"deleted,omitempty"`
	Modified int          `json:"modified,omitempty"`
	Created  int          `json:"created,omitempty"`
	Files    []ActionFile `json:"files"`
	More     int          `json:"more,omitempty"`
	// How — чем вернуть: команда.
	How string `json:"how,omitempty"`
}

// ActionFile — один файл: что с ним стало (deleted, modified, created), его
// размер и SHA-256 до вызова. NoCopy — копии нет, и почему.
type ActionFile struct {
	Op     string `json:"op"`
	Path   string `json:"path"`
	Size   int64  `json:"size,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
	NoCopy string `json:"no_copy,omitempty"`
}

// short — для строки списка: не больше n файлов, слова — в пределах.
func (d *FilesDid) short(n int) *FilesDid {
	c := *d
	c.Dir, c.How = clip(d.Dir, maxActionText), clip(d.How, maxActionWord)
	c.Files = make([]ActionFile, 0, min(n, len(d.Files)))
	for i, f := range d.Files {
		if i == n {
			c.More += len(d.Files) - n
			break
		}
		c.Files = append(c.Files, ActionFile{Op: clip(f.Op, 64), Path: clip(f.Path, maxActionText), Size: f.Size, SHA256: clip(f.SHA256, 64), NoCopy: clip(f.NoCopy, maxActionWord)})
	}
	return &c
}

// ActionDetail — действие с целым текстом из квитанций.
type ActionDetail struct {
	Action
	Full string `json:"full"`           // весь SQL, запрос или операции
	Note string `json:"note,omitempty"` // почему целого текста нет
	// Change — у изменения записи: поля целиком.
	Change *RecordChange `json:"change,omitempty"`
}

// RecordChange — изменение записи в системе с HTTP API (gateway.Change).
type RecordChange struct {
	System string                 `json:"system"`
	Record string                 `json:"record"` // чем названа запись: «id 410»
	Fields []gateway.ChangedField `json:"fields"`
	// Read — сервер успел прочесть запись: прежние значения в Fields — её. Нет — вызов
	// остановлен раньше, и о прежних значениях никто ничего не знает.
	Read bool `json:"read"`
	// Now — поля, где после изменения стоит не то, что просил агент (Seen
	// other), и что там было при проверке.
	Now []FieldNow `json:"now,omitempty"`
}

// FieldNow — значение поля текстом; nil — пусто.
type FieldNow struct {
	Name  string  `json:"name"`
	Value *string `json:"value"`
}

// Пределы полей строки списка: квитанцию пишет сервер, но текст в ней —
// агента и базы (ошибка базы несёт то, что агент ей дал, до мегабайта:
// P-720). Целое — в карточке, из файла; ошибка там — до maxErrorCard.
const (
	maxActionText = 2000 // причина, ошибка
	maxActionWord = 200  // агент, инструмент, клиент, вид и имя изменения
	maxActionTags = 50
	maxErrorCard  = 64 << 10
	maxFilesCard  = 1000 // файлов в карточке вызова, изменившего файлы
	maxUndosOfOne = 32   // столько откатов и попыток одного действия помнится
)

// ActionSourceStatus — источник в сводке.
type ActionSourceStatus struct {
	Name      string    `json:"name"`
	Files     []string  `json:"files"`
	Receipts  int       `json:"receipts"`
	Actions   int       `json:"actions"`
	NotIntact int       `json:"not_intact"`
	Last      time.Time `json:"last,omitzero"`
	// Restored — сервер подняли из копии: последний раз.
	Restored *Restore `json:"restored,omitempty"`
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
	// Restored — последний раз среди источников.
	Restored *Restore `json:"restored,omitempty"`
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
	Before  string // Ref: действия раньше этого (страницы)
	Limit   int
	// Asks — только запросы на одобрение (Action.Ask, без повторов того же).
	Asks bool
	// Only — чьи действия видит тот, кто смотрит: nil — всех (Query.Only).
	Only map[string]bool
}

// actionSource — источник в работе: свои файлы и своя цепочка.
type actionSource struct {
	ActionSource
	n         int // номер источника в настройках: начало Ref
	byID      map[string]*Action
	ran       map[string]*Action // номер одобренного действия → действие, которое по одобрению пошло
	reads     map[string]*reader // агент → его чтения за неделю (reads.go)
	files     []*fileState
	tracker   *gateway.ReceiptTracker
	receipts  int
	actions   int
	notIntact int
	last      time.Time
	restored  *Restore
}

// Actions — действия из файлов серверов. Poll дочитывает новое.
type Actions struct {
	cfg ActionsConfig

	mu      sync.RWMutex
	sources []*actionSource
	entries []*Action
	// undos — номер действия → его откаты и попытки отката, из всех
	// источников: esundo пишет в свою цепочку, а возвращает действие чужой.
	undos    map[string][]*Action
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
	a := &Actions{cfg: cfg, undos: map[string][]*Action{}}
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
		a.sources = append(a.sources, &actionSource{ActionSource: s, n: len(a.sources), byID: map[string]*Action{}, ran: map[string]*Action{}, tracker: gateway.NewReceiptTracker(s.Keys)})
	}
	return a, nil
}

// paths — файлы квитанций источника. Рядом с ними сервер держит файл замка
// действий агента (receipts.jsonl.<агент>.lock): под маску «receipts.jsonl*» он
// подходит, квитанций в нём нет, а пишет его и тот, у кого ключа нет.
func (s *ActionSource) paths() ([]string, error) {
	all, err := listFiles(s.Files)
	return slices.DeleteFunc(all, func(p string) bool { return strings.HasSuffix(p, ".lock") }), err
}

// Readable — сколько у источника файлов квитанций, когда каждый открывается;
// иначе — чего прочесть нельзя. Каталог обязан быть виден и пустым: у нового
// сервера квитанций ещё нет, а права на его каталог уже должны быть.
func (s *ActionSource) Readable() (int, error) {
	for _, mask := range s.Files {
		if _, err := os.ReadDir(filepath.Dir(mask)); err != nil {
			return 0, err
		}
	}
	paths, err := s.paths()
	if err != nil {
		return 0, err
	}
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			return 0, err
		}
		f.Close()
	}
	return len(paths), nil
}

// LastReceipt — время последней квитанции источника, когда она подписана одним
// из его ключей; квитанций ещё нет — ноль. Так видно чужой ключ в настройках:
// с ним страница назвала бы нецелой каждую квитанцию.
func (s *ActionSource) LastReceipt() (time.Time, error) {
	paths, err := s.paths()
	if err != nil {
		return time.Time{}, err
	}
	for _, p := range slices.Backward(paths) {
		line, err := lastLine(p)
		if err != nil {
			return time.Time{}, err
		}
		if len(line) == 0 {
			continue
		}
		r, err := gateway.ParseReceipt(line)
		if err != nil {
			return time.Time{}, fmt.Errorf("the last line of %s is not a receipt: %w", p, err)
		}
		if err := s.Keys.Verify(r, time.Time{}); err != nil {
			return time.Time{}, fmt.Errorf("the last receipt of %s is signed by a key that is not named for it, and the page would show such receipts as not intact: %w", p, err)
		}
		return r.Time, nil
	}
	return time.Time{}, nil
}

// lastLine — последняя целая строка файла квитанций; нет ни одной — пусто.
func lastLine(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	// Недописанная строка и перед ней целая: обе не длиннее квитанции.
	buf := make([]byte, min(st.Size(), 2*gateway.MaxReceiptLen+2))
	if _, err := f.ReadAt(buf, st.Size()-int64(len(buf))); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	end := bytes.LastIndexByte(buf, '\n')
	if end < 0 {
		return nil, nil
	}
	return buf[bytes.LastIndexByte(buf[:end], '\n')+1 : end], nil
}

// Poll дочитывает файлы всех источников. Источник, чьи файлы не читаются,
// остальным не мешает.
func (a *Actions) Poll() error {
	var errs []error
	for _, s := range a.sources {
		paths, err := s.paths()
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, p := range paths {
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
	Owner       string          `json:"owner"`
	Via         string          `json:"via"`
	Tool        string          `json:"tool"`
	Reason      string          `json:"reason"`
	Outcome     string          `json:"outcome"`
	Rows        int             `json:"rows"`
	RowsUnknown bool            `json:"rows_unknown"`
	Cause       string          `json:"cause"`
	By          string          `json:"by"`
	Error       string          `json:"error"`
	Undoes      string          `json:"undoes"`
	Client      json.RawMessage `json:"client"`
	// Read — у чтения: сколько ушло агенту (gateway.Action.Read).
	Read *gateway.ReadSize `json:"read"`
	// Policy — gateway.Action.Policy: версия правил и номер правила.
	Policy *gateway.PolicyRef `json:"policy"`
	// Ask, Approved — одобрение человеком (п. 127).
	Ask      *gateway.Ask      `json:"ask"`
	Approved *gateway.Approved `json:"approved"`

	SQL     string   `json:"sql"`
	XID     string   `json:"xid"`
	FullXID string   `json:"xid8"`
	Tags    []string `json:"tags"`

	// Изменение записи в системе с HTTP API (mcphttp.Receipt).
	Change  json.RawMessage `json:"change"`
	Seen    string          `json:"seen"`
	Now     json.RawMessage `json:"now"`
	Settled string          `json:"settled"`

	Query       string          `json:"query"`
	Ops         json.RawMessage `json:"ops"`
	User1C      string          `json:"user_1c"`
	Changes     []ActionChange  `json:"changes"`
	ChangesMore int             `json:"changes_more"`

	Command string    `json:"command"`
	Did     *FilesDid `json:"did"`
	Session string    `json:"session"`
}

// refusedAtOnce — сервер вызова и не начинал, и в счёт частоты такой отказ не идёт: не пустил
// файл правил (п. 118: mcpcore.CauseNoRule, CauseReadOnly, CauseNoUndo) или агентов
// остановили люди (п. 164: CauseStopped).
func refusedAtOnce(cause string) bool {
	return cause == "no-rule" || cause == "read-only" || cause == "no-undo" || cause == "stopped"
}

// what — что агент попросил выполнить и какого оно вида.
func (b *actionBody) what() (kind, text string) {
	switch {
	case b.SQL != "":
		return "sql", b.SQL
	case len(b.Change) > 0 && string(b.Change) != "null":
		if c, err := gateway.ParseChange(b.Change); err == nil {
			return "change", c.Text()
		}
		return "change", string(b.Change)
	case b.Query != "":
		return "query", b.Query
	case len(b.Ops) > 0 && string(b.Ops) != "null":
		return "ops", string(b.Ops)
	case b.Did != nil:
		return "files", b.Command
	}
	return "", ""
}

// recordChange — изменение записи с полями; nil — в теле его нет.
func (b *actionBody) recordChange() *RecordChange {
	if len(b.Change) == 0 {
		return nil
	}
	c, err := gateway.ParseChange(b.Change)
	if err != nil {
		return nil
	}
	return &RecordChange{System: c.System, Record: c.RecordText(), Fields: c.Fields(), Read: len(c.Before) > 0}
}

// nowFields — поля, где после изменения стоит иное, и что там.
func (b *actionBody) nowFields() []FieldNow {
	if len(b.Now) == 0 {
		return nil
	}
	c, err := gateway.ParseChange(json.RawMessage(`{"after":` + string(b.Now) + `}`))
	if err != nil {
		return nil
	}
	var out []FieldNow
	for _, f := range c.Fields() {
		out = append(out, FieldNow{Name: f.Name, Value: f.After})
	}
	return out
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
	if c.restored != nil {
		a.wasRestored(s, c.restored)
		return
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
	if b.Read != nil && b.Outcome != "refused" {
		// Чтение — в сводку, а не в список действий. Копия строки и строка не
		// целая — не в счёт.
		if c.intact && b.Agent != "" {
			t, err := time.Parse(time.RFC3339Nano, b.Time)
			if err != nil {
				t = r.Time
			}
			a.tookRead(s, clip(b.Agent, maxActionWord), t, *b.Read, b.Outcome == "failed")
		}
		return
	}
	// Действие ищется среди действий своего источника: номер действия в
	// квитанции другого сервера — другое действие, со своей строкой. До
	// 10.12 список был один на всех, и сервер с любым из названных ключей
	// переписывал чужое действие целой квитанцией (P-714).
	e := s.byID[r.Action]
	if e != nil && (e.intentAt.hash == r.Hash || e.outcomeAt.hash == r.Hash) {
		return
	}
	if e != nil && !c.intact && e.verified {
		// Не целая квитанция о действии, у которого есть целая: строка
		// помечена, а что в ней сказано, остаётся из целых. Иначе строка,
		// дописанная в файл без ключа, меняла бы агента (и уводила действие
		// из отдела руководителя), исход и откат (P-715).
		e.Intact, e.Problem = false, c.problem
		return
	}
	if e == nil {
		e = &Action{Ref: fmt.Sprintf("%d.%s", s.n, r.Action), ID: r.Action, Source: s.Name, Gateway: r.Gateway, Time: r.Time, Outcome: "pending", Intact: true, src: s}
		s.byID[r.Action] = e
		a.entries = append(a.entries, e)
		s.actions++
		a.trim()
	}
	if !c.intact {
		e.Intact, e.Problem = false, c.problem
	} else {
		e.verified = true
	}
	// Общие поля — из той квитанции, что пришла: в исходе они те же, а у
	// действия, чьё намерение раньше окна чтения, других и нет.
	if b.Agent != "" {
		e.Agent = clip(b.Agent, maxActionWord)
	}
	if b.Owner != "" {
		e.Owner = clip(b.Owner, maxActionWord)
	}
	if b.Via != "" {
		e.Via = clip(b.Via, maxActionWord)
	}
	if b.Session != "" {
		e.Session = clip(b.Session, maxActionWord)
	}
	if b.Tool != "" {
		e.Tool = clip(b.Tool, maxActionWord)
	}
	if b.Reason != "" {
		e.Reason = clip(b.Reason, maxActionText)
	}
	if t, err := time.Parse(time.RFC3339Nano, b.Time); err == nil {
		e.Time = t
	}
	if b.Undoes != "" && e.Undoes == "" {
		// Откат называет своё действие один раз. Откат из не целой
		// квитанции показан своей строкой, а у действия — нет (undoOf).
		e.Undoes = clip(b.Undoes, maxActionWord)
		// Отказ сразу (P-855) — своей строкой, а у действия его нет:
		// номер действия в нём — со слов агента, которому откатывать не
		// дали, и в счёт частоты такие отказы не идут — ими можно было бы
		// занять все maxUndosOfOne мест у чужого действия и спрятать
		// настоящий откат. Сверка (undo_preview) — чтение, а не откат: отказ
		// ей по пределу чтений — тоже только своей строкой (п. 144).
		if list := a.undos[e.Undoes]; len(list) < maxUndosOfOne && !refusedAtOnce(b.Cause) && b.Tool != "undo_preview" {
			a.undos[e.Undoes] = append(list, e)
		}
	}
	if x := b.XID; x != "" {
		e.XID = clip(x, 64)
	} else if b.FullXID != "" {
		e.XID = clip(b.FullXID, 64)
	}
	if cl := clientOf(b.Client); cl != "" {
		e.Client = cl
	}
	if b.User1C != "" {
		e.User1C = clip(b.User1C, maxActionWord)
	}
	if b.Policy != nil && b.Policy.Version != "" {
		e.Policy = &gateway.PolicyRef{Version: clip(b.Policy.Version, 64), Rule: max(b.Policy.Rule, 0)}
	}
	if p := b.Approved; p != nil && p.ID != "" {
		e.Approved = &gateway.Approved{ID: clip(p.ID, maxActionWord), By: clip(p.By, maxActionWord)}
		// Пошло ли действие: намерение есть, а исхода ещё нет, — пошло;
		// откаченное одобрения не тратит (mcpcore.usage.asked). Строка не
		// целая о чужом запросе ничего не говорит: иначе дописавший её без
		// ключа снял бы запрос со страницы одобрений.
		spent := r.Step != stepOutcome || b.Outcome != "failed" && b.Outcome != "refused"
		switch id := e.Approved.ID; {
		case !c.intact:
		case spent:
			s.ran[id] = e
		case s.ran[id] == e:
			delete(s.ran, id)
		}
	}
	// Текст действия целиком — в намерении; исход, в который он не
	// поместился, несёт его хэш (sql_sha256, ops_sha256) и текста не стирает.
	if b.Did != nil {
		e.Kind, e.Did = "files", b.Did.short(maxActionChanges)
	}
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
	if q := b.Ask; q != nil {
		e.Ask = &gateway.Ask{Sum: clip(q.Sum, 64), Rows: q.Rows, More: q.More, Over: q.Over, Same: clip(q.Same, maxActionWord)}
	}
	e.Settled, e.Outcome, e.Cause, e.Ended = true, clip(b.Outcome, 64), clip(b.Cause, 64), r.Time
	e.Error, e.By = clip(b.Error, maxActionText), clip(b.By, maxActionWord)
	e.Rows, e.RowsUnknown = b.Rows, b.RowsUnknown
	e.Seen, e.SettledBy = clip(b.Seen, 64), clip(b.Settled, maxActionWord)
	e.Tags, e.Changes, e.ChangesMore = clipTags(b.Tags), nil, b.ChangesMore
	for i, ch := range b.Changes {
		if i == maxActionChanges {
			e.ChangesMore += len(b.Changes) - maxActionChanges
			break
		}
		e.Changes = append(e.Changes, ActionChange{Op: clip(ch.Op, 64), Type: clip(ch.Type, maxActionWord), Ref: clip(ch.Ref, maxActionWord), Presentation: clip(ch.Presentation, maxActionWord)})
	}
}

// wasRestored — сервер источника s подняли из копии: запросы, которые в ней
// ждали человека, больше не действуют. Под a.mu.
func (a *Actions) wasRestored(s *actionSource, r *Restore) {
	s.restored = r
	for _, e := range a.entries {
		if e.src == s && e.Ask != nil {
			e.Void = true
		}
	}
}

// clipTags — ответы базы по командам для строки списка: не больше
// maxActionTags, каждый не длиннее maxActionWord.
func clipTags(tags []string) []string {
	if len(tags) > maxActionTags {
		tags = tags[:maxActionTags]
	}
	out := make([]string, len(tags))
	for i, t := range tags {
		out[i] = clip(t, maxActionWord)
	}
	return out
}

// trim держит в списке не больше MaxEntries действий (как Index.trim).
func (a *Actions) trim() {
	if extra := len(a.entries) - a.cfg.MaxEntries; extra > 0 {
		for _, e := range a.entries[:extra] {
			delete(e.src.byID, e.ID)
			delete(a.undos, e.ID) // откаты ушедшего действия показать некому
			if p := e.Approved; p != nil && e.src.ran[p.ID] == e {
				delete(e.src.ran, p.ID)
			}
			if e.Undoes != "" {
				a.undos[e.Undoes] = slices.DeleteFunc(a.undos[e.Undoes], func(u *Action) bool { return u == e })
				if len(a.undos[e.Undoes]) == 0 {
					delete(a.undos, e.Undoes)
				}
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
		q.Asks && (e.Ask == nil || e.Ask.Same != ""),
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
	if e.Did != nil {
		if strings.Contains(strings.ToLower(e.Did.Dir), text) {
			return true
		}
		for _, f := range e.Did.Files {
			if strings.Contains(strings.ToLower(f.Path), text) {
				return true
			}
		}
	}
	for _, c := range e.Changes {
		if strings.Contains(strings.ToLower(c.Type), text) || strings.Contains(strings.ToLower(c.Presentation), text) {
			return true
		}
	}
	return false
}

// out — копия действия для выдачи, с его откатом и со строкой действия,
// которое оно само возвращает. Под a.mu.
func (a *Actions) out(e *Action) Action {
	c := *e
	c.Tags, c.Changes = slices.Clone(e.Tags), slices.Clone(e.Changes)
	if u := a.undoOf(e); u != nil {
		c.Undo = refTo(u)
	}
	if u := e.src.ran[e.ID]; e.Ask != nil && u != nil {
		c.Ran = refTo(u)
	}
	if p := e.Approved; p != nil {
		if t := e.src.byID[p.ID]; t != nil {
			c.ApprovedRef = t.Ref
		}
	}
	if e.Undoes != "" {
		if t := a.target(e); t != nil {
			c.UndoesRef = t.Ref
		}
	}
	return c
}

// refTo — действие u одной строкой у другого действия.
func refTo(u *Action) *UndoRef {
	return &UndoRef{Ref: u.Ref, ID: u.ID, Source: u.Source, Agent: u.Agent, Tool: u.Tool, Time: u.Time, Outcome: u.Outcome, Seen: u.Seen}
}

// Asked — тело квитанции, по которому человек решает о действии ref: его
// намерение (в нём весь текст), а когда намерения не было (отказ раньше
// транзакции) — исход. Читается из файла и сверяется с хэшем квитанции,
// чья подпись проверена при чтении. Не целая квитанция — ошибка: по ней
// решать нельзя.
func (a *Actions) Asked(ref string) (json.RawMessage, error) {
	a.mu.RLock()
	e := a.find(ref)
	if e == nil {
		a.mu.RUnlock()
		return nil, errors.New("no such action among those read")
	}
	at := e.intentAt
	if at.path() == "" {
		at = e.outcomeAt
	}
	path, intact, problem := at.path(), e.Intact, e.Problem
	a.mu.RUnlock()
	if !intact {
		return nil, fmt.Errorf("a receipt of the action is not intact: %s", problem)
	}
	r, err := readAt(at, path)
	if err != nil {
		return nil, err
	}
	return r.Body, nil
}

// undoOf — откат действия e, который показать: из целых квитанций и тот,
// что называет именно его (target: номер действия у двух серверов может
// совпасть);
// зафиксированный важнее начатого (у esundo исхода нет), начатый — попытки,
// которой отказано; среди равных — поздний. До 10.12 показывался последний
// прочитанный, и отказанная вторая попытка прятала состоявшийся откат, а
// после перезапуска «последний» значило порядок источников в настройках
// (P-718). Под a.mu.
func (a *Actions) undoOf(e *Action) *Action {
	rank := func(u *Action) int {
		switch u.Outcome {
		case "committed":
			return 3
		case "pending":
			return 2
		}
		return 1
	}
	var best *Action
	for _, u := range a.undos[e.ID] {
		if !u.Intact || u == e || a.target(u) != e {
			continue
		}
		// Возврат файлов тоже возвращают, и тогда вызов снова в силе. Возврат —
		// всегда позже: две записи, которые возвращают друг друга, круга не дают.
		if u.Did != nil {
			if !u.Time.After(e.Time) {
				continue
			}
			if again := a.undoOf(u); again != nil && again.Outcome == "committed" {
				continue
			}
		}
		if best == nil || rank(u) > rank(best) || rank(u) == rank(best) && u.Time.After(best.Time) {
			best = u
		}
	}
	return best
}

// target — действие, которое возвращает откат e: в его же источнике или,
// если там такого нет, в первом, где есть (esundo). Под a.mu.
func (a *Actions) target(e *Action) *Action {
	if t := e.src.byID[e.Undoes]; t != nil {
		return t
	}
	for _, s := range a.sources {
		if t := s.byID[e.Undoes]; t != nil {
			return t
		}
	}
	return nil
}

// find — действие по Ref. Под a.mu.
func (a *Actions) find(ref string) *Action {
	n, id, ok := strings.Cut(ref, ".")
	i, err := strconv.Atoi(n)
	if !ok || err != nil || i < 0 || i >= len(a.sources) || n != strconv.Itoa(i) {
		return nil
	}
	return a.sources[i].byID[id]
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
		return sorted[i].Ref > sorted[j].Ref
	})
	if q.Before != "" {
		i := 0
		for ; i < len(sorted) && sorted[i].Ref != q.Before; i++ {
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

// ByIDs — действия с номерами ids, по порядку номеров: те, чьего агента видит
// смотрящий. Номер у двух источников — два действия (P-714): отдаются оба.
func (a *Actions) ByIDs(ids []string, sees func(agent string) bool) []Action {
	a.mu.RLock()
	defer a.mu.RUnlock()
	out := []Action{}
	for _, id := range ids {
		for _, s := range a.sources {
			if e := s.byID[id]; e != nil && sees(e.Agent) {
				out = append(out, a.out(e))
			}
		}
	}
	return out
}

// Status — сводка по источникам.
func (a *Actions) Status() ActionsStatus {
	a.mu.RLock()
	defer a.mu.RUnlock()
	st := ActionsStatus{Sources: []ActionSourceStatus{}, Actions: len(a.entries), Read: a.read, Problems: append([]Problem(nil), a.problems...)}
	for _, s := range a.sources {
		ss := ActionSourceStatus{Name: s.Name, Files: []string{}, Receipts: s.receipts, Actions: s.actions, NotIntact: s.notIntact, Last: s.last, Restored: s.restored}
		for _, f := range s.files {
			ss.Files = append(ss.Files, f.Path)
		}
		st.Sources = append(st.Sources, ss)
		st.Receipts += s.receipts
		st.NotIntact += s.notIntact
		if s.last.After(st.Last) {
			st.Last = s.last
		}
		if r := s.restored; r != nil && (st.Restored == nil || r.At.After(st.Restored.At)) {
			st.Restored = r
		}
	}
	return st
}

// Agent — чьё действие ref; ok false — такого среди прочитанного нет.
func (a *Actions) Agent(ref string) (string, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	e := a.find(ref)
	if e == nil {
		return "", false
	}
	return e.Agent, true
}

// Detail — действие ref с целым текстом: он читается из файла по месту
// квитанции намерения (в исходе длинного текста нет) и сверяется с её хэшем.
func (a *Actions) Detail(ref string) (ActionDetail, bool) {
	a.mu.RLock()
	e := a.find(ref)
	ok := e != nil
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
		d.Change = b.recordChange()
		if _, text := b.what(); text != "" {
			d.Full = text
		}
		if b.Did != nil && d.Intact {
			d.Did = b.Did.short(maxFilesCard)
		}
	}
	// Что строка списка держит обрезанным — из квитанции исхода целиком:
	// изменения 1С, ответы базы, ошибка. Только у строки из целой квитанции:
	// у не целой в файле по этому месту может лежать что угодно.
	if outcomePath != "" && d.Intact && (d.ChangesMore > 0 || len(d.Error) >= maxActionText || len(d.Tags) >= maxActionTags || d.Change != nil && d.Seen == "other") {
		if r, err := readAt(d.outcomeAt, outcomePath); err == nil {
			var b actionBody
			_ = json.Unmarshal(r.Body, &b)
			if d.ChangesMore > 0 {
				d.Changes, d.ChangesMore = b.Changes, b.ChangesMore
			}
			if b.Error != "" {
				d.Error = clip(b.Error, maxErrorCard)
			}
			if len(b.Tags) > 0 {
				d.Tags = b.Tags
			}
			if d.Change != nil {
				d.Change.Now = b.nowFields()
			}
		}
	}
	d.Note = strings.Join(notes, "; ")
	return d, true
}
