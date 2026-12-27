// Package mcphttp — адаптер системы с HTTP API для ядра MCP (internal/mcpcore,
// DECISIONS, п. 72, 130): CRM, учёт, трекер задач, витрина — любая, где запись
// читается и меняется запросами с JSON. Кода под каждую нет: что есть у агента,
// говорит файл описания (desc.go), а как идёт изменение — этот пакет, один на
// всех.
//
// Это не транзакция: откатить посланное нельзя, и система не скажет, что
// запроса не было. Поэтому изменение идёт по шагам (change):
//
//  1. запись читается: прежние значения;
//  2. если правило велит, действие останавливается и ждёт решения человека
//     (п. 127): ничего ещё не послано;
//  3. намерение — в квитанцию: какая запись, что было и что станет;
//  4. запрос уходит один раз;
//  5. исход решает ответ системы, а когда ответа нет или по нему не понять, —
//     запись, прочтённая снова: новое значение на месте — сделано; прежнее —
//     сервер ждёт и смотрит ещё, потому что запрос мог задержаться, и если
//     ничего не изменилось, честно говорит «неизвестно» и зовёт человека.
//
// Ответ «сделано» сверяется тоже: система могла молча пропустить поле.
package mcphttp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpcore"
)

// Config — настройки адаптера одного агента.
type Config struct {
	Agent       string       // имя агента: в квитанциях, в счёте пределов
	Description *Description // система: файл описания (Parse)
	Address     Address      // где она и ключи к ней (Address.Check)
	// Transport — TLS и прокси к системе; nil — обычные. Повторы и HTTP/2
	// адаптер выключает сам (transport).
	Transport *http.Transport
	// Rules — что правила (internal/policy, п. 118) дают агенту сейчас: права и
	// пределы — вместо Limits. nil — правил нет: можно всё (тесты).
	Rules func() mcpcore.Grant
	// Limits — пределы без правил (тесты). Строка здесь — запись: один вызов
	// меняет одну.
	Limits mcpcore.Limits
	// Approvals — где решения людей об одобрении действий (п. 127); nil —
	// одобрять некому.
	Approvals *mcpcore.Approvals
	// Kept — кому сказать о каждой записанной квитанции исхода
	// (mcpcore.Config.Kept): по ним esmcp зовёт людей.
	Kept func(mcpcore.Entry, gateway.Receipt)
	// Stats — счёт для показателей (mcpcore.Stats); nil — не считается.
	Stats *mcpcore.Stats
	// ReplyTimeout — сколько ждать ответа на чтение; ActionTimeout — на само
	// изменение. SettleWait — сколько после изменения, о котором нет ясного
	// ответа, смотреть, не появилось ли оно в записи; SettleEvery — как часто.
	// 0 — 30 с, 30 с, 15 с и 2 с: с ними и потерянный ответ агент узнаёт раньше,
	// чем через минуту, — дольше многие клиенты MCP не ждут.
	ReplyTimeout, ActionTimeout, SettleWait, SettleEvery time.Duration
	// Свои квитанции шлюза (mcpcore.Receipts).
	ReceiptsPath, HeadPath string
	Key                    ed25519.PrivateKey
	Gateway                string
	Version                string // версия программы для serverInfo
}

// Значения по умолчанию.
const (
	DefaultReplyTimeout  = 30 * time.Second
	DefaultActionTimeout = 30 * time.Second
	DefaultSettleWait    = 15 * time.Second
	defaultSettleEvery   = 2 * time.Second
	defaultMaxRows       = 200
	// lastLook — сколько ждать последнего чтения после изменения.
	lastLook = 5 * time.Second

	// maxReason — сколько байт причины действия берётся (как у PostgreSQL).
	maxReason = 2000
	// maxChangeInOutcome — изменение длиннее не повторяется в квитанции
	// исхода: там его SHA-256, а само оно — в намерении того же действия.
	maxChangeInOutcome = 4096
	// maxRecord — знаков в Record.
	maxRecord = 200
	// maxChange — изменение длиннее не берётся вовсе: квитанция — одна запись
	// хранилища, и в неё идут ещё причина и решение человека.
	maxChange = gateway.MaxReceiptLen / 2
)

// Что показала запись после изменения (Receipt.Seen).
const (
	seenNew    = "new"    // все новые значения на месте
	seenOld    = "old"    // все прежние на месте
	seenOther  = "other"  // часть — новые или третьи (Receipt.Now)
	seenUnread = "unread" // записи не прочесть
)

// Receipt — квитанция одного вызова: общие поля (gateway.Action) и поля
// системы с HTTP API.
type Receipt struct {
	gateway.Action
	// Change — запись, что было и что станет. ChangeSHA256 — у квитанции
	// исхода, в которую изменение не поместилось: само оно — в намерении.
	Change       *gateway.Change `json:"change,omitempty"`
	ChangeSHA256 string          `json:"change_sha256,omitempty"`
	// Record — чем названа запись («id 410»), когда самого изменения в
	// квитанции исхода нет: по нему человек, которого позвали, её найдёт.
	Record string `json:"record,omitempty"`
	// Seen — что показала запись, прочтённая после изменения; Now — у other:
	// поля, где не то, что просил агент, и что там сейчас.
	Seen string         `json:"seen,omitempty"`
	Now  map[string]any `json:"now,omitempty"`
	// Found — что сервер нашёл в системе и послал ({found}): номер перехода.
	Found any `json:"found,omitempty"`
}

// JSON — тело квитанции (mcpcore.Body). В исходе длинное изменение — его
// SHA-256; кроме действия, которое ждёт одобрения: намерения у него нет (ничего
// не посылали), и человек решает по квитанции исхода.
func (rc *Receipt) JSON(outcome bool) json.RawMessage {
	if !outcome || rc.Change == nil || rc.Ask != nil {
		return mcpcore.BodyOf(rc, rc.Info)
	}
	c := *rc
	if text, _ := json.Marshal(rc.Change); len(text) > maxChangeInOutcome {
		sum := sha256.Sum256(text)
		c.Change, c.ChangeSHA256, c.Record = nil, hex.EncodeToString(sum[:]), short(rc.Change.RecordText(), maxRecord)
	}
	if text, _ := json.Marshal(rc.Now); len(text) > maxChangeInOutcome {
		c.Now = nil
	}
	return mcpcore.BodyOf(&c, c.Info)
}

// Server — адаптер системы одного агента для ядра MCP (mcpcore.Adapter).
// Вызовы идут по одному: ядро не зовёт Call, пока идёт прежний.
type Server struct {
	cfg  Config
	log  *slog.Logger
	d    *Description
	c    *client
	core *mcpcore.Core
	now  func() time.Time
	// where — отпечаток адреса системы (Address.fingerprint).
	where string
	// ctx — вызов, который идёт (Call); вне вызова — nil.
	ctx context.Context

	// beforeSend, afterSend — тесты: перед тем, как изменение уходит, и сразу
	// после ответа на него.
	beforeSend, afterSend func()
}

// New собирает адаптер. Часы и номера действий — у ядра.
func New(cfg Config, log *slog.Logger) *Server {
	for _, d := range []struct {
		v   *time.Duration
		def time.Duration
	}{{&cfg.ReplyTimeout, DefaultReplyTimeout}, {&cfg.ActionTimeout, DefaultActionTimeout}, {&cfg.SettleWait, DefaultSettleWait}, {&cfg.SettleEvery, defaultSettleEvery}} {
		if *d.v <= 0 {
			*d.v = d.def
		}
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	s := &Server{cfg: cfg, log: log, d: cfg.Description, now: time.Now, where: cfg.Address.fingerprint(),
		c: &client{addr: cfg.Address, http: transport(cfg.Transport), agent: "evidencestore-esmcp", d: cfg.Description}}
	for _, k := range cfg.Address.rawKeys() {
		s.c.remember(k)
	}
	s.core = mcpcore.New(mcpcore.Config{Log: log, Now: func() time.Time { return s.now() }, Rules: cfg.Rules, Approvals: cfg.Approvals, Kept: cfg.Kept, Stats: cfg.Stats}, s)
	return s
}

// Core — ядро MCP этого агента (для двери сетевого режима и stdio).
func (s *Server) Core() *mcpcore.Core { return s.core }

// Info — имя сервера, версия, инструкция модели и инструменты-действия. Имя —
// с именем системы: цепочка квитанций — одной системы (P-675).
func (s *Server) Info() mcpcore.Info {
	var write []string
	for _, name := range s.d.names {
		if s.d.tools[name].kind == kindUpdate {
			write = append(write, name)
		}
	}
	return mcpcore.Info{Name: "evidencestore-esmcp-http/" + s.d.Name, Version: s.cfg.Version, Instructions: s.instructions(), ActionTools: write, WriteTools: write}
}

func (s *Server) instructions() string {
	text := "This server gives you the records of the system " + s.d.Name + "."
	if s.d.About != "" {
		text += " " + strings.TrimSpace(s.d.About)
	}
	return text + " Read before you change. A change is one record at a time: the server reads the record, sends the change once and reads the record again, " +
		"and the answer says what was there before and what is there now. It cannot be rolled back, and it is recorded with its receipt: give the reason. " +
		"Never repeat a change whose outcome is unknown: ask a person."
}

// Settings — агент, квитанции и пределы для ядра. Одно действие идёт не дольше
// чтения до него, самого изменения, ожидания и последнего чтения.
func (s *Server) Settings() mcpcore.Settings {
	lim := s.cfg.Limits
	lim.ActionTime = ActionTime(s.cfg.ReplyTimeout, s.cfg.ActionTimeout, s.cfg.SettleWait)
	if s.core != nil {
		lim = s.core.Limits(lim)
	}
	return mcpcore.Settings{Agent: s.cfg.Agent, Limits: lim,
		Receipts: mcpcore.Receipts{Path: s.cfg.ReceiptsPath, Head: s.cfg.HeadPath, Key: s.cfg.Key, Gateway: s.cfg.Gateway}}
}

// ActionTime — сколько самое большее может идти одно изменение при этих сроках
// (Config; 0 — срок по умолчанию): чтение до него, поиск (find), само
// изменение, ожидание с последним чтением — или чтение после отказа.
func ActionTime(reply, action, wait time.Duration) time.Duration {
	or := func(d, def time.Duration) time.Duration {
		if d <= 0 {
			return def
		}
		return d
	}
	return 2*or(reply, DefaultReplyTimeout) + or(action, DefaultActionTimeout) + max(or(reply, DefaultReplyTimeout), or(wait, DefaultSettleWait)+lastLook)
}

func (s *Server) lim() mcpcore.Limits {
	l := s.Settings().Limits
	if l.MaxRows <= 0 {
		l.MaxRows = defaultMaxRows
	}
	return l
}

// Refusal — тело квитанции вызова, который правило не пустило
// (mcpcore.Adapter): что агент пытался прочесть или изменить. Прежних значений
// в нём нет: систему не спрашивали.
func (s *Server) Refusal(tool string, args json.RawMessage) mcpcore.Body {
	rc := &Receipt{Change: s.newChange()}
	a, err := decode(args)
	if err != nil {
		return rc
	}
	rc.Reason, _ = a[argReason].(string)
	for len(rc.Reason) > maxReason {
		_, w := utf8.DecodeLastRuneInString(rc.Reason)
		rc.Reason = rc.Reason[:len(rc.Reason)-w]
	}
	delete(a, argReason)
	delete(a, argApproval)
	if fields, ok := a[argFields].(map[string]any); ok {
		rc.Change.After = fields
		delete(a, argFields)
	}
	rc.Change.Record = a
	return rc
}

// AsCalled — тело изменения, каким его назвал агент (mcpcore.AsCalled): без
// прежних значений, которые прочёл сервер. То же тело у Refusal.
func (rc *Receipt) AsCalled() json.RawMessage {
	c := *rc.Change
	c.Before = nil
	called := &Receipt{Change: &c}
	called.Tool = rc.Tool
	return called.JSON(false)
}

func (s *Server) newChange() *gateway.Change {
	return &gateway.Change{System: s.d.Name, Description: s.d.sum}
}

// Idle — постоянного соединения с системой нет: каждый запрос — своё.
func (s *Server) Idle() bool { return true }

// Close — закрывать нечего (Idle).
func (s *Server) Close() { s.c.http.CloseIdleConnections() }

// decode — аргументы вызова; числа — как записаны.
func decode(raw json.RawMessage) (map[string]any, error) {
	a := map[string]any{}
	if len(raw) == 0 {
		return a, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&a); err != nil {
		return nil, fmt.Errorf("arguments: %w", err)
	}
	if a == nil { // null
		a = map[string]any{}
	}
	return a, nil
}

// Call исполняет инструмент name (mcpcore.Adapter).
func (s *Server) Call(ctx context.Context, name string, args json.RawMessage) (string, error) {
	s.ctx = ctx
	defer func() { s.ctx = nil }()
	a, err := decode(args)
	if err != nil {
		return "", err
	}
	if name == "actions" {
		return s.actions(a)
	}
	t := s.d.tools[name]
	if t == nil {
		return "", mcpcore.UnknownTool(name)
	}
	var reason, approval string
	if t.kind == kindUpdate {
		for k, to := range map[string]*string{argReason: &reason, argApproval: &approval} {
			v, given := a[k]
			text, ok := v.(string)
			if given && !ok {
				return "", fmt.Errorf("%s: a string is expected", k)
			}
			*to = text
			delete(a, k)
		}
		if len(reason) > maxReason {
			return "", fmt.Errorf("the reason is %d bytes, and at most %d are taken: say it in a sentence", len(reason), maxReason)
		}
	}
	in, err := t.input(a)
	if err != nil {
		return "", err
	}
	if err := mcpcore.Stopped(ctx); err != nil {
		return "", err
	}
	if t.kind == kindRead {
		rc := &Receipt{Change: s.newChange()}
		rc.Change.Record = a
		return s.core.Read(ctx, name, rc, func() (string, int, error) { return s.read(t, in) })
	}
	return s.update(t, in, reason, approval)
}

// actions — последние действия агента с их квитанциями. Оборванные среди них
// сперва выясняются у системы (P-644).
func (s *Server) actions(a map[string]any) (string, error) {
	n := 10
	if v, ok := a["limit"].(json.Number); ok {
		if i, err := v.Int64(); err == nil && i > 0 && i <= 50 {
			n = int(i)
		}
	}
	list, err := s.core.LatestSettled(s.ctx, n)
	if err != nil {
		return "", err
	}
	out := make([]json.RawMessage, 0, len(list))
	for _, e := range list {
		out = append(out, e.Body)
	}
	return jsonText(map[string]any{"actions": out}), nil
}

// held — контекст запросов к системе: отказ клиента их не обрывает, их
// обрывает только срок. Бросить чтение значит освободить очередь агента, пока
// система его ещё считает, — и агент, отказываясь от своих вызовов, нагрузил
// бы её сколько угодно запросами разом (как у 1С, разбор 06.12).
func (s *Server) held() context.Context { return context.WithoutCancel(s.ctx) }

// read — чтение: только поля из show. Записей в списке — не больше предела
// правила. Второе — сколько записей в ответе.
func (s *Server) read(t *tool, in input) (string, int, error) {
	v, cut, err := s.fetch(s.held(), t, in)
	if err != nil {
		return "", 0, err
	}
	list, isList := v.([]any)
	if !isList {
		return jsonText(t.shown(v)), 1, nil
	}
	if limit := s.lim().MaxRows; len(list) > limit {
		list, cut = list[:limit], true
	}
	rows := make([]any, 0, len(list))
	for _, x := range list {
		rows = append(rows, t.shown(x))
	}
	out := map[string]any{"records": rows}
	if cut {
		out["truncated"] = true
		out["note"] = "the list is cut here, and the system may have more records than these: do not count by it and do not say that nothing else is there; narrow the search, or take the next page if the tool has pages"
	}
	return jsonText(out), len(rows), nil
}

// shown — запись, какой её видит агент: поля из show, те, что в ней есть.
func (t *tool) shown(rec any) map[string]any {
	out := map[string]any{}
	for name, place := range t.show {
		if v, ok := at(rec, place); ok {
			out[name] = v
		}
	}
	return out
}

// Почему запись не прочтена: от этого зависит, спрашивать ли снова (Fate).
type readError struct {
	// final — ответ не изменится, сколько ни спрашивай: записи нет или запрос
	// системе не годится. Иначе — связь, предел частоты, ключ сервера.
	final bool
	err   error
}

func (e *readError) Error() string { return e.err.Error() }
func (e *readError) Unwrap() error { return e.err }

// fetch — ответ на чтение t: то, что лежит по месту result; cut — это список, и
// в нём не всё (tool.cut).
func (s *Server) fetch(ctx context.Context, t *tool, in input) (v any, cut bool, err error) {
	a, err := s.c.do(ctx, s.cfg.ReplyTimeout, t, in)
	if err != nil {
		return nil, false, &readError{err: fmt.Errorf("%s did not answer: %w", s.d.Name, err)}
	}
	fail := func(final bool, format string, args ...any) (any, bool, error) {
		return nil, false, &readError{final: final, err: fmt.Errorf(format, args...)}
	}
	switch {
	case a.stranger != "":
		return fail(false, "%w", a.notAccepted(s.d.Name))
	case a.code == http.StatusUnauthorized:
		return fail(false, "%s did not accept the key of this server (401): %s. Tell the person who runs the server", s.d.Name, t.why(a))
	case a.code == http.StatusNotFound || a.code == http.StatusGone:
		return fail(true, "%s has no such record (%d): %s", s.d.Name, a.code, t.why(a))
	case a.code/100 != 2:
		final := a.code/100 == 4 && a.code != http.StatusForbidden && a.code != http.StatusRequestTimeout && a.code != http.StatusTooManyRequests
		return fail(final, "%s answered %d: %s", s.d.Name, a.code, t.why(a))
	case a.body == nil && a.notJSON == 0:
		return fail(true, "%s has no such record: its answer (%d) is empty", s.d.Name, a.code)
	case a.body == nil:
		return fail(false, "%s answered %d with something that is not JSON (%d bytes)", s.d.Name, a.code, a.notJSON)
	}
	v, ok := at(a.body, t.result)
	switch x := v.(type) {
	case map[string]any:
		return v, false, nil
	case []any:
		return v, t.cut(a, len(x)), nil
	}
	// Записи по месту нет: отказ с кодом 200, пустой список — или описание не
	// от этой системы.
	if why, said := t.said(a); said {
		return fail(true, "%s: %s", s.d.Name, why)
	}
	if !ok || v == nil {
		return fail(true, "%s has no such record: its answer has nothing at %q", s.d.Name, t.result)
	}
	return fail(true, "the answer of %s has no record at %q, but %s", s.d.Name, t.result, map[bool]string{true: "a word", false: "a number or a flag"}[isText(v)])
}

func isText(v any) bool { _, ok := v.(string); return ok }

// cut — у системы есть записи и сверх тех n, что в ответе a: она говорит об этом
// сама (more) или отдала полную страницу (page).
func (t *tool) cut(a answer, n int) bool {
	if t.page > 0 {
		return n >= t.page
	}
	if t.more == "" {
		return false
	}
	v, _ := at(a.body, t.more)
	return !blank(v)
}

// blank — по этому месту «ничего»: пусто, 0 и false — так пишут и код ошибки,
// которой нет, и номер следующей страницы, которой нет.
func blank(v any) bool {
	if v == nil {
		return true
	}
	s, _ := text(v)
	switch strings.TrimSpace(s) {
	case "", "[]", "{}", "false", "0":
		return true
	}
	return false
}

// record — одна запись: чтение до и после изменения. Аргументы, которые запись
// показывает под тем же именем (id и ID — одно), в ней те же: иначе прочтена не
// та запись — система не поняла условия, или номер и код, которые назвал агент,
// от разных, — и «было» человек видел бы от одной, а менялась бы другая.
// in.args — все аргументы изменения, а не только те, что берёт чтение.
func (s *Server) record(ctx context.Context, t *tool, in input) (map[string]any, error) {
	v, _, err := s.fetch(ctx, t, in)
	if err != nil {
		return nil, err
	}
	rec, ok := v.(map[string]any)
	if !ok {
		return nil, &readError{final: true, err: fmt.Errorf("%s gives a list of %d, and a change needs one record: its description should name one (result, such as /0)", t.name, len(v.([]any)))}
	}
	for _, name := range sortedKeys(in.args) {
		as, shown := t.shows(name)
		if !shown {
			continue
		}
		q := t.args[name]
		if q == nil {
			q = &param{kind: typeString}
		}
		if got, ok := at(rec, t.show[as]); !ok || !q.same(in.args[name], got) {
			has := "nothing"
			if s, isScalar := text(got); ok && isScalar {
				has = short(s, 60)
			}
			said, _ := text(in.args[name])
			return nil, &readError{final: true, err: fmt.Errorf("%s gives another record: its %s is %s, not %s", t.name, as, has, short(said, 60))}
		}
	}
	return rec, nil
}

// shows — под каким именем чтение показывает аргумент name: под тем же или под
// ним же другими буквами (id и ID).
func (t *tool) shows(name string) (string, bool) {
	if _, ok := t.show[name]; ok {
		return name, true
	}
	for _, as := range sortedKeys(t.show) {
		if strings.EqualFold(as, name) {
			return as, true
		}
	}
	return "", false
}

// said — слова системы об отказе по местам error; false — там ничего нет.
func (t *tool) said(a answer) (string, bool) {
	var words []string
	for _, place := range t.errorAt {
		if v, _ := at(a.body, place); !blank(v) {
			s, _ := text(v)
			words = append(words, strings.TrimSpace(s))
		}
	}
	return oneLine(strings.Join(words, "; ")), len(words) > 0
}

// why — почему система отказала: её слова по местам error, а нет их — код
// ответа словами. Самого ответа здесь нет: в нём может быть вся запись, с
// полями, которых описание агенту не показывает.
func (t *tool) why(a answer) string {
	if s, ok := t.said(a); ok {
		return s
	}
	s := http.StatusText(a.code)
	if s == "" {
		s = "no words"
	}
	if a.notJSON > 0 {
		s += fmt.Sprintf(", with something that is not JSON (%d bytes)", a.notJSON)
	}
	return s
}

// oneLine — слова системы одной строкой, не длиннее maxErrorText: они идут в
// ответ агенту и в квитанцию.
func oneLine(s string) string {
	return short(strings.Join(strings.FieldsFunc(s, func(c rune) bool { return c <= ' ' || c == 0x7f }), " "), maxErrorText)
}
