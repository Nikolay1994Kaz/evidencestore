// Package mcp1c — адаптер 1С:Предприятия для ядра MCP (internal/mcpcore,
// DECISIONS, п. 72–73): агент читает данные языком запросов 1С и меняет
// справочники и документы через HTTP-сервис расширения «Улики»
// (experiments/1c-journal/ext), от имени своего пользователя 1С.
//
// Действие (execute) 1С делает одной транзакцией: операции агента, счёт
// изменённых строк против бюджета (меньшее из предела действия и остатка
// окна), события «Улики.Действие» и «Улики.ДоИзменения» в журнал регистрации
// и запись номера действия в регистр Ули_Действия — всё фиксируется вместе
// или не фиксируется ничего. Намерение шлюза пишется раньше, чем действие
// уходит в 1С, и ссылается на номер действия в журнале 1С:
// {"source": <источник журнала 1С>, "subject": <action_id>}.
//
// Отличие от PostgreSQL: изменение и фиксация в 1С — один вызов. Отказ
// клиента останавливает действие, пока оно не послано; посланное 1С доводит
// до конца, и сервер ждёт её ответа, чтобы записать настоящий исход. Ответ
// потерян — номер закрывается (fence): действие либо уже зафиксировано, либо
// не начнётся никогда. Не ответила и на это — исход unknown, людям тревога.
package mcp1c

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpcore"
)

// Config — настройки адаптера одного агента.
type Config struct {
	Agent string // имя агента: в квитанциях, в счёте пределов
	// URL — корень HTTP-сервиса расширения в публикации базы:
	// https://host/<публикация>/hs/es. User и Password — пользователь 1С
	// сервера (Basic): только его, без прав администратора и без входа в
	// клиент 1С (Check).
	URL, User, Password string
	// HTTP — клиент к веб-серверу 1С (TLS, прокси). nil — свой, без общего
	// пула соединений.
	HTTP *http.Client
	// MaxRows — сколько строк query отдавать агенту; 0 — 200.
	MaxRows int
	// RowLimit, ActionsPerMinute, WindowRows за Window — пределы агента, как
	// у PostgreSQL (mcpcore.Limits). Строка в 1С — объект (элемент
	// справочника, документ) или запись регистра, которую делает проведение.
	RowLimit, ActionsPerMinute, WindowRows int
	Window                                 time.Duration
	// Rules — что правила (internal/policy, DECISIONS, п. 118) дают агенту
	// сейчас: права и пределы — вместо MaxRows, RowLimit, ActionsPerMinute,
	// WindowRows и Window (mcpcore.Config.Rules). nil — правил нет: можно
	// всё, пределы — эти поля (тесты).
	Rules func() mcpcore.Grant
	// Approvals — где решения людей об одобрении действий (mcpcore.Approvals,
	// п. 127); nil — одобрять некому.
	Approvals *mcpcore.Approvals
	// Kept — кому сказать о каждой записанной квитанции исхода
	// (mcpcore.Config.Kept): по ним esmcp зовёт людей (P-636). nil — некому.
	Kept func(mcpcore.Entry, gateway.Receipt)
	// Stats — счёт для показателей (mcpcore.Stats); nil — не считается.
	Stats *mcpcore.Stats
	// ActionTimeout — сколько ждать ответа 1С на действие (оно идёт целиком в
	// 1С); ReplyTimeout — на прочие вызовы (self, query, schema, fence).
	// 0 — 2 минуты и 1 минута.
	ActionTimeout, ReplyTimeout time.Duration
	// Свои квитанции шлюза (mcpcore.Receipts).
	ReceiptsPath, HeadPath string
	Key                    ed25519.PrivateKey
	Gateway                string
	// Source — имя источника журнала регистрации 1С в хранилище: намерение
	// ссылается на действие как {"source": Source, "subject": action_id}.
	// Пусто — "1c".
	Source  string
	Version string // версия программы для serverInfo
}

// Значения по умолчанию.
const (
	defaultActionTimeout = 2 * time.Minute
	defaultReplyTimeout  = time.Minute
	// checkEvery — как часто сверять пользователя 1С (Check) между вызовами:
	// его права в 1С меняет администратор, а не сервер.
	checkEvery = time.Minute
	// maxReason — сколько байт причины действия берётся (как у PostgreSQL).
	maxReason = 2000
	// maxOpsInOutcome — операции длиннее не повторяются в квитанции исхода:
	// там их SHA-256, а сами они — в намерении того же действия.
	maxOpsInOutcome = 4096
	// maxChangesInOutcome — сколько изменений перечислять в квитанции исхода;
	// все они есть в журнале 1С (события действия) и в ответе агенту.
	maxChangesInOutcome = 100
)

// ErrSharedUser — пользователь 1С сервера может больше, чем нужно агенту:
// права администратора или вход в клиент 1С. Вызовы не идут, пока лишнее не
// уберут: от имени такого пользователя работают и люди, и действия агента
// не отличить от их действий (как роль PostgreSQL, DECISIONS, п. 39).
var ErrSharedUser = errors.New("the 1C user of the server is not only the server's")

// ErrLogLevel — журнал регистрации базы не пишет события уровня «Информация»
// (или расширение старое и не говорит, какие пишет): события действия
// «Улики.Действие» и «Улики.ДоИзменения» — этого уровня, и без них у
// транзакций агента в журнале нет ни номера действия, ни объектов до
// изменения — сборщик не свяжет их с квитанциями (P-609). Действия не идут,
// пока уровень не вернут; чтения идут: журнал им не нужен.
var ErrLogLevel = errors.New("the event log of the 1C base does not record the events of the agent's actions")

// Receipt — квитанция одного вызова: общие поля (gateway.Action) и поля 1С.
type Receipt struct {
	gateway.Action
	// Query — текст запроса (query); Ops — операции действия, как их прислал
	// агент (execute); OpsSHA256 — у квитанции исхода, в которую операции не
	// поместились: их SHA-256, а сами они — в намерении.
	Query     string          `json:"query,omitempty"`
	Ops       json.RawMessage `json:"ops,omitempty"`
	OpsSHA256 string          `json:"ops_sha256,omitempty"`
	// QuerySHA256 — у квитанции исхода, в которую текст запроса не поместился
	// (отказ: по пользователю или по правилам, P-854): его SHA-256. Иначе
	// агент, которому отказано, писал бы в квитанции сколько угодно текста.
	QuerySHA256 string `json:"query_sha256,omitempty"`
	// User — пользователь 1С, от имени которого шёл вызов.
	User string `json:"user_1c,omitempty"`
	// Changes — что действие изменило (по ответу 1С); ChangesMore — сколько
	// ещё не перечислено.
	Changes     []Change `json:"changes,omitempty"`
	ChangesMore int      `json:"changes_more,omitempty"`
}

// maxReadQuery — запрос чтения длиннее — в квитанции его SHA-256: запись
// хранилища не длиннее gateway.MaxReceiptLen.
const maxReadQuery = gateway.MaxReceiptLen / 2

// JSON — тело квитанции (mcpcore.Body); в исходе длинные операции — их
// SHA-256, изменений — не больше maxChangesInOutcome.
func (rc *Receipt) JSON(outcome bool) json.RawMessage {
	if !outcome {
		return mcpcore.BodyOf(rc, rc.Info)
	}
	c := *rc
	if len(c.Ops) > maxOpsInOutcome {
		sum := sha256.Sum256(c.Ops)
		c.Ops, c.OpsSHA256 = nil, hex.EncodeToString(sum[:])
	}
	// У чтения с квитанцией намерения нет: текст запроса — только здесь.
	if n := len(c.Query); n > maxOpsInOutcome && (c.Read == nil || c.Outcome == "refused" || n > maxReadQuery) {
		sum := sha256.Sum256([]byte(c.Query))
		c.Query, c.QuerySHA256 = "", hex.EncodeToString(sum[:])
	}
	if n := len(c.Changes); n > maxChangesInOutcome {
		c.Changes, c.ChangesMore = c.Changes[:maxChangesInOutcome], n-maxChangesInOutcome
	}
	return mcpcore.BodyOf(c, c.Info)
}

// Server — адаптер 1С одного агента для ядра MCP (mcpcore.Adapter). Вызовы
// идут по одному: ядро не зовёт Call, пока идёт прежний.
type Server struct {
	cfg  Config
	log  *slog.Logger
	c    client
	core *mcpcore.Core
	now  func() time.Time
	// ctx — вызов, который идёт (Call); вне вызова — nil.
	ctx context.Context

	mu        sync.Mutex
	checkedAt time.Time // когда пользователь 1С и журнал базы сверены и годны
	why       string    // отказ по пользователю или журналу, о котором уже сказано в журнале сервера

	// beforeSend — тесты: зовётся перед тем, как действие уходит в 1С.
	beforeSend func()
}

// New собирает адаптер. Часы и номера действий — у ядра.
func New(cfg Config, log *slog.Logger) *Server {
	if cfg.MaxRows <= 0 {
		cfg.MaxRows = 200
	}
	if cfg.ActionTimeout <= 0 {
		cfg.ActionTimeout = defaultActionTimeout
	}
	if cfg.ReplyTimeout <= 0 {
		cfg.ReplyTimeout = defaultReplyTimeout
	}
	if cfg.Source == "" {
		cfg.Source = "1c"
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	hc := &http.Client{Transport: http.DefaultTransport}
	if cfg.HTTP != nil {
		c := *cfg.HTTP
		hc = &c
	}
	if tr, ok := hc.Transport.(*http.Transport); ok {
		// Соединение — своё на каждый запрос, как у систем с HTTP API: на
		// простаивающем, которое веб-сервер 1С уже закрыл, действие кончалось бы
		// обрывом, а не отказом в соединении, и о том, что до 1С не дошло, сервер
		// говорил бы «неизвестно» (P-1014).
		tr = tr.Clone()
		tr.DisableKeepAlives = true
		hc.Transport = tr
	}
	// Перенаправление — не ответ сервиса: идти за ним — значит послать
	// действие (POST стал бы GET) и пароль не туда, куда велят настройки.
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	s := &Server{cfg: cfg, log: log, now: time.Now,
		c: client{base: strings.TrimRight(cfg.URL, "/"), user: cfg.User, password: cfg.Password, http: hc}}
	s.core = mcpcore.New(mcpcore.Config{Log: log, Now: func() time.Time { return s.now() }, Rules: cfg.Rules, Approvals: cfg.Approvals, Kept: cfg.Kept, Stats: cfg.Stats}, s)
	return s
}

// Core — ядро MCP этого агента (для двери сетевого режима и stdio).
func (s *Server) Core() *mcpcore.Core { return s.core }

// Info — имя сервера, версия, инструкция модели и инструменты-действия.
func (s *Server) Info() mcpcore.Info {
	return mcpcore.Info{Name: "evidencestore-esmcp-1c", Version: s.cfg.Version, Instructions: instructions,
		ActionTools: []string{"execute"}, WriteTools: []string{"execute"}}
}

// Settings — агент, квитанции и пределы для ядра. Одно действие идёт не
// дольше ответа 1С на него и закрытия номера после потерянного ответа.
func (s *Server) Settings() mcpcore.Settings {
	lim := mcpcore.Limits{MaxRows: s.cfg.MaxRows, ActionsPerMinute: s.cfg.ActionsPerMinute, RowLimit: s.cfg.RowLimit,
		WindowRows: s.cfg.WindowRows, Window: s.cfg.Window, ActionTime: s.cfg.ActionTimeout + 2*s.cfg.ReplyTimeout}
	if s.core != nil {
		// С правилами (Config.Rules) — пределы правила агента на этот вызов.
		lim = s.core.Limits(lim)
	}
	return mcpcore.Settings{Agent: s.cfg.Agent,
		Receipts: mcpcore.Receipts{Path: s.cfg.ReceiptsPath, Head: s.cfg.HeadPath, Key: s.cfg.Key, Gateway: s.cfg.Gateway},
		Limits:   lim}
}

// lim — пределы этого вызова: правила агента или настроек сервера
// (Settings).
func (s *Server) lim() mcpcore.Limits {
	l := s.Settings().Limits
	if l.MaxRows <= 0 {
		l.MaxRows = s.cfg.MaxRows
	}
	return l
}

// Refusal — тело квитанции вызова, который правило не пустило
// (mcpcore.Adapter): текст запроса — у query, операции — у execute, и
// причина из аргументов (P-854): поле, которое инструмент не читает, в
// квитанцию не идёт — иначе отказ в execute выглядел бы на странице
// безобидным запросом из text. Длинные текст и операции в квитанции — их
// SHA-256 (JSON). Аргументы не читаются — тело без них: отказ записан всё
// равно.
func (s *Server) Refusal(tool string, args json.RawMessage) mcpcore.Body {
	var a struct {
		Text   string          `json:"text"`
		Ops    json.RawMessage `json:"ops"`
		Reason string          `json:"reason"`
	}
	rc := &Receipt{User: s.cfg.User}
	if len(args) == 0 || json.Unmarshal(args, &a) != nil {
		return rc
	}
	switch tool {
	case "query":
		rc.Query = a.Text
	case "execute":
		rc.Ops = a.Ops
	}
	for len(a.Reason) > maxReason {
		_, w := utf8.DecodeLastRuneInString(a.Reason)
		a.Reason = a.Reason[:len(a.Reason)-w]
	}
	rc.Reason = a.Reason
	return rc
}

// Idle — постоянного соединения с 1С у сервера нет: каждый вызов — свой
// запрос к веб-серверу.
func (s *Server) Idle() bool { return true }

// Close закрывает простаивающие соединения с веб-сервером 1С.
func (s *Server) Close() { s.c.http.CloseIdleConnections() }

// Check сверяет пользователя 1С сервера — тот, что в настройках, без прав
// администратора и без входа в клиент 1С (иначе ErrSharedUser), — и журнал
// регистрации базы: он пишет события уровня «Информация» (иначе ErrLogLevel).
// Отдельные события в журнале можно выключить и поштучно, но это видно только
// администратору 1С: пользователь сервера видит уровень журнала, не события.
func (s *Server) Check(ctx context.Context) error {
	me, err := s.c.self(ctx, s.cfg.ReplyTimeout)
	if err != nil {
		return err
	}
	var too []string
	if !strings.EqualFold(me.User, s.cfg.User) {
		too = append(too, fmt.Sprintf("1C took the call as %q, not as %q", me.User, s.cfg.User))
	}
	if me.Admin {
		too = append(too, "it has administrative rights")
	}
	if me.Interactive {
		too = append(too, "it can start a 1C client, so people can work under it")
	}
	if len(too) > 0 {
		return fmt.Errorf("%w: the user %q: %s. Ask the 1C administrator for a user of the server alone: the roles of the data the agent may touch and the role Ули_Агент of the extension, nothing else",
			ErrSharedUser, s.cfg.User, strings.Join(too, "; "))
	}
	switch {
	case me.LogLevels == nil:
		return fmt.Errorf("%w: the extension «Улики» in 1C does not say which events the event log records, so it is older than this server: update the extension from experiments/1c-journal/ext",
			ErrLogLevel)
	case !slices.Contains(me.LogLevels, "information"):
		what := "nothing"
		if len(me.LogLevels) > 0 {
			what = "only " + strings.Join(me.LogLevels, ", ")
		}
		return fmt.Errorf("%w: it records %s, and the extension writes the action id and the objects before the change as information events; "+
			"without them the collector cannot link the changes in 1C to the receipts. Ask the 1C administrator to set the event log of the base "+
			"to record «Information» or more (Designer: Администрирование → Настройка журнала регистрации)", ErrLogLevel, what)
	}
	return nil
}

// checked — пользователь 1С и журнал базы сверены не раньше checkEvery назад;
// иначе сверить. Об отказе — ERROR в журнал сервера, один раз, пока он тот
// же. ctx — вызова агента или выяснения исходов (Fate).
func (s *Server) checked(ctx context.Context) error {
	s.mu.Lock()
	fresh := !s.checkedAt.IsZero() && s.now().Sub(s.checkedAt) < checkEvery
	s.mu.Unlock()
	if fresh {
		return nil
	}
	err := s.Check(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case err == nil:
		s.checkedAt, s.why = s.now(), ""
	case s.why == err.Error():
	case errors.Is(err, ErrSharedUser):
		s.why = err.Error()
		s.log.Error("the 1C user of the server is not only the server's: calls are refused", "err", err)
	case errors.Is(err, ErrLogLevel):
		s.why = err.Error()
		s.log.Error("the event log of the 1C base does not record the events of the agent's actions: actions are refused, reads go on", "err", err)
	}
	return err
}

// Call исполняет инструмент name (mcpcore.Adapter).
func (s *Server) Call(ctx context.Context, name string, args json.RawMessage) (string, error) {
	s.ctx = ctx
	defer func() { s.ctx = nil }()
	var a struct {
		Text   string          `json:"text"`
		Params json.RawMessage `json:"params"`
		Limit  int             `json:"limit"`
		Type   string          `json:"type"`
		Ops    json.RawMessage `json:"ops"`
		Reason string          `json:"reason"`
		// Approval — номер действия, которое одобрил человек.
		Approval string `json:"approval"`
	}
	if len(args) > 0 {
		if err := json.Unmarshal(args, &a); err != nil {
			return "", fmt.Errorf("arguments: %w", err)
		}
	}
	if len(a.Reason) > maxReason {
		return "", fmt.Errorf("the reason is %d bytes, and at most %d are taken: say it in a sentence", len(a.Reason), maxReason)
	}
	if err := mcpcore.Stopped(ctx); err != nil {
		return "", err
	}
	switch name {
	case "query":
		if strings.TrimSpace(a.Text) == "" {
			return "", mcpcore.Unread(errors.New("text is empty: give the text of a query in the 1C query language"), tools, name, args)
		}
		return s.query(a.Text, a.Params, a.Limit)
	case "schema":
		return s.schema(a.Type)
	case "execute":
		if len(a.Ops) == 0 {
			return "", mcpcore.Unread(errNoOps, tools, name, args)
		}
		return s.execute(a.Ops, a.Reason, a.Approval)
	case "actions":
		n := a.Limit
		if n <= 0 || n > 50 {
			n = 10
		}
		// Оборванные среди них сперва выясняются у 1С (P-644).
		list, err := s.core.LatestSettled(ctx, n)
		if err != nil {
			return "", err
		}
		out := make([]Receipt, 0, len(list))
		for _, e := range list {
			var rc Receipt
			json.Unmarshal(e.Body, &rc)
			out = append(out, rc)
		}
		data, _ := json.Marshal(map[string]any{"actions": out})
		return string(data), nil
	}
	return "", mcpcore.UnknownTool(name)
}

// read — вызов-чтение tool: сверка пользователя и запрос fn. Квитанция — как
// у PostgreSQL: на отказ по пользователю (причина role, тревога людям,
// mcpcore.Core.Note), а о самом чтении — когда её просит правило
// (mcpcore.Core.Read); действием чтение не считается. Журнал базы чтению не
// нужен: с ErrLogLevel чтения идут.
func (s *Server) read(tool string, rc *Receipt, fn func() (string, int, error)) (string, error) {
	rc.User = s.cfg.User
	return s.core.Read(s.ctx, tool, rc, func() (string, int, error) {
		switch err := s.checked(s.ctx); {
		case errors.Is(err, ErrSharedUser):
			rc.Cause = mcpcore.CauseRole
			return "", 0, mcpcore.Noted(s.core.Note(tool, rc, err))
		case err != nil && !errors.Is(err, ErrLogLevel):
			return "", 0, err
		}
		return fn()
	})
}

// held — контекст чтения: отказ клиента его не обрывает, его обрывает только
// ReplyTimeout. Запрос, от которого клиент отказался, 1С не останавливает и
// считает до конца; если бросить его ждать, очередь агента свободна, и агент,
// отказываясь от своих вызовов, нагрузил бы 1С сколько угодно запросами разом
// (разбор 06.12). Так у агента в 1С идёт не больше одного чтения — пока 1С
// отвечает быстрее ReplyTimeout.
func (s *Server) held() context.Context { return context.WithoutCancel(s.ctx) }

// query — чтение языком запросов 1С: не больше MaxRows строк.
func (s *Server) query(text string, params json.RawMessage, limit int) (string, error) {
	if limit <= 0 || limit > s.lim().MaxRows {
		limit = s.lim().MaxRows
	}
	rc := Receipt{Query: text}
	return s.read("query", &rc, func() (string, int, error) {
		req := map[string]any{"text": text, "limit": limit}
		if len(params) > 0 && string(params) != "null" {
			req["params"] = params
		}
		var res struct {
			Columns   []string            `json:"columns"`
			Rows      [][]json.RawMessage `json:"rows"`
			Truncated bool                `json:"truncated"`
		}
		if _, err := s.c.call(s.held(), s.cfg.ReplyTimeout, http.MethodPost, "/query", req, &res); err != nil {
			return "", 0, err
		}
		if len(res.Rows) > limit {
			res.Rows, res.Truncated = res.Rows[:limit], true
		}
		if res.Rows == nil {
			res.Rows = [][]json.RawMessage{}
		}
		out, _ := json.Marshal(res)
		return string(out), len(res.Rows), nil
	})
}

// schema — что агенту видно в 1С: объекты (type пусто) или реквизиты одного.
func (s *Server) schema(typ string) (string, error) {
	rc := Receipt{Query: "schema " + typ}
	return s.read("schema", &rc, func() (string, int, error) {
		path := "/schema"
		if typ != "" {
			path += "?type=" + urlQuery(typ)
		}
		var res json.RawMessage
		if _, err := s.c.call(s.held(), s.cfg.ReplyTimeout, http.MethodGet, path, nil, &res); err != nil {
			return "", 0, err
		}
		return string(res), 0, nil
	})
}

// errNoOps — операций в вызове нет.
var errNoOps = errors.New("ops: give a non-empty array of operations, such as [{\"op\": \"update\", \"type\": \"Справочник.Товары\", \"ref\": \"<uuid>\", \"fields\": {\"Цена\": 60}}]")

// execute — действие агента: операции ops одной транзакцией 1С. approval —
// номер действия, которое одобрил человек (mcpcore.Step.UseApproval).
func (s *Server) execute(ops json.RawMessage, reason, approval string) (string, error) {
	var list []map[string]any
	if err := json.Unmarshal(ops, &list); err != nil || len(list) == 0 {
		return "", errNoOps
	}
	rc := Receipt{Action: gateway.Action{Reason: reason}, Ops: ops, User: s.cfg.User}
	err := s.core.Act(s.ctx, "execute", &rc, func(st *mcpcore.Step) error {
		if err := st.UseApproval(approval); err != nil {
			return err
		}
		return s.act(st, &rc)
	})
	if err != nil {
		return "", err
	}
	out, _ := json.Marshal(map[string]any{"action_id": rc.ActionID, "outcome": rc.Outcome, "rows": rc.Rows, "changes": rc.Changes})
	return string(out), nil
}

// act — действие execute (функция адаптера в mcpcore.Act): сверка
// пользователя и журнала базы, бюджет строк, намерение, вызов 1С и его исход.
// Исходы прежних оборвавшихся действий ядро выясняет раньше (Fate).
func (s *Server) act(st *mcpcore.Step, rc *Receipt) error {
	switch err := s.checked(s.ctx); {
	case errors.Is(err, ErrSharedUser):
		return st.Role(err)
	case errors.Is(err, ErrLogLevel):
		return fmt.Errorf("%w. So the action did not run: nothing was sent to 1C", err)
	case err != nil:
		return fmt.Errorf("the 1C user of the server could not be checked, so the action did not run: %w", err)
	}
	limits, err := st.Budget()
	if err != nil {
		return err
	}
	// Операция меняет не меньше строки (расширение считает так же). Операций
	// больше, чем осталось строк, — действие не пройдёт и с одобрением: в 1С
	// оно не идёт, и человека о нём не спрашивают.
	var ops []json.RawMessage
	if json.Unmarshal(rc.Ops, &ops); limits >= 0 && len(ops) > limits {
		st.Changed(len(ops))
		return s.tooMany(st, len(ops), limits)
	}
	// 1С считает строки сама и на первой лишней откатывает всё: без одобрения
	// лишняя — уже та, о которой надо спросить человека. Сколько строк в
	// действии всего, она не говорит: спрошенное — «не меньше» (Ask).
	budget := limits
	if n := st.Unasked(); n >= 0 && (budget < 0 || n < budget) {
		budget = n
	}
	// Намерение — раньше, чем действие уйдёт в 1С: по нему сборщик берёт
	// транзакцию 1С с этим номером как действие агента (DECISIONS, п. 42).
	if err := st.Intent(gateway.Ref{Source: s.cfg.Source, Subject: rc.ActionID}); err != nil {
		return fmt.Errorf("the action's receipt could not be written, so the action did not run: %w", err)
	}
	if s.beforeSend != nil {
		s.beforeSend()
	}
	// Последнее место, где отказ клиента что-то меняет: посланное действие 1С
	// доводит до конца сама, и ответ её ждём до конца — иначе исход в
	// квитанции был бы догадкой.
	if err := st.Stopped(); err != nil {
		rc.Cause = mcpcore.CauseCancelled
		return err
	}
	if err := st.Halted(); err != nil { // агентов остановили
		return err
	}
	ctx := context.WithoutCancel(s.ctx)
	req := map[string]any{"action_id": rc.ActionID, "agent": s.cfg.Agent, "budget": budget, "ops": rc.Ops}
	ans, code, err := s.c.action(ctx, s.cfg.ActionTimeout, req)
	if unsent(err) {
		return fmt.Errorf("1C could not be reached, so nothing was sent and nothing changed: %w", err)
	}
	if lost(err) {
		return s.resolve(st, rc, budget, err)
	}
	if err != nil {
		return err // 1С не взялась за действие: 400, 401, 403 — ничего не изменено
	}
	switch {
	case ans.ActionID != rc.ActionID:
		// Ответ не о том действии (и 409 тоже): ему не верим, исход спросим
		// у 1С по своему номеру.
		return s.resolve(st, rc, budget, fmt.Errorf("1C answered about the action %q instead of %s", ans.ActionID, rc.ActionID))
	case code == http.StatusConflict && ans.Outcome == "committed":
		// Номер действия свой и новый: занят он может быть только этим же
		// действием — запрос дошёл до 1С дважды (повтор веб-сервера или
		// прокси), и исход в 1С — того раза, который прошёл.
		st.Changed(ans.Rows)
		st.Committed()
		return nil
	case code == http.StatusConflict && ans.Outcome == "fenced":
		return fmt.Errorf("1C had already closed the action %s, so it did not run: nothing changed", rc.ActionID)
	case code == http.StatusConflict:
		// Номер занят с исходом, которого у закрытого или зафиксированного
		// действия не бывает (unknown — транзакцию действия зафиксировал
		// обработчик конфигурации на полпути): что с действием, скажет fence.
		return s.resolve(st, rc, budget, fmt.Errorf("1C answered that the action %s is %q", rc.ActionID, ans.Outcome))
	case ans.Outcome == "committed":
		rc.Changes = ans.Changes
		st.Changed(ans.Rows)
		st.Committed()
		return nil
	case ans.Outcome != "refused" && ans.Outcome != "failed":
		return s.resolve(st, rc, budget, fmt.Errorf("1C answered with the outcome %q", ans.Outcome))
	}
	// Ответ refused или failed — о том запросе, который 1С получила. Если
	// запрос дошёл до неё дважды (повтор прокси), другой мог
	// зафиксироваться: например, этот ждал блокировку номера, пока шёл тот, и
	// не дождался. fence закрывает номер и говорит, что с ним на самом деле
	// (разбор 06.12).
	f, err := s.c.fence(ctx, s.cfg.ReplyTimeout, rc.ActionID)
	if err != nil {
		return s.unknown(st, rc, budget, fmt.Errorf("1C answered %s: %s", ans.Outcome, ans.Error), err)
	}
	if f.Outcome == "committed" {
		s.log.Warn("1C answered that the action did not commit, but the action is committed", "action", rc.ActionID, "answer", ans.Outcome, "error", ans.Error)
		st.Changed(f.Rows)
		st.Committed()
		return nil
	}
	if ans.Outcome == "failed" {
		return fmt.Errorf("1C: %s", ans.Error)
	}
	st.Changed(ans.Rows)
	if (limits < 0 || ans.Rows <= limits) && st.Over(ans.Rows) {
		return st.Ask(max(ans.Rows, len(ops)), true)
	}
	return s.tooMany(st, ans.Rows, budget)
}

// tooMany — отказ действию, которое меняет rows строк: предел одного действия
// или окна, в котором осталось budget.
func (s *Server) tooMany(st *mcpcore.Step, rows, budget int) error {
	lim := s.lim().RowLimit
	if lim > 0 && rows > lim {
		return st.Refuse(mcpcore.CauseRowLimit, map[string]any{"rows": rows, "limit": lim},
			fmt.Errorf("it changes more than %d rows, and one action may change at most %d. Do not split it into smaller actions: ask a person to do it or to raise the limit",
				lim, lim))
	}
	return st.Refuse(mcpcore.CauseWindowRows, map[string]any{"rows": rows, "budget": budget, "limit": s.lim().WindowRows, "window": s.lim().Window.String()},
		fmt.Errorf("with it the agent would change more than %d rows in the last %s. Do not go on in smaller actions: ask a person to do it or to raise the limit",
			s.lim().WindowRows, s.lim().Window))
}

// resolve — ответа 1С на действие нет (или он непонятен): номер закрывается
// (fence), и 1С говорит, чем действие кончилось — оно либо уже
// зафиксировано, либо не начнётся никогда. 1С не ответила и на это — исход
// unknown (unknown).
func (s *Server) resolve(st *mcpcore.Step, rc *Receipt, budget int, why error) error {
	ctx := context.WithoutCancel(s.ctx)
	f, err := s.c.fence(ctx, s.cfg.ReplyTimeout, rc.ActionID)
	if err != nil {
		return s.unknown(st, rc, budget, why, err)
	}
	if f.Outcome == "committed" {
		st.Changed(f.Rows)
		st.Committed()
		return nil
	}
	return fmt.Errorf("the answer of 1C was lost (%v); 1C says the action did not run and will not: nothing changed", why)
}

// unknown — чем кончилось действие, 1С не сказала (why — что было с ответом
// на действие, fence — что с закрытием номера): исход unknown, ERROR в журнал
// сервера, агенту — не повторять и позвать человека. Тревогу людям esmcp
// поднимает по квитанции исхода, если в настройках есть notify (P-636); есть ли
// он, адаптер не знает, и агенту её не обещает. В счёт окна — весь бюджет
// действия: столько 1С могла зафиксировать (больше она откатывает сама). Раньше шло 0 строк, и
// следующее действие получало окно целиком (разбор 06.12).
func (s *Server) unknown(st *mcpcore.Step, rc *Receipt, budget int, why, fence error) error {
	s.log.Error("the outcome of an action in 1C is unknown", "action", rc.ActionID, "answer", why, "fence", fence)
	if budget >= 0 {
		st.Changed(budget)
	}
	return st.Unknown(map[string]any{"action_id": rc.ActionID, "fence": fence.Error()},
		fmt.Errorf("the answer of 1C was not clear (%v), and 1C could not be asked about the action (%v): it may have been committed. "+
			"Do not repeat it: ask a person to check the action %s in 1C", why, fence, rc.ActionID))
}

// Settle — исходы действий агента, оборвавшихся без квитанции исхода
// (mcpcore.Core.Settle; у 1С — Fate). Отдаёт, сколько исходов дописано.
func (s *Server) Settle(ctx context.Context) (int, error) { return s.core.Settle(ctx) }

// Fate — исход действия, оборвавшегося без квитанции исхода
// (mcpcore.Settler, P-604): сервер убит или упал посреди действия, паника,
// квитанция не записалась. Номер действия 1С закрывает (fence) и говорит, чем
// оно кончилось: зафиксировано — committed со строками от 1С; не было и уже
// не начнётся — failed; исхода не знает и сама 1С (unknown) — не скажет и
// потом (mcpcore.ErrCannotTell). Свои намерения — только действий в этой 1С (ссылка на
// источник журнала Source): файл квитанций может быть общим с сервером
// PostgreSQL под тем же ключом, и его действие fence 1С закрыл бы как «не
// было» — их Fate не трогает (nil). Пользователь 1С или журнал базы не годны
// (checked) — не спрашивает: как и действия, fence с ними не идёт.
func (s *Server) Fate(ctx context.Context, cut mcpcore.Cut) (mcpcore.Body, error) {
	if cut.Tool != "execute" || !slices.Contains(cut.Refs, gateway.Ref{Source: s.cfg.Source, Subject: cut.ActionID}) {
		return nil, nil
	}
	rc := s.OutcomeOf(cut).(*Receipt)
	if err := s.checked(ctx); err != nil {
		return nil, err
	}
	f, err := s.c.fence(ctx, s.cfg.ReplyTimeout, cut.ActionID)
	if err != nil {
		if f.ActionID == cut.ActionID && f.Outcome == "unknown" {
			// 1С сама не знает исхода: транзакцию действия закончил чужой код
			// (расширение записало номер с unknown) — не скажет и потом. Иначе
			// это намерение останавливало бы каждый проход выяснения, и
			// оборванные после него не выяснялись бы никогда (P-632).
			return nil, fmt.Errorf("%w; %w", err, mcpcore.ErrCannotTell)
		}
		return nil, err
	}
	if f.Outcome == "committed" {
		rc.Outcome, rc.Rows = "committed", f.Rows
	} else {
		rc.Outcome = "failed"
		rc.Error = "the action ended without its outcome receipt (the server stopped or failed in the middle of it, or could not write the receipt); " +
			"1C says it did not run and will not: nothing changed"
	}
	rc.Info = map[string]any{"settled": "by the fence of 1C, after the action ended without its outcome receipt"}
	return rc, nil
}

var _ mcpcore.Settler = (*Server)(nil)

// SettleKey — ключ выяснения (mcpcore.Settler): у 1С не нужен — fence
// спрашивает по номеру действия, а он в общих полях.
func (s *Server) SettleKey(mcpcore.Entry) json.RawMessage { return nil }

// OutcomeOf — тело исхода действия cut (mcpcore.Settler): общие поля;
// операций нет — они в намерении.
func (s *Server) OutcomeOf(cut mcpcore.Cut) mcpcore.Body { return &Receipt{Action: cut.Common()} }

// urlQuery — значение параметра запроса.
func urlQuery(v string) string {
	r := strings.NewReplacer("%", "%25", "&", "%26", "+", "%2B", "#", "%23", " ", "%20", "?", "%3F", "=", "%3D")
	return r.Replace(v)
}

// Tools — инструменты агента; пределы — в описании execute.
func (s *Server) Tools() []map[string]any {
	list := slices.Clone(tools)
	var limits string
	if s.lim().RowLimit > 0 {
		limits += fmt.Sprintf(" One action may change at most %d rows (objects and register records): a larger one is rolled back, and nothing changes. "+
			"Do not split such a change into smaller actions; ask a person.", s.lim().RowLimit)
	}
	if s.lim().WindowRows > 0 {
		limits += fmt.Sprintf(" All actions together may change at most %d rows in %s.", s.lim().WindowRows, s.lim().Window)
	}
	if s.lim().ActionsPerMinute > 0 {
		limits += fmt.Sprintf(" At most %d actions a minute: do not retry a refused action in a loop.", s.lim().ActionsPerMinute)
	}
	// Предел чтения — правила агента или настроек: агент просит меньше сам.
	read := fmt.Sprintf(" At most %d rows come back from one query: ask for fewer (ПЕРВЫЕ, a narrower ГДЕ) rather than for more.", s.lim().MaxRows) + s.lim().ReadText()
	for i, t := range list {
		switch {
		case t["name"] == "execute":
			t = maps.Clone(t)
			t["description"] = t["description"].(string) + limits
			list[i] = s.core.Approvable(t)
		case t["name"] == "query":
			t = maps.Clone(t)
			t["description"] = t["description"].(string) + read
			list[i] = t
		}
	}
	return list
}

const instructions = "This server gives you the data of a 1C:Enterprise base. Read with `query` (the 1C query language: ВЫБРАТЬ … ИЗ Справочник.Товары) " +
	"and find the objects and their attributes with `schema`. Change data only with `execute`: its operations run in one transaction of 1C, " +
	"which is committed whole or not at all, and every action is recorded with its receipt. Give the reason of each action. " +
	"Never repeat an action whose outcome is unknown: ask a person."

var tools = []map[string]any{
	{
		"name":        "query",
		"title":       "Read data of 1C",
		"description": "Run a query in the 1C query language (ВЫБРАТЬ … ИЗ …) and get its rows: references come as {\"type\", \"ref\", \"presentation\"}, dates as ISO 8601 in the local time of 1C. Changes nothing.",
		"inputSchema": map[string]any{"type": "object", "required": []string{"text"}, "additionalProperties": false,
			"properties": map[string]any{
				"text":   map[string]any{"type": "string", "description": "The text of the query, such as ВЫБРАТЬ Ссылка, Наименование ИЗ Справочник.Товары ГДЕ Цена > &Цена"},
				"params": map[string]any{"type": "object", "description": "Values of the &parameters: a string, number or boolean; a reference as {\"type\": \"Справочник.Товары\", \"ref\": \"<uuid>\"}; a date as {\"date\": \"2026-12-01T00:00:00\"}."},
				"limit":  map[string]any{"type": "integer", "description": "At most this many rows."},
			}},
	},
	{
		"name":        "schema",
		"title":       "What there is in 1C",
		"description": "Without type: the catalogs, documents and registers you can read. With type (such as Справочник.Товары): its attributes, their types and its table parts.",
		"inputSchema": map[string]any{"type": "object", "additionalProperties": false,
			"properties": map[string]any{"type": map[string]any{"type": "string", "description": "The full name of an object, such as Справочник.Товары or Документ.Заказ."}}},
	},
	{
		"name":  "execute",
		"title": "Change data of 1C",
		"description": "Change catalogs and documents of 1C in one transaction: all operations are committed together or none. Operations: " +
			"{\"op\": \"create\", \"type\": \"Справочник.Товары\", \"fields\": {…}}, {\"op\": \"update\", \"type\", \"ref\": \"<uuid>\", \"fields\": {…}}, " +
			"{\"op\": \"mark\", \"type\", \"ref\", \"value\": true} (deletion mark), {\"op\": \"delete\", \"type\", \"ref\"}, " +
			"{\"op\": \"post\" | \"unpost\", \"type\": \"Документ.…\", \"ref\"}. A posted document is not updated: unpost it, update it and post it again, in one action. " +
			"A field takes a string, number or boolean; a reference as the uuid string or {\"type\", \"ref\"}; " +
			"a date as an ISO 8601 string; a table part as an array of rows (it replaces the rows). A value that does not fit the attribute is an error, not cut. " +
			"Each object changed is a row, and so is each register record a posting writes.",
		"inputSchema": map[string]any{"type": "object", "required": []string{"ops", "reason"}, "additionalProperties": false,
			"properties": map[string]any{
				"ops":    map[string]any{"type": "array", "items": map[string]any{"type": "object"}, "description": "The operations, in order."},
				"reason": map[string]any{"type": "string", "description": "Why the change is made, in a sentence. Kept with the action."},
			}},
	},
	{
		"name":        "actions",
		"title":       "Recent actions",
		"description": "The latest calls of this agent with their receipts: action id, outcome, rows changed. An action cut off by a stop of the server is settled with 1C first; `pending` means that it is still running or that 1C did not answer.",
		"inputSchema": map[string]any{"type": "object", "additionalProperties": false,
			"properties": map[string]any{"limit": map[string]any{"type": "integer", "description": "How many, 1 to 50; 10 by default."}}},
	},
}
