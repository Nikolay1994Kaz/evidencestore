// Package mcpserver — MCP-сервер, через который ИИ-агент ходит в PostgreSQL.
//
// Агент получает инструменты: query (чтение), execute (изменение), actions
// (что он уже делал) и, если сервер настроен на хранилище, undo_preview и
// undo_apply (откат своего действия по до-образам из хранилища). Каждый вызов
// execute — одно действие: сервер открывает транзакцию, берёт её номер и до
// SQL агента пишет квитанцию-намерение шлюза (receipt/v2, подписанную его
// ключом, со ссылкой на транзакцию), исполняет запрос, а после — квитанцию
// исхода: кто, что, какая транзакция, чем кончилось (DECISIONS, п. 42–43).
// Сборщик (escollect, источник "postgres") по намерению берёт транзакцию
// целиком как действие агента; транзакция без намерения — отпечаток: в базу
// пришли мимо шлюза.
//
// Запреты держит не этот сервер, а база: он подключается своей ролью, и что
// этой роли не выдано, то SQL агента недоступно, каким бы ни был его текст.
// Роль сервера — только его (CheckRole): у агента для прямого доступа своя
// роль, только чтение, и стать ролью сервера он не может (DECISIONS, п. 39).
//
// ТРАНЗАКЦИЮ ВЕДЁТ СЕРВЕР. Намерение, предел строк и исход держатся на том,
// что до COMMIT сервера ничего не зафиксировано. Поэтому команда агента идёт
// в базу обёрнутой в PREPARE и расширенным протоколом (pgwire.Pipeline):
// разбор допускает ровно одну команду, а грамматика PREPARE — только SELECT,
// INSERT, UPDATE, DELETE, MERGE и VALUES. COMMIT, ROLLBACK, BEGIN, SET, DO,
// CALL и изменения схемы база отвергает ещё при разборе, ничего не исполнив;
// список разрешённого проверяет сама база, а не разбор текста здесь. Раньше
// текст шёл простым протоколом, и COMMIT в нём фиксировал транзакцию сервера
// до проверки предела (P-239). Каждый вызов начинается с DISCARD ALL: что
// SQL агента сменил на весь сеанс (set_config(…, false), рекомендательные
// замки), до следующего вызова не доживает.
//
// ПРОТОКОЛ И ВХОД ПО СЕТИ — в общем ядре (internal/mcpcore, DECISIONS,
// п. 72): JSON-RPC 2.0 двух эпох по stdio и Streamable HTTP с токенами
// агентов (п. 67). Сервер — его адаптер PostgreSQL (mcpcore.Adapter):
// инструменты, их описания, разбор аргументов и исполнение. Handle,
// HandleContext и Serve — обёртки ядра.
//
// ОТМЕНА (п. 68). Клиент сетевого режима отказывается от вызова, оборвав
// соединение или прислав notifications/cancelled (mcpcore): запрос агента
// отменяется в базе так же, как по таймауту (timed), транзакция
// откатывается, в квитанции исхода — cancelled, ответа нет. Отказ действует
// до COMMIT действия: посланный COMMIT идёт до конца. По stdio вызов идёт до
// конца, как прежде.
package mcpserver

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpcore"
	"github.com/Nikolay1994Kaz/evidencestore/internal/pgundo"
	"github.com/Nikolay1994Kaz/evidencestore/internal/pgwire"
)

// instructions — инструкция модели (Info): что за сервер и как им пользоваться.
const instructions = "Access to a PostgreSQL database for an AI agent. Use `query` to read and `execute` to change rows. " +
	"Every `execute` call is recorded as one action with the previous row values, so a human can undo it later; " +
	"the database role decides what is allowed."

// DB — соединение с базой (у *pgwire.Conn такие методы есть).
type DB interface {
	// Query — простой протокол: для своих запросов сервера, не для текста
	// агента (в нём можно склеить несколько команд).
	Query(sql string) ([]pgwire.Result, error)
	// Pipeline — расширенный протокол, ровно одна команда на текст: для
	// команд агента (pgwire.Pipeline). keep — сколько строк ответа на каждую
	// держать в памяти.
	Pipeline(sqls []string, keep []pgwire.Keep) ([]pgwire.Result, error)
	// TxStatus — состояние транзакции после последнего ответа базы
	// (pgwire.TxIdle, TxOpen, TxFailed).
	TxStatus() byte
}

// Config — настройки сервера.
type Config struct {
	Agent   string // имя агента для квитанций
	MaxRows int    // сколько строк отдавать агенту из query; 0 — 200
	// RowLimit — предохранитель: сколько строк может изменить одно действие
	// execute. Больше — действие откатывается до фиксации, агент получает
	// отказ, а в квитанции исхода — причина, по которой сборщик поднимает
	// тревогу. 0 — без предела.
	RowLimit int
	// StatementTimeout — сколько может идти SQL агента (query и execute):
	// дольше — запрос отменяется на сервере базы, соединение закрывается,
	// действие откатывается. LockTimeout — сколько оператор агента ждёт чужую
	// блокировку (SET LOCAL lock_timeout в начале транзакции). 0 — не задано.
	StatementTimeout time.Duration
	LockTimeout      time.Duration
	// ReplyTimeout — сколько сервер ждёт ответа базы на свой запрос: BEGIN,
	// свои настройки, номер транзакции, счёт строк, COMMIT, запросы сверки и
	// отката. Дольше — соединение закрывается: запрос кончается как при
	// обрыве связи, а на COMMIT исход — «неизвестно» (P-394). Запросы агента
	// стережёт StatementTimeout. 0 — ждать без предела.
	ReplyTimeout time.Duration
	// ActionsPerMinute — сколько действий execute агент может сделать за
	// минуту; WindowRows — сколько строк изменить за Window. Счёт — по файлу
	// квитанций, общий для всех сеансов агента. 0 — без предела.
	ActionsPerMinute int
	WindowRows       int
	Window           time.Duration
	// Rules — что правила (internal/policy, DECISIONS, п. 118) дают агенту
	// сейчас: права и пределы — вместо MaxRows, RowLimit, ActionsPerMinute,
	// WindowRows и Window (mcpcore.Config.Rules). nil — правил нет: можно
	// всё, пределы — эти поля (тесты).
	Rules func() mcpcore.Grant
	// Approvals — где решения людей об одобрении действий (mcpcore.Approvals,
	// п. 127); nil — одобрять некому.
	Approvals *mcpcore.Approvals
	// Stats — счёт для показателей (mcpcore.Stats); nil — не считается.
	Stats *mcpcore.Stats
	// Dial открывает соединение ролью сервера с параметрами входа params
	// (pgwire.Config.Params) — их задаёт сервер (sessionParams), и Dial обязан
	// их передать. Зовётся при первом запросе и заново после обрыва.
	Dial func(params map[string]string) (DB, error)
	// Pooler — Dial ведёт к пулеру соединений (PgBouncer, по сессиям или по
	// транзакциям), а не к базе: параметров входа нет (params — nil), сеанс
	// чистит и настраивает сама транзакция (ownSettings) — и у действий, и у
	// сверки с откатом (pgundo.Plan.Setup, P-393). AppName — имя программы
	// для pg_stat_activity, которое при прямом соединении ставит Dial.
	Pooler  bool
	AppName string
	// Slots — предел открытых действий, один на все серверы (агентов)
	// процесса: через пулер он обязателен (slots.go). nil — без предела.
	Slots Slots
	// ReceiptsPath — файл квитанций шлюза (receipt/v2, DECISIONS, п. 42–43, 47):
	// на каждое действие — намерение с xid транзакции до её COMMIT и исход
	// после, подписанные ключом Key (gateway.Append: flock, fsync). По
	// намерению сборщик берёт транзакцию целиком как действие агента; по
	// файлу же действие находится после перезапуска и считаются пределы.
	// Пусто — квитанции только в памяти (тесты): сборщику брать нечего.
	ReceiptsPath string
	// HeadPath — голова цепочки квитанций сервера (gateway.Head): там, куда
	// пишет только он. Пусто — цепочка по файлу при каждой квитанции.
	HeadPath string
	// Key — ключ шлюза (Ed25519): его открытый ключ — в gateway_keys
	// сборщика и в gateway_key источника квитанций у хранилища.
	Key ed25519.PrivateKey
	// Gateway — имя цепочки квитанций этого сервера (gateway квитанции):
	// одна на агента, сеансы агента ведут её по очереди, под flock.
	Gateway string
	// PGSource — имя источника базы в хранилище: намерение ссылается на
	// транзакцию как {"source": PGSource, "subject": xid}.
	PGSource string
	// Fetch отдаёт тела записей транзакции из хранилища, выписанные esverify из
	// проверенных пакетов. nil — инструментов отката у агента нет.
	Fetch func(xid uint32) ([][]byte, error)
	// UndoSearchPath — схемы пути поиска сверки и отката после pg_catalog
	// (pgundo.Settings.SearchPath).
	UndoSearchPath []string
	Version        string // версия программы для serverInfo
}

// Receipt — квитанция одного действия: общие поля тела (gateway.Action) и
// поля PostgreSQL рядом с ними, в том же объекте JSON. Свой у PostgreSQL
// исход (и причина) — escaped: SQL агента сам закрыл транзакцию сервера, и
// что он изменил после этого, могло зафиксироваться мимо пределов. Исход с
// причиной role пишет и чтение — query, undo_preview (P-522).
type Receipt struct {
	gateway.Action
	// SQL — команды действия, через ";\n" для чтения; Statements — они же по
	// одной, когда их больше одной.
	SQL        string   `json:"sql"`
	Statements []string `json:"statements,omitempty"`
	// SQLSHA256 — у квитанции исхода, в которую текст SQL не поместился:
	// его SHA-256, а текст — в намерении того же действия (R2-4).
	SQLSHA256 string `json:"sql_sha256,omitempty"`
	// XID — номер транзакции, 32 бита, как в журнале базы и хранилище;
	// FullXID — он же с эпохой (xid8): различает номера, занятые заново.
	XID     string `json:"xid,omitempty"`
	FullXID string `json:"xid8,omitempty"`
	// DBStarted — когда запущена база, в которой идёт транзакция действия
	// (pg_postmaster_start_time, микросекунды с 1970): по нему сборщик
	// отличает намерение из истории базы до подъёма из копии от намерения
	// после, в часах самой базы, а не шлюза (R2-1, R2-2 третьего захода).
	DBStarted string `json:"db_started,omitempty"`
	// DBTimeline — линия времени, на которой база писала журнал в транзакции
	// действия (pgundo.TimelineSQL): после переключения кластера на реплику
	// сборщик отличает по ней намерение новой основной от намерения прежней —
	// запуск у реплики старый.
	DBTimeline string `json:"db_timeline,omitempty"`
	// Tags — что сделала каждая команда действия (теги ответа базы).
	Tags []string `json:"tags,omitempty"`
}

// Server — адаптер PostgreSQL одного агента для ядра MCP (mcpcore.Adapter):
// инструменты query, execute, actions, откат и всё, что они делают в базе.
// Вызовы идут по одному: ядро не зовёт Call, пока идёт прежний.
type Server struct {
	cfg Config
	log *slog.Logger
	db  DB
	// fdb — второе соединение: забор номера транзакции действия (fence), пока
	// на первом идёт сама транзакция. SQL агента по нему не идёт.
	fdb   DB
	now   func() time.Time
	newID func() string
	// cancelGrace — сколько после просьбы об отмене запроса агента ждать
	// ответа базы, прежде чем закрыть соединение (timed).
	cancelGrace time.Duration
	// ctx — вызов, который идёт (Call): отменён — клиент от него отказался
	// (stopped). Server ведёт один вызов за раз, и контекст — этого вызова, а
	// не сервера; вне вызова — nil.
	ctx context.Context
	// roleWhy — отказ по роли, о котором уже сказано в журнале сервера
	// (connect); пусто — роль своя или ещё не проверялась.
	roleWhy string
	// core — ядро MCP этого агента: протокол, вход по сети (Core).
	core *mcpcore.Core
}

// New собирает сервер.
func New(cfg Config, log *slog.Logger) *Server {
	if cfg.MaxRows <= 0 {
		cfg.MaxRows = 200
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	s := &Server{cfg: cfg, log: log, now: time.Now, cancelGrace: dbBackstop, newID: func() string { return gateway.NewActionID(time.Now()) }}
	// Часы и номера действий у ядра — эти же: тесты подставляют свои
	// (s.now, s.newID), и ядро идёт по ним.
	s.core = mcpcore.New(mcpcore.Config{Log: log,
		Now:   func() time.Time { return s.now() },
		NewID: func() string { return s.newID() },
		Rules: cfg.Rules, Approvals: cfg.Approvals, Stats: cfg.Stats,
	}, s)
	return s
}

// Core — ядро MCP этого агента: его дают двери сетевого режима
// (mcpcore.HTTPConfig.Core).
func (s *Server) Core() *mcpcore.Core { return s.core }

// Serve читает запросы из in и пишет ответы в out, пока in не закроют
// (mcpcore.Core.Serve).
func (s *Server) Serve(in io.Reader, out io.Writer) error { return s.core.Serve(in, out) }

// Handle отвечает на одно сообщение. nil — отвечать нечего (уведомление).
func (s *Server) Handle(line []byte) []byte { return s.core.Handle(line) }

// HandleContext — Handle для вызова, от которого клиент может отказаться
// (mcpcore.Core.HandleContext): ctx отменён — вызов останавливается до COMMIT
// действия, и ответа нет (nil).
func (s *Server) HandleContext(ctx context.Context, line []byte) []byte {
	return s.core.HandleContext(ctx, line)
}

// Info — имя сервера для serverInfo, его версия, инструкция модели и
// инструменты-действия (mcpcore.Adapter): execute и откат. undo_apply — в
// списке и без хранилища (Fetch), иначе откаты из окна перестали бы
// считаться после перезапуска без него.
func (s *Server) Info() mcpcore.Info {
	return mcpcore.Info{Name: "evidencestore-esmcp", Version: s.cfg.Version, Instructions: instructions,
		ActionTools: []string{"execute", "undo_apply"},
		WriteTools:  []string{"execute", "undo_preview", "undo_apply"}, UndoTools: []string{"undo_apply"},
		Ends: [][2]string{{"escaped", CauseEscaped}}}
}

// Settings — агент, квитанции и пределы для ядра (mcpcore.Adapter): из
// настроек сервера, когда ядро спрашивает. Одно действие идёт не дольше
// StatementTimeout и страховки базы (dbBackstop).
func (s *Server) Settings() mcpcore.Settings {
	var act time.Duration
	if s.cfg.StatementTimeout > 0 {
		act = s.cfg.StatementTimeout + dbBackstop
	}
	lim := mcpcore.Limits{MaxRows: s.cfg.MaxRows, ActionsPerMinute: s.cfg.ActionsPerMinute, RowLimit: s.cfg.RowLimit,
		WindowRows: s.cfg.WindowRows, Window: s.cfg.Window, ActionTime: act}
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

// Idle — соединений с базой нет (mcpcore.Adapter): дверь не закрывает того,
// чего нет.
func (s *Server) Idle() bool { return s.db == nil && s.fdb == nil }

var tools = []map[string]any{
	{
		"name":  "query",
		"title": "Read from the database",
		"description": "Run one read-only SQL statement (SELECT) and get the rows back as JSON. The transaction is read-only: a statement that writes fails. " +
			"One statement only: several in one string are refused.",
		"inputSchema": map[string]any{"type": "object", "required": []string{"sql"}, "additionalProperties": false,
			"properties": map[string]any{"sql": map[string]any{"type": "string", "description": "A SELECT statement."}}},
	},
	{
		"name":  "execute",
		"title": "Change rows in the database",
		"description": "Run SQL that changes rows (INSERT, UPDATE, DELETE, MERGE) as one transaction and one recorded action. " +
			"Give one statement in `sql`, or several in `statements`: they run in that order, in one transaction. " +
			"Each statement is a single SELECT, INSERT, UPDATE, DELETE, MERGE or VALUES. The server runs the transaction itself, " +
			"so BEGIN, COMMIT, ROLLBACK, SET, DO, CALL and schema changes are refused before anything runs. " +
			"Returns the action id, the transaction id and what each statement did. " +
			"The error of a statement that has already run comes without the values: its code and kind, and the names of the table, the column and the constraint. The previous values of every changed row are kept, so the action can be undone by a human.",
		"inputSchema": map[string]any{"type": "object", "additionalProperties": false,
			"properties": map[string]any{
				"sql": map[string]any{"type": "string", "description": "One statement. Use `statements` for several."},
				"statements": map[string]any{"type": "array", "minItems": 1, "maxItems": maxStatements, "items": map[string]any{"type": "string"},
					"description": "Several statements, one per item; they run in order, in a single transaction."},
				"reason": map[string]any{"type": "string", "description": "Why this change is being made, in a sentence. Kept with the action."},
			}},
	},
	{
		"name":        "actions",
		"title":       "List recent actions",
		"description": "List the latest actions of this agent from its receipts, made in any of its sessions (`execute`, `undo_apply`, and reads that were refused; other reads are not listed): action id, tool, transaction id, SQL, outcome. An action cut off by a stop of the server is settled with the database first; `pending` means that it is still running or that the database did not answer.",
		"inputSchema": map[string]any{"type": "object", "additionalProperties": false,
			"properties": map[string]any{"limit": map[string]any{"type": "integer", "minimum": 1, "maximum": 50}}},
	},
}

// Tools — список инструментов (mcpcore.Adapter): откат есть, только если
// сервер умеет достать до-образы.
func (s *Server) Tools() []map[string]any {
	list := slices.Clone(tools)
	// Агент должен знать о пределах заранее, а не из отказа.
	var limits string
	if s.lim().RowLimit > 0 {
		limits += fmt.Sprintf(" One action may change at most %d rows: a larger one is rolled back, nothing changes, "+
			"and the operators are alerted. Do not split such a change into smaller actions; ask a person.", s.lim().RowLimit)
	}
	if s.lim().WindowRows > 0 {
		limits += fmt.Sprintf(" All actions together may change at most %d rows in %s.", s.lim().WindowRows, s.lim().Window)
	}
	if s.lim().ActionsPerMinute > 0 {
		limits += fmt.Sprintf(" At most %d actions a minute: do not retry a refused action in a loop.", s.lim().ActionsPerMinute)
	}
	if s.cfg.StatementTimeout > 0 {
		limits += fmt.Sprintf(" A statement that runs longer than %s is cancelled and the action is rolled back.", s.cfg.StatementTimeout)
	}
	// Предел чтения — правила агента или настроек: агент просит меньше сам.
	read := fmt.Sprintf(" At most %d rows come back from one read: ask for fewer (LIMIT, a narrower WHERE) rather than for more.", s.lim().MaxRows) + s.lim().ReadText()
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
	if s.cfg.Fetch == nil {
		return list
	}
	for _, t := range undoTools {
		if t["name"] == "undo_apply" {
			t = s.core.Approvable(t)
		}
		list = append(list, t)
	}
	return list
}

var undoTools = []map[string]any{
	{
		"name":  "undo_preview",
		"title": "Preview the undo of an action",
		"description": "Show what undoing one `execute` action would do: how many rows would get their previous values back, " +
			"and which rows were changed by someone after the action (conflicts — the undo leaves those alone). Changes nothing.",
		"inputSchema": map[string]any{"type": "object", "required": []string{"action_id"}, "additionalProperties": false,
			"properties": map[string]any{"action_id": map[string]any{"type": "string", "description": "The action id returned by `execute`."}}},
	},
	{
		"name":  "undo_apply",
		"title": "Undo an action",
		"description": "Put back the previous values of the rows one `execute` action changed, in a single transaction, using the row images kept in the evidence store. " +
			"Rows changed by someone after the action are left alone and listed. The undo is itself recorded as an action.",
		"inputSchema": map[string]any{"type": "object", "required": []string{"action_id"}, "additionalProperties": false,
			"properties": map[string]any{
				"action_id": map[string]any{"type": "string", "description": "The action id returned by `execute`."},
				"reason":    map[string]any{"type": "string", "description": "Why the action is undone, in a sentence. Kept with the undo."},
			}},
	},
}

// Call исполняет инструмент name (mcpcore.Adapter). ctx — вызов: отменён —
// клиент от него отказался, и вызов останавливается до COMMIT (stopped).
func (s *Server) Call(ctx context.Context, name string, args json.RawMessage) (string, error) {
	s.ctx = ctx
	defer func() { s.ctx = nil }()
	var a struct {
		SQL        string   `json:"sql"`
		Statements []string `json:"statements"`
		Reason     string   `json:"reason"`
		Limit      int      `json:"limit"`
		ActionID   string   `json:"action_id"`
		Approval   string   `json:"approval"`
	}
	if len(args) > 0 {
		if err := json.Unmarshal(args, &a); err != nil {
			return "", fmt.Errorf("arguments: %w", err)
		}
	}
	// Причина — в квитанциях и тексте тревоги людям: в мегабайты она там не
	// нужна, а длиной агент добивался своего — тревога «слишком длинная»
	// (dropped) вместо настоящей (T, заходы 1 и 2).
	if len(a.Reason) > maxReason {
		return "", fmt.Errorf("the reason is %d bytes, and at most %d are taken: say it in a sentence", len(a.Reason), maxReason)
	}
	if err := s.stopped(); err != nil {
		return "", err // клиент отказался, пока вызов ждал очереди
	}
	switch name {
	case "query":
		if len(a.Statements) > 0 {
			return "", errors.New("`query` takes one statement in `sql`")
		}
		stmts, err := statements(a.SQL, nil)
		if err != nil {
			return "", mcpcore.Unread(err, tools, name, args)
		}
		return s.query(stmts[0])
	case "execute":
		stmts, err := statements(a.SQL, a.Statements)
		if err != nil {
			return "", mcpcore.Unread(err, tools, name, args)
		}
		return s.execute(stmts, a.Reason, a.Approval)
	case "actions":
		n := a.Limit
		if n <= 0 || n > 50 {
			n = 10
		}
		list, err := s.latest(n)
		if err != nil {
			return "", err
		}
		out, _ := json.Marshal(map[string]any{"actions": list})
		return string(out), nil
	case "undo_preview", "undo_apply":
		if s.cfg.Fetch == nil {
			break
		}
		if a.ActionID == "" {
			return "", mcpcore.Unread(errors.New("action_id is empty"), undoTools, name, args)
		}
		return s.undo(a.ActionID, a.Reason, a.Approval, name == "undo_apply")
	}
	return "", mcpcore.UnknownTool(name)
}

// Refusal — тело квитанции вызова, который правило не пустило
// (mcpcore.Adapter): SQL, причина и откатываемое действие из аргументов, как
// у вызова, который шёл бы. Аргументы не читаются — тело без них: отказ
// записан всё равно.
func (s *Server) Refusal(tool string, args json.RawMessage) mcpcore.Body {
	var a struct {
		SQL        string   `json:"sql"`
		Statements []string `json:"statements"`
		Reason     string   `json:"reason"`
		ActionID   string   `json:"action_id"`
	}
	rc := &Receipt{}
	if len(args) == 0 || json.Unmarshal(args, &a) != nil {
		return rc
	}
	rc.Reason = cutTo(a.Reason, maxReason)
	if tool == "undo_preview" || tool == "undo_apply" {
		rc.Undoes = cutTo(a.ActionID, maxReason)
	}
	switch {
	case len(a.Statements) > 0 && len(a.Statements) <= maxStatements:
		rc.SQL = strings.Join(a.Statements, ";\n")
		if len(a.Statements) > 1 {
			rc.Statements = a.Statements
		}
	case len(a.Statements) == 0:
		rc.SQL = a.SQL
	}
	return rc
}

// cutTo — s не длиннее n байт, по границе знака.
func cutTo(s string, n int) string {
	for len(s) > n {
		_, w := utf8.DecodeLastRuneInString(s)
		s = s[:len(s)-w]
	}
	return s
}

// JSON — тело квитанции (mcpcore.Body): целиком — с подробностями отказа
// рядом с полями; для квитанции исхода — outcomeBody (длинный SQL — его
// SHA-256).
func (rc *Receipt) JSON(outcome bool) json.RawMessage {
	if outcome {
		return outcomeBody(*rc)
	}
	return bodyOf(*rc)
}

// bodyOf — тело квитанции: поля Receipt и подробности отказа (Info) рядом с
// ними, не поверх (mcpcore.BodyOf).
func bodyOf(rc Receipt) json.RawMessage { return mcpcore.BodyOf(rc, rc.Info) }

// OutcomePending — исход в теле намерения: действия ещё не было
// (mcpcore.OutcomePending).
const OutcomePending = mcpcore.OutcomePending

// receiptOf — последняя квитанция действия id этого агента
// (mcpcore.Core.ReceiptOf) с полями PostgreSQL; nil — такого действия у
// сервера нет.
func (s *Server) receiptOf(id string) (*Receipt, error) {
	e, err := s.core.ReceiptOf(id)
	if err != nil || e == nil {
		return nil, err
	}
	rc := receiptFrom(*e)
	return &rc, nil
}

// latest — последние n действий этого агента с полями PostgreSQL; оборванные
// среди них сперва выясняются у базы (mcpcore.Core.LatestSettled, P-644).
func (s *Server) latest(n int) ([]Receipt, error) {
	list, err := s.core.LatestSettled(s.ctx, n)
	if err != nil {
		return nil, err
	}
	var out []Receipt
	for _, e := range list {
		out = append(out, shown(receiptFrom(e)))
	}
	return out, nil
}

// receiptFrom — квитанция ядра (своя из файла или из памяти сеанса) с полями
// PostgreSQL: тело то, что сервер сам записал.
func receiptFrom(e mcpcore.Entry) Receipt {
	var rc Receipt
	json.Unmarshal(e.Body, &rc)
	return rc
}

// refs — на что ссылается намерение действия rc (mcpcore.Step.Intent): на
// его транзакцию в источнике базы.
func (s *Server) refs(rc *Receipt) []gateway.Ref {
	if rc.XID == "" {
		return nil
	}
	return []gateway.Ref{{Source: s.cfg.PGSource, Subject: rc.XID}}
}

// undoLimit — откат перешёл предел строк по статистике своей транзакции.
type undoLimit struct {
	cause string
	info  map[string]any
	why   error
}

func (e *undoLimit) Error() string { return e.why.Error() }

// undo показывает или применяет откат действия. До-образы — только из
// хранилища (Fetch): локальной копии журнала сервер не верит. approval —
// номер действия, которое одобрил человек (mcpcore.Step.UseApproval).
func (s *Server) undo(actionID, reason, approval string, apply bool) (string, error) {
	target, err := s.receiptOf(actionID)
	if err != nil {
		return "", err
	}
	switch {
	case target == nil:
		return "", fmt.Errorf("action %s is not in this server's receipts", actionID)
	case target.Outcome != "committed" && target.Outcome != "unknown" && target.Outcome != OutcomePending:
		// unknown — COMMIT оборвался, pending — сервер упал после намерения:
		// действие могло зафиксироваться. Если сборщик взял его транзакцию
		// по намерению (plan.Action ниже), откат есть (T заход 2).
		return "", fmt.Errorf("action %s did not commit (%s): there is nothing to undo", actionID, target.Outcome)
	case target.Tool == "undo_apply":
		// Откат отката повторил бы то изменение, которое откат вернул (P-249).
		return "", fmt.Errorf("action %s is itself an undo (of %s): undoing it would make that change again. Ask a person", actionID, target.Undoes)
	}
	if !apply {
		// Сверка — чтение: в расхождениях — значения строк, прежние и нынешние. Под
		// правилом с учётом чтений она в том же счёте, что query (п. 144).
		return s.core.Read(s.ctx, "undo_preview", &Receipt{Action: gateway.Action{Reason: reason, Undoes: actionID}}, func() (string, int, error) {
			c, err := s.checkUndo(actionID, target)
			if errors.Is(err, ErrSharedRole) {
				// Отказ по роли квитанцию оставляет и без учёта чтений (P-522).
				err = mcpcore.Noted(s.core.Note("undo_preview", &Receipt{Action: gateway.Action{Reason: reason, Undoes: actionID, Cause: CauseRole}}, err))
			}
			if err != nil {
				return "", 0, mcpcore.Say(err)
			}
			text, _ := json.Marshal(c.out)
			return string(text), len(c.conflicts), nil
		})
	}
	// Откат — тоже действие агента: под тем же замком и пределами, что
	// execute (P-249), — каркас действия у ядра (mcpcore.Act). Частота —
	// раньше базы.
	rc := Receipt{Action: gateway.Action{Reason: reason, Undoes: actionID}}
	var c undoCheck
	var applied *pgundo.Applied
	err = s.core.Act(s.ctx, "undo_apply", &rc, func(st *mcpcore.Step) error {
		err := st.UseApproval(approval)
		if err != nil {
			return err
		}
		c, err = s.checkUndo(actionID, target)
		if errors.Is(err, ErrSharedRole) {
			return st.Role(err)
		}
		if err != nil {
			// План не собрать или не сверить: отката не было, квитанции исхода
			// тоже (DECISIONS, п. 72: ранние выходы отката — как были).
			return st.NotStarted(err)
		}
		if c.ok == 0 {
			return st.NotStarted(fmt.Errorf("nothing to apply for action %s: %d steps are already as before, %d are conflicts", actionID, c.done, c.bad))
		}
		// Пределы строк — заранее по шагам отката (меньше он не изменит), и
		// перед фиксацией — по статистике его транзакции, с триггерами и
		// каскадами (LimitRows).
		refuse := func(cause string, info map[string]any, why error) error {
			rc.Rows = info["rows"].(int)
			return st.Refuse(cause, info, why)
		}
		if s.lim().RowLimit > 0 && c.ok > s.lim().RowLimit {
			return refuse(CauseRowLimit, map[string]any{"rows": c.ok, "limit": s.lim().RowLimit},
				fmt.Errorf("it would change %d rows, and one action may change at most %d: ask a person to undo it", c.ok, s.lim().RowLimit))
		}
		if s.lim().WindowRows > 0 {
			_, before, _, err := s.usage(s.now(), rc.ActionID)
			if err != nil {
				return st.NotStarted(fmt.Errorf("the receipts journal could not be read, so the limit of %d rows in %s cannot be checked: %w", s.lim().WindowRows, s.lim().Window, err))
			}
			if before+c.ok > s.lim().WindowRows {
				return refuse(CauseWindowRows, map[string]any{"rows": c.ok, "window_rows": before, "limit": s.lim().WindowRows, "window": s.lim().Window.String()},
					fmt.Errorf("with its %d rows the agent would have changed %d rows in the last %s, and the limit is %d: ask a person to undo it",
						c.ok, before+c.ok, s.lim().Window, s.lim().WindowRows))
			}
		}
		if st.Over(c.ok) {
			return st.Ask(c.ok, false)
		}
		c.plan.LimitRows(func(rows int) error {
			if err := st.Halted(); err != nil {
				return &undoLimit{mcpcore.CauseStopped, map[string]any{"rows": rows}, err}
			}
			if s.lim().RowLimit > 0 && rows > s.lim().RowLimit {
				return &undoLimit{CauseRowLimit, map[string]any{"rows": rows, "limit": s.lim().RowLimit},
					fmt.Errorf("it changed %d rows (with what triggers and cascades changed), and one action may change at most %d: ask a person to undo it", rows, s.lim().RowLimit)}
			}
			if s.lim().WindowRows > 0 {
				_, before, _, err := s.usage(s.now(), rc.ActionID)
				if err != nil {
					return err
				}
				if before+rows > s.lim().WindowRows {
					return &undoLimit{CauseWindowRows, map[string]any{"rows": rows, "window_rows": before, "limit": s.lim().WindowRows, "window": s.lim().Window.String()},
						fmt.Errorf("with its %d rows the agent would have changed %d rows in the last %s, and the limit is %d: ask a person to undo it",
							rows, before+rows, s.lim().Window, s.lim().WindowRows)}
				}
			}
			if st.Over(rows) {
				return &undoLimit{cause: mcpcore.CauseNeedsApproval, info: map[string]any{"rows": rows}, why: errors.New("it needs a person's approval")}
			}
			return nil
		})
		// Клиент отказался, пока шла сверка: отката не было. Начатый откат
		// (Apply) идёт до конца — его шаги отказ не прерывает.
		if err := s.stopped(); err != nil {
			return st.NotStarted(fmt.Errorf("the undo of action %s did not run: %w", actionID, err))
		}
		free, err := s.slot(s.ctx)
		if err != nil {
			return st.NotStarted(fmt.Errorf("the undo of action %s did not run: %w", actionID, err))
		}
		defer free()
		// Откат — тоже действие: его намерение несёт и номер действия, и что
		// он возвращает, и транзакцию отката — до её изменений.
		applied, err = c.plan.Apply(undoDB{s}, func(xid, xid8, started, timeline string) error {
			// Забор номера отката — до его намерения (P-626), как у execute.
			if err := s.fence(xid8); err != nil {
				return err
			}
			rc.XID, rc.FullXID, rc.DBStarted, rc.DBTimeline = xid, xid8, started, timeline
			return st.Intent(s.refs(&rc)...)
		})
		var lim *undoLimit
		if errors.As(err, &lim) {
			if lim.cause == mcpcore.CauseNeedsApproval {
				return st.Ask(lim.info["rows"].(int), false)
			}
			return refuse(lim.cause, lim.info, lim.why)
		}
		if errors.Is(err, pgundo.ErrCommitUnknown) {
			// Как у execute (P-258): откат мог зафиксироваться — строки в окно,
			// людям — тревога по квитанции исхода, агенту — не повторять (R1, R2
			// заход 3).
			s.drop()
			rc.XID, rc.Rows = applied.XID, applied.Rows
			return st.Unknown(map[string]any{"xid": rc.XID, "rows": rc.Rows, "tool": rc.Tool}, err)
		}
		if err == nil {
			rc.XID, rc.Rows = applied.XID, applied.Rows
			st.Committed()
		}
		return err
	})
	if err != nil {
		return "", undoRefused(err, actionID, rc.XID)
	}
	c.out["undo_action_id"], c.out["undo_xid"], c.out["applied"] = rc.ActionID, applied.XID, applied.Steps
	if len(applied.Differ) > 0 {
		// Строки вернулись, но триггеры таблиц переписали часть значений: агент
		// должен знать, что «как было» получилось не во всём.
		c.out["differs_from_before"] = applied.Differ
	}
	delete(c.out, "to_apply")
	if s.lim().LogReads && len(c.conflicts) > 0 {
		// Значения строк — чтение: их отдаёт undo_preview, и там они в счёте.
		for i := range c.conflicts {
			c.conflicts[i].Columns = nil
		}
		c.out["note"] = "the values of the rows in `conflicts` are not here: undo_preview shows them"
	}
	text, _ := json.Marshal(c.out)
	return string(text), nil
}

// undoRefused — ответ агенту на откат, который не зафиксирован или чья
// квитанция не записалась (mcpcore.Ended): слова отката, а не execute, и номер — в
// каждом (mcpcore.Core.Note). xid — транзакция отката (для обрыва на COMMIT).
func undoRefused(err error, actionID, xid string) error {
	var e *mcpcore.Ended
	if !errors.As(err, &e) {
		return err // не начинался (Step.NotStarted): ответ — как есть
	}
	switch {
	case e.Stage == mcpcore.StageLock || e.Stage == mcpcore.StageStopped:
		return fmt.Errorf("the undo of action %s did not run: %w", actionID, e.Err)
	case e.Lost != nil:
		// Квитанция исхода не записалась (ERROR в журнале сервера — Act):
		// агенту — как у execute, исход, его причина и совет не повторять, при
		// любом исходе (P-544, P-564, P-570). Оборванный на COMMIT — без слов
		// о тревоге: её людям поднимает сборщик по этой самой квитанции.
		why := e.Err
		if e.Outcome == "unknown" {
			why = errors.New(undoCommitLost(xid))
		}
		if why == nil {
			return fmt.Errorf("undo %s is %s, but its receipt could not be written: %v. %s", e.ActionID, e.Outcome, e.Lost, mcpcore.LostAdvice)
		}
		return fmt.Errorf("undo %s is %s (%v), but its receipt could not be written: %v. %s", e.ActionID, e.Outcome, why, e.Lost, mcpcore.LostAdvice)
	case e.Stage == mcpcore.StageRate:
		return fmt.Errorf("undo %s was refused: %w", e.ActionID, e.Err)
	case e.Outcome == "refused" && e.Stage == mcpcore.StageRan:
		return fmt.Errorf("undo %s was refused, nothing changed: %w", e.ActionID, e.Err)
	case e.Outcome == "unknown":
		return fmt.Errorf("undo %s: %s. Do not repeat it: the operators are alerted to check the transaction", e.ActionID, undoCommitLost(xid))
	case e.Cause == CauseRole:
		return fmt.Errorf("undo %s did not run: %w", e.ActionID, e.Err)
	case errors.Is(e.Err, pgundo.ErrChanged):
		return fmt.Errorf("undo %s failed: %w. Preview the undo again", e.ActionID, e.Err)
	}
	return fmt.Errorf("undo %s failed: %w", e.ActionID, e.Err)
}

// undoCommitLost — что с откатом, чей COMMIT оборвался: мог зафиксироваться.
func undoCommitLost(xid string) string {
	return fmt.Sprintf("lost the connection to the database during COMMIT: the undo may have been committed (transaction %s)", xid)
}

// undoCheck — план отката и его сверка с базой: что вернуть (ok), что уже
// как было (done), что изменили после действия (bad), и ответ сверки (out).
type undoCheck struct {
	plan          *pgundo.Plan
	ok, done, bad int
	conflicts     []pgundo.Conflict // показанные расхождения (в out — они же)
	out           map[string]any
}

// checkUndo собирает план отката действия actionID (его квитанция — target)
// по до-образам из хранилища и сверяет его с базой. Отказ по роли — ошибка с
// ErrSharedRole.
func (s *Server) checkUndo(actionID string, target *Receipt) (undoCheck, error) {
	// В квитанциях до 22.11 номер — с эпохой (xid8); журнал базы и хранилище
	// знают его младшие 32 бита.
	full, err := strconv.ParseUint(target.XID, 10, 64)
	if err != nil {
		return undoCheck{}, fmt.Errorf("action %s has no transaction id in its receipt", actionID)
	}
	xid := uint32(full)
	lines, err := s.cfg.Fetch(xid)
	if err != nil {
		return undoCheck{}, fmt.Errorf("the row images of action %s could not be taken from the evidence store: %w", actionID, err)
	}
	plan, err := pgundo.Build(xid, lines)
	if err != nil {
		return undoCheck{}, err
	}
	plan.SearchPath = s.cfg.UndoSearchPath
	// Транзакция с этим номером — та, что сборщик взял по намерению этого
	// действия: номер бывает занят заново (база восстановлена из копии,
	// счётчик обошёл 32 бита), и откат чужой транзакции вышел бы откатом
	// этого действия.
	if plan.Action == nil || plan.Action.ID != actionID || plan.Action.Gateway != s.cfg.Gateway {
		return undoCheck{}, fmt.Errorf("transaction %d in the evidence store is not action %s of this server (the collector took it by another receipt, or by none): "+
			"the transaction id was taken again (the database was restored from a backup, or the counter wrapped). This action is not undone here: ask a person", xid, actionID)
	}
	// Сверка и откат — с чистого сеанса; путь поиска ставит pgundo (Path и
	// UndoSearchPath) в каждой своей транзакции, таймауты — параметры входа
	// (sessionParams). Через пулер сеанса нет: с того же, с чего сервер
	// начинает транзакцию действия (ownSettings), начинается и каждая
	// транзакция сверки и отката (P-393).
	if err := s.fresh(); err != nil {
		return undoCheck{}, err
	}
	if s.cfg.Pooler {
		plan.Setup = s.ownSettings()
	}
	statuses, err := plan.Check(undoDB{s})
	if err != nil {
		return undoCheck{}, err
	}
	ok, done, bad := pgundo.Tally(statuses)
	conflicts := plan.Conflicts(statuses)
	if len(conflicts) > 20 {
		conflicts = conflicts[:20]
	}
	out := map[string]any{"action_id": actionID, "xid": target.XID, "row_changes": plan.Changes, "undo_steps": len(plan.Steps),
		"to_apply": ok, "already_as_before": done, "conflicts_total": bad, "conflicts": conflicts}
	return undoCheck{plan: plan, ok: ok, done: done, bad: bad, conflicts: conflicts, out: out}, nil
}

// run исполняет запрос; соединение, сломавшееся не по вине запроса, бросает,
// чтобы следующий вызов открыл новое.
func (s *Server) run(sql string) ([]pgwire.Result, error) {
	if err := s.connect(); err != nil {
		return nil, err
	}
	res, err := s.ask(s.db, sql)
	var pg *pgwire.PgError
	if err != nil && !errors.As(err, &pg) {
		s.drop()
	}
	return res, err
}

// errLost — соединение, в котором шли сверка или откат, закрыто.
var errLost = errors.New("the connection to the database is lost")

// undoDB — соединение сервера для сверки и отката (pgundo): тот же предел
// ожидания ответа и то же обращение с оборванным соединением, что у своих
// запросов сервера (run). Нового соединения посреди отката он не открывает:
// транзакция отката осталась на прежнем.
type undoDB struct{ s *Server }

func (u undoDB) Query(sql string) ([]pgwire.Result, error) {
	if u.s.db == nil {
		return nil, errLost
	}
	res, err := u.s.ask(u.s.db, sql)
	var pg *pgwire.PgError
	if err != nil && !errors.As(err, &pg) {
		u.s.drop()
	}
	// Откат возвращает строкам прежние значения, и отказ базы пересказал бы их.
	return res, noData(err)
}

// pipe исполняет пачку команд расширенным протоколом (pgwire.Pipeline);
// соединение — как у run. keep — сколько строк ответа на каждую команду
// пачки держать в памяти (batch.keep).
func (s *Server) pipe(sqls []string, keep []pgwire.Keep) ([]pgwire.Result, error) {
	if err := s.connect(); err != nil {
		return nil, err
	}
	res, err := s.db.Pipeline(sqls, keep)
	var pg *pgwire.PgError
	if err != nil && !errors.As(err, &pg) {
		s.drop()
	}
	return res, err
}

// fresh начинает вызов с чистого сеанса. DISCARD ALL сбрасывает то, что SQL
// агента мог оставить сеансу прошлым вызовом: настройки на весь сеанс
// (SELECT set_config(…, false) — роль, search_path, DateStyle…),
// рекомендательные замки, временные таблицы, подготовленные команды. Не
// вышло (сеанс, например, внутри транзакции) — соединение бросается и
// открывается новое: новый сеанс чист сам.
//
// Через пулер (Config.Pooler) DISCARD ALL вне транзакции ушёл бы на
// соединение базы, которое пулер следующей транзакции может и не дать:
// чистит его сама транзакция (pooledReset). Заодно DISCARD ALL ловил сеанс,
// оставшийся внутри транзакции; здесь это видно по её состоянию в последнем
// ответе базы — такое соединение бросается так же.
func (s *Server) fresh() error {
	if err := s.connect(); err != nil {
		return err
	}
	if s.cfg.Pooler {
		if s.db.TxStatus() == pgwire.TxIdle {
			return nil
		}
		s.drop()
		return s.connect()
	}
	if _, err := s.run("DISCARD ALL"); err == nil {
		return nil
	}
	s.drop()
	return s.connect()
}

// maxStatements — сколько команд может быть в одном действии.
const maxStatements = 100

// maxResultBytes — сколько байт строк ответа query держится в памяти и
// отдаётся агенту: строки сверх этого (как и сверх max_rows) не читаются в
// память, ответ помечен truncated. Строка длиннее предела — ответ без строк.
const maxResultBytes = 16 << 20

// maxReason — предел длины причины действия или отката, в байтах.
const maxReason = 2000

// statements — команды вызова: одна в sql или несколько в list, ни одной
// пустой. Режет на команды не сервер: разбор оставлен базе (prepared).
func statements(sql string, list []string) ([]string, error) {
	switch {
	case sql != "" && len(list) > 0:
		return nil, errors.New("give one statement in `sql` or several in `statements`, not both")
	case len(list) > maxStatements:
		return nil, fmt.Errorf("%d statements, and one action takes at most %d", len(list), maxStatements)
	case len(list) == 0:
		list = []string{sql}
	}
	for i, st := range list {
		if strings.TrimSpace(st) == "" {
			if len(list) == 1 {
				return nil, errors.New("sql is empty")
			}
			return nil, fmt.Errorf("statement %d is empty", i+1)
		}
		if strings.IndexByte(st, 0) >= 0 {
			return nil, fmt.Errorf("statement %d holds a zero byte", i+1)
		}
	}
	return list, nil
}

// query — чтение агента: одна команда в транзакции «только для чтения».
func (s *Server) query(sql string) (string, error) {
	rc := Receipt{SQL: sql}
	return s.core.Read(s.ctx, "query", &rc, func() (string, int, error) { return s.rows(sql) })
}

// rows — ответ базы на чтение sql и сколько в нём строк.
func (s *Server) rows(sql string) (string, int, error) {
	if err := s.fresh(); err != nil {
		if errors.Is(err, ErrSharedRole) {
			err = mcpcore.Noted(s.core.Note("query", &Receipt{Action: gateway.Action{Cause: CauseRole}, SQL: sql}, err))
		}
		return "", 0, err
	}
	if _, err := s.run("BEGIN TRANSACTION READ ONLY"); err != nil {
		return "", 0, err
	}
	if _, err := s.run(strings.Join(append(slices.Clone(s.ownSettings()), s.guards()...), "; ")); err != nil {
		s.run("ROLLBACK")
		return "", 0, err
	}
	b := newBatch([]string{sql}, false, s.ownSettings(), s.guards())
	// Из ответа базы в память идёт не больше, чем уйдёт агенту: раньше он
	// читался весь, и лишнее отрезалось уже потом (P-462).
	keep := b.keep(pgwire.Keep{Rows: s.lim().MaxRows, Bytes: maxResultBytes})
	all, err := s.timed(func() ([]pgwire.Result, error) { return s.pipe(b.sqls, keep) })
	res := b.agent(all)
	if s.db != nil && s.leftReadOnly(res) {
		// Чтение закрыло свою транзакцию «только для чтения»: всё, что шло
		// после этого, исполнялось с правами роли и могло зафиксироваться. С
		// PREPARE так не выйти; проверка — страховка.
		return "", 0, mcpcore.Noted(s.escapedQuery(sql))
	}
	if s.db != nil { // по таймауту соединение уже закрыто
		s.run("ROLLBACK")
	}
	if err != nil {
		return "", 0, b.refused(err, len(all), true)
	}
	type set struct {
		Columns   []string    `json:"columns"`
		Rows      [][]*string `json:"rows"`
		Truncated bool        `json:"truncated,omitempty"`
	}
	var out []set
	for _, r := range res {
		if r.Columns == nil {
			continue
		}
		rows := r.Rows
		if rows == nil {
			rows = [][]*string{}
		}
		out = append(out, set{Columns: r.Columns, Rows: rows, Truncated: r.More})
	}
	if len(out) == 0 {
		return "", 0, errors.New("the statement returned no rows: `query` is for SELECT; use `execute` to change rows")
	}
	last := out[len(out)-1]
	text, _ := json.Marshal(last)
	return string(text), len(last.Rows), nil
}

// execute — действие агента: команды stmts одной транзакцией. approval — номер
// действия, которое одобрил человек (mcpcore.Step.UseApproval); "" — без него.
func (s *Server) execute(stmts []string, reason, approval string) (string, error) {
	rc := Receipt{Action: gateway.Action{Reason: reason}, SQL: strings.Join(stmts, ";\n")}
	if len(stmts) > 1 {
		rc.Statements = stmts
	}
	// Замок, время, частота, квитанция исхода и ответ — у ядра (mcpcore.Act);
	// здесь — транзакция.
	err := s.core.Act(s.ctx, "execute", &rc, func(st *mcpcore.Step) error {
		if err := st.UseApproval(approval); err != nil {
			return err
		}
		free, err := s.slot(s.ctx)
		if err != nil {
			return st.NotStarted(fmt.Errorf("the action did not run: %w", err))
		}
		defer free()
		err = s.transaction(st, &rc, stmts)
		if errors.Is(err, ErrSharedRole) {
			// Транзакции не было: роль проверяется до неё.
			return st.Role(err)
		}
		return err
	})
	if err != nil {
		return "", err
	}
	res := map[string]any{"action_id": rc.ActionID, "xid": rc.XID, "outcome": rc.Outcome}
	if rc.Untold {
		res["note"] = s.lim().UntoldText()
		out, _ := json.Marshal(res)
		return string(out), nil
	}
	res["statements"] = rc.Tags
	// Строки сосчитаны, только когда у агента есть пределы. Их бывает больше,
	// чем в тегах: остальные изменили триггеры и каскады базы. Без этого числа
	// агент видел «UPDATE 3» и писал человеку, что связанные данные прежние.
	if rc.Rows > 0 {
		res["rows"] = rc.Rows
		if own := tagRows(rc.Tags); rc.Rows > own {
			res["note"] = fmt.Sprintf("the transaction changed %d rows, and the statements report %d: the rest was changed by triggers or cascades of the database, or inside WITH. Read the related tables before you say what changed", rc.Rows, own)
		}
	}
	out, _ := json.Marshal(res)
	return string(out), nil
}

// tagRows — сколько строк изменили сами команды, по их тегам: «INSERT 0 3»,
// «UPDATE 3», «DELETE 3», «MERGE 3». «SELECT 3» строк не меняет.
func tagRows(tags []string) int {
	n := 0
	for _, t := range tags {
		f := strings.Fields(t)
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "INSERT", "UPDATE", "DELETE", "MERGE":
			if k, err := strconv.Atoi(f[len(f)-1]); err == nil {
				n += k
			}
		}
	}
	return n
}

// transaction — транзакция действия execute (функция адаптера в
// mcpcore.Act): намерение, SQL агента, пределы строк, COMMIT.
func (s *Server) transaction(st *mcpcore.Step, rc *Receipt, stmts []string) error {
	if err := s.fresh(); err != nil {
		return err
	}
	if _, err := s.run("BEGIN"); err != nil {
		return err
	}
	fail := func(err error) error {
		if s.db != nil { // по таймауту соединение уже закрыто, транзакция откатилась с ним
			s.run("ROLLBACK")
		}
		return err
	}
	// Свои настройки — раньше своих запросов: сеанс после DISCARD ALL несёт
	// умолчания роли, а их мог сменить и не сервер (P-242).
	if _, err := s.run(strings.Join(append(slices.Clone(s.ownSettings()), s.guards()...), "; ")); err != nil {
		return fail(err)
	}
	// Номер транзакции, а при пределах строк — и счёт строк до SQL агента
	// (changed): тем же запросом, без лишнего обмена с базой. Номер — 32
	// бита, как в журнале базы, справочнике, хранилище и тревогах; полный
	// (с эпохой) — рядом (P-247).
	counting := s.lim().RowLimit > 0 || s.lim().WindowRows > 0 || s.lim().Approve
	ask := "SELECT pg_current_xact_id()::xid::text, pg_current_xact_id()::text, " + pgundo.StartedSQL
	if counting {
		ask += ", " + xactRows
	}
	// Линия времени — последней колонкой: место счёта строк (countIn) прежнее.
	ask += ", " + pgundo.TimelineSQL
	res, err := s.run(ask)
	if err != nil {
		if counting {
			return fail(fmt.Errorf("the transaction id and its row count could not be read, so the rows the action changes could not be counted and the row limits cannot be checked: %w", err))
		}
		return fail(err)
	}
	if len(res) == 1 && len(res[0].Rows) == 1 && len(res[0].Rows[0]) >= 3 && res[0].Rows[0][0] != nil && res[0].Rows[0][1] != nil {
		rc.XID, rc.FullXID = *res[0].Rows[0][0], *res[0].Rows[0][1]
		if v := res[0].Rows[0][2]; v != nil {
			rc.DBStarted = *v
		}
		if row := res[0].Rows[0]; len(row) > 3 && row[len(row)-1] != nil && (!counting || len(row) > 4) {
			rc.DBTimeline = *row[len(row)-1]
		}
	}
	// Забор номера — до намерения (P-626): иначе после падения базы номер мог
	// достаться чужой транзакции, и намерение назвало бы её действием агента.
	// Не вышло — намерения нет, и номера нет в исходе: исход с номером без
	// намерения сборщик принял бы за вынутое из файла намерение.
	if rc.FullXID != "" {
		if err := s.fence(rc.FullXID); err != nil {
			rc.XID, rc.FullXID, rc.DBStarted, rc.DBTimeline = "", "", "", ""
			return fail(err)
		}
	}
	// Намерение — до SQL агента и тем более до COMMIT: по нему сборщик
	// берёт транзакцию целиком как действие агента (DECISIONS, п. 42). Не
	// записалось — действия нет: без квитанции оно легло бы отпечатком.
	if err := st.Intent(s.refs(rc)...); err != nil {
		return fail(fmt.Errorf("the action's receipt could not be written, so the action did not run: %w", err))
	}
	before := 0
	if counting {
		if before, err = countIn(res, 3); err != nil {
			return fail(fmt.Errorf("the rows the action changes could not be counted, so the row limits cannot be checked: %w", err))
		}
	}
	b := newBatch(stmts, true, s.ownSettings(), s.guards())
	// От ответов на команды действия нужны только теги: строки (RETURNING,
	// SELECT среди команд) в память не идут (P-462).
	keep := b.keep(pgwire.Keep{})
	all, err := s.timed(func() ([]pgwire.Result, error) { return s.pipe(b.sqls, keep) })
	numbers := 0
	for _, r := range b.agent(all) {
		tag := tagOf(r.Tag)
		rc.Tags, numbers = append(rc.Tags, tag), numbers+len(tag)
	}
	if errors.Is(err, errTimeout) {
		// Соединение закрыто, транзакция откатилась вместе с ним. Тревога —
		// по квитанции исхода.
		rc.Cause = CauseTimeout
		s.markRefused(rc, map[string]any{"timeout": s.cfg.StatementTimeout.String()})
		return err
	}
	if errors.Is(err, errCancelled) {
		// Клиент отказался от вызова: соединение закрыто, и транзакция
		// откатилась с ним (или SQL агента в базу не уходил — тогда ROLLBACK).
		// Тревоги нет: отказался сам агент или его клиент.
		rc.Cause = CauseCancelled
		return fail(err)
	}
	// Транзакция всё ещё та, что открыл сервер? COMMIT или ROLLBACK в тексте
	// агента закрывают её, не спрашивая сервера, а всё, что идёт в тексте
	// после них, база исполняет само по себе: без намерения шлюза, мимо
	// пределов строк и с фиксацией раньше, чем сервер что-то проверит.
	if left, lerr := s.left(rc.XID, rc.Tags); lerr != nil {
		return fail(lerr)
	} else if left {
		return s.escaped(rc)
	}
	if err != nil {
		return fail(b.refused(err, len(all), false))
	}
	// SELECT … INTO — это CREATE TABLE AS, и грамматика PREPARE его берёт:
	// таблица (временная — при правах по умолчанию; постоянная — если роли
	// выдали CREATE на схему) создана раньше, чем сервер что-то проверил, а
	// временная с именем следимой таблицы уводит на себя следующие команды
	// действия: в квитанции «update accounts — committed», в таблице — ничего
	// (P-724). Узнаётся по ответу: тег «SELECT n» без описания строк. Создание
	// таблицы — в транзакции, откат его убирает.
	for i, r := range b.agent(all) {
		if strings.HasPrefix(r.Tag, "SELECT") && !r.Described {
			return fail(fmt.Errorf("statement %d of %d is SELECT … INTO, which creates a table: nothing was committed. Schema changes are not taken; to change rows, write INSERT, UPDATE, DELETE or MERGE",
				i+1, len(stmts)))
		}
	}
	if counting {
		// Предохранитель: до фиксации известно, сколько строк действие изменило.
		// Не сосчитать — не фиксировать: предел, который молча не работает, хуже
		// его отсутствия.
		rows, err := s.changed(before, rc.Tags)
		if err != nil {
			return fail(fmt.Errorf("the rows the action changed could not be counted, so the row limits cannot be checked: %w", err))
		}
		rc.Rows = rows
		// refuse: отказ — в квитанции исхода, по ней сборщик поднимет тревогу
		// для людей.
		refuse := func(cause string, info map[string]any, why error) error {
			s.run("ROLLBACK")
			return st.Refuse(cause, info, why)
		}
		if s.lim().RowLimit > 0 && rows > s.lim().RowLimit {
			return refuse(CauseRowLimit, map[string]any{"rows": rows, "limit": s.lim().RowLimit},
				fmt.Errorf("it would change %d rows, and one action may change at most %d. Do not split it into smaller actions: ask a person to do it or to raise the limit",
					rows, s.lim().RowLimit))
		}
		if s.lim().WindowRows > 0 {
			_, before, _, err := s.usage(s.now(), rc.ActionID)
			if err != nil {
				return fail(fmt.Errorf("the receipts journal could not be read, so the limit of %d rows in %s cannot be checked: %w", s.lim().WindowRows, s.lim().Window, err))
			}
			if before+rows > s.lim().WindowRows {
				return refuse(CauseWindowRows, map[string]any{"rows": rows, "window_rows": before, "limit": s.lim().WindowRows, "window": s.lim().Window.String()},
					fmt.Errorf("with its %d rows the agent would have changed %d rows in the last %s, and the limit is %d. Do not go on in smaller actions: ask a person to do it or to raise the limit",
						rows, before+rows, s.lim().Window, s.lim().WindowRows))
			}
		}
		// Одобрение — после пределов: то, чего нельзя и с ним, человеку не
		// показывают. Откат — раньше вопроса: пока человек думает, строки не
		// заблокированы.
		if st.Over(rows) {
			s.run("ROLLBACK")
			return st.Ask(rows, false)
		}
	}
	// Агентов остановили, пока действие шло, — оно не фиксируется.
	if err := st.Halted(); err != nil {
		return fail(err)
	}
	// Клиент отказался от вызова: о действии агент не узнает и повторит его —
	// не фиксировать. Это последнее место, где отказ что-то меняет: COMMIT,
	// уже посланный, идёт до конца, и ответ — каким вышел исход.
	if err := s.stopped(); err != nil {
		rc.Cause = CauseCancelled
		return fail(err)
	}
	if _, err := s.run("COMMIT"); err != nil {
		var pg *pgwire.PgError
		if !errors.As(err, &pg) || pg.Severity == "FATAL" || pg.Severity == "PANIC" {
			// Связь оборвалась на COMMIT (или база закрыла сеанс — FATAL):
			// зафиксировала ли она, отсюда не узнать. При синхронной реплике
			// сеанс, прерванный в её ожидании, уже зафиксирован у себя.
			// «Откатилось» сказать нельзя — агент повторил бы действие
			// (P-250); строки идут в счёт окна, а людям — тревога: «спроси
			// человека» без человека не работало (P-258).
			// База не ответила на COMMIT за ReplyTimeout — то же самое: она
			// замерла или ждёт реплику, а зафиксирует ли, отсюда не узнать (P-394).
			s.drop()
			what := "lost the connection to the database during COMMIT"
			if errors.Is(err, errNoReply) {
				what = fmt.Sprintf("the database did not answer the COMMIT within %s", s.cfg.ReplyTimeout)
			}
			return st.Unknown(map[string]any{"xid": rc.XID, "rows": rc.Rows}, fmt.Errorf("%s: the action may have been committed (transaction %s). "+
				"Do not repeat it: the operators are alerted to check the transaction", what, rc.XID))
		}
		return fail(noData(err))
	}
	st.Numbers(numbers)
	st.Committed()
	return nil
}

// closing — теги ответа на команды, которые закрывают транзакцию: COMMIT и END
// (тег COMMIT), ROLLBACK и ABORT (тег ROLLBACK), PREPARE TRANSACTION и
// завершение подготовленной. ROLLBACK TO SAVEPOINT тоже даёт тег ROLLBACK, но
// транзакцию не закрывает: это видно по её номеру (left).
var closing = []string{"COMMIT", "ROLLBACK", "PREPARE TRANSACTION", "COMMIT PREPARED", "ROLLBACK PREPARED"}

func closes(tags []string) bool {
	return slices.ContainsFunc(tags, func(tag string) bool { return slices.Contains(closing, tag) })
}

// left — вышел ли SQL агента из транзакции действия xid. Транзакции нет —
// вышел. Транзакция открыта, а среди ответов есть COMMIT или ROLLBACK —
// вышел, если номер у открытой уже не тот (агент закрыл нашу и открыл свою
// BEGIN), и не вышел, если тот же (ROLLBACK TO SAVEPOINT). Транзакция сломана
// ошибкой, соединения нет — номер не спросить: вышел, если в ответах есть
// закрывающая команда. Без закрывающей команды из транзакции не выйти, и
// лишнего вопроса базе нет.
func (s *Server) left(xid string, tags []string) (bool, error) {
	if s.db == nil {
		return closes(tags), nil
	}
	switch s.db.TxStatus() {
	case pgwire.TxIdle:
		return true, nil
	case pgwire.TxFailed:
		return closes(tags), nil
	}
	if !closes(tags) {
		return false, nil
	}
	res, err := s.run("SELECT pg_current_xact_id_if_assigned()::xid::text")
	if err != nil {
		return false, err
	}
	if len(res) != 1 || len(res[0].Rows) != 1 {
		return false, errors.New("the server did not say which transaction is open")
	}
	now := res[0].Rows[0][0]
	return now == nil || *now != xid, nil
}

// escaped завершает действие, чей SQL закрыл транзакцию сервера. Что он
// изменил до своего COMMIT, база уже зафиксировала под номером из намерения,
// без проверки пределов; что после — отдельными транзакциями без намерения
// (их сборщик кладёт отпечатком). Сказать агенту «ничего не изменилось» нельзя:
// исход escaped, людям — тревога. Открытое сейчас (транзакция, которую агент
// начал сам, или сломанная) откатывается, сеанс бросается: в нём остались
// настройки, которые текст агента мог сменить.
func (s *Server) escaped(rc *Receipt) error {
	if s.db != nil && s.db.TxStatus() != pgwire.TxIdle {
		s.run("ROLLBACK")
	}
	rc.Outcome, rc.Cause = "escaped", CauseEscaped
	s.markRefused(rc, map[string]any{"xid": rc.XID, "tool": rc.Tool})
	s.drop()
	return errEscaped
}

var errEscaped = errors.New("left the server's transaction: its SQL ended it (COMMIT, ROLLBACK or the like), " +
	"so what it changed may be committed without the row limits being checked. The operators are alerted; do not repeat it. " +
	"The server runs the transaction itself: send the statements without BEGIN, COMMIT or ROLLBACK")

// leftReadOnly — закрыло ли чтение свою транзакцию «только для чтения».
// Номера у неё нет, поэтому признаков два: транзакции нет, или среди ответов
// есть закрывающая команда.
func (s *Server) leftReadOnly(res []pgwire.Result) bool {
	if s.db.TxStatus() == pgwire.TxIdle {
		return true
	}
	tags := make([]string, len(res))
	for i, r := range res {
		tags[i] = r.Tag
	}
	return closes(tags)
}

// escapedQuery — чтение вышло из своей транзакции: квитанция (это уже не
// чтение) и тревога, как у действия.
func (s *Server) escapedQuery(sql string) error {
	rc := Receipt{Action: gateway.Action{Tool: "query"}, SQL: sql}
	err := s.escaped(&rc)
	s.core.Note("query", &rc, err)
	return fmt.Errorf("action %s %w", rc.ActionID, err)
}

// xactRows — сколько строк, по статистике базы, изменили транзакции этого
// сеанса, ещё не сброшенные в общую статистику. Это сумма n_tup_ins, n_tup_upd
// и n_tup_del вида pg_stat_xact_user_tables, взятая прямо из функций: вид
// соединяет pg_class с индексами и namespace и на каждом вызове обходился
// примерно в 0,5–0,7 мс, а счёт берётся дважды за действие (до и после SQL
// агента). Таблицы те же: всё, что создано после initdb (oid от
// FirstNormalObjectId, 16384), — обычные, секционированные и материализованные;
// системные и TOAST вид отбрасывает так же.
// Тот же запрос считает строки отката (pgundo.XactRows).
const xactRows = pgundo.XactRows

// countIn — число из колонки col единственной строки ответа.
func countIn(res []pgwire.Result, col int) (int, error) {
	if len(res) != 1 || len(res[0].Rows) != 1 || len(res[0].Rows[0]) <= col || res[0].Rows[0][col] == nil {
		return 0, errors.New("the server did not answer the question about the transaction's statistics")
	}
	return strconv.Atoi(*res[0].Rows[0][col])
}

// changed — сколько строк изменила текущая транзакция. Счёт ведёт сама база
// (статистика транзакции): в него входят и строки, изменённые внутри WITH,
// триггерами и каскадом, чего по ответам на операторы не видно. Ответы
// операторов — второе мнение на случай, если статистика в базе выключена
// (track_counts = off): берётся большее.
//
// Счёт — разность: before взят в начале транзакции, до SQL агента.
// Статистика транзакции (pg_stat_xact_*) показывает не одну текущую, а всё, что
// сеанс ещё не сбросил в общую статистику: база сбрасывает её не чаще раза в
// секунду, иначе — примерно через 10 с простоя. Действие вслед за другим
// получало строки соседа к своим: правка одной строки — «would change 101
// rows» (P-240). Внутри транзакции база статистику не сбрасывает, поэтому
// разность — ровно строки этой транзакции.
func (s *Server) changed(before int, tags []string) (int, error) {
	res, err := s.run("SELECT " + xactRows)
	if err != nil {
		return 0, err
	}
	after, err := countIn(res, 0)
	if err != nil {
		return 0, err
	}
	rows := max(after-before, 0)
	byTags := 0
	for _, tag := range tags {
		f := strings.Fields(tag)
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "INSERT", "UPDATE", "DELETE", "MERGE":
			n, _ := strconv.Atoi(f[len(f)-1])
			byTags += n
		}
	}
	return max(rows, byTags), nil
}

// outcomeBody — тело квитанции исхода. Длину её задаёт агент (текст SQL,
// ошибка базы с его значениями), а исход лечь должен: по нему тревога людям
// и счёт пределов. Раньше агент подбирал длину так, что намерение влезало, а
// исход — нет, и пределы и тревоги refused его действий не видели (R2-4).
// Не влезает — текст SQL заменён его SHA-256 (целиком он в намерении), ошибка
// укорочена.
//
// Отказ до базы (частота; роль сервера не своя, P-522) — без намерения,
// ничего не изменил, в счёт не идёт, а агент в цикле повторяет его сколько
// угодно раз: длинный текст SQL в нём — тоже его SHA-256, иначе каждый отказ
// дописывал бы в файл квитанций до мегабайта текста агента с fsync (R2-4
// второго захода).
func outcomeBody(rc Receipt) json.RawMessage {
	body := bodyOf(rc)
	beforeDB := (rc.Outcome == "refused" || rc.Cause == CauseRole) && rc.XID == "" && len(rc.SQL) > maxRefusedSQL
	if len(body) <= gateway.MaxReceiptLen-outcomeEnvelope && !beforeDB {
		return body
	}
	sum := sha256.Sum256([]byte(rc.SQL))
	rc.SQL, rc.Statements, rc.SQLSHA256 = "", nil, hex.EncodeToString(sum[:])
	if r := []rune(rc.Error); len(r) > maxOutcomeError {
		rc.Error = string(r[:maxOutcomeError]) + "…"
	}
	return bodyOf(rc)
}

// outcomeEnvelope — запас на поля квитанции вокруг тела; maxOutcomeError —
// сколько знаков ошибки базы остаётся в укороченном исходе.
const (
	outcomeEnvelope = 4 << 10
	maxOutcomeError = 2000
	// maxRefusedSQL — до этой длины текст SQL отказа до базы лежит в его
	// квитанции целиком.
	maxRefusedSQL = 4 << 10
)
