// Package mcpcore — общее ядро сервера MCP, через который ИИ-агент ходит в
// систему: одно и то же, какая бы система ни стояла за ним. PostgreSQL —
// адаптер internal/mcpserver; другие системы — свои адаптеры (DECISIONS, п. 72).
//
// В ядре — то, что от системы не зависит: протокол MCP (JSON-RPC 2.0 двух
// эпох, rpc.go), вход по сети (Streamable HTTP с токенами агентов, http.go),
// свои квитанции шлюза (receipts.go), состояние шлюза (state.go) — действия
// без исхода и расход агентов — и пределы с замком действий агента
// (ledger.go). У адаптера — то, что знает только система:
// инструменты и их описания, разбор аргументов, исполнение, свои поля в теле
// квитанции.
//
// Одно ядро (Core) — один агент: по stdio — процесс esmcp, по сети — агент
// двери (HTTP). Вызовы одного ядра идут по одному: ни ядро, ни адаптер не для
// одновременных вызовов.
package mcpcore

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"log/slog"
	"sync"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
)

// Adapter — система, в которую агент ходит через ядро.
type Adapter interface {
	// Info — кто отвечает агенту: имя и версия сервера (serverInfo),
	// инструкция модели (instructions), инструменты-действия.
	Info() Info
	// Settings — агент, свои квитанции и пределы. Ядро спрашивает их, когда
	// они нужны, и у себя не копирует: источник один — настройки адаптера.
	Settings() Settings
	// Tools — описания инструментов для tools/list.
	Tools() []map[string]any
	// Call исполняет инструмент name с аргументами args (как их прислал
	// клиент). Ошибка — текст для модели (результат с isError); UnknownTool —
	// ошибка JSON-RPC; ErrCancelled — клиент отказался от вызова (ctx), ответа
	// нет.
	Call(ctx context.Context, name string, args json.RawMessage) (string, error)
	// Idle — соединения с системой нет (дверь закрывает простоявшие, Close).
	Idle() bool
	// Close закрывает соединение с системой; следующий вызов откроет новое.
	Close()
	// Refusal — тело квитанции вызова инструмента tool с аргументами args
	// (как их прислал клиент), который правило не пустило (Config.Rules):
	// то, что агент пытался сделать, — в квитанции отказа, как у вызова,
	// который шёл. Ядро ставит в нём общие поля и исход refused.
	Refusal(tool string, args json.RawMessage) Body
}

// Info — сведения адаптера о себе.
type Info struct {
	Name, Version, Instructions string
	// ActionTools — инструменты-действия: их квитанции идут в счёт пределов
	// (частота, строки окна). Список постоянный: инструмент в нём и тогда,
	// когда агенту он не выдан (у PostgreSQL — undo_apply без хранилища), иначе
	// его действия из окна перестали бы считаться.
	ActionTools []string
	// WriteTools — инструменты, которые меняют систему или готовят изменение
	// (у PostgreSQL — execute, undo_preview, undo_apply): правило с access
	// read их не даёт. UndoTools — откат своего действия агентом (undo_apply):
	// нужно ещё undo в правиле. Прочие инструменты — чтение (п. 118).
	WriteTools, UndoTools []string
	// Ends — чем кончаются действия только в этой системе: исход и причина (у
	// PostgreSQL — escaped). Для показателей (Stats.Expect).
	Ends [][2]string
}

// Settings — агент, его квитанции и пределы, как их задаёт адаптер.
type Settings struct {
	Agent    string // имя агента: в квитанциях, в счёте пределов, в замке действий
	Receipts Receipts
	Limits   Limits
}

// Receipts — свои квитанции шлюза (receipt/v2, DECISIONS, п. 42–43, 47): на
// каждое действие — намерение до изменений в системе и исход после,
// подписанные ключом Key (gateway.Chain: замок цепочки, голова до строки,
// fsync). По файлу после перезапуска находится действие (actions, откат);
// выяснение исходов и пределы — по состоянию шлюза в голове (state.go).
type Receipts struct {
	// Path — файл квитанций. Пусто — квитанции только в памяти (тесты):
	// сборщику брать нечего, счёт — по памяти сеанса, замка нет.
	Path string
	// Head — голова цепочки и состояние шлюза (gateway.Head): там, куда
	// пишет только шлюз (esmcp — рядом с ключом, gateway.DefaultHead).
	// Пусто — Path + ".head" (тесты).
	Head string
	// Key — ключ шлюза (Ed25519); Gateway — имя его цепочки: одна на агента,
	// сеансы агента ведут её по очереди, под flock.
	Key     ed25519.PrivateKey
	Gateway string
}

// Limits — пределы агента, числами: что они значат в системе, ядро не знает.
// 0 — без предела.
type Limits struct {
	// MaxRows — строк одного чтения: его держит адаптер; 0 — его значение
	// по умолчанию.
	MaxRows          int
	ActionsPerMinute int // действий в минуту
	RowLimit         int // строк одного действия
	// WindowRows — строк всех действий агента за Window.
	WindowRows int
	Window     time.Duration
	// LogReads — квитанция о каждом чтении; ReadRows, ReadBytes — сколько строк
	// и байт все чтения агента отдают за Window (reads.go).
	LogReads  bool
	ReadRows  int
	ReadBytes int64
	// Approve — действие больше ApproveOver строк идёт только с одобрением
	// человека (approvals.go); иначе ApproveOver ничего не значит.
	Approve     bool
	ApproveOver int
	// ActionTime — сколько может идти одно действие: замок действий агента
	// ждут столько и ещё lockWait (дольше — другое действие зависло). 0 — не
	// задано: только lockWait.
	ActionTime time.Duration
}

// Grant — что правила (internal/policy, DECISIONS, п. 118) дают агенту на
// один вызов: правило, права и пределы.
type Grant struct {
	// Version — отпечаток файла правил; Rule — номер решившего правила, 0 —
	// ни одно не подошло: нельзя ничего. Оба — в квитанцию.
	Version string
	Rule    int
	// Write — можно инструменты Info.WriteTools; Undo — и Info.UndoTools.
	Write, Undo bool
	// Limits — пределы правила; ActionTime — у адаптера.
	Limits Limits
	// Owner — кто отвечает за агента без человека (п. 124): в квитанцию; ""
	// — не назван или за агентом сам человек.
	Owner string
}

// Config — настройки самого ядра.
type Config struct {
	Log *slog.Logger // журнал сервера; nil — никуда
	// Rules — что правила дают агенту сейчас (Grant). Ядро спрашивает их
	// раз на запрос, и весь запрос идёт по этому ответу: правка файла правил
	// действует со следующего вызова, а не посреди действия. nil — правил
	// нет: можно всё, пределы — адаптера (тесты).
	Rules func() Grant
	// Approvals — где решения людей об одобрении действий (approvals.go);
	// nil — одобрять некому, и действие, которому одобрение нужно, не идёт.
	Approvals *Approvals
	// Now — часы: время действия, конверта квитанции, счёта. nil — time.Now.
	Now func() time.Time
	// NewID — номер нового действия. nil — время UTC и 6 случайных байт.
	NewID func() string
	// Kept — квитанция исхода записана в файл: e — что в ней, r — она сама.
	// По нему esmcp зовёт людей о действиях систем, чьих квитанций сборщик ради
	// тревог не читает (1С, HTTP API: P-636, п. 130). Зовётся под замком
	// действий агента: дольше записи строки в файл он занимать не должен. nil —
	// некому.
	Kept func(e Entry, r gateway.Receipt)
	// Stats — счёт вызовов и действий для показателей: один на все ядра
	// процесса. nil — не считается.
	Stats *Stats
}

// Core — ядро одного агента.
type Core struct {
	adapter Adapter
	cfg     Config
	log     *slog.Logger
	// client — clientInfo запроса, который идёт (withClient), а по stdio —
	// последнего запроса или initialize: в квитанции.
	client json.RawMessage
	// via — доверенная служба, назвавшая агента в запросе, который идёт (withVia):
	// в квитанции; "" — вызов со своим токеном. С вызовом, а не с ядром: ядро у
	// человека одно, а зовёт он и из чата, и мимо него.
	via string
	// talk — разговор чата, в котором идёт вызов (withTalk): в квитанции.
	talk talk
	// recent — квитанции сеанса, когда файла квитанций нет: последние 50.
	recent []Entry
	// skips — действия без исхода, о которых это ядро уже спросило зря (паника
	// адаптера, чужое действие): их выясняет следующий запуск, а не каждый
	// вызов (settle.go).
	skips   map[string]bool
	skipsMu sync.Mutex
	// grant — ответ правил на запрос, который идёт (HandleContext); nil —
	// запроса нет.
	grant *Grant
}

// New собирает ядро над адаптером a.
func New(cfg Config, a Adapter) *Core {
	log := cfg.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.NewID == nil {
		cfg.NewID = func() string { return gateway.NewActionID(time.Now()) }
	}
	return &Core{adapter: a, cfg: cfg, log: log}
}

// Client — сведения о клиенте MCP (имя и версия, clientInfo) из последнего
// запроса, где они были; nil — клиент их не присылал.
func (c *Core) Client() json.RawMessage { return c.client }

// Idle — соединения адаптера с системой нет.
func (c *Core) Idle() bool { return c.adapter.Idle() }

// Close закрывает соединение адаптера с системой.
func (c *Core) Close() { c.adapter.Close() }

// now — часы ядра (Config.Now).
func (c *Core) now() time.Time { return c.cfg.Now() }

// Grant — что правила дают агенту: в запросе — тот ответ, по которому он
// идёт, вне запроса — свежий. ok == false — правил нет (Config.Rules nil):
// можно всё, пределы — адаптера.
func (c *Core) Grant() (g Grant, ok bool) {
	if c.cfg.Rules == nil {
		return Grant{}, false
	}
	if c.grant != nil {
		return *c.grant, true
	}
	return c.cfg.Rules(), true
}

// Limits — пределы агента для вызова: по правилу, когда правила есть, иначе
// own — пределы адаптера. Время действия (ActionTime) — всегда адаптера.
// Адаптер зовёт его из Settings.
func (c *Core) Limits(own Limits) Limits {
	g, ok := c.Grant()
	if !ok {
		return own
	}
	lim := g.Limits
	lim.ActionTime = own.ActionTime
	return lim
}

// policyRef — правило вызова для квитанции; nil — правил нет.
func (c *Core) policyRef() *gateway.PolicyRef {
	g, ok := c.Grant()
	if !ok {
		return nil
	}
	return &gateway.PolicyRef{Version: g.Version, Rule: g.Rule}
}

// owner — кто отвечает за агента вызова (Grant.Owner); "" — правил нет или
// не назван.
func (c *Core) owner() string {
	g, _ := c.Grant()
	return g.Owner
}
