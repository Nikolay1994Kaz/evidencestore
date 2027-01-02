// Package view — то, что видит руководитель: запросы сотрудников к моделям
// по квитанциям шлюза (esgate), без хранилища и его ключей. Квитанции
// читаются из файлов шлюза по мере записи, подписи и цепочка сверяются
// открытым ключом шлюза: подделанную или выброшенную из середины квитанцию
// видно и здесь. Чего отсюда не видно: обрезанного конца файла — это ловят
// хранилище и его метки времени (docs/llm-gateway.md, «For a manager»).
package view

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/prompttext"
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
	Via         string    `json:"via,omitempty"` // доверенная служба (Open WebUI, п. 104), назвавшая сотрудника: запрос пришёл через чат
	// Upstream — куда шлюз отправил запрос (хост); Local — запрос ушёл к
	// локальной модели, и почему: виды находок через запятую или sticky
	// (п. 60). Found — что нашлось и сколько раз, Sticky — не нашлось
	// ничего, но сеанс уже уходил к локальной модели. В Postgres Local —
	// ещё и столбец: по нему отбор и счёт (схема 2). Route — local, cloud
	// (квитанция запроса есть, к локальной модели он не уходил; у квитанций
	// шлюза до 01.12 нет и upstream) или "": квитанции запроса нет.
	//
	// Маршрут шлюза, чья модель стоит на своём сервере (llmgate Route.Local,
	// п. 106), — тоже local, с причиной route: запрос из офиса не выходил.
	// Служебный запрос чата, который шлюз отправил к локальной модели
	// маршрута (task в квитанции, п. 108), — local с причиной task. Запрос,
	// ушедший к ней потому, что облако не отвечало (Down), — с причиной down.
	// Наружу (API страницы) Route уходит как RouteOf: отказ правил —
	// refused.
	Route    string `json:"route,omitempty"`
	Upstream string `json:"upstream,omitempty"`
	Local    string `json:"local,omitempty"`
	Found    []Find `json:"found,omitempty"`
	Sticky   bool   `json:"sticky,omitempty"`
	Down     *Down  `json:"down,omitempty"`
	// Policy — что решили правила шлюза (п. 106); nil — шлюз без правил.
	// GateRoute — маршрут шлюза ("/cloud"; у квитанций до 13.12 — нет),
	// Checked — маршрут проверил запрос на личное и не нашёл.
	Policy    *Policy `json:"policy,omitempty"`
	GateRoute string  `json:"gate_route,omitempty"`
	Checked   bool    `json:"checked,omitempty"`
	// Seen — запрос шёл мимо шлюза (режим наблюдения, п. 119): клиент и его
	// версия, со слов клиента; шлюз знает о запросе по его телеметрии. Found
	// — что нашлось в вопросе, SeenFound — во всём, что клиент отправил
	// модели за вопрос (из квитанции ответа), Calls — сколько запросов к
	// модели он сделал.
	Seen      string `json:"seen,omitempty"`
	SeenFound []Find `json:"seen_found,omitempty"`
	Calls     int    `json:"calls,omitempty"`
	// SeenModel — модель из квитанции ответа (ModelOf): с вопросом Claude Code её не
	// называет (Model).
	SeenModel string `json:"seen_model,omitempty"`
	// SeenBy — чем шлюз видел запрос мимо себя: telemetry (журнал клиента) или
	// browser (расширение браузера, п. 123: Seen — сайт и версия расширения).
	SeenBy string `json:"seen_by,omitempty"`
	// Approval, Sandbox — как Codex был настроен в начале разговора: когда
	// спрашивать человека и что позволено команде без него (п. 131).
	// ToolsMore — вызовов инструментов сверх ToolCalls. Continues — запрос
	// (req), чей вопрос здесь продолжается: человек ответил программе, когда
	// квитанция ответа уже легла.
	Approval  string `json:"approval,omitempty"`
	Sandbox   string `json:"sandbox,omitempty"`
	ToolsMore int    `json:"tools_more,omitempty"`
	Continues string `json:"continues,omitempty"`
	// Exposed — какие виды личного ушли с запросом в облако, через запятую
	// (п. 132): у маршрута нет своей модели, или запрос шёл мимо шлюза. Сколько
	// — в Found (в вопросе) и SeenFound (во всём запросе, с прошлыми ходами и
	// прочитанными файлами). exposedAsk и exposedAll — те же виды по квитанции
	// запроса и ответа порознь: столбцы Postgres.
	Exposed                string `json:"exposed,omitempty"`
	exposedAsk, exposedAll string
	// Labelled — какие виды личного запрос унёс в облако метками, «[ИИН-1]» вместо
	// значения (п. 163), через запятую; сколько — в Found. Restored — сколько меток
	// ответа шлюз заменил значениями в том, что получил клиент: в Answer они — метки.
	// Withheld — найденного меткой не закрыть, а своей модели у маршрута нет: запрос
	// никуда не ушёл (Found — что нашлось).
	Labelled string `json:"labelled,omitempty"`
	Restored int64  `json:"restored,omitempty"`
	Withheld bool   `json:"withheld,omitempty"`
	// Files — файлы, которые человек приложил на сайте (из браузера).
	Files []File `json:"files,omitempty"`
	// Client, ClientVersion — программа отправителя (п. 124): из User-Agent
	// запроса или, у запроса мимо шлюза, из телеметрии. Слова клиента, а не
	// доказательство: так страница и пишет. AgentID — субагент Claude Code (у
	// основного разговора пусто), тоже со слов клиента.
	Client        string `json:"client,omitempty"`
	ClientVersion string `json:"client_version,omitempty"`
	AgentID       string `json:"agent_id,omitempty"`
	// Owner — отправитель — агент без человека, и это тот, кто за него
	// отвечает по списку сотрудников на миг запроса.
	Owner string `json:"owner,omitempty"`
	// Ticket — номер задачи учёта (п. 125) со слов человека; nil — не назван.
	Ticket *Ticket `json:"ticket,omitempty"`
	// Actions — номера действий в базах, результаты которых этот запрос принёс
	// модели (п. 126): действия, которые просила прошлым ответом она же.
	Actions []string `json:"actions,omitempty"`

	Answered   bool      `json:"answered"` // квитанция ответа есть
	AnswerTime time.Time `json:"answer_time,omitzero"`
	Status     int       `json:"status,omitempty"`
	Error      string    `json:"error,omitempty"`
	Answer     string    `json:"answer"`
	AnswerLen  int       `json:"answer_len"`
	ToolUses   []string  `json:"tool_uses,omitempty"`
	// ToolCalls — они же с аргументами, как их записал шлюз (с личным,
	// заменённым видом в скобках; у квитанций до 08.12 — пусто): в списке —
	// начало аргументов, previewLen на все вызовы, в карточке — целиком.
	ToolCalls []ToolCall `json:"tool_calls,omitempty"`
	// AnswerUnparsed — шлюз ответ не разобрал: в квитанции его размер
	// (AnswerBytes) и хэш, а текста нет, и пустой ответ — не «модель
	// промолчала» (P-439).
	AnswerUnparsed bool  `json:"answer_unparsed,omitempty"`
	AnswerBytes    int64 `json:"answer_bytes,omitempty"`
	// AnswerNote — шлюз дописал в конец ответа пометку «ответила наша
	// модель» (P-795): сотрудник видел ответ с ней, а в квитанции — ответ
	// модели, как он пришёл.
	AnswerNote bool   `json:"answer_note,omitempty"`
	Stop       string `json:"stop,omitempty"`
	TokensIn   int64  `json:"tokens_in,omitempty"`
	TokensOut  int64  `json:"tokens_out,omitempty"`
	// TokensCache — токены входа, прочитанные из кэша модели и записанные в
	// него. У Anthropic в TokensIn их нет, у OpenAI — уже есть.
	TokensCache int64 `json:"tokens_cache,omitempty"`
	// Estimated — модель токенов не назвала, и это прикидка шлюза по длине текста; Uncounted —
	// не назвала, а прикидывать он ещё не умел (до п. 173). Столбцов для них в базе нет.
	Estimated bool `json:"tokens_estimated,omitempty"`
	Uncounted bool `json:"tokens_unknown,omitempty"`
	// CostMicros — во что запрос обошёлся, в миллионных доллара США, по
	// подсчёту клиента (только у запросов мимо шлюза).
	CostMicros int64 `json:"cost_usd_micros,omitempty"`
	Millis     int64 `json:"ms,omitempty"`
	// First — через сколько миллисекунд начался ответ, Waited — сколько из них запрос ждал
	// своей очереди к локальной модели (llmgate, turn.go). Оба — от прихода запроса, как
	// Millis; в столбцах базы их нет, карточка берёт их из квитанций.
	First    int64 `json:"first_ms,omitempty"`
	Waited   int64 `json:"waited_ms,omitempty"`
	Complete bool  `json:"complete,omitempty"`

	// Intact — подписи и сцепка обеих квитанций целы.
	Intact  bool   `json:"intact"`
	Problem string `json:"problem,omitempty"`

	reqAt, respAt place
	// reqOK, respOK — квитанция запроса и ответа, что в строке, цела: не
	// целая её больше не заменяет (P-715).
	reqOK, respOK bool
}

// Ticket — номер задачи запроса, как его записал шлюз (llmgate.TicketNote): By
// — text (назван в самом запросе) или session (раньше в том же сеансе, запросом
// Req). Это слова человека, а не учёта задач: так страница и пишет.
type Ticket struct {
	ID  string `json:"id"`
	By  string `json:"by"`
	Req string `json:"req,omitempty"`
}

// place — где в файле лежит строка квитанции: целиком текст читается
// оттуда, когда запрос открывают. Файл — по его состоянию чтения, а не по
// имени: шлюз поворачивает файл квитанций (шаг 2.4), и под прежним именем
// уже другой файл, а повёрнутый узнаётся по номеру под новым (pollFile).
type place struct {
	file *fileState
	off  int64
	n    int
	hash string
}

// path — где файл лежит сейчас, как его последний раз видели. Под ix.mu.
func (p place) path() string {
	if p.file == nil {
		return ""
	}
	return p.file.Path
}

// Detail — запрос с целыми текстами из квитанций.
type Detail struct {
	Entry
	Prompt string `json:"prompt"` // весь текст запроса, как его записал шлюз
	Full   string `json:"answer_full"`
	Note   string `json:"note,omitempty"` // почему целого текста нет
	// Cause — у запроса, ушедшего к локальной модели по сеансу (sticky):
	// последний запрос того же сеанса до него, где личное нашлось. У ушедшего
	// потому, что облако не отвечало, — попытка в облако (Down.Of) или, у
	// разговора, который уже у локальной модели (Down.Sticky), — запрос, с
	// которым он к ней попал.
	Cause *Cause `json:"cause,omitempty"`
	// Instead — у запроса, на который облако не ответило: запрос, на который
	// вместо него ответила локальная модель.
	Instead *Cause `json:"instead,omitempty"`
	// Acts — действия в базах по номерам Actions, те, чьи квитанции страница
	// прочла и смотрящему видны (ставит сервер).
	Acts []Action `json:"acts,omitempty"`
}

// ToolCall — вызов инструмента, который попросила модель: имя и аргументы
// (JSON у функций); ArgsCut — шлюз их обрезал. Verdict — кто вызов пропустил
// или запретил, OK — удался ли он, Error — вид ошибки: со слов клиента, у
// запросов мимо шлюза (п. 131); нет — шлюз этого не видел.
type ToolCall struct {
	Name    string   `json:"name"`
	Args    string   `json:"args,omitempty"`
	ArgsCut bool     `json:"args_cut,omitempty"`
	Verdict *Verdict `json:"verdict,omitempty"`
	OK      *bool    `json:"ok,omitempty"`
	Error   string   `json:"error,omitempty"`
}

// Verdict — решение, выполнять ли вызов (llmgate toolVerdict): Decision —
// allowed или denied, By — кто решил: person, settings, reviewer, hook; Keep —
// и на следующие вызовы: session, always; Mode — режим разрешений Claude Code;
// Said — словами клиента.
type Verdict struct {
	Decision string `json:"decision,omitempty"`
	By       string `json:"by,omitempty"`
	Keep     string `json:"keep,omitempty"`
	Mode     string `json:"mode,omitempty"`
	Said     string `json:"said,omitempty"`
}

// previewCalls — вызовы для строки списка: аргументы всех вместе не длиннее
// n байт; обрезанные здесь — с ArgsCut. Целиком они — в карточке.
func previewCalls(calls []ToolCall, n int) []ToolCall {
	if len(calls) == 0 {
		return nil
	}
	out := make([]ToolCall, len(calls))
	for i, c := range calls {
		if len(c.Args) > n {
			c.Args, c.ArgsCut = clip(c.Args, n), true
		}
		n -= len(c.Args)
		out[i] = c
	}
	return out
}

// Policy — что решили правила шлюза о запросе (llmgate PolicyNote): номер
// правила, каким по счёту в сутки был запрос под пределом и сам предел,
// почему запрос не передан (no-rule, limit, tokens, no-tools); Version — отпечаток файла
// правил.
type Policy struct {
	Version string `json:"version"`
	Rule    int    `json:"rule,omitempty"`
	Count   int    `json:"count,omitempty"`
	// Uncounted — шаг задания из чата: под пределом, но не в счёте (п. 157).
	Uncounted int `json:"uncounted,omitempty"`
	Limit     int `json:"limit,omitempty"`
	// Tokens — сколько токенов человек потратил за сутки до этого запроса, TokensLimit —
	// предел правила на них (п. 173).
	Tokens      int64  `json:"tokens,omitempty"`
	TokensLimit int64  `json:"tokens_limit,omitempty"`
	Refused     string `json:"refused,omitempty"`
}

// localRoute — причина в Local у запроса по маршруту к модели на своём
// сервере: он к локальной модели не уводился, он к ней шёл.
const localRoute = "route"

// localTask — причина в Local у служебного запроса чата (заголовок
// разговора, метки, продолжения), который шлюз отправил к локальной модели
// маршрута (п. 108): личного в нём не нашлось, и сеанс он к локальной модели
// не привязывает.
const localTask = "task"

// localDown — причина в Local у запроса, который ушёл к локальной модели
// маршрута потому, что облако не отвечало (п. 148): личного в нём не нашлось.
const localDown = "down"

// Down — облако маршрута не отвечало, и запрос ушёл к локальной модели (llmgate
// DownNote): Why — почему оно считалось недоступным (unreachable, «status 529»),
// Of — попытка этого же запроса в облако, Sticky — разговор агента уже у
// локальной модели и остаётся у неё.
type Down struct {
	Why    string `json:"why,omitempty"`
	Of     string `json:"of,omitempty"`
	Sticky bool   `json:"sticky,omitempty"`
}

// refusedError — исход запроса, который правила шлюза не пустили (llmgate
// refuseByRules).
const refusedError = "refused"

// Find — вид находки и сколько раз он нашёлся в запросе.
type Find struct {
	Kind string `json:"kind"`
	N    int    `json:"n"`
}

// Cause — запрос, с которым связан открытый: из-за которого сеанс держится у
// локальной модели, попытка в облако перед ним или ответ локальной модели вместо
// него (Detail).
type Cause struct {
	Req   string    `json:"req"`
	Time  time.Time `json:"time"`
	Local string    `json:"local"`
	Text  string    `json:"text"`
}

// Routes — сколько запросов отбора ушло в облако и сколько к локальной
// модели, сколько не пропустили правила шлюза (п. 106: никуда не ушли);
// Why — по каким причинам ушли к локальной (запрос с двумя видами находок —
// в счёте обоих), чаще первыми. Exposed — сколько из ушедших в облако ушло с
// личным, ExposedWhy — с каким (п. 132); Labelled и LabelledWhy — то же о личном,
// которое ушло туда метками (п. 163).
type Routes struct {
	Cloud      int    `json:"cloud"`
	Local      int    `json:"local"`
	Refused    int    `json:"refused"`
	Why        []Find `json:"why"`
	Exposed    int    `json:"exposed"`
	ExposedWhy []Find `json:"exposed_why"`

	Labelled    int    `json:"labelled"`
	LabelledWhy []Find `json:"labelled_why,omitempty"`
}

// UserStats — сотрудник за всё прочитанное.
type UserStats struct {
	User string `json:"user"`
	// Department — отдел из списка сотрудников (ставит сервер); "" — без
	// отдела или без списка. Owner — кто отвечает за агента без человека, по
	// списку сейчас (тоже сервер).
	Department string         `json:"department,omitempty"`
	Owner      string         `json:"owner,omitempty"`
	Requests   int            `json:"requests"`
	Errors     int            `json:"errors"`
	TokensIn   int64          `json:"tokens_in"`
	TokensOut  int64          `json:"tokens_out"`
	First      time.Time      `json:"first"`
	Last       time.Time      `json:"last"`
	Models     map[string]int `json:"models"`
	// Silent — человеку можно к шлюзу, а запросов от него нет: ни одного
	// (Requests 0) или столько дней подряд, сколько велят настройки.
	// TokenExpired — срок его токена вышел: войти ему не с чем. Ставит сервер
	// по списку сотрудников (silent.go).
	Silent       bool `json:"silent,omitempty"`
	TokenExpired bool `json:"token_expired,omitempty"`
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
	Receipts  int       `json:"receipts"`   // строк в файлах квитанций
	Requests  int       `json:"requests"`   // строк списка
	NotIntact int       `json:"not_intact"` // строк, которые не целы
	Store     string    `json:"store"`      // где список: memory или postgres
	Since     time.Time `json:"since"`      // время самого раннего запроса, о котором список знает
	Last      time.Time `json:"last,omitempty"`
	Read      time.Time `json:"read"`
	Problems  []Problem `json:"problems,omitempty"`
	// Restored — сервер подняли из копии: последний раз.
	Restored *Restore `json:"restored,omitempty"`
	// Tickets — в списке есть запросы с номером задачи: по нему страница
	// показывает вкладку задач.
	Tickets bool `json:"tickets,omitempty"`
	// Settings — есть записи о смене правил и людей, и смотрящему они видны: вкладка
	// «Правила и люди».
	Settings bool `json:"settings,omitempty"`
}

// Index — запросы из файлов шлюза. Poll дочитывает новое.
type Index struct {
	cfg Config

	mu      sync.RWMutex
	files   []*fileState
	tracker *gateway.ReceiptTracker
	byReq   map[string]*Entry
	entries []*Entry
	users   map[string]*UserStats
	// carried — номер действия в базе → запрос, который первым принёс модели
	// его результат; ticketed — сколько запросов списка с номером задачи.
	carried   map[string]*Entry
	ticketed  int
	settings  []Settings // смены правил и людей, по порядку файлов (settings.go)
	receipts  int
	notIntact int
	problems  []Problem
	restored  *Restore
	last      time.Time
	read      time.Time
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
	return &Index{cfg: cfg, tracker: gateway.NewReceiptTracker(cfg.Keys), byReq: map[string]*Entry{}, users: map[string]*UserStats{}, carried: map[string]*Entry{}}, nil
}

// Poll дочитывает файлы: новые строки, новые файлы. Файлы читаются от
// старых к новым, чтобы цепочка шла по порядку.
func (ix *Index) Poll() error {
	paths, err := listFiles(ix.cfg.Files)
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

// pollFile дочитывает один файл. Файл узнаётся по самому файлу, а не по
// имени (match): повёрнутый (переименованный) файл второй раз не читается, а
// новый файл под прежним именем читается с начала.
func (ix *Index) pollFile(path string) error {
	f, id, head, size, err := openReceipts(path)
	if err != nil {
		return fmt.Errorf("view: %w", err)
	}
	// Файл не держится открытым: на Windows открытый файл не дал бы шлюзу
	// или администратору его переименовать.
	defer f.Close()
	ix.mu.Lock()
	fs := match(ix.files, id, head)
	if fs == nil {
		fs = &fileState{ID: id, Head: head}
		ix.files = append(ix.files, fs)
	}
	fs.Path = path
	if size < fs.Off { // файл обрезан: дальше — с начала
		fs.Off = 0
	}
	from := fs.Off
	ix.mu.Unlock()

	// Строки идут в индекс по одной, под замком на строку: начальное чтение
	// большого файла не держит API и не копит строки в памяти.
	done, err := gateway.ReadLines(f, from, size, func(line []byte, end int64, long bool) {
		ix.mu.Lock()
		defer ix.mu.Unlock()
		if long {
			ix.receipts++
			ix.notIntact++
			ix.problem(Problem{File: path, Seen: ix.cfg.Now(), What: longLine})
			return
		}
		ix.take(line, place{file: fs, off: end - int64(len(line)) - 1, n: len(line)})
	})
	ix.mu.Lock()
	fs.Off = done
	ix.mu.Unlock()
	if err != nil {
		return fmt.Errorf("view: %s: %w", path, err)
	}
	return nil
}

// longLine — строка длиннее любой квитанции.
const longLine = "a line longer than any receipt: not a receipt of the gateway"

// take — одна строка: сверка, разбор, запись в индекс. Под ix.mu. Копия
// уже прочитанной квитанции (тот же хэш) в список и в счёт второй раз не
// идёт: она только не цела (повтор, LinkStale).
func (ix *Index) take(line []byte, at place) {
	if len(bytes.TrimSpace(line)) == 0 {
		return
	}
	c := check(ix.tracker, line)
	ix.receipts++
	if !c.intact {
		ix.notIntact++
		ix.problem(Problem{File: at.path(), Seq: c.v.Seq, Gateway: c.v.Writer, Seen: ix.cfg.Now(), What: c.problem})
	}
	if !c.parsed {
		return
	}
	if c.restored != nil {
		ix.restored = c.restored
	}
	r := c.r
	at.hash = r.Hash
	if r.Time.After(ix.last) {
		ix.last = r.Time
	}
	if b, ok := requestOf(r); ok {
		e := ix.byReq[b.Req]
		if e != nil && e.reqAt.hash == r.Hash {
			return
		}
		if e != nil && !c.intact && e.reqOK {
			// Не целая квитанция о запросе, у которого целая уже есть:
			// строка помечена, а сотрудник, вопрос и маршрут остаются из
			// целой. Иначе строка, дописанная в файл без ключа шлюза,
			// переписывала бы запрос на другого сотрудника, и руководитель
			// его отдела запрос больше не видел (P-715).
			mark(e, c)
			return
		}
		if e == nil {
			e = &Entry{Req: b.Req, Intact: true}
			ix.byReq[b.Req] = e
			ix.entries = append(ix.entries, e)
			ix.trim()
		}
		ix.unlink(e)
		e.setRequest(r, b)
		ix.link(e)
		e.Text = clip(e.Text, previewLen)
		e.reqAt, e.reqOK = at, c.intact
		mark(e, c)
		u := ix.user(r.Action, r.Time)
		u.Requests++
		if e.Model != "" {
			u.Models[e.Model]++
		}
		return
	}
	if b, ok := responseOf(r); ok {
		e := ix.byReq[b.Req]
		if e == nil { // запрос раньше окна чтения или выпал из списка
			ix.user(r.Action, r.Time)
			return
		}
		if e.respAt.hash == r.Hash {
			return
		}
		if !c.intact && e.respOK { // как у запроса: целый ответ не целым не заменить
			mark(e, c)
			return
		}
		e.setResponse(r, b)
		e.Answer = clip(e.Answer, previewLen)
		e.ToolCalls = previewCalls(e.ToolCalls, previewLen)
		e.respAt, e.respOK = at, c.intact
		mark(e, c)
		u := ix.user(r.Action, r.Time)
		u.TokensIn += e.TokensIn
		u.TokensOut += e.TokensOut
		if failed(b) {
			u.Errors++
		}
		return
	}
	if s, ok := settingsOf(r); ok {
		ix.takeSettings(s, c)
	}
}

// mark — квитанция запроса не цела: и строка списка не цела.
func mark(e *Entry, c checked) {
	if !c.intact {
		e.Intact, e.Problem = false, c.problem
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

// trim держит в списке не больше MaxEntries запросов. Под ix.mu. Срез
// сдвигается, а не копируется: на пределе каждый новый запрос копировал весь
// список — 200 000 указателей под замком (P-463). Ушедшие записи из массива
// под срезом стираются, иначе он держал бы их в памяти до своей замены; сам
// массив append заменяет, когда место в нём кончается, и больше списка на
// четверть он не вырастает.
func (ix *Index) trim() {
	if extra := len(ix.entries) - ix.cfg.MaxEntries; extra > 0 {
		for _, e := range ix.entries[:extra] {
			delete(ix.byReq, e.Req)
			ix.unlink(e)
		}
		clear(ix.entries[:extra])
		ix.entries = ix.entries[extra:]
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
	User string
	From time.Time
	To   time.Time
	// Text — в памяти: подстрока текста человека, ответа или вызова
	// инструмента (имя, начало аргументов) без учёта регистра; в Postgres —
	// слова вопроса и ответа с русской морфологией (PG.ListRequests).
	Text   string
	Before string // req: запросы раньше этого (страницы)
	Limit  int
	// Route — local: ушедшие к локальной модели, cloud: в облако, refused:
	// не пропущенные правилами шлюза, exposed: ушедшие в облако с личным, labelled:
	// ушедшие туда с метками вместо личного; "" —
	// все. Why — ушедшие к локальной модели по этой причине (вид находки,
	// sticky, route, task), а при exposed — ушедшие с этим видом личного.
	Route string
	Why   string
	// Session — запросы одного сеанса (его номер даёт клиент, и у двух
	// сотрудников он может совпасть: страница называет и сотрудника); Ticket —
	// запросы одной задачи.
	Session string
	Ticket  string
	// Only — чьи запросы видит тот, кто смотрит (шаг 2.3): nil — всех,
	// иначе только этих сотрудников (пустой — ничьих). Ставит сервер по
	// отделам из списка сотрудников, не адрес запроса.
	Only map[string]bool
}

// RouteOf — куда ушёл запрос: local, cloud, refused — никуда, правила шлюза
// его не пустили, или "" — квитанции запроса нет. Отказ узнаётся по
// квитанции запроса (Policy, в Postgres — столбец refused) и по исходу
// (Error): квитанции ответа могло не лечь, квитанции запроса — не
// прочитаться.
func (e *Entry) RouteOf() string {
	if e.Error == refusedError || e.refusedBy() != "" {
		return "refused"
	}
	return e.Route
}

// ModelOf — модель запроса; у вопроса мимо шлюза, где клиент назвал её только в
// конце, — из квитанции ответа.
func (e *Entry) ModelOf() string { return cmp.Or(e.Model, e.SeenModel) }

// refusedBy — почему правила шлюза не пустили запрос (по квитанции
// запроса) или refusedPrivate; "" — пустили, или шлюз без правил. В Postgres —
// столбец refused.
func (e *Entry) refusedBy() string {
	if e.Withheld {
		return refusedPrivate
	}
	if e.Policy == nil {
		return ""
	}
	return e.Policy.Refused
}

// refusedPrivate — refusedBy запроса с личным, которому некуда идти (Withheld).
const refusedPrivate = "private"

// Значения Query.Route сверх local, cloud и refused: ушли в облако с личным; ушли туда
// с метками вместо него.
const (
	routeExposed  = "exposed"
	routeLabelled = "labelled"
)

// leaked — виды личного, с которыми запрос ушёл в облако или мог уйти: связь
// оборвалась до ответа (P-1068). nil — без личного или не ушёл.
func (e *Entry) leaked() []string { return e.left(e.Exposed) }

// left — виды личного kinds (через запятую), когда запрос ушёл в облако или мог уйти.
func (e *Entry) left(kinds string) []string {
	if kinds == "" || e.RouteOf() != "cloud" || slices.Contains(neverLeft, e.Error) {
		return nil
	}
	return strings.Split(kinds, ",")
}

// neverLeft — исходы, при которых запрос не ушёл (outcome… в internal/llmgate):
// соединения с моделью не было, или шлюз его не отправил.
var neverLeft = []string{errUnreachable, "not-forwarded"}

// setExposed — виды личного, ушедшего в облако, из обеих квитанций.
func (e *Entry) setExposed() {
	kinds := map[string]bool{}
	for _, s := range []string{e.exposedAsk, e.exposedAll} {
		for _, k := range strings.Split(s, ",") {
			if k != "" {
				kinds[k] = true
			}
		}
	}
	e.Exposed = strings.Join(slices.Sorted(maps.Keys(kinds)), ",")
}

// kindsOf — виды находок через запятую, по алфавиту.
func kindsOf(found []Find) string {
	var s []string
	for _, f := range found {
		s = append(s, f.Kind)
	}
	slices.Sort(s)
	return strings.Join(slices.Compact(s), ",")
}

// reasons — причины, по которым запрос ушёл к локальной модели.
func (e *Entry) reasons() []string {
	if e.Local == "" {
		return nil
	}
	return strings.Split(e.Local, ",")
}

// matches — запрос подходит под отбор q (кроме страницы: Before, Limit).
// text — q.Text в нижнем регистре.
func (e *Entry) matches(q Query, text string, route bool) bool {
	switch {
	case q.Only != nil && !q.Only[e.User],
		q.User != "" && e.User != q.User,
		q.Session != "" && e.Session != q.Session,
		q.Ticket != "" && e.ticketID() != q.Ticket,
		!q.From.IsZero() && e.Time.Before(q.From),
		!q.To.IsZero() && !e.Time.Before(q.To),
		text != "" && !strings.Contains(strings.ToLower(e.Text), text) && !strings.Contains(strings.ToLower(e.Answer), text) && !e.called(text):
		return false
	}
	if !route {
		return true
	}
	if q.Route == routeExposed || q.Route == routeLabelled {
		kinds := e.leaked()
		if q.Route == routeLabelled {
			kinds = e.left(e.Labelled)
		}
		return len(kinds) > 0 && (q.Why == "" || slices.Contains(kinds, q.Why))
	}
	if q.Route != "" && e.RouteOf() != q.Route {
		return false
	}
	return q.Why == "" || slices.Contains(e.reasons(), q.Why)
}

// called — text (в нижнем регистре) есть в том, что модель попросила у
// инструментов: в имени инструмента или в аргументах вызова, как они лежат в
// списке (начало, previewLen на все вызовы запроса). Руководитель ищет
// команду — «git push», «rm -rf», имя файла, — а не слова вопроса: до 09.12
// поиск смотрел только вопрос и ответ, и команда, показанная в строке списка,
// им не находилась (P-690).
func (e *Entry) called(text string) bool {
	for _, c := range e.ToolCalls {
		if strings.Contains(strings.ToLower(c.Name), text) || strings.Contains(strings.ToLower(c.Args), text) {
			return true
		}
	}
	for _, name := range e.ToolUses { // квитанции до 08.12: одни имена
		if strings.Contains(strings.ToLower(name), text) {
			return true
		}
	}
	return false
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
		if e := ix.entries[i]; e.matches(q, text, true) {
			out = append(out, *e)
		}
	}
	return out
}

// Routes — куда ушли запросы отбора q (без Route и Why: счёт показывает,
// из чего выбирать).
func (ix *Index) Routes(q Query) Routes {
	text := strings.ToLower(q.Text)
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	var r Routes
	why, exposed, labelled := map[string]int{}, map[string]int{}, map[string]int{}
	for _, e := range ix.entries {
		if !e.matches(q, text, false) {
			continue
		}
		switch e.RouteOf() {
		case "local":
			r.Local++
			for _, k := range e.reasons() {
				why[k]++
			}
		case "cloud":
			r.Cloud++
			if kinds := e.leaked(); len(kinds) > 0 {
				r.Exposed++
				for _, k := range kinds {
					exposed[k]++
				}
			}
			if kinds := e.left(e.Labelled); len(kinds) > 0 {
				r.Labelled++
				for _, k := range kinds {
					labelled[k]++
				}
			}
		case "refused":
			r.Refused++
		}
	}
	r.Why, r.ExposedWhy = sortedFinds(why), sortedFinds(exposed)
	if r.Labelled > 0 {
		r.LabelledWhy = sortedFinds(labelled)
	}
	return r
}

// sortedFinds — счёт по видам, чаще первыми, при равенстве — по имени.
func sortedFinds(m map[string]int) []Find {
	out := []Find{}
	for k, n := range m {
		out = append(out, Find{k, n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].N != out[j].N {
			return out[i].N > out[j].N
		}
		return out[i].Kind < out[j].Kind
	})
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
	s := Status{Receipts: ix.receipts, Requests: len(ix.entries), NotIntact: ix.notIntact, Last: ix.last, Read: ix.read, Tickets: ix.ticketed > 0, Settings: len(ix.settings) > 0,
		Problems: append([]Problem(nil), ix.problems...), Restored: ix.restored, Store: "memory"}
	for _, f := range ix.files {
		s.Files = append(s.Files, f.Path)
	}
	for _, u := range ix.users {
		if !u.First.IsZero() && (s.Since.IsZero() || u.First.Before(s.Since)) {
			s.Since = u.First
		}
	}
	return s
}

// Detail — запрос req с целыми текстами: они читаются из файла по месту
// квитанции и сверяются с её хэшем.
func (ix *Index) Detail(req string) (Detail, bool) {
	ix.mu.RLock()
	e, ok := ix.byReq[req]
	var d Detail
	var reqPath, respPath string
	if ok {
		d.Entry = *e
		reqPath, respPath = e.reqAt.path(), e.respAt.path()
	}
	ix.mu.RUnlock()
	if !ok {
		return Detail{}, false
	}
	var notes []string
	if r, err := readAt(d.reqAt, reqPath); err != nil {
		notes = append(notes, "the request: "+err.Error())
		d.Prompt = d.Text
	} else {
		var b requestBody
		_ = json.Unmarshal(r.Body, &b)
		d.Prompt = b.Prompt
		d.Text = prompttext.Person(b.Prompt)
	}
	if d.Answered {
		if r, err := readAt(d.respAt, respPath); err != nil {
			notes = append(notes, "the answer: "+err.Error())
			d.Full = d.Answer
		} else {
			var b responseBody
			_ = json.Unmarshal(r.Body, &b)
			d.Full, d.ToolCalls = b.Answer, b.ToolCalls
		}
	}
	d.Note = strings.Join(notes, "; ")
	d.Cause, d.Instead = ix.cause(&d.Entry), ix.instead(&d.Entry)
	return d, true
}

// cause — из-за какого запроса e у локальной модели (Detail.Cause). nil — такого
// среди прочитанного нет.
func (ix *Index) cause(e *Entry) *Cause {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	if e.Down != nil && e.Down.Of != "" {
		return causeOf(ix.byReq[e.Down.Of], e)
	}
	if !e.stuck() {
		return nil
	}
	for i := len(ix.entries) - 1; i >= 0; i-- {
		if c := ix.entries[i]; c.Session == e.Session && c.Req != e.Req && !c.Time.After(e.Time) && c.sticks(e.Down != nil) {
			if cause := causeOf(c, e); cause != nil {
				return cause
			}
		}
	}
	return nil
}

// instead — кто ответил вместо облака на запрос e, на который не ответило оно
// (Detail.Instead).
func (ix *Index) instead(e *Entry) *Cause {
	if !e.unanswered() {
		return nil
	}
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	for i := len(ix.entries) - 1; i >= 0; i-- {
		if c := ix.entries[i]; c.Down != nil && c.Down.Of == e.Req {
			if cause := causeOf(c, e); cause != nil {
				return cause
			}
		}
	}
	return nil
}

// causeOf — запрос c для карточки запроса e. Разговор — одного человека: запрос
// другого сотрудника с тем же номером сеанса (его даёт клиент) с этим не связан
// — его могут не показывать тому, кто смотрит (шаг 2.3).
func causeOf(c, e *Entry) *Cause {
	if c == nil || c.User != e.User {
		return nil
	}
	return &Cause{Req: c.Req, Time: c.Time, Local: c.Local, Text: clip(c.Text, causeLen)}
}

// stuck — запрос у локальной модели потому, что там уже был его разговор.
func (e *Entry) stuck() bool {
	return e.Session != "" && (e.Sticky || e.Down != nil && e.Down.Sticky)
}

// sticks — такой запрос оставил свой разговор у локальной модели: в нём нашлось
// личное или (down) облако не отвечало. Маршрут к своей модели и служебные
// запросы чата разговора у неё не оставляют.
func (e *Entry) sticks(down bool) bool {
	if down {
		return e.Down != nil && !e.Down.Sticky
	}
	return e.Local != "" && e.Local != localRoute && e.Local != localTask && e.Local != localDown && !e.Sticky
}

// unanswered — запрос ушёл в облако, и оно на него не ответило: ответить могла
// локальная модель, другим запросом (Down.Of). О перегрузке облако говорит и
// ошибкой внутри ответа со статусом 200 (P-1091).
func (e *Entry) unanswered() bool {
	return e.Route == "cloud" && e.Answered && (e.Error != "" || e.Status >= 400)
}

// errUnreachable — исход запроса, для которого не нашлось соединения с моделью
// (llmgate).
const errUnreachable = "upstream-unreachable"

// causeLen — сколько текста запроса-причины показывает карточка.
const causeLen = 300

// readAt — квитанция на месте at в файле path, если там всё ещё она.
func readAt(at place, path string) (gateway.Receipt, error) {
	if path == "" {
		return gateway.Receipt{}, errors.New("its place in the file is not known")
	}
	f, err := os.Open(path)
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
	Via         string `json:"via"`
	Prompt      string `json:"prompt"`
	PromptCut   bool   `json:"prompt_cut"`
	ToolResults *struct {
		N       int      `json:"n"`
		Actions []string `json:"actions"`
	} `json:"tool_results"`
	Messages int    `json:"messages"`
	Encoding string `json:"encoding"`
	Unparsed bool   `json:"unparsed"`
	Upstream string `json:"upstream"`
	Route    string `json:"route"`
	Local    bool   `json:"local"`
	Checked  bool   `json:"checked"`
	Private  *struct {
		Found   []Find `json:"found"`
		Sticky  bool   `json:"sticky"`
		Refused bool   `json:"refused"`
	} `json:"private"`
	Labelled []Find    `json:"labelled"`
	Task     bool      `json:"task"`
	Waited   int64     `json:"waited_ms"`
	Down     *Down     `json:"down"`
	Policy   *Policy   `json:"policy"`
	Seen     *seenNote `json:"seen"`
	Files    []File    `json:"files"`
	// Exposed — личное в новом тексте запроса, ушедшего в облако как есть.
	Exposed []Find  `json:"exposed"`
	AgentID string  `json:"agent_id"`
	Owner   string  `json:"owner"`
	Ticket  *Ticket `json:"ticket"`
	Client  *struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"client"`
}

// File — файл, приложенный на сайте ИИ (квитанция из браузера): имя,
// найденное в котором скрыто, вид, размер, хэш; Read — его текст проверен.
type File struct {
	Name   string `json:"name"`
	Type   string `json:"type,omitempty"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256,omitempty"`
	Read   bool   `json:"read,omitempty"`
}

// seenNote — запрос шёл мимо шлюза, и шлюз знает о нём по телеметрии клиента
// (llmgate, telemetry.go, п. 119) или по расширению браузера (browser.go,
// п. 123): кто клиент и что нашлось в том, что он отправил модели.
type seenNote struct {
	By        string `json:"by"`
	Client    string `json:"client"`
	Version   string `json:"version"`
	Found     []Find `json:"found"`
	Calls     int    `json:"calls"`
	Model     string `json:"model"`
	Approval  string `json:"approval"`
	Sandbox   string `json:"sandbox"`
	ToolsMore int    `json:"tools_more"`
	Continues string `json:"continues"`
}

type responseBody struct {
	Req       string     `json:"req"`
	Status    int        `json:"status"`
	Error     string     `json:"error"`
	Answer    string     `json:"answer"`
	ToolUses  []string   `json:"tool_uses"`
	ToolCalls []ToolCall `json:"tool_calls"`
	Stop      string     `json:"stop"`
	Usage     *struct {
		In         int64 `json:"in"`
		Out        int64 `json:"out"`
		CacheRead  int64 `json:"cache_read"`
		CacheWrite int64 `json:"cache_write"`
		Estimated  bool  `json:"estimated"`
		Cost       int64 `json:"cost_usd_micros"`
	} `json:"usage"`
	Millis   int64     `json:"ms"`
	First    int64     `json:"first_ms"`
	Complete bool      `json:"complete"`
	Unparsed bool      `json:"unparsed"`
	Bytes    int64     `json:"bytes"`
	Note     bool      `json:"note"`
	Restored int64     `json:"restored"`
	Seen     *seenNote `json:"seen"`
	// Exposed — личное во всём теле запроса, ушедшего в облако как есть;
	// Checked — тело проверено, и личного в нём нет.
	Exposed []Find `json:"exposed"`
	Checked bool   `json:"checked"`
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

// Source — откуда страница берёт запросы: из памяти (Index) или из
// Postgres (PG). Ошибка — только у базы: память не отказывает.
type Source interface {
	ListRequests(q Query) ([]Entry, error)
	ListRoutes(q Query) (Routes, error)
	ListUsers() ([]UserStats, error)
	Summary() (Status, error)
	Open(req string) (Detail, bool, error)
	// Задачи (tickets.go): список, одна задача целиком и запросы, которые
	// принесли модели результаты действий в базах ids.
	ListTickets(q Query) ([]TicketRow, error)
	OpenTicket(q Query) (TicketPage, bool, error)
	ListCarriers(ids []string) (map[string]Carrier, error)
	ListAskers(acts []Loose) (map[string]Carrier, error)
	Question(c Carrier) (*Question, error)
	// Смены правил и людей (settings.go), новые сверху.
	ListSettings() ([]Settings, error)
	// Счёт по людям под отбором — для отчёта (report.go).
	ListPeople(q Query) ([]PersonSum, error)
}

func (ix *Index) ListRequests(q Query) ([]Entry, error) { return ix.Requests(q), nil }
func (ix *Index) ListRoutes(q Query) (Routes, error)    { return ix.Routes(q), nil }
func (ix *Index) ListUsers() ([]UserStats, error)       { return ix.Users(), nil }
func (ix *Index) Summary() (Status, error)              { return ix.Status(), nil }
func (ix *Index) Open(req string) (Detail, bool, error) {
	d, ok := ix.Detail(req)
	return d, ok, nil
}
