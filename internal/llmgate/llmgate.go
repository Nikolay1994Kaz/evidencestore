// Package llmgate — шлюз между клиентами ИИ и API моделей: всё, что сотрудник
// или агент шлёт модели, идёт через него, и каждый запрос ложится квитанцией
// шлюза (receipt/v2) в файл, который читает escollect.
//
// Клиенты — Claude Code (формат Anthropic Messages), Codex и другие клиенты
// OpenAI (Chat Completions, Responses); куда какой запрос идёт, решают маршруты
// (route.go; DECISIONS, пп. 53, 54). Между опознанием отправителя и передачей
// дальше (ServeHTTP) — правила: кому какой маршрут и модель и сколько раз в день
// (rules.go), и проверка личного, которая уводит запрос к модели на сервере
// компании или помечает его (private.go). По содержимому запросу не отказывают.
//
// ЧТО ШЛЮЗ НЕ ТРОГАЕТ. Тело запроса уходит дальше теми же байтами: клиент
// подписывает блоки размышлений и ставит метки кэша по содержимому, и любая
// правка тела ломает их на стороне модели. Заголовки входа (authorization,
// x-api-key, chatgpt-account-id) и все anthropic-* и openai-* идут как
// пришли: при входе по подписке Claude признак OAuth лежит в anthropic-beta,
// а по подписке ChatGPT OpenAI просит шлюзы передавать токен и номер рабочего
// пространства без изменений. Ответ идёт потоком, без накопления: клиент
// читает его по событию и обрывает молчащий поток. Заголовки ответа
// (retry-after, x-should-retry, лимиты) и тела ошибок — как пришли: клиент
// решает по ним, повторять ли запрос.
//
// ЧТО ШЛЮЗ МЕНЯЕТ. Путь: наружу идёт путь из таблицы маршрута, а не тот, что
// прислал клиент. Снимает свой заголовок с именем отправителя (модели он ни к
// чему) и Accept-Encoding: ответ нужен несжатым, иначе его не прочесть на
// лету. Заголовки Forwarded и X-Forwarded-* наружу не идут: адреса машин
// офиса модели знать незачем.
//
// ДВЕ КВИТАНЦИИ НА ЗАПРОС. «request» ложится на диск (fsync) до того, как
// запрос уйдёт наружу: куда, какая модель, новый текст отправителя, размер и
// SHA-256 всего тела. Не легла — запрос не уходит (503): наружу без записи
// ничего. «response» — когда ответ кончился: статус, текст ответа, расход
// токенов, SHA-256 ответа, дошёл ли поток до конца. Упал шлюз между ними —
// исхода нет, а что ушло и от кого, уже записано (то же правило, что у
// намерения и исхода в esmcp, п. 42). Пару связывает req в теле.
//
// ДЕЙСТВИЕ — СОТРУДНИК (п. 54). action обеих квитанций — имя отправителя:
// пакет хранилища по субъекту открывает всё, что спрашивал один сотрудник, и
// ничего чужого. Сеанс клиента — в теле (session).
//
// В квитанции — не весь запрос: клиент каждый раз шлёт всю историю разговора,
// мегабайты, а квитанция — одна запись хранилища. Берётся новый текст
// отправителя и текст ответа, каждый не длиннее MaxText; от остального — счёт
// и SHA-256. Вызовы инструментов, которые попросила модель, — с аргументами
// (команда оболочки, путь файла), обрезанными и с личным, заменённым видом
// (toolCalls). Результаты инструментов (содержимое файлов, которые читал
// агент) в квитанцию не идут: только их число и размер.
//
// ОТПРАВИТЕЛЬ — ПО ЛИЧНОМУ ТОКЕНУ. Токен клиенту задают его настройки
// (ANTHROPIC_CUSTOM_HEADERS у Claude Code, env_http_headers у Codex), а чей он,
// шлюз знает из списка сотрудников (internal/users): там лежат SHA-256 токенов.
// Без списка — только на адресе этой же машины — имя берётся со слов клиента.
package llmgate

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/metrics"
	"github.com/Nikolay1994Kaz/evidencestore/internal/policy"
	"github.com/Nikolay1994Kaz/evidencestore/internal/quietlog"
	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

// Шаги квитанций.
const (
	StepRequest  = "request"
	StepResponse = "response"
)

// Заголовки клиента, которые шлюз читает (все — со слов клиента).
const (
	headerSession  = "X-Claude-Code-Session-Id"
	headerClass    = "X-Claude-Code-Request-Class"
	headerPromptID = "X-Claude-Code-Prompt-Id"
	headerAgentID  = "X-Claude-Code-Agent-Id"
	// Codex шлёт номер разговора в Session-Id (0.172), прежние версии — в
	// session_id: настоящий Codex 0.172 через шлюз оставлял квитанцию без
	// сеанса (проверка клиентами, 01.12).
	headerCodexSession    = "Session-Id"
	headerCodexSessionOld = "Session_id"
	// Open WebUI (DECISIONS п. 105): номер разговора — при
	// ENABLE_FORWARD_USER_INFO_HEADERS; что за служебный запрос (название
	// разговора, теги, подсказки) — свой заголовок подключения с {{TASK}}.
	headerWebUIChat = "X-OpenWebUI-Chat-Id"
	headerWebUITask = "X-OpenWebUI-Task"
)

// webUIPrefix — начало заголовков Open WebUI (в записи net/http): кто
// сотрудник, номер разговора и сообщения, служебный запрос. Дальше шлюза они
// не уходят — ни к модели, ни в облако.
const webUIPrefix = "X-Openwebui-"

const (
	defaultMaxText     = 64 << 10
	maxMaxText         = 128 << 10 // в квитанцию влезают оба текста и после экранирования JSON
	defaultMaxBody     = 40 << 20  // предел API модели — 32 МБ: больший запрос она не примет и сама
	defaultBodyTimeout = 2 * time.Minute
)

// Config — настройки шлюза.
type Config struct {
	// Routes — маршруты шлюза (route.go); esgate без маршрутов в настройках
	// берёт DefaultRoutes.
	Routes []Route
	// ObserveOnly — маршрутов может не быть вовсе: шлюз только принимает журнал
	// клиентов (Telemetry), а к моделям никого не проводит (esme, п. 135).
	ObserveOnly bool
	// UserHeader — заголовок с именем отправителя: так шлюз узнаёт его без
	// списка сотрудников (Users), со слов клиента.
	UserHeader string
	// Users — список сотрудников (internal/users, п. 71): имя отправителя —
	// по его личному токену в TokenHeader, UserHeader не читается. nil — имя
	// из UserHeader.
	Users *users.List
	// TokenHeader — заголовок с личным токеном. Шлюз снимает его до
	// пересылки и без Users: токен не уходит ни к модели, ни в облако.
	TokenHeader string
	// ReceiptsPath, HeadPath, Key, Gateway — файл квитанций, голова цепочки,
	// ключ и имя шлюза (gateway.AppendHead).
	ReceiptsPath string
	HeadPath     string
	Key          ed25519.PrivateKey
	Gateway      string
	// MaxText — сколько байт текста отправителя и текста ответа класть в
	// квитанцию; 0 — 64 КиБ, не больше 128 КиБ.
	MaxText int
	// MaxBody — предел тела запроса; 0 — 40 МиБ.
	MaxBody int64
	// BodyTimeout — сколько ждать тело запроса от клиента; 0 — 2 минуты.
	BodyTimeout time.Duration
	// Transport — чем ходить наружу; nil — свой (без сжатия, прокси из
	// окружения).
	Transport http.RoundTripper
	// Now — часы; nil — time.Now.
	Now func() time.Time
	// Private — проверка личного (private.go): у маршрута с адресом локальной
	// модели (Route.Private) найденное уводит запрос к ней, у прочих в облако
	// — помечается (exposed.go); nil — настройки по умолчанию.
	Private *Private
	// Exposed — тревога: личное ушло в облако (exposed.go). Зовётся по ходу
	// запроса и возвращаться должна сразу. nil — тревог нет. ExposedKinds — о
	// каких видах находок; пусто — обо всех. ExposedEvery — об одном человеке
	// и виде не чаще; 0 — DefaultExposedEvery.
	Exposed      func(Exposure)
	ExposedKinds []string
	ExposedEvery time.Duration
	// RotateBytes — до какого размера дорастает файл квитанций, прежде чем
	// шлюз его повернёт (rotate.go); 0 — не поворачивает. Цепочка после
	// поворота идёт от головы: без HeadPath поворота нет.
	RotateBytes int64
	// Collectors — spool_dir сборщиков, которые читают файл квитанций:
	// повёрнутый файл удаляется, когда каждый из них отправил его целиком
	// (Tidy). Пусто — повёрнутые файлы остаются.
	Collectors []string
	// MaxRequests — сколько запросов к модели шлюз ведёт одновременно, от
	// тела в памяти до конца ответа (busy.go); сверх — сразу 503 с
	// Retry-After, без квитанции. 0 — без предела.
	MaxRequests int
	// MaxPerPerson — сколько из них может вести один человек (P-652): сверх —
	// 429 с Retry-After, без квитанции. Иначе один сотрудник занимал все
	// места, не читая ответов. 0 — без предела на человека.
	MaxPerPerson int
	// MaxLocal — сколько запросов разом шлюз шлёт одной своей модели (turn.go);
	// остальные ждут своей очереди, личное — первым. 0 — без предела: сколько пришло.
	// LocalQueue — сколько запросов может ждать; 0 — все, кто дождётся за LocalWait.
	// LocalWait — сколько ждать; 0 — DefaultLocalWait. Не дождался или нет места — 503
	// с Retry-After, без квитанции.
	MaxLocal, LocalQueue int
	LocalWait            time.Duration
	// CloudDown — облако маршрута недоступно дольше минуты или снова отвечает
	// (down.go). Зовётся по ходу запроса и возвращаться должна сразу. nil — не
	// говорить.
	CloudDown func(CloudEvent)
	// Rules — файл правил (internal/policy, rules.go): какие маршруты кому
	// можно и сколько в сутки. Нужен список сотрудников (Users): правила
	// говорят о людях из него. nil — правил нет, кому список дал шлюз, тому
	// можно всё.
	Rules *policy.File
	// Location — часы, по которым считаются сутки предела правил; nil —
	// часы машины (time.Local).
	Location *time.Location
	// ChatLanguage — язык коротких слов сотруднику из чата (chatwords.go,
	// п. 109): en, ru. Отказ человеку, которого назвала доверенная служба, —
	// одна понятная фраза, подробности — в журнале и квитанции. "" — прежние
	// подробные слова по-английски. ChatContact — к кому идти: «IT, вн. 204»
	// встаёт после «обратитесь к администратору».
	ChatLanguage, ChatContact string
	// Tickets — приставки номеров задач (ticket.go, п. 125): PAY, CRM. Номер
	// из текста вопроса идёт в квитанции этого запроса и следующих запросов
	// сеанса. Пусто — номеров шлюз не ищет.
	Tickets []string
	// ChatNote — вопрос из чата, который шлюз увёл к локальной модели по
	// личному, по сеансу или потому, что облако недоступно, получает в конце
	// ответа пометку «ответила наша модель» на языке ChatLanguage (нет —
	// по-английски); квитанция ответа — ответ модели без неё и note (п. 109,
	// P-795).
	ChatNote bool
	// ChatAgents — помощники чата, которые ходят в базы (chatagent.go, п. 157):
	// вопрос такому, у которого чат не подключил ни одной базы, модели не уходит.
	// Нужны правила (Rules): отказ лежит в квитанции рядом с ними.
	ChatAgents []ChatAgent
	// ChatSteps — сколько запросов чата с результатами инструментов на каждый вопрос
	// человека не идут в счёт предела правил; 0 — в счёт идёт каждый.
	ChatSteps int
}

// Gateway — обработчик HTTP шлюза.
type Gateway struct {
	cfg   Config
	log   *slog.Logger
	proxy *httputil.ReverseProxy
	// routes — маршруты по отрезку пути; routeList — их список для отказов.
	routes    map[string]*Route
	routeList string
	// privacy — проверка личного; nil — ни один маршрут её не просит.
	privacy *privacy
	// clouds — отвечают ли облака маршрутов (down.go).
	clouds *clouds
	// memory — какие разговоры остаются у своей модели, на диске (memory.go); nil — головы
	// цепочки нет, и помнит о них только процесс.
	memory *memory
	// wire — соединения с моделями, облаком и своей (wire.go).
	wire *wire
	// args — чем личное в аргументах вызовов инструментов заменяется видом
	// перед квитанцией: у каждого ответа, куда бы ни ушёл запрос (настройки
	// Config.Private, без них — DefaultFinds).
	args *scanner
	// tickets — номера задач (ticket.go); nil — приставок в настройках нет.
	tickets *tickets

	// Квитанции пишутся по одной: AppendHead держит замок файла, но голову
	// цепочки двум записям одного процесса вести незачем.
	mu sync.Mutex
	// owed — квитанции ответа, которые не легли (диск полон или отказал):
	// они ложатся первыми при следующей квитанции и при остановке (Wait).
	// owedBytes — их размер. Под mu.
	owed      []owedOutcome
	owedBytes int
	// rotateErr — почему не вышел последний поворот файла квитанций: та же
	// причина в журнал второй раз не пишется. Под mu.
	rotateErr string
	// tidy — что чистка повёрнутых файлов уже сказала в журнал (Tidy).
	tidy tidyState
	// perPerson — сколько мест держит каждый человек (MaxPerPerson), под perMu.
	perMu     sync.Mutex
	perPerson map[string]int
	// slots — места для запросов к модели (MaxRequests); nil — без предела.
	// busy — отказы за предел (busy.go). stats — счёт для показателей
	// (metrics.go).
	slots chan struct{}
	busy  busyState
	// turns — очередь к каждой своей модели, по её адресу (turn.go); nil — без предела.
	// fullTurns — строки журнала о тех, кому места не нашлось; stall — stallAfter, grace —
	// graceAfter.
	turns        map[string]*turns
	fullTurns    quietLog
	stall, grace time.Duration
	// strangers — строки журнала о тех, кого шлюз не знает, turnedAway — о тех, кого
	// знает и не пускает: чужие своих не прячут (busy.go).
	strangers, turnedAway quietLog
	// badGroups — строки журнала о группах, которые служба назвала, а шлюз
	// не принял (vouched).
	badGroups quietLog
	stats     stats
	// counts — счёт запросов под пределом правил (rules.go); loc — часы
	// суток предела.
	counts dayCounts
	loc    *time.Location
	// chat — слова отказа сотруднику из чата (ChatLanguage); nil — прежние.
	// noteWords — слова пометки в ответе своей модели (ChatNote); nil —
	// пометки нет.
	chat, noteWords *chatWords
	// agentWords — слова о помощнике без баз (ChatAgents): язык — тот же, без
	// ChatLanguage — английский.
	agentWords *chatWords
	// Идущие запросы: остановка ждёт их квитанций ответа (Wait).
	inflight sync.WaitGroup
	// tel — вопросы, о которых шлюз знает по телеметрии клиента
	// (telemetry.go): запрос шёл мимо шлюза.
	tel telemetry
	// exposed — о каком личном, ушедшем в облако, уже была тревога; scans —
	// места для проверки тел в стороне, bigScans — большое тело проверяется
	// одно (exposed.go).
	exposed  exposures
	scans    chan struct{}
	bigScans sync.Mutex
	// reads — места для тел телеметрии и расширения браузера (readSlots).
	reads readSlots
}

// owedOutcome — квитанция ответа, которая не легла в файл.
type owedOutcome struct {
	user, req string
	at        time.Time
	body      []byte
}

// maxOwed — сколько байт квитанций ответа шлюз держит, пока файл их не
// примет. Пока файл квитанций не принимает строк, новые запросы получают
// отказ, и копят долг только запросы, которые уже шли.
const maxOwed = 64 << 20

// Wait ждёт, пока идущие запросы кончатся и их квитанции ответа лягут на
// диск, и кладёт квитанции ответа, которые не легли раньше; не легли и
// теперь — называет их в журнале: их квитанции запроса остаются одни.
// Зовётся после остановки сервера: новых запросов уже нет.
func (g *Gateway) Wait() {
	g.Stop()
	g.inflight.Wait()
	// Вопросы, о которых шлюз знает по телеметрии, кончаются здесь: ответ на
	// них уже пришёл клиенту мимо шлюза.
	g.closeAll()
	g.mu.Lock()
	defer g.mu.Unlock()
	g.payOwed()
	for _, o := range g.owed {
		g.log.Error("a response receipt could not be written before the gateway stopped: its request receipt stands alone", "user", o.user, "req", o.req)
	}
}

// New проверяет настройки и собирает шлюз.
func New(cfg Config, log *slog.Logger) (*Gateway, error) {
	var err error
	if len(cfg.Routes) > 0 || !cfg.ObserveOnly {
		if cfg.Routes, err = CheckRoutes(cfg.Routes); err != nil {
			return nil, err
		}
	}
	if !validHeaderName(cfg.UserHeader) {
		return nil, fmt.Errorf("llmgate: user header %q is not a header name", cfg.UserHeader)
	}
	if reservedHeader(cfg.UserHeader) {
		return nil, fmt.Errorf("llmgate: user header %q is a header the model API or the client owns: the gateway removes its own header before forwarding", cfg.UserHeader)
	}
	switch {
	case cfg.TokenHeader == "" && cfg.Users != nil:
		return nil, errors.New("llmgate: a users list needs a token header")
	case cfg.TokenHeader == "":
	case !validHeaderName(cfg.TokenHeader):
		return nil, fmt.Errorf("llmgate: token header %q is not a header name", cfg.TokenHeader)
	case reservedHeader(cfg.TokenHeader):
		return nil, fmt.Errorf("llmgate: token header %q is a header the model API or the client owns: the gateway removes its own header before forwarding", cfg.TokenHeader)
	case strings.EqualFold(cfg.TokenHeader, cfg.UserHeader):
		return nil, fmt.Errorf("llmgate: token header %q is the user header", cfg.TokenHeader)
	}
	if cfg.ReceiptsPath == "" || len(cfg.Key) != ed25519.PrivateKeySize {
		return nil, errors.New("llmgate: a receipts file and a gateway key are required")
	}
	if !gateway.ValidName(cfg.Gateway) {
		return nil, fmt.Errorf("llmgate: gateway %q: 1 to %d letters, digits and . _ : -", cfg.Gateway, gateway.MaxGatewayName)
	}
	switch {
	case cfg.MaxText == 0:
		cfg.MaxText = defaultMaxText
	case cfg.MaxText < 0 || cfg.MaxText > maxMaxText:
		return nil, fmt.Errorf("llmgate: max_text %d: from 1 to %d bytes", cfg.MaxText, maxMaxText)
	}
	switch {
	case cfg.MaxBody == 0:
		cfg.MaxBody = defaultMaxBody
	case cfg.MaxBody < 0:
		return nil, errors.New("llmgate: max body is negative")
	}
	if cfg.BodyTimeout == 0 {
		cfg.BodyTimeout = defaultBodyTimeout
	}
	if cfg.MaxRequests < 0 || cfg.MaxPerPerson < 0 {
		return nil, errors.New("llmgate: max requests is negative")
	}
	switch {
	case cfg.MaxLocal < 0 || cfg.LocalQueue < 0 || cfg.LocalWait < 0:
		return nil, errors.New("llmgate: the limit of requests to the office's own model is negative")
	case cfg.MaxLocal == 0 && (cfg.LocalQueue != 0 || cfg.LocalWait != 0):
		return nil, errors.New("llmgate: a queue to the office's own model needs its limit of requests: without it nobody waits")
	case cfg.MaxLocal > 0:
		cfg.LocalWait = cmp.Or(cfg.LocalWait, DefaultLocalWait)
	}
	switch {
	case cfg.RotateBytes < 0:
		return nil, errors.New("llmgate: rotate bytes is negative")
	case cfg.RotateBytes > 0 && cfg.HeadPath == "":
		return nil, errors.New("llmgate: rotating the receipts file needs the head of the chain: without it the new file would start a new chain")
	}
	if cfg.Rules != nil {
		if cfg.Users == nil {
			return nil, errors.New("llmgate: rules need a users list: they speak of the people on it, and without it a name is only the client's word")
		}
		if err := RulesCheck(cfg.Routes)(cfg.Rules.Rules()); err != nil {
			return nil, fmt.Errorf("llmgate: rules %s: %w", cfg.Rules.Path(), err)
		}
	}
	if err := CheckChat(cfg.ChatLanguage, cfg.ChatContact); err != nil {
		return nil, fmt.Errorf("llmgate: %w", err)
	}
	if cfg.Location == nil {
		cfg.Location = time.Local
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	for _, k := range cfg.ExposedKinds {
		if !validFind(k) {
			return nil, fmt.Errorf("llmgate: an alert about %q: there is no such kind of find (%s)", k, strings.Join(allFinds, ", "))
		}
	}
	if cfg.ExposedEvery < 0 {
		return nil, errors.New("llmgate: the time between alerts is negative")
	}
	if cfg.ExposedEvery == 0 {
		cfg.ExposedEvery = DefaultExposedEvery
	}
	if log == nil {
		log = slog.Default()
	}
	if cfg.Transport == nil {
		cfg.Transport = NewTransport()
	}
	g := &Gateway{cfg: cfg, log: log, routes: map[string]*Route{}, perPerson: map[string]int{}, loc: cfg.Location, scans: make(chan struct{}, scanSlots()),
		strangers:  quietLog{more: "from senders the gateway does not know were refused or served without a name"},
		turnedAway: quietLog{more: "of senders the gateway knows were refused"},
		badGroups:  quietLog{more: "named groups that are not taken"},
		fullTurns:  quietLog{more: "to the office's own model were refused, for it is busy"},
		stall:      stallAfter,
		grace:      graceAfter,
	}
	g.chat = chatLanguages[cfg.ChatLanguage]
	if g.agentWords = g.chat; g.agentWords == nil {
		g.agentWords = chatLanguages["en"]
	}
	if cfg.ChatNote {
		g.noteWords = g.chat
		if g.noteWords == nil {
			g.noteWords = chatLanguages["en"]
		}
	}
	if cfg.MaxRequests > 0 {
		g.slots = make(chan struct{}, cfg.MaxRequests)
	}
	if servers := ownServers(cfg.Routes); cfg.MaxLocal > 0 && len(servers) > 0 {
		g.turns = map[string]*turns{}
		for _, s := range servers {
			g.turns[s] = newTurns(cfg.MaxLocal, cfg.LocalQueue)
		}
		for i := range g.stats.turns {
			g.stats.turns[i] = metrics.NewBuckets(metrics.Seconds)
		}
	}
	var names []string
	for i := range cfg.Routes {
		r := &cfg.Routes[i]
		g.routes[r.Path] = r
		names = append(names, r.Path)
	}
	g.routeList = strings.Join(names, ", ")
	g.tel.turns, g.tel.talks, g.tel.perUser, g.tel.stop = map[string]*telTurn{}, map[string]telTalk{}, map[string]int{}, make(chan struct{})
	var p Private
	if cfg.Private != nil {
		p = *cfg.Private
	}
	for _, r := range cfg.Routes {
		if r.Private == nil && !r.Labels {
			continue
		}
		if g.privacy, err = newPrivacy(p); err != nil {
			return nil, err
		}
		break
	}
	if g.args, err = newScanner(p); err != nil {
		return nil, err
	}
	g.clouds = newClouds(cfg.Routes)
	if cfg.HeadPath != "" {
		of := map[string]*sticky{markDown: g.clouds.talks}
		if g.privacy != nil {
			of[markPrivate] = g.privacy.sticky
		}
		g.memory = openMemory(cfg.HeadPath+".talks", log, cfg.Now(), of)
	}
	g.wire = newWire(cfg.Transport, log)
	g.proxy = &httputil.ReverseProxy{
		Rewrite:        g.rewrite,
		Transport:      g.wire,
		FlushInterval:  -1, // каждый кусок ответа — клиенту сразу
		ModifyResponse: g.observe,
		ErrorHandler:   g.upstreamFailed,
		ErrorLog:       quietlog.Server(log), // список моделей спрашивают и без имени
	}
	if err := CheckTickets(cfg.Tickets); err != nil {
		return nil, fmt.Errorf("llmgate: %w", err)
	}
	if g.tickets = newTickets(cfg.Tickets); g.tickets != nil {
		n, err := g.restoreTickets()
		if err != nil {
			return nil, fmt.Errorf("llmgate: the task numbers of the sessions were not read from the receipts: %w", err)
		}
		if n > 0 {
			log.Info("the task numbers of the sessions are read from the receipts", "sessions", n)
		}
	}
	if cfg.Rules != nil {
		n, err := g.restoreCounts()
		if err != nil {
			return nil, fmt.Errorf("llmgate: the counts of the rules' limits for today were not read from the receipts: %w", err)
		}
		if n > 0 {
			log.Info("the counts of the rules' limits for today are read from the receipts", "day", g.dayOf(cfg.Now()), "people_routes", n)
		}
	}
	return g, nil
}

// NewTransport — транспорт шлюза к API модели. Сжатие выключено: шлюз читает
// ответ на лету. Прокси — из окружения (HTTPS_PROXY), как у клиента.
//
// HTTP2 — соединение HTTP/2, по которому 15 секунд ничего не приходит,
// проверяется пингом, и без ответа ещё 15 секунд (умолчание Go) закрывается.
// Без этого запрос по соединению, открытому до того, как пропала сеть, висел
// четверть часа — пока не сдастся TCP: сеть молчит, а отказа нет (P-1066). У
// HTTP/1.1 пингов нет, и то же делает TCP: 15 секунд тишины и три пробы по пять
// (P-1130).
func NewTransport() *http.Transport {
	return &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAliveConfig: net.KeepAliveConfig{Enable: true, Idle: 15 * time.Second, Interval: 5 * time.Second, Count: 3}}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          256,
		MaxIdleConnsPerHost:   64,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
		DisableCompression:    true,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		HTTP2:                 &http.HTTP2Config{SendPingTimeout: 15 * time.Second},
	}
}

type (
	exchangeKey struct{}
	targetKey   struct{}
)

// ServeHTTP — один запрос клиента.
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Остановка (Wait) ждёт и запрос, который ещё читает тело или пишет
	// квитанцию запроса: счёт — с первой строки. Add после того, как Wait
	// начал ждать нуля, остановка не видела, и квитанция ответа такого
	// запроса могла не лечь до выхода.
	g.inflight.Add(1)
	defer g.inflight.Done()
	dropNamedInConnection(r.Header)
	t, status, msg := g.match(r.URL.Path, r.Method)
	if status != 0 {
		g.stats.add(&g.stats.refused, whyPath)
	}
	switch status {
	case 0:
	case http.StatusMethodNotAllowed:
		w.Header().Set("Allow", t.ep.method)
		refuse(w, status, "invalid_request_error", msg)
		return
	default:
		refuse(w, status, "not_found_error", msg)
		return
	}
	if t.ep.kind == kindModels {
		g.models(w, r, t)
		return
	}
	who, ok := g.sender(w, r)
	if !ok {
		return
	}
	user, tokenID, via := who.name, who.tokenID, who.via
	// Место — до тела: тело до 40 МиБ ложится в память, и предел держит
	// память шлюза, а не только число соединений.
	if why := g.take(user); why != "" {
		g.refuseBusy(w, why, user, r)
		return
	}
	// Тело держит в памяти и его проверка в стороне (exposed.go): место
	// свободно, когда кончилась и она.
	var scan *bodyScan
	defer func() { g.releaseAfter(scan, user) }()

	body, status, msg := g.readBody(w, r)
	if status != 0 {
		g.stats.add(&g.stats.refused, whyBody)
		g.log.Warn("the request body was not taken", "user", user, "remote", r.RemoteAddr, "status", status, "why", msg)
		typ := "invalid_request_error"
		if status == http.StatusRequestEntityTooLarge {
			typ = "request_too_large"
		}
		refuse(w, status, typ, msg)
		return
	}

	ex := &exchange{
		g:     g,
		req:   newRequestID(),
		user:  user,
		route: t.route.Path,
		api:   t.route.API,
		path:  t.ep.path,
		kind:  t.ep.kind,
		start: g.cfg.Now(),

		session: sessionOf(r.Header),
		agent:   token(r.Header.Get(headerAgentID)),
		class:   classOf(r.Header),
	}
	ex.came = ex.start
	sum := sha256.Sum256(body)
	// Сжатое тело (Content-Encoding) шлюз не распаковывает: уходит как есть, в
	// квитанции — что сжато, размер и хэш.
	enc := encodingOf(r.Header)
	var parsed parsedRequest
	if enc == "" {
		parsed = parseRequest(t.ep.kind, body, g.cfg.MaxText)
	}
	step := via != "" && parsed.step() // шаг задания, а не вопрос человека (chatagent.go)
	ex.stream, ex.model = parsed.Stream, parsed.Model
	ex.sse = parsed.Stream || strings.Contains(r.Header.Get("Accept"), "text/event-stream")
	// Правила — до квитанции запроса, она называет решившее правило. Запрос,
	// который правила не пускают, личного не проверяет: он никуда не уходит.
	pol, d := g.rulesFor(who, &t)
	// Помощник чата без единой своей базы: вопрос модели не уходит (chatagent.go).
	var lost []string
	if a := g.agentOf(r.Header.Get(headerWebUIModel), via); a != nil && pol != nil && pol.Refused == "" && parsed.OK && t.ep.kind == kindChat && chatTask(r.Header) == "" {
		if lost = a.without(body); len(lost) == len(a.Servers) {
			pol.Refused = refusedNoTools
		}
	}
	allowed := pol == nil || pol.Refused == ""
	checked := false
	// Личное — к локальной модели или метками в облако (labels.go): решается до
	// квитанции запроса, она называет, куда запрос ушёл и почему.
	var hid *labelled
	if allowed && g.privacy != nil && (t.route.Private != nil || t.route.Labels) {
		hid, ex.private, ex.echo = g.hide(&t, body, enc, ex)
		checked = ex.private == nil && hid == nil
		if hid != nil && hid.body != nil { // текст квитанции — каким он ушёл, с метками
			p := parseRequest(t.ep.kind, hid.body, g.cfg.MaxText)
			parsed.Text, parsed.TextCut = p.Text, p.TextCut
		}
		if ex.private != nil {
			text := parsed.Text
			if parsed.TextCut {
				// Текст обрезан: найденное на самой границе осталось бы в
				// квитанции своим началом. Замена идёт по тексту с запасом,
				// обрезка — после неё (redactMargin).
				text = parseRequest(t.ep.kind, body, g.cfg.MaxText+redactMargin).Text
			}
			parsed.Text, parsed.TextCut = g.privacy.of(t.route).redactClip(text, parsed.TextCut, g.cfg.MaxText, ex.echo)
		}
	}
	// Увести личное некуда — оно уйдёт в облако, и об этом скажет квитанция
	// (exposed.go). Здесь — только новый текст отправителя. У запроса, который
	// правила не пустили, личное тоже скрыто: он никуда не ушёл, но в журнале
	// остаётся.
	marks := allowed && t.route.Private == nil && !t.route.Labels && g.readsBody(&t, enc)
	var exposed []FindCount
	if marks || !allowed && g.readsBody(&t, enc) {
		text := parsed.Text
		if parsed.TextCut {
			text = parseRequest(t.ep.kind, body, g.cfg.MaxText+redactMargin).Text
		}
		counts := map[string]int{}
		ex.echo = &echo{}
		g.args.count(counts, text, ex.echo)
		exposed = findCounts(counts)
		parsed.Text, parsed.TextCut = g.args.redactClip(text, parsed.TextCut, g.cfg.MaxText, ex.echo)
	}
	// Служебный запрос чата (DECISIONS п. 108) — заголовок разговора, метки,
	// продолжения: Open WebUI называет его класс в X-OpenWebUI-Task. Это не
	// вопрос человека: на маршруте с локальной моделью он уходит к ней, тело —
	// как есть, и в счёт предела не идёт — ни там, ни на маршруте к своей
	// модели. Только у запроса доверенной службы: с личным токеном заголовок —
	// слово клиента. Маршрут без локальной модели шлёт его в облако, и там он
	// в счёте, как всякий запрос туда: иначе предел не держал бы того, что
	// ушло в облако, а текст вопроса, не пропущенного пределом, уходил бы туда
	// в запросе заголовка (Open WebUI шлёт его вместе с вопросом, P-789).
	task := via != "" && chatTask(r.Header) != ""
	ex.task = allowed && task && ex.private == nil && t.route.Private != nil
	// Облако маршрута недоступно (down.go) — туда же. down — почему оно
	// недоступно, когда этот запрос его всё же пробует.
	down := ""
	if allowed && t.route.WhenDown != "" && !ex.local() {
		full := d.PerDay > 0 && g.counts.full(g.dayOf(ex.start), user, t.route.Path, d.PerDay) ||
			g.counts.spentAll(g.dayOf(ex.start), user, t.route.Path, d.TokensPerDay)
		switch to, why := g.firstWay(r.Context(), &t, ex, full); to {
		case nowhere:
			g.log.Warn("a request waited for the model API to answer and went nowhere: the client left or the gateway is stopping", "user", user, "route", t.route.Path)
			refuse(w, http.StatusBadGateway, "api_error", stoppingText)
			return
		case toCloud:
			down, ex.trial = why, why != ""
		}
	}
	// Предел в сутки — у запроса, который уходит к модели маршрута: ушёл к
	// локальной — в счёт не идёт. Предел кончился, пока запрос ждал своей очереди
	// пробовать облако, — своя модель ответит, как и всем. Сутки — те, что идут
	// сейчас: ждать запрос мог и через полночь. Токены (tokens.go) — так же.
	if allowed && pol != nil && !ex.local() && !g.hold(ex, d, pol, body, enc != "") {
		if allowed = false; down != "" {
			ex.down = &DownNote{Why: down}
		} else {
			pol.Refused = refusedTokens
		}
	}
	var took taken
	if allowed && d.PerDay > 0 && !ex.local() && !(task && t.route.Local) {
		today := g.dayOf(g.cfg.Now())
		if step {
			if n, ok := g.counts.step(today, user, t.route.Path, g.cfg.ChatSteps); ok {
				pol.Uncounted, took = n, taken{day: today, step: true}
			}
		}
		if took.day == "" {
			n, ok := g.counts.take(today, user, t.route.Path, d.PerDay)
			switch {
			case ok:
				pol.Count, took = n, taken{day: today}
			case down != "":
				ex.down = &DownNote{Why: down}
				ex.spends.settle(ex.spends.dayOf(), 0) // ответит своя модель
			default:
				pol.Refused = refusedLimit
			}
		}
	}
	if !task {
		ex.lost = lost
		if hid != nil {
			ex.hidden = hid.fresh
		}
		ex.note = g.noteFor(ex, who)
	}
	upstream, send, modelSent := t.route.Upstream.Host, body, ""
	withheld := ex.private != nil && ex.private.Refused
	switch {
	case withheld: // никуда
	case ex.local(): // своя модель видит настоящее
		upstream = t.route.Private.Host
		send, modelSent = forLocal(t.route, body, enc)
	case hid != nil:
		send, ex.labels, ex.labelled = hid.body, hid.book, hid.kinds
		sum = sha256.Sum256(send)
	}
	rb := requestBody{
		Req: ex.req, TokenID: tokenID, Via: via, Email: who.email, Groups: who.groups, GroupIDs: who.groupIDs,
		Owner: who.owner, Client: clientOfAgent(r.Header.Get("User-Agent")),
		Route: t.route.Path, Local: t.route.Local, Checked: checked, Policy: pol,
		API: t.route.API, Upstream: upstream, Path: t.ep.path,
		Model: parsed.Model, ModelSent: modelSent, Stream: parsed.Stream,
		Session:  ex.session,
		Class:    ex.class,
		PromptID: token(r.Header.Get(headerPromptID)),
		AgentID:  ex.agent,
		Ticket:   g.tickets.of(user, ex.session, ex.req, parsed.Said, askerOf(ex.class, ex.agent, task), ex.start),
		Prompt:   parsed.Text, PromptCut: parsed.TextCut,
		Messages: parsed.Messages,
		Encoding: enc,
		Bytes:    int64(len(body)), SHA256: hex.EncodeToString(sum[:]),
		Unparsed: !parsed.OK,
		Private:  ex.private,
		Labelled: ex.labelled,
		Down:     ex.down,
		Task:     ex.task,
	}
	if pol == nil || pol.Refused == "" { // не пущенный правилами никуда не ушёл
		rb.Exposed = exposed
	}
	if ex.labels != nil { // хэш присланного позволил бы подобрать скрытое (P-972)
		rb.Bytes = int64(len(send))
	}
	if parsed.ToolResults > 0 {
		rb.ToolResults = &sizeCount{N: parsed.ToolResults, Bytes: parsed.ToolResultBytes, Actions: parsed.Actions}
	}
	if pol != nil && pol.Refused != "" {
		g.refuseByRules(w, ex, rb, who, pol, &t, lost)
		return
	}
	if withheld {
		g.refuseWithheld(w, ex, rb, who, hid)
		return
	}
	free, ok := g.turn(w, r, &t, ex, who)
	if !ok { // своя модель занята
		g.giveBack(ex, took)
		return
	}
	defer free()
	rb.Waited = ex.waited.Milliseconds()
	if !g.admit(w, ex, rb) {
		g.giveBack(ex, took)
		return
	}
	if marks {
		scan = g.scanBehind(body)
		ex.scan, ex.asked, ex.department, ex.owner = scan, exposed, who.department, who.owner
	}
	if via != "" {
		g.stats.add(&g.stats.vouched, via)
	}
	g.pass(w, r, &t, ex, send)
	if ex.again != "" { // облако не ответило, клиент об этом не знает
		g.fallBack(w, r, &t, ex, rb, body, took, who)
	}
}

// admit кладёт квитанцию запроса — до того, как он уйдёт: не легла — запрос не
// уходит, и клиент получает отказ (false).
func (g *Gateway) admit(w http.ResponseWriter, ex *exchange, rb requestBody) bool {
	written, err := g.receipt(ex.user, StepRequest, ex.start, rb)
	if err == nil {
		return true
	}
	g.stats.add(&g.stats.refused, whyReceipt)
	g.stats.add(&g.stats.unwritten, StepRequest)
	if written {
		// Строка квитанции записана, а дальше отказ: не сбросилась на
		// диск. (Голова цепочки пишется до строки: не записалась она —
		// нет и строки, и запрос просто не передан.) Такой запрос шлюз не передаёт, как
		// и esmcp, — но строка могла лечь, и у неё есть исход «не
		// передан»: одна она читалась бы как запрос, который ушёл, а шлюз
		// упал до ответа.
		g.log.Error("the request receipt was written, but not saved in full: the request is refused and recorded as not forwarded", "user", ex.user, "req", ex.req, "err", err)
		ex.failure = outcomeNotForwarded
		ex.finish()
	} else {
		g.log.Error("the request receipt was not written: the request is refused", "user", ex.user, "err", err)
	}
	refuse(w, http.StatusServiceUnavailable, "api_error", "the gateway could not record the request and did not forward it; try again, and tell your administrator if it repeats")
	return false
}

// pass передаёт запрос, квитанция которого легла, к модели — облака или своей
// (ex.local) — и отдаёт клиенту ответ. send — тело, каким оно уходит. Облако не
// ответило, а шлюз ещё ждёт его (wayOf) — запрос уходит туда снова: это та же
// пара квитанций, исход — последней попытки. ex.again не пуст — ответить своей
// моделью (fallBack).
func (g *Gateway) pass(w http.ResponseWriter, r *http.Request, t *target, ex *exchange, send []byte) {
	ex.to = "cloud"
	if ex.local() || t.route.Local {
		ex.to = "local"
	}
	g.stats.forward(t.route.Path, ex.to)
	if ex.down != nil {
		g.clouds.of[t.route.Path].countMoved(ex.down.Reason())
	}
	ex.sentBody = send
	ctx := context.WithValue(context.WithValue(r.Context(), exchangeKey{}, ex), targetKey{}, t)
	// Исход ложится и тогда, когда передача оборвалась паникой (ReverseProxy
	// так обрывает соединение клиента, если поток ответа порвался).
	defer ex.finish()
	if ex.placed {
		w = &taking{w, http.NewResponseController(w), g.stall}
	}
	for {
		attempt, done := ex.limit(ctx)
		out := r.Clone(attempt)
		// GetBody — для повтора (wire.go): запрос, который HTTP/2 не принял,
		// повторяет сам транспорт, оборвавшийся — wire (P-1067).
		out.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(send)), nil }
		out.Body, _ = out.GetBody()
		out.ContentLength = int64(len(send))
		out.TransferEncoding = nil
		ex.sent = time.Now()
		g.proxy.ServeHTTP(w, out)
		done()
		if ex.again == "" {
			return
		}
		to, why := g.wayOf(r.Context(), t.route, ex.caller(false))
		switch to {
		case toOwn:
			return
		case nowhere:
			ex.again = ""
			refuse(w, http.StatusBadGateway, "api_error", stoppingText)
			return
		}
		g.log.Info("the model API did not take a request: the gateway asks it again", "user", ex.user, "route", ex.route, "model", ex.model, "why", ex.again, "tries", ex.tries, "req", ex.req)
		ex.anew()
		ex.trial = why != "" || ex.slow
	}
}

// forLocal — тело для локальной модели маршрута: под её именем
// (Route.PrivateModel) — клиент назвал модель облака, которой у локальной нет.
// Меняется одно значение "model"; сжатое (enc) и неразобранное тело уходит как
// есть. modelSent — имя, если оно заменено.
func forLocal(r *Route, body []byte, enc string) (send []byte, modelSent string) {
	if r.PrivateModel != "" && enc == "" {
		if b, ok := withModel(body, r.PrivateModel); ok {
			return b, r.PrivateModel
		}
	}
	return body, ""
}

// models — список моделей: идёт к API без квитанций (в нём ничего от
// отправителя нет) и без имени отправителя — клиенты спрашивают его при
// запуске, и не каждый ставит туда свои заголовки. Тела у такого запроса нет.
func (g *Gateway) models(w http.ResponseWriter, r *http.Request, t target) {
	if r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
		refuse(w, http.StatusBadRequest, "invalid_request_error", "a model list request carries no body")
		return
	}
	user := g.nameOf(r)
	if t.stranger = user == ""; t.stranger {
		g.strangers.info(g, "models", "user", user, "route", t.route.Path)
	} else {
		g.log.Info("models", "user", user, "route", t.route.Path)
	}
	if t.route.WhenDown != "" {
		g.modelsOf(w, r, &t)
		return
	}
	g.proxy.ServeHTTP(w, r.Clone(context.WithValue(r.Context(), targetKey{}, &t)))
}

// refuseByRules — запрос, который правила не пускают: квитанция запроса (с
// решением правил и текстом — что человек пытался отправить), квитанция
// ответа с исходом refused и отказ клиенту. Квитанция не легла — отказ всё
// равно: запрос никуда не уходит.
//
// Сотрудник из чата при языке слов (ChatLanguage) получает короткую фразу
// (chatRefusalByRules); подробности — в журнале и квитанции.
func (g *Gateway) refuseByRules(w http.ResponseWriter, ex *exchange, rb requestBody, who person, pol *PolicyNote, t *target, lost []string) {
	why := whyRule
	switch pol.Refused {
	case refusedLimit:
		why = whyLimit
	case refusedTokens:
		why = whyTokens
	case refusedNoTools:
		why = whyNoTools
	}
	g.recordRefusal(ex, rb, why)
	if pol.Refused == refusedNoTools {
		open, shut := who.openTo(lost)
		g.log.Warn("a question to the chat's assistant came without a tool of any of its systems, and is not asked: the model would answer from memory", "user", who.name, "via", who.via,
			"route", ex.route, "no_connection", open, "not_open_to_them", shut, "req", ex.req)
		refuse(w, http.StatusForbidden, "permission_error", g.agentRefusal(who, lost))
		return
	}
	g.log.Warn("a request is refused by the rules", "user", who.name, "via", who.via, "groups", who.groups, "route", ex.route, "why", pol.Refused,
		"rule", pol.Rule, "limit", pol.Limit, "tokens", pol.Tokens, "tokens_limit", pol.TokensLimit, "version", pol.Version[:12], "req", ex.req)
	msg := g.chatRefusalByRules(who, t, pol)
	if msg == "" {
		msg = refusalText(who, ex.route, pol, g.dayOf(ex.start))
	}
	refuse(w, http.StatusForbidden, "permission_error", msg)
}

// recordRefusal — квитанции запроса, который никуда не ушёл: сам запрос и исход
// refused.
func (g *Gateway) recordRefusal(ex *exchange, rb requestBody, why string) {
	g.stats.add(&g.stats.refused, why)
	written, err := g.receipt(ex.user, StepRequest, ex.start, rb)
	if err != nil {
		g.log.Error("the receipt of a refused request was not written in full", "user", ex.user, "why", why, "req", ex.req, "err", err)
	}
	if written {
		ex.failure = "refused"
		ex.finish()
	}
}

// sender — имя отправителя. Со списком сотрудников — по личному токену,
// tokenID — его след для квитанции; без списка — из UserHeader, со слов
// клиента. Токен доверенной службы (Open WebUI) называет не её, а человека из
// её заголовка (vouched); via — имя службы. ok == false — запрос отвергнут,
// ответ отправлен, отказ сосчитан.
//
// Отказ — 403 и без квитанции: запрос наружу не ушёл, а писать на диск по
// слову любого, кто дотянулся до порта, — дать ему заполнить журнал. Не 401:
// 401 клиент примет за отказ своего входа в облако.
func (g *Gateway) sender(w http.ResponseWriter, r *http.Request) (who person, ok bool) {
	if g.cfg.Users == nil {
		if user := r.Header.Get(g.cfg.UserHeader); validUser(user) {
			return person{name: user}, true
		}
		g.stats.add(&g.stats.refused, whySender)
		g.strangers.warn(g, "a request without a sender name is refused", "remote", r.RemoteAddr, "path", r.URL.Path)
		refuse(w, http.StatusForbidden, "permission_error",
			"this gateway needs the sender's name in the "+g.cfg.UserHeader+" header (1 to 128 letters, digits and . _ @ -): ask your administrator for the settings of your AI client")
		return person{}, false
	}
	token := r.Header.Get(g.cfg.TokenHeader)
	p, found := g.cfg.Users.Person(token)
	switch {
	case found && p.Vouches != "":
		return g.vouched(w, r, token, p)
	case found && p.Allowed:
		return person{name: p.Name, department: p.Department, tokenID: users.ID(token), owner: p.Owner}, true
	case token == "":
		g.strangers.warn(g, "a request without a personal token is refused", "remote", r.RemoteAddr, "path", r.URL.Path)
		refuse(w, http.StatusForbidden, "permission_error",
			"this gateway needs your personal token in the "+g.cfg.TokenHeader+" header: if this computer has just been set up, restart it; if not, ask your administrator for the settings of your AI client")
	case !found:
		g.strangers.warn(g, "a request with a token that is not on the users list is refused", "remote", r.RemoteAddr, "path", r.URL.Path)
		refuse(w, http.StatusForbidden, "permission_error",
			"the token in the "+g.cfg.TokenHeader+" header is not on the users list of this gateway: ask your administrator")
	case p.Expired:
		g.turnedAway.warn(g, "a request with a token past its term is refused", "user", p.Name, "ended", p.Expires.Format(time.RFC3339), "remote", r.RemoteAddr, "path", r.URL.Path)
		refuse(w, http.StatusForbidden, "permission_error",
			"the personal token of "+p.Name+" ended at "+p.Expires.Format("2006-01-02 15:04")+": ask your administrator for a new one")
	case p.Orphan:
		// Агент без человека, за которого никто не отвечает (п. 124).
		g.turnedAway.warn(g, "an agent nobody answers for is refused: its owner is not a person on the users list", "user", p.Name, "owner", p.Owner, "remote", r.RemoteAddr, "path", r.URL.Path)
		refuse(w, http.StatusForbidden, "permission_error",
			"nobody answers for the agent "+p.Name+": its owner "+p.Owner+" is not on the users list of this gateway: ask your administrator to name another")
	default:
		g.turnedAway.warn(g, "a person without access to this gateway is refused", "user", p.Name, "remote", r.RemoteAddr, "path", r.URL.Path)
		refuse(w, http.StatusForbidden, "permission_error", p.Name+" may not use this gateway: ask your administrator")
	}
	g.stats.add(&g.stats.refused, whySender)
	return person{}, false
}

// person — отправитель запроса: имя, отдел из списка сотрудников (для групп
// правил), след токена и доверенная служба, назвавшая человека; у человека
// не из списка — почта, которой она его назвала; группы, которыми она его
// назвала, и их номера; у агента без человека — кто за него отвечает (owner).
type person struct {
	name, department, tokenID, via, email, owner string
	groups, groupIDs                             []string
	// access — что ещё открыто человеку, которого назвала служба (users.Entry.Access).
	access []string
}

// vouched — отправитель запроса доверенной службы svc: человек, которого она
// назвала в своём заголовке (users.Vouched: с адреса из её from, email из
// списка, доступ и срок у обоих). tokenID — след токена службы: какой токен
// назвал отправителя. Отказ — 403 с причиной, без квитанции. Токен службы с
// чужого адреса — в журнал как незнакомец (strangers): держатель копии токена
// не служба, и строка на каждый его запрос заполнила бы журнал.
//
// Группы человека (п. 107) — из заголовков службы groups и group_ids, только
// здесь: у запроса с личным токеном их заголовки ничего не значат и снимаются
// (dropVouching). Не приняты (users.NamedGroups: запятая или «%» в названии)
// — человек как без групп, причина — в журнал (badGroups: строк не больше
// quietlog.First в минуту, у службы все её люди).
func (g *Gateway) vouched(w http.ResponseWriter, r *http.Request, token string, svc users.Entry) (who person, ok bool) {
	p, via, err := g.cfg.Users.Vouched(token, r.Header.Get(svc.Vouches), r.RemoteAddr)
	if err == nil {
		who = person{name: p.Name, department: p.Department, tokenID: users.ID(token), via: via}
		if p.Unlisted {
			who.email = p.Email
		} else {
			who.access = p.Access
		}
		if svc.Groups != "" {
			groups, ids, err := users.NamedGroups(r.Header.Get(svc.Groups), r.Header.Get(svc.GroupIDs))
			if err != nil {
				g.badGroups.warn(g, "the groups a service named are not taken: the person is as one without groups", "service", via, "user", who.name, "why", err.Error(), "path", r.URL.Path)
			}
			who.groups, who.groupIDs = groups, ids
		}
		return who, true
	}
	g.stats.add(&g.stats.refused, whyVouch)
	var named, whom string
	if ve := (*users.VouchError)(nil); errors.As(err, &ve) {
		named, whom = ve.Named, ve.Person
	}
	if errors.Is(err, users.ErrNotFrom) {
		g.strangers.warn(g, "the token of a service that vouches for people came from an address not on its from list: whoever holds it is not the service", "service", svc.Name, "remote", r.RemoteAddr, "path", r.URL.Path)
	} else {
		g.turnedAway.warn(g, "a request a service vouched for is refused", "service", svc.Name, "named", named, "user", whom, "why", err.Error(), "remote", r.RemoteAddr, "path", r.URL.Path)
	}
	// Человеку в чате — короткая фраза (ChatLanguage), подробности — в
	// журнале строкой выше.
	msg := g.chatRefusalOfService(err)
	if msg == "" {
		msg = err.Error() + ": ask your administrator"
	}
	refuse(w, http.StatusForbidden, "permission_error", msg)
	return person{}, false
}

// nameOf — имя отправителя для журнала, без отказа: список моделей шлюз
// отдаёт и без него. "" — не назван.
func (g *Gateway) nameOf(r *http.Request) string {
	if g.cfg.Users != nil {
		if name, allowed := g.cfg.Users.Who(r.Header.Get(g.cfg.TokenHeader)); allowed {
			return name
		}
		return ""
	}
	if user := r.Header.Get(g.cfg.UserHeader); validUser(user) {
		return user
	}
	return ""
}

// readBody читает тело запроса целиком: его SHA-256 и текст нужны до
// передачи. status 0 — прочитано.
func (g *Gateway) readBody(w http.ResponseWriter, r *http.Request) (body []byte, status int, msg string) {
	rc := http.NewResponseController(w)
	// Клиент, который тянет с телом, держит соединение не дольше BodyTimeout.
	// Нет у писателя такого срока (тесты) — читаем без него.
	deadline := rc.SetReadDeadline(time.Now().Add(g.cfg.BodyTimeout)) == nil
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, g.cfg.MaxBody))
	if deadline {
		_ = rc.SetReadDeadline(time.Time{})
	}
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		return nil, http.StatusRequestEntityTooLarge, fmt.Sprintf("the request body is larger than %d bytes, the limit of this gateway", g.cfg.MaxBody)
	case err != nil:
		return nil, http.StatusBadRequest, "the request body could not be read"
	}
	return body, 0, ""
}

// rewrite — запрос наружу: базовый адрес API маршрута и путь из его таблицы,
// без своего заголовка и без сжатия. Строка запроса — как у клиента
// (beta=true у Claude Code, client_version у Codex); тело и остальные
// заголовки — тоже; Forwarded и X-Forwarded-* ReverseProxy уже снял.
func (g *Gateway) rewrite(pr *httputil.ProxyRequest) {
	t := pr.In.Context().Value(targetKey{}).(*target)
	pr.Out.URL.Path, pr.Out.URL.RawPath = t.ep.path, ""
	pr.Out.Header.Del(g.cfg.UserHeader)
	pr.Out.Header.Del(g.cfg.TokenHeader)
	pr.Out.Header.Del("Accept-Encoding")
	// По такому заголовку транспорт Go повторяет запрос сам, по каждому
	// соединению из запаса (wire.go). Для API имя строчными буквами — то же.
	for _, h := range []string{"Idempotency-Key", "X-Idempotency-Key"} {
		if v, ok := pr.Out.Header[h]; ok {
			delete(pr.Out.Header, h)
			pr.Out.Header[strings.ToLower(h)] = v
		}
	}
	g.dropVouching(pr.In.Header, pr.Out.Header)
	if ex, _ := pr.In.Context().Value(exchangeKey{}).(*exchange); ex.local() {
		// К локальной модели — без учётных данных клиента (подписка,
		// ключ облака, номер рабочего пространства): ей они ни к чему.
		// Служебный запрос чата (п. 108) и запрос, который облако не
		// приняло (п. 148), — так же, как запрос с личным.
		pr.SetURL(t.route.Private)
		for _, h := range privateDropHeaders {
			pr.Out.Header.Del(h)
		}
		if g.privacy.key != "" {
			pr.Out.Header.Set("Authorization", "Bearer "+g.privacy.key)
		}
		return
	}
	pr.SetURL(t.route.Upstream)
}

// dropVouching снимает с запроса наружу заголовки Open WebUI (кто сотрудник,
// номер разговора, служебный запрос) и заголовки, в которых доверенная служба
// называет человека и его группы, если они у неё свои: email и группы
// сотрудника дальше шлюза не уходят. Снимаются у всех запросов — и с токеном человека: их заголовки
// шлюз не читает и наружу не отдаёт.
func (g *Gateway) dropVouching(in, out http.Header) {
	for k := range out {
		if strings.HasPrefix(k, webUIPrefix) {
			out.Del(k)
		}
	}
	if g.cfg.Users != nil {
		if p, ok := g.cfg.Users.Person(in.Get(g.cfg.TokenHeader)); ok && p.Vouches != "" {
			out.Del(p.Vouches)
			if p.Groups != "" {
				out.Del(p.Groups)
				out.Del(p.GroupIDs)
			}
		}
	}
}

// privateDropHeaders — учётные данные клиента, которые не уходят к локальной
// модели. Api-Key — ключ Azure OpenAI.
var privateDropHeaders = []string{"Authorization", "X-Api-Key", "Api-Key", "Cookie", "Chatgpt-Account-Id",
	"Openai-Organization", "Openai-Project", "X-Goog-Api-Key"}

// observe — ответ модели пошёл: шлюз читает его мимоходом, ничего не меняя.
func (g *Gateway) observe(resp *http.Response) error {
	ctx := resp.Request.Context()
	ex, _ := ctx.Value(exchangeKey{}).(*exchange)
	route := ctx.Value(targetKey{}).(*target).route
	if ex == nil {
		a, _ := ctx.Value(listKey{}).(*listAsk)
		return g.listSaid(route, a, resp)
	}
	if resp.StatusCode == http.StatusSwitchingProtocols {
		return nil
	}
	if !ex.answers() {
		return &wireError{errTrial, brokeOff}
	}
	ex.status = resp.StatusCode
	ex.contentType = clipUTF8(resp.Header.Get("Content-Type"), 128)
	ex.contentEncoding = clipUTF8(resp.Header.Get("Content-Encoding"), 64)
	maxText := g.cfg.MaxText
	if ex.private != nil || ex.scan != nil {
		// Ответ локальной модели и ответ на запрос, который проверяется в
		// стороне: найденное заменяется раньше обрезки (record), поэтому текст
		// берётся с запасом.
		maxText += redactMargin
	}
	ex.watch = newWatcher(ex.kind, resp.Header.Get("Content-Type"), resp.Header.Get("Content-Encoding"), ex.stream, maxText)
	raw := resp.Body
	resp.Body = &watched{rc: raw, ex: ex}
	if ex.local() {
		ex.binds = ex.staying()
	} else if err := g.cloudSaid(route, ex, resp, raw); err != nil {
		return err
	}
	if err := redirected(resp); err != nil {
		return err
	}
	// Значения на место меток (labels_answer.go) и пометка в конце ответа
	// (note.go): тело клиенту меняется, Content-Length — уже не тот. Квитанцию пишет
	// watched — по телу модели, с метками и без пометки.
	for _, change := range []func(*http.Response, *exchange) io.ReadCloser{unlabelled, noted} {
		if body := change(resp, ex); body != nil {
			resp.Body = body
			resp.Header.Del("Content-Length")
			resp.ContentLength = -1
		}
	}
	return nil
}

// movedError — API модели ответил «иди туда» (redirected).
type movedError struct {
	status int
	to     string
}

func (e *movedError) Error() string {
	return fmt.Sprintf("it answered %d and sent the request on to %s, and the gateway does not pass that on: a client that follows it takes the question, the sender's email and the token there. If the address is right, name it as the route's upstream", e.status, e.to)
}

// redirected — ответ API с перенаправлением: ошибка *movedError, иначе nil. Клиенту
// такой ответ не уходит (P-1184): Open WebUI и многие другие идут по нему сами, мимо
// шлюза, и несут чужому серверу весь вопрос, токен и почту сотрудника — всё, что шлюз
// с запроса наружу снимает (rewrite). Сам шлюз туда не идёт: куда уходят вопросы,
// решают его настройки. 304 — не перенаправление.
func redirected(resp *http.Response) error {
	if resp.StatusCode/100 != 3 || resp.StatusCode == http.StatusNotModified {
		return nil
	}
	to := "an address it does not name"
	if u, err := resp.Location(); err == nil {
		to = clipUTF8(u.Scheme+"://"+u.Host+u.EscapedPath(), 200) // без строки запроса: в ней бывают ключи
	}
	return &movedError{resp.StatusCode, to}
}

// upstreamFailed — до модели не дошли, ответа от неё не было или он — «иди туда»
// (redirected).
func (g *Gateway) upstreamFailed(w http.ResponseWriter, r *http.Request, err error) {
	ctx := r.Context()
	ex, _ := ctx.Value(exchangeKey{}).(*exchange)
	list, _ := ctx.Value(listKey{}).(*listAsk)
	var moved *movedError
	if !errors.Is(err, errAgain) {
		kind, t := outcomeUnreachable, ctx.Value(targetKey{}).(*target)
		if errors.As(err, &moved) {
			kind = outcomeRedirected
		} else if cause := context.Cause(ctx); cause != nil && cause != errListLate && cause != errTrial {
			kind = outcomeClientGone // клиент ушёл, не дождавшись заголовков ответа
		} else if ex != nil && ex.left {
			kind = outcomeBrokeOff
		}
		switch {
		case ex == nil:
		case moved != nil:
			ex.failure, ex.watch = kind, nil // ответ был: status — его
		case kind != outcomeClientGone:
			ex.failure, ex.status, ex.watch = kind, 0, nil // заголовки без ответа (begin) — не ответ
		case !ex.left:
			ex.failure = outcomeNotForwarded // ушёл раньше, чем запрос начали отправлять
		case ex.status == 0:
			ex.failure = kind
		}
		// «Иди туда» — не обрыв (faultOf): облако ответило.
		if kind != outcomeClientGone && !ex.local() {
			g.cloudBroke(t.route, ex, faultOf(err))
		}
		const msg = "the request did not get an answer from the model API"
		if t.stranger {
			g.strangers.warn(g, msg, "why", kind, "err", err)
		} else {
			g.log.Warn(msg, "why", kind, "err", err)
		}
	}
	switch {
	case ex != nil && ex.again != "": // дальше решает pass
	case list != nil && list.saved != nil:
		list.saved.write(w)
	case ex != nil && ex.down != nil:
		refuse(w, http.StatusBadGateway, "api_error", g.ownGone(ex))
	case moved != nil:
		refuse(w, http.StatusBadGateway, "api_error", movedText)
	default:
		refuse(w, http.StatusBadGateway, "api_error", unreachableText)
	}
}

// receipt подписывает шаг и кладёт его в файл квитанций (fsync); квитанции
// ответа, которые не легли раньше, ложатся перед ним. action — имя
// отправителя. written — строка квитанции записана в файл и могла лечь:
// AppendHead отвечает ошибкой и тогда, когда строка записана, а сброс на
// диск или голова цепочки не удались (тогда Appended.Line не пуст).
func (g *Gateway) receipt(action, step string, at time.Time, body any) (written bool, err error) {
	raw, err := encodeBody(body)
	if err != nil {
		return false, err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.payOwed()
	return g.appendLocked(action, step, at, raw)
}

// Record кладёт в цепочку шлюза квитанцию не о запросе: о смене правил и списка людей
// (internal/setlog, п. 165). written — строка в файле, даже если сброс на диск не удался.
func (g *Gateway) Record(action, step string, at time.Time, body any) (written bool, err error) {
	if written, err = g.receipt(action, step, at, body); written {
		g.stats.add(&g.stats.recorded, action)
	}
	return written, err
}

// outcome кладёт квитанцию ответа. Не легла (диск полон или отказал) —
// шлюз держит её и кладёт первой при следующей квитанции или при остановке:
// иначе квитанция запроса оставалась одна и читалась как запрос, который
// ушёл, а шлюз упал до ответа, — и тогда, когда запрос не передан
// (проверка ветки, второй заход 30.11: диск, общий у головы и квитанций,
// полон).
func (g *Gateway) outcome(ex *exchange, at time.Time, rb responseBody) {
	raw, err := encodeBody(rb)
	if err != nil {
		g.log.Error("the response receipt was not written", "user", ex.user, "req", ex.req, "err", err)
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.payOwed()
	written, err := g.appendLocked(ex.user, StepResponse, at, raw)
	if !written {
		g.stats.add(&g.stats.unwritten, StepResponse)
	}
	switch {
	case err == nil:
	case written:
		g.log.Error("the response receipt was written, but not saved in full", "user", ex.user, "req", ex.req, "err", err)
	case g.owedBytes+len(raw) <= maxOwed:
		// Своя копия: raw делит память с буфером кодировщика, а он вдвое
		// больше; счёт owedBytes — по тому, что держится на деле.
		g.owed = append(g.owed, owedOutcome{user: ex.user, req: ex.req, at: at, body: bytes.Clone(raw)})
		g.owedBytes += len(raw)
		g.log.Error("the response receipt was not written: the gateway keeps it and writes it before its next receipt", "user", ex.user, "req", ex.req, "err", err)
	default:
		g.log.Error("the response receipt was not written, and the gateway keeps no more of them: its request receipt stands alone", "user", ex.user, "req", ex.req, "err", err)
	}
}

// payOwed кладёт квитанции ответа, которые не легли раньше, по порядку; не
// легла первая — остальные ждут следующей квитанции. Под g.mu.
func (g *Gateway) payOwed() {
	for len(g.owed) > 0 {
		o := g.owed[0]
		written, err := g.appendLocked(o.user, StepResponse, o.at, o.body)
		if !written {
			return
		}
		if err != nil {
			g.log.Error("an earlier response receipt was written, but not saved in full", "user", o.user, "req", o.req, "err", err)
		} else {
			g.log.Info("an earlier response receipt that could not be written is written now", "user", o.user, "req", o.req)
		}
		g.owedBytes -= len(o.body)
		g.owed[0] = owedOutcome{}
		g.owed = g.owed[1:]
	}
}

// appendHead — запись квитанции; тесты подменяют её ошибкой после строки
// (строка легла, а сброс на диск отказал): голова цепочки теперь пишется до
// строки, и её отказом такого уже не получить.
var appendHead = gateway.AppendHead

// appendLocked — одна квитанция в файл. Под g.mu.
func (g *Gateway) appendLocked(action, step string, at time.Time, raw []byte) (written bool, err error) {
	a, err := appendHead(g.cfg.ReceiptsPath, g.cfg.HeadPath, g.cfg.Key, g.cfg.Gateway,
		gateway.Draft{Time: at, Action: action, Step: step, Body: raw})
	g.appended(a)
	if a.Line != nil && err == nil {
		// Квитанция легла целиком: файл кончается целой строкой, и его можно
		// повернуть.
		g.rotateLocked()
	}
	return a.Line != nil, err
}

// encodeBody — тело квитанции: JSON без экранирования HTML (текст людей
// читается как написан).
func encodeBody(body any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(body); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// appended — в журнал шлюза то, что Append сказал о файле квитанций.
func (g *Gateway) appended(a gateway.Appended) {
	if a.TornOwn {
		g.log.Warn("the last receipt of the file had lost its newline (a write cut short): it is closed, and the chain goes on from it", "file", g.cfg.ReceiptsPath)
	}
	if a.Torn {
		g.log.Warn("the last line of the receipts file was torn (a writer died in the middle of it): it is closed and stays as a broken line", "file", g.cfg.ReceiptsPath)
	}
	switch {
	case a.Claimed > 0 && a.Receipt.Seq == 1:
		g.log.Warn("lines of the receipts file claim this gateway, and none is signed with its key: a wrong key, or lines written without it; a new chain is started", "file", g.cfg.ReceiptsPath, "lines", a.Claimed)
	case a.Skipped > 0:
		g.log.Warn("lines of the receipts file are not this gateway's receipts signed with its key: the chain goes on past them", "file", g.cfg.ReceiptsPath, "lines", a.Skipped)
	}
	if a.KeyChanged {
		g.log.Warn("the gateway's chain goes on under a new key", "file", g.cfg.ReceiptsPath)
	}
}

// exchange — один запрос от квитанции запроса до квитанции ответа.
type exchange struct {
	g     *Gateway
	req   string
	user  string
	route string
	path  string
	kind  kind
	model string
	start time.Time
	// came — когда пришёл запрос клиента: start попытки, которую сменила своя
	// модель, раньше её собственного. Столько человек ждёт (stats.answered).
	came time.Time
	// to — куда ушёл запрос: cloud или local; "" — никуда (отказ). api — чей
	// это формат: по нему читают счёт токенов (stats.answered).
	to  string
	api API
	// stream — запрос просил поток: так читается ответ без Content-Type
	// (P-438).
	stream bool
	// sse — то же и у сжатого запроса, со слов заголовка Accept: заголовки ответа
	// приходят раньше самого ответа.
	sse bool
	// private — запрос ушёл к локальной модели, и почему; nil — в облако.
	private *PrivateNote
	// task — служебный запрос чата ушёл к локальной модели маршрута
	// (DECISIONS п. 108): личного в нём не нашлось, заменять в ответе нечего.
	task bool
	// down — запрос ушёл к локальной модели, потому что облако маршрута
	// недоступно (down.go); nil — нет.
	down *DownNote
	// placed — запрос держит место у своей модели, waited — сколько его ждал (turn.go).
	placed bool
	waited time.Duration
	// again — облако не ответило, и почему: клиенту об этом не сказано, дальше
	// решает pass (маршрут с when_down); misses — сколько раз так вышло, missed —
	// когда первый (unsaid).
	again  string
	misses int
	missed time.Time
	// sent — когда ушла попытка, slow — отказ облака шёл долго (downTimes.slow),
	// trial — модель отказывает, а запрос её пробует: у попытки есть срок, и его
	// отмеряет clock (limit).
	sent        time.Time
	slow, trial bool
	clock       *time.Timer
	// tries — сколько раз запрос уходил к модели (wire.go).
	tries int
	// left — запрос начали отправлять: он мог дойти до модели, и когда ответа нет
	// (wire.go). Ни повтор, ни новая попытка (anew) этого не отменяют: первая могла
	// дойти, а вторая — не соединиться.
	left bool
	// hears — маршрут облака, поток которого читается: что с моделью, скажет
	// его начало (look); refused — она отказала. binds — отвечает своя модель, и с
	// первым словом разговор останется у неё (staying).
	hears          *Route
	refused, binds bool
	// note — пометка «ответила наша модель» для конца ответа (noteFor): вопрос
	// из чата, уведённый к локальной модели; "" — пометки нет. noted —
	// пометка ушла клиенту (note.go): так говорит квитанция ответа.
	note  string
	noted atomic.Bool
	// lost — подключения помощника чата, инструментов которых в запросе нет
	// (chatagent.go): о них — тоже в конце ответа.
	lost []string
	// echo — значения, найденные в запросе, ушедшем к локальной модели: их
	// повтор заменяется в тексте ответа и в аргументах вызовов (P-704). У
	// запроса, который проверяется в стороне, — найденные в новом тексте;
	// ответ скрывается по найденным во всём теле (scan.echo).
	echo *echo
	// labels — личное запроса ушло в облако метками (labels.go): по ним ответ
	// клиенту получает значения; nil — меток нет. labelled — что ими закрыто, hidden —
	// виды среди нового: о них — в конце ответа (ChatNote).
	labels   *labelBook
	labelled []FindCount
	hidden   []string
	// scan — проверка тела в стороне (exposed.go); nil — её нет. asked — что
	// нашлось в новом тексте; department, owner — для тревоги.
	scan              *bodyScan
	asked             []FindCount
	department, owner string
	// session, agent, class — сеанс клиента, его субагент и класс запроса, с его
	// слов.
	session, agent, class string
	// spends — место в счёте токенов суток (tokens.go); nil — запрос не в счёте.
	// sentBody — каким тело ушло к модели, packed — оно сжато.
	spends   *spending
	sentBody []byte
	packed   bool

	status  int      // статус ответа модели; 0 — ответа не было
	failure string   // почему ответа не было
	watch   *watcher // что прочитано из ответа
	once    sync.Once

	// Заголовки ответа, по которым watcher выбрал, как читать тело: в журнал
	// шлюза, чтобы unparsed у настоящего API было видно, отчего.
	contentType     string
	contentEncoding string
}

// anew — ответа не было, и запрос уходит к облаку ещё раз.
func (ex *exchange) anew() {
	ex.again, ex.failure, ex.status, ex.watch = "", "", 0, nil
	ex.contentType, ex.contentEncoding = "", ""
	ex.hears, ex.refused = nil, false
}

// caller — что о запросе нужно знать wayOf; full — предел суток исчерпан.
func (ex *exchange) caller(full bool) caller {
	return caller{model: ex.model, talk: stays(ex.kind), count: ex.path == countTokens, full: full,
		tries: ex.misses, missed: ex.missed, quick: ex.again != WhyUnreachable && !ex.slow}
}

// local — запрос идёт к локальной модели маршрута, а не в облако: личное,
// служебный запрос чата или облако недоступно. nil (список моделей) — нет.
func (ex *exchange) local() bool {
	return ex != nil && (ex.private != nil || ex.task || ex.down != nil)
}

// finish кладёт квитанцию ответа: один раз, когда ответ кончился, оборвался
// или его не было. Проверка тела в стороне ещё идёт — квитанция ложится, когда
// она кончится: ответ клиенту этого не ждёт (exposed.go).
func (ex *exchange) finish() {
	ex.once.Do(func() {
		now := ex.g.cfg.Now()
		if ex.watch != nil {
			ex.watch.close()
		}
		if ex.scan.ready(scanGrace) {
			ex.record(now)
			return
		}
		// Остановку (Wait) держит и этот остаток: счёт идущих здесь ещё не
		// ноль — запрос не кончился.
		ex.g.inflight.Add(1)
		go func() {
			defer ex.g.inflight.Done()
			<-ex.scan.done
			ex.record(now)
		}()
	})
}

// record — квитанция ответа, строка журнала и тревога о личном. now — когда
// ответ кончился.
func (ex *exchange) record(now time.Time) {
	g := ex.g
	rb := responseBody{Req: ex.req, Status: ex.status, Error: ex.failure, Millis: now.Sub(ex.start).Milliseconds()}
	if ex.tries > 1 {
		rb.Tries = ex.tries
	}
	if ex.status == 0 && rb.Error == "" {
		rb.Error = "no-response"
	}
	first := time.Duration(-1) // сколько человек ждал начала ответа; меньше нуля — неизвестно
	values := ex.echo
	if ex.scan != nil {
		values = ex.scan.echo
		rb.Exposed = ex.scan.found
		rb.Checked = ex.scan.ok && len(ex.scan.found) == 0 && len(ex.asked) == 0
	}
	if w := ex.watch; w != nil {
		rb.Answer, rb.AnswerCut = w.text.String(), w.text.cut
		if ex.private != nil || ex.scan != nil { // ответ мог повторить личное из запроса
			rb.Answer, rb.AnswerCut = g.args.redactClip(rb.Answer, rb.AnswerCut, g.cfg.MaxText, values)
		}
		rb.ToolUses = w.tools
		rb.ToolCalls = g.toolCalls(w.calls, values)
		rb.Stop = w.stop
		rb.Bytes = w.n
		rb.SHA256 = hex.EncodeToString(w.sum.Sum(nil))
		rb.Complete = w.complete
		rb.Unparsed = w.unparsed
		rb.Note = ex.noted.Load()
		if !w.first.IsZero() {
			ms := w.first.Sub(ex.start).Milliseconds()
			rb.First = &ms
			first = w.first.Sub(ex.came)
		}
		if ex.labels != nil {
			rb.Restored = ex.labels.back.Load()
		}
		if rb.Error == "" {
			rb.Error = w.errType
		}
	}
	rb.Usage = ex.usage()
	if total := ex.spends.settle(g.dayOf(now), rb.Usage.total(ex.api)); total > 0 {
		rb.Spent = &SpentNote{Route: ex.route, Tokens: total}
	}
	g.outcome(ex, now, rb)
	switch { // как в квитанции: один исход, сколько бы раз модель ни спросили
	case ex.status != 0:
		g.stats.answered(ex.route, ex.to, ex.api, ex.status, rb.Usage, first, now.Sub(ex.came))
	case ex.failure == outcomeUnreachable, ex.failure == outcomeBrokeOff:
		g.stats.add(&g.stats.upstream, ex.route)
	}
	found := maxCounts(ex.asked, rb.Exposed)
	g.log.Info("request", "user", ex.user, "route", ex.route, "path", ex.path, "model", ex.model, "status", ex.status,
		"ms", rb.Millis, "waited_ms", ex.waited.Milliseconds(), "bytes", rb.Bytes, "complete", rb.Complete, "unparsed", rb.Unparsed, "private", ex.private.Reasons(), "labelled", reasons(ex.labelled), "exposed", reasons(found), "task", ex.task, "down", ex.down.Reason(),
		"content_type", ex.contentType, "content_encoding", ex.contentEncoding, "req", ex.req)
	if len(ex.labelled) > 0 && ex.left {
		for _, f := range ex.labelled {
			g.stats.add(&g.stats.labelled, f.Kind)
		}
	}
	// Запрос, который не начали отправлять, личного никому не отдал (P-1068).
	if len(found) > 0 && ex.left {
		g.stats.expose(found)
		g.expose(Exposure{At: now, Req: ex.req, User: ex.user, Department: ex.department, Owner: ex.owner, Client: ex.route, Found: found, BrokeOff: ex.failure == outcomeBrokeOff}, ex.session)
	}
}

// toolCalls — вызовы инструментов для квитанции ответа: что модель
// попросила выполнить, с аргументами — руководитель видит команду, а не
// только имя инструмента. Личное в аргументах (ключи, ИИН, номер карты…)
// заменено видом в скобках, «[secret]», и только потом аргументы обрезаны:
// до maxToolArgs у вызова и maxToolArgsTotal у всех вместе (redactClip). e —
// значения запроса, ушедшего к локальной модели (nil — запрос шёл в облако):
// вызов мог повторить их и без того, по чему правило их узнаёт.
func (g *Gateway) toolCalls(calls []*toolCall, e *echo) []toolCallOut {
	var out []toolCallOut
	room := maxToolArgsTotal
	for _, c := range calls {
		args, cut := g.args.redactClip(c.args.String(), c.args.cut, min(maxToolArgs, room), e)
		room -= len(args)
		out = append(out, toolCallOut{Name: c.name, Args: args, ArgsCut: cut})
	}
	return out
}

// watched — тело ответа модели: клиент получает его как есть, а шлюз видит
// каждый прочитанный кусок.
type watched struct {
	rc io.ReadCloser
	ex *exchange
}

func (b *watched) Read(p []byte) (int, error) {
	n, err := b.rc.Read(p)
	if n > 0 {
		w := b.ex.watch
		w.write(p[:n])
		if w.spoke && w.first.IsZero() {
			w.first = b.ex.g.cfg.Now()
		}
		b.ex.look()
	}
	if err == io.EOF {
		b.ex.watch.eof = true
	}
	return n, err
}

func (b *watched) Close() error { return b.rc.Close() }

// requestBody — тело квитанции запроса. Отправитель — в action квитанции.
type requestBody struct {
	Req string `json:"req"`
	// TokenID — отправителя назвал его личный токен (Config.Users): начало
	// token_sha256 токена в списке сотрудников (users.ID). Нет — имя со слов
	// клиента (Config.UserHeader).
	TokenID string `json:"token_id,omitempty"`
	// Via — отправителя назвала доверенная служба (Open WebUI) с токеном
	// TokenID: её имя в списке сотрудников.
	Via string `json:"via,omitempty"`
	// Email — почта, которой служба назвала человека не из списка (у неё
	// domain, п. 107): его имя — почта до @, и почта говорит, чей это ящик.
	// У человека из списка почта — в списке.
	Email string `json:"email,omitempty"`
	// Groups — группы, которыми служба назвала человека (её заголовок
	// groups, раскодирован), GroupIDs — их номера там же и в том же порядке
	// (users.NamedGroups). Нет — групп служба не назвала, или их не
	// приняли: причина в журнале, человек — как без групп.
	Groups   []string `json:"groups,omitempty"`
	GroupIDs []string `json:"group_ids,omitempty"`
	// Owner — отправитель — агент без человека (ночной скрипт), и это тот,
	// кто за него отвечает по списку сотрудников (п. 124). Нет — человек.
	Owner string `json:"owner,omitempty"`
	// Client — программа отправителя и её версия из User-Agent (client.go):
	// слова клиента, а не доказательство. Нет — запрос без User-Agent или
	// имени в нём не разобрать; у запроса мимо шлюза программа — в Seen.
	Client *ClientNote `json:"client,omitempty"`
	// Route — маршрут шлюза: "/local". Local — его модель на своём сервере
	// (Route.Local): запрос из офиса не выходил.
	Route string `json:"route"`
	Local bool   `json:"local,omitempty"`
	// Checked — маршрут проверил запрос на личное и не нашёл: в облако ушло
	// проверенное (или запрос упёрся в предел правил — проверка идёт до
	// него). Нет — проверки не было (у маршрута её нет, или ни одно правило
	// запрос не пустило), или найденное ушло к локальной модели (Private).
	Checked bool `json:"checked,omitempty"`
	// Policy — что решили правила (rules.go); нет — шлюз без правил.
	Policy   *PolicyNote `json:"policy,omitempty"`
	API      API         `json:"api"`      // формат: anthropic, openai
	Upstream string      `json:"upstream"` // куда ушёл запрос: хост API
	Path     string      `json:"path"`     // путь у API
	Model    string      `json:"model,omitempty"`
	Stream   bool        `json:"stream,omitempty"`
	Session  string      `json:"session,omitempty"`   // сеанс клиента — со слов клиента
	Class    string      `json:"class,omitempty"`     // main, subagent, compaction, auxiliary… — со слов клиента
	PromptID string      `json:"prompt_id,omitempty"` // запросы одного вопроса человека
	AgentID  string      `json:"agent_id,omitempty"`  // субагент Claude Code: у основного разговора его нет — со слов клиента
	// Ticket — номер задачи, к которой относится запрос (ticket.go): со слов
	// человека, а не учёта задач. Нет — не назван, или шлюз номеров не ищет.
	Ticket      *TicketNote `json:"ticket,omitempty"`
	Prompt      string      `json:"prompt,omitempty"` // новый текст отправителя
	PromptCut   bool        `json:"prompt_cut,omitempty"`
	ToolResults *sizeCount  `json:"tool_results,omitempty"` // результаты инструментов: число и размер, без содержимого
	Messages    int         `json:"messages,omitempty"`
	Encoding    string      `json:"encoding,omitempty"` // тело сжато (Content-Encoding) и не разбиралось
	Bytes       int64       `json:"bytes"`
	// Private — запрос ушёл к локальной модели: что нашлось (вид и число, не
	// значение) или что его сеанс уже уходил туда.
	Private *PrivateNote `json:"private,omitempty"`
	// Labelled — личное ушло в облако метками (labels.go): вид и сколько мест. Prompt —
	// с метками, Bytes и SHA256 — ушедшего тела: хэш присланного позволил бы
	// подобрать скрытое.
	Labelled []FindCount `json:"labelled,omitempty"`
	// Down — запрос ушёл к локальной модели, потому что облако маршрута
	// недоступно (down.go): почему и какую попытку он сменил.
	Down *DownNote `json:"down,omitempty"`
	// Waited — сколько запрос ждал своей очереди к своей модели, мс (turn.go): время
	// квитанции — когда он пришёл, а ушёл он настолько позже.
	Waited int64 `json:"waited_ms,omitempty"`
	// Task — служебный запрос чата (класс из X-OpenWebUI-Task у запроса
	// доверенной службы: заголовок разговора, метки, продолжения) ушёл к
	// локальной модели маршрута, а не к его модели, и в счёт предела не шёл
	// (DECISIONS п. 108). Нет — не служебный, или у маршрута локальной
	// модели нет (служебный на маршруте local к ней и шёл).
	Task bool `json:"task,omitempty"`
	// SHA256 — хэш тела запроса; у телеметрии и браузера — текста вопроса, и
	// его нет, когда в тексте что-то скрыто (redactSum).
	SHA256   string `json:"sha256,omitempty"`
	Unparsed bool   `json:"unparsed,omitempty"` // тело не разобрано: ушло как есть, в квитанции только размер и хэш
	// Seen — запрос шёл мимо шлюза, и шлюз знает о нём по телеметрии клиента
	// (telemetry.go): Route — TelemetryRoute, Upstream пуст, Bytes и SHA256 —
	// текста вопроса, каким его прислал клиент.
	Seen *SeenNote `json:"seen,omitempty"`
	// Exposed — личное в новом тексте запроса, который ушёл в облако как есть:
	// у маршрута нет своей модели, и увести его было некуда (exposed.go). Вид и
	// число; в Prompt найденное заменено видом.
	Exposed []FindCount `json:"exposed,omitempty"`
	// Files — файлы, которые человек приложил на сайте (browser.go): имя,
	// вид, размер, хэш; содержимого нет.
	Files []FileNote `json:"files,omitempty"`
	// ModelSent — под каким именем модели запрос ушёл к локальной модели,
	// когда шлюз заменил названное клиентом (Route.PrivateModel): ушло тело
	// с этим именем, а sha256 — хэш тела, которое прислал клиент. Нет — тело
	// ушло как есть.
	ModelSent string `json:"model_sent,omitempty"`
}

// Почему ответа не было (responseBody.Error). Дошёл ли запрос до модели, говорят
// они же: по ним страница руководителя считает личное, ушедшее в облако
// (neverLeft в internal/view).
const (
	// outcomeUnreachable — соединения с моделью не было, и запрос не ушёл. В
	// квитанциях до P-1068 так же записан и тот, на котором соединение оборвалось.
	outcomeUnreachable = "upstream-unreachable"
	// outcomeBrokeOff — запрос начали отправлять, и связь оборвалась раньше ответа: он
	// мог дойти.
	outcomeBrokeOff = "upstream-broke-off"
	// outcomeClientGone — запрос ушёл, а клиент не дождался ответа.
	outcomeClientGone = "client-gone"
	// outcomeNotForwarded — запрос не отправлен: его квитанция не сбросилась на диск,
	// или клиент ушёл раньше, чем шлюз соединился с моделью.
	outcomeNotForwarded = "not-forwarded"
	// outcomeRedirected — API ответил перенаправлением: запрос до него дошёл, а ответ
	// клиенту не ушёл (redirected). Status — каким он ответил.
	outcomeRedirected = "upstream-redirected"
)

// responseBody — тело квитанции ответа.
type responseBody struct {
	Req       string   `json:"req"`
	Status    int      `json:"status"`
	Error     string   `json:"error,omitempty"` // тип ошибки модели или почему ответа не было (outcomeUnreachable и дальше)
	Answer    string   `json:"answer,omitempty"`
	AnswerCut bool     `json:"answer_cut,omitempty"`
	ToolUses  []string `json:"tool_uses,omitempty"` // какие инструменты модель попросила вызвать
	// ToolCalls — они же с аргументами (Gateway.toolCalls), по порядку.
	ToolCalls []toolCallOut `json:"tool_calls,omitempty"`
	Stop      string        `json:"stop,omitempty"`
	Usage     *usageOut     `json:"usage,omitempty"`
	// Spent — сколько токенов вышло у человека за сутки по маршруту вместе с этим ответом
	// (tokens.go); нет — запрос не в счёте, или модель не отвечала.
	Spent  *SpentNote `json:"spent,omitempty"`
	Bytes  int64      `json:"bytes"`
	SHA256 string     `json:"sha256,omitempty"`
	Millis int64      `json:"ms"`
	// First — от запроса до первого куска ответа, мс: слова, размышления или вызова
	// инструмента. Нет — ответ пришёл не потоком, не разобран или до него не дошло.
	First    *int64 `json:"first_ms,omitempty"`
	Complete bool   `json:"complete"`           // ответ дошёл до конца
	Unparsed bool   `json:"unparsed,omitempty"` // ответ не разобран: в квитанции только размер и хэш
	// Tries — сколько раз шлюз спросил модель, когда больше одного: облако не
	// отвечало (down.go) или соединение оборвалось под запросом (wire.go).
	// Остальное — об исходе последней попытки.
	Tries int `json:"tries,omitempty"`
	// Restored — сколько меток ответа уступили место значениям (labels_answer.go) в
	// том, что получил клиент. Answer, Bytes и SHA256 — ответа модели, с метками.
	Restored int64 `json:"restored,omitempty"`
	// Note — шлюз дописал в конец ответа клиенту пометку «ответила наша
	// модель» (ChatNote, п. 109). Answer, Bytes и SHA256 — ответа модели, без
	// неё.
	Note bool `json:"note,omitempty"`
	// Seen — ответ на вопрос, о котором шлюз знает по телеметрии клиента
	// (telemetry.go): Answer — ответы модели за весь вопрос, ToolCalls —
	// вызванные инструменты, Bytes и SHA256 — ответов, каким их прислал
	// клиент.
	Seen *SeenNote `json:"seen,omitempty"`
	// Exposed — личное во всём теле запроса, который ушёл в облако как есть
	// (exposed.go): и в прошлых ходах разговора, и в том, что прочитал агент.
	// Checked — тело проверено целиком, и личного в нём нет. Ни того, ни
	// другого — проверки не было: маршрут к своей модели, сжатое или
	// неразобранное тело, проверка выключена.
	Exposed []FindCount `json:"exposed,omitempty"`
	Checked bool        `json:"checked,omitempty"`
}

// sizeCount — результаты инструментов запроса: сколько их, размер и номера
// действий, которые сделал в них сервер esmcp (actionids.go).
type sizeCount struct {
	N       int      `json:"n"`
	Bytes   int64    `json:"bytes"`
	Actions []string `json:"actions,omitempty"`
}

// toolCallOut — вызов инструмента в квитанции ответа: имя и аргументы, как
// их прислала модель (JSON у функций), с личным, заменённым видом в скобках;
// ArgsCut — аргументы обрезаны.
type toolCallOut struct {
	Name    string `json:"name"`
	Args    string `json:"args,omitempty"`
	ArgsCut bool   `json:"args_cut,omitempty"`
	// Verdict — кто пропустил или запретил вызов, OK — удался ли он, Error —
	// вид ошибки: со слов клиента, у вопроса мимо шлюза (telemetry.go). Через
	// шлюз видно только то, о чём модель попросила; нет OK — не выполнялся
	// или клиент не сказал.
	Verdict *toolVerdict `json:"verdict,omitempty"`
	OK      *bool        `json:"ok,omitempty"`
	Error   string       `json:"error,omitempty"`
}

// refuse — отказ самого шлюза, в форме ошибки API модели: клиент покажет
// текст человеку. Форма Anthropic ({"type":"error","error":{"type","message"}})
// годится и клиентам OpenAI: они читают error.message и error.type.
// Повторять такой запрос клиенту незачем, кроме 503 и 502.
func refuse(w http.ResponseWriter, status int, typ, msg string) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	if status != http.StatusServiceUnavailable && status != http.StatusBadGateway {
		h.Set("X-Should-Retry", "false")
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"type":  "error",
		"error": map[string]string{"type": typ, "message": msg},
	})
}

func newRequestID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err) // crypto/rand не отказывает
	}
	return hex.EncodeToString(b[:])
}

// sessionOf — сеанс клиента: у Claude Code — x-claude-code-session-id, у
// Codex — session_id, у Open WebUI — номер разговора; пусто — клиент его не
// называет.
func sessionOf(h http.Header) string {
	for _, k := range []string{headerSession, headerCodexSession, headerCodexSessionOld, headerWebUIChat} {
		if s := token(h.Get(k)); s != "" {
			return s
		}
	}
	return ""
}

// classOf — класс запроса со слов клиента: у Claude Code —
// x-claude-code-request-class (main, subagent, auxiliary…), у Open WebUI —
// его служебный запрос (title_generation, tags_generation,
// follow_up_generation…): страница руководителя кладёт запрос не основного
// класса шагом под вопрос, а не вопросом сотрудника. Пусто — основной.
func classOf(h http.Header) string {
	if c := token(h.Get(headerClass)); c != "" {
		return c
	}
	return token(h.Get(headerWebUITask))
}

// chatTask — служебный запрос Open WebUI (title_generation, tags_generation,
// follow_up_generation…) из X-OpenWebUI-Task, когда класс запроса — его
// (classOf): "" — запрос не служебный. Чей это запрос (доверенной службы или
// нет), решает тот, кто зовёт.
func chatTask(h http.Header) string {
	if token(h.Get(headerClass)) != "" {
		return ""
	}
	return token(h.Get(headerWebUITask))
}

// dropNamedInConnection убирает заголовки, которые клиент назвал в Connection:
// до API модели они не дойдут — их снимет ReverseProxy, как положено
// посреднику. Раньше шлюз их ещё читал: запрос с «Content-Encoding: gzip» и
// «Connection: Content-Encoding» над обычным JSON шлюз считал сжатым и не
// разбирал, а API получало его без этого заголовка и отвечало на вопрос, —
// в подписанной квитанции стояло «сжато, не прочитано» при прочитанном
// (P-733). Теперь шлюз видит запрос таким, каким тот уйдёт. TE посредник
// разбирает сам (trailers) — он остаётся.
//
// Upgrade снимается со всеми: других протоколов шлюз не передаёт, а просьбу о них
// посредник или HTTP/2 отвергают сами, и такой отказ читался бы как «облако
// недоступно» — у всех (P-1089).
func dropNamedInConnection(h http.Header) {
	for _, line := range h["Connection"] {
		for _, name := range strings.Split(line, ",") {
			name = strings.TrimSpace(name)
			if name == "" || strings.EqualFold(name, "TE") {
				continue
			}
			h.Del(name)
		}
	}
}

// encodingOf — чем сжато тело запроса (Content-Encoding); пусто — не сжато.
func encodingOf(h http.Header) string {
	e := strings.ToLower(strings.TrimSpace(h.Get("Content-Encoding")))
	switch {
	case e == "" || e == "identity":
		return ""
	case token(e) == "":
		return "unknown"
	}
	return e
}

// token — значение заголовка клиента, если оно из знаков имени (латиница,
// цифры, . _ : -) и не длиннее 128; иначе пусто. Что клиент пишет в
// заголовки, шлюз в квитанцию как попало не кладёт.
func token(s string) string {
	if len(s) == 0 || len(s) > 128 {
		return ""
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == ':' || c == '-') {
			return ""
		}
	}
	return s
}

// validUser — имя отправителя: 1–128 знаков из латиницы, цифр и . _ @ -.
func validUser(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '@' || c == '-') {
			return false
		}
	}
	return true
}

// validHeaderName — имя заголовка HTTP (RFC 9110, token).
func validHeaderName(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// reservedHeader — заголовок, который нельзя отдать под имя отправителя:
// шлюз снимает свой заголовок перед передачей, а эти нужны модели или
// клиенту (Claude Code, Codex, SDK Anthropic и OpenAI).
func reservedHeader(name string) bool {
	n := http.CanonicalHeaderKey(name)
	switch n {
	case "Authorization", "X-Api-Key", "Content-Type", "Content-Length", "Content-Encoding", "Host", "User-Agent",
		"Accept", "Accept-Encoding", "Connection", "Cookie", "Originator", "Version", "Session_id", "Conversation_id",
		"Session-Id", "Thread-Id", "X-Client-Request-Id":
		return true
	}
	for _, p := range []string{"Anthropic-", "X-Claude-Code-", "X-Stainless-", "Openai-", "Chatgpt-", "X-Codex-", "X-Openai-"} {
		if strings.HasPrefix(n, p) {
			return true
		}
	}
	return false
}
