// esgate — шлюз между клиентами ИИ и API моделей (internal/llmgate):
// пропускает запросы как есть и на каждый пишет две квитанции шлюза
// (receipt/v2) — запрос до передачи и ответ после. Файл квитанций читает
// escollect и отдаёт хранилищу, как у esmcp.
//
//	esgate -config gate.json
//	esgate -config gate.json -pubkey   # открытый ключ шлюза: в gateway_key источника хранилища
//	esgate -new-token                  # личный токен сотрудника и его SHA-256 — в список сотрудников
//
// Маршруты (DECISIONS, п. 54): /anthropic — Claude Code, /openai — клиенты
// API OpenAI, /chatgpt — Codex по подписке ChatGPT. Адрес шлюза и личный
// токен сотрудника (или, без списка сотрудников, его имя) клиентам задают их
// настройки (docs/llm-gateway.md). В каждом
// запросе клиента — его ключ или токен входа: шлюз слушает по TLS, а без TLS —
// только на адресе этой же машины (проба).
//
// Работает на Linux и на Windows; на Windows — и службой: её запускает и
// останавливает диспетчер служб (service_windows.go).
//
// Кому какой маршрут и модель — в файле правил (rules, DECISIONS, п. 118);
// по содержимому запросу не отказывают: личное уходит к модели на сервере
// компании или помечается (DECISIONS, пп. 53, 60).
package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/browserext"
	"github.com/Nikolay1994Kaz/evidencestore/internal/fingerprint"
	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/llmgate"
	"github.com/Nikolay1994Kaz/evidencestore/internal/metrics"
	"github.com/Nikolay1994Kaz/evidencestore/internal/policy"
	"github.com/Nikolay1994Kaz/evidencestore/internal/quietlog"
	"github.com/Nikolay1994Kaz/evidencestore/internal/setlog"
	"github.com/Nikolay1994Kaz/evidencestore/internal/tlsreload"
	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
	"github.com/Nikolay1994Kaz/evidencestore/internal/utf8file"
	"github.com/Nikolay1994Kaz/evidencestore/internal/version"
	"github.com/Nikolay1994Kaz/evidencestore/internal/winacl"
)

// Config — настройки шлюза.
type Config struct {
	// Listen — адрес, на котором шлюз слушает клиентов: "0.0.0.0:8443".
	Listen string `json:"listen"`
	// TLSCert, TLSKey — сертификат и ключ шлюза (PEM). Машины клиентов должны
	// сертификату верить: он от УЦ, которому они верят и так. Без них шлюз
	// слушает только адрес своей машины. Продлённую пару шлюз берёт без
	// перезапуска (internal/tlsreload).
	TLSCert string `json:"tls_cert"`
	TLSKey  string `json:"tls_key"`
	// Routes — маршруты: отрезок пути шлюза, формат API и его базовый адрес.
	// Нет — три обычных (llmgate.DefaultRoutes): /anthropic, /openai,
	// /chatgpt. Базовый адрес по http — только к адресу своей машины.
	Routes []RouteConfig `json:"routes"`
	// UserHeader — заголовок с именем отправителя; по умолчанию x-es-user.
	// Читается, только когда нет UsersFile: имя тогда — со слов клиента.
	UserHeader string `json:"user_header"`
	// UsersFile — список сотрудников (internal/users, п. 71): отправителя
	// называет его личный токен в TokenHeader, и пускают только тех, у кого
	// в access есть Service. Файл перечитывается без перезапуска.
	UsersFile string `json:"users_file"`
	// Service — имя шлюза в access списка сотрудников; по умолчанию "llm".
	Service string `json:"service"`
	// Policy — файл правил (internal/policy, DECISIONS, п. 106): какие
	// маршруты кому можно и сколько в сутки. Нужен users_file. Файл
	// перечитывается без перезапуска; битый — в работе остаётся прежняя
	// версия. Пусто — правил нет.
	Policy string `json:"policy"`
	// ChatLanguage — язык коротких слов сотруднику из чата (Open WebUI): en,
	// ru (llmgate, п. 109). Отказ — одна понятная фраза, подробности — в
	// журнале и квитанции. Пусто — прежние подробные слова по-английски.
	// ChatContact — к кому идти: встаёт после «обратитесь к администратору».
	ChatLanguage string `json:"chat_language"`
	ChatContact  string `json:"chat_contact"`
	// ChatNote — вопрос из чата, который шлюз увёл к локальной модели по
	// личному, получает в конце ответа пометку «ответила наша модель»
	// (P-795); квитанция ответа — ответ модели без неё и note.
	ChatNote bool `json:"chat_note"`
	// ChatAgents — помощники чата, которые ходят в базы (llmgate, п. 157): вопрос
	// такому, у которого чат не подключил ни одной базы, модели не уходит. Нужны
	// правила (policy).
	ChatAgents []llmgate.ChatAgent `json:"chat_agents"`
	// ChatSteps — сколько запросов чата с результатами инструментов на каждый вопрос
	// человека не идут в счёт предела правил; нет — llmgate.DefaultChatSteps, 0 — в
	// счёт идёт каждый.
	ChatSteps *int `json:"chat_steps"`
	// TokenHeader — заголовок с личным токеном; по умолчанию x-es-token.
	// Шлюз снимает его до пересылки, со списком и без.
	TokenHeader string `json:"token_header"`
	// Receipts — файл квитанций шлюза (receipt/v2); его читает escollect.
	Receipts string `json:"receipts"`
	// Key — ключ шлюза (PKCS#8 PEM, Ed25519; esreceipt keygen).
	Key string `json:"key"`
	// Gateway — имя цепочки квитанций; по умолчанию "esgate".
	Gateway string `json:"gateway"`
	// Head — где шлюз держит голову своей цепочки квитанций; по умолчанию —
	// рядом с ключом (не в каталоге квитанций: gateway.CheckHead).
	Head string `json:"head"`
	// MaxText — сколько байт текста отправителя и текста ответа класть в
	// квитанцию; по умолчанию 65536, не больше 131072.
	MaxText int `json:"max_text"`
	// Tickets — приставки номеров задач компании (["PAY", "CRM"]): номер из
	// текста вопроса — PAY-142 — идёт в квитанции запросов этого сеанса
	// (DECISIONS, п. 125). Пусто — номеров шлюз не ищет.
	Tickets []string `json:"tickets"`
	// RotateMB — до скольких МиБ дорастает файл квитанций, прежде чем шлюз
	// его повернёт: переименует в «<файл>.<время UTC>» и пойдёт дальше в
	// новый (DECISIONS, п. 82); по умолчанию 64, от 1 до 4096.
	RotateMB int `json:"rotate_mb"`
	// CollectorSpools — spool_dir сборщиков, которые читают файл квитанций
	// (по маске, glob): повёрнутый файл шлюз удаляет, когда каждый из них
	// отправил его целиком. Пусто — повёрнутые файлы остаются.
	CollectorSpools []string `json:"collector_spools"`
	// MaxRequests — сколько запросов к модели шлюз ведёт одновременно; сверх
	// — 503 с Retry-After, клиент повторяет (DECISIONS, п. 84). По умолчанию
	// 256, от 1 до 65536.
	MaxRequests int `json:"max_requests"`
	// MaxRequestsPerPerson — сколько из них ведёт один человек; сверх — 429 с
	// Retry-After (P-652). По умолчанию 16 (не больше max_requests), от 1 до
	// max_requests.
	MaxRequestsPerPerson int `json:"max_requests_per_person"`
	// MaxLocalRequests — сколько запросов разом шлюз шлёт одной своей модели;
	// остальные ждут своей очереди, личное — первым (llmgate, turn.go; DECISIONS,
	// п. 171). Нет — без предела. Сколько секунд ждать — LocalWaitSeconds (60), сколько
	// их может ждать — MaxLocalQueue (по умолчанию — все, кто дождётся; п. 172).
	MaxLocalRequests int `json:"max_local_requests"`
	MaxLocalQueue    int `json:"max_local_queue"`
	LocalWaitSeconds int `json:"local_wait_seconds"`
	// MetricsListen — адрес страницы /metrics в формате Prometheus, например
	// "127.0.0.1:9466" (DECISIONS, п. 85). Пусто — страницы нет.
	MetricsListen string `json:"metrics_listen"`
	// Log — файл журнала шлюза (дописывается). Пусто — stderr, а у службы
	// Windows — esgate.log рядом с файлом настроек: stderr службы не видит
	// никто.
	Log string `json:"log"`
	// Private — проверка личного: что ищется, ключ локальной модели. У
	// маршрута с адресом локальной модели ("private" маршрута) найденное
	// уводит запрос к ней, у прочих в облако — помечается (DECISIONS, п. 132).
	// Нет раздела — ищется обычное.
	Private *PrivateConfig `json:"private"`
	// Notify — тревоги о личном, ушедшем в облако, и об облаке, которое не
	// отвечает: кому и как часто (notify.go). Нет раздела — тревог нет: сколько
	// и какого ушло, говорят страница руководителя и /metrics.
	Notify *NotifyConfig `json:"notify"`
	// BrowserKey — ключ расширения браузера (esgate browser -key FILE -new
	// создаёт его): им шлюз подписывает своё расширение и раздаёт его машинам
	// офиса по адресу /browser/updates.xml (DECISIONS, п. 123). Пусто — не
	// раздаёт; что расширение увидело, шлюз принимает и без ключа.
	BrowserKey string `json:"browser_key"`

	routes  []llmgate.Route
	private *llmgate.Private
	browser *browserext.Built
}

// PrivateConfig — проверка личного в настройках (DECISIONS, п. 60).
type PrivateConfig struct {
	// Key — файл с ключом локальной модели (LITELLM_MASTER_KEY): уходит ей
	// вместо учётных данных клиента. Пусто — без ключа.
	Key string `json:"key"`
	// Finds — что искать: secret, iin, card, iban, phone, doc, email, marker,
	// term, attachment; пусто — всё, кроме email и attachment.
	Finds []string `json:"finds"`
	// Terms — слова компании: имена клиентов, кодовые названия.
	Terms []string `json:"terms"`
	// Markers — пометки документа сверх обычных («конфиденциально»…).
	Markers []string `json:"markers"`
	// Fingerprints — файл отпечатков списков и шаблонов компании (esgate
	// fingerprint): клиенты, договоры, ТКП; читается при запуске.
	Fingerprints string `json:"fingerprints"`
	// StickyHours — сколько часов разговор, ушедший к локальной модели, туда
	// и ходит; 0 — 24.
	StickyHours float64 `json:"sticky_hours"`
	// Mark — false: запросы маршрутов без локальной модели не проверяются, и
	// личное в них уходит в облако и ложится в квитанции незамеченным; нет —
	// проверяются.
	Mark *bool `json:"mark"`
}

// RouteConfig — маршрут в настройках.
type RouteConfig struct {
	// Path — отрезок пути шлюза: "/openai".
	Path string `json:"path"`
	// API — формат: "anthropic" или "openai".
	API string `json:"api"`
	// Upstream — базовый адрес API: "https://api.openai.com/v1".
	Upstream string `json:"upstream"`
	// Private — базовый адрес локальной модели того же формата (LiteLLM):
	// "http://127.0.0.1:4000" у anthropic, "http://127.0.0.1:4000/v1" у
	// openai. Есть — маршрут проверяет личное и с ним идёт туда.
	Private string `json:"private"`
	// PrivateModel — имя модели у локальной модели: под ним уходит запрос,
	// который идёт к private. Нужно, когда она отвечает только на свои имена
	// (Ollama без LiteLLM). Нет — запрос уходит с именем, которое назвал
	// клиент.
	PrivateModel string `json:"private_model"`
	// Labels — личное уходит в облако метками («[ИИН-1]»), а в ответ встают настоящие
	// значения (llmgate, labels.go; DECISIONS, п. 163). Чего меткой не закрыть, идёт к
	// private, а нет его — запрос получает отказ.
	Labels bool `json:"labels"`
	// WhenDown — "local": пока API маршрута недоступно, его запросы идут к
	// private, как запросы с личным (llmgate, down.go; DECISIONS, п. 148). Нет
	// — клиент получает отказ.
	WhenDown string `json:"when_down"`
	// Local — модель маршрута стоит на своём сервере (LiteLLM, Ollama на
	// машине офиса): в квитанции и на странице — «Локально».
	Local bool `json:"local"`
}

const (
	defaultUserHeader  = "x-es-user"
	defaultTokenHeader = "x-es-token"
	defaultService     = "llm"
	defaultGateway     = "esgate"
	defaultLog         = "esgate.log"
	defaultRotateMB    = 64
	maxRotateMB        = 4096
	defaultMaxRequests = 256
	// defaultMaxPerPerson — max_requests_per_person по умолчанию: Claude Code
	// с агентами ведёт несколько запросов разом, но не все места шлюза.
	defaultMaxPerPerson = 16
	maxMaxRequests      = 65536
	maxLocalWait        = 3600
)

func loadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if data, err = utf8file.Text(data); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	var c Config
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	dir := filepath.Dir(path)
	rel := func(p *string) {
		if *p != "" && !filepath.IsAbs(*p) {
			*p = filepath.Join(dir, *p)
		}
	}
	var errs []error
	if c.Listen == "" {
		errs = append(errs, errors.New("listen: name the address the gateway listens on, such as \"0.0.0.0:8443\""))
	} else if _, _, err := net.SplitHostPort(c.Listen); err != nil {
		errs = append(errs, fmt.Errorf("listen %q: %w", c.Listen, err))
	}
	rel(&c.TLSCert)
	rel(&c.TLSKey)
	switch {
	case (c.TLSCert == "") != (c.TLSKey == ""):
		errs = append(errs, errors.New("tls_cert and tls_key go together"))
	case c.TLSCert == "" && c.Listen != "" && !loopbackAddr(c.Listen):
		errs = append(errs, fmt.Errorf("listen %q without tls_cert and tls_key: every request carries the client's API key or login token, so the gateway serves plain HTTP on a loopback address only", c.Listen))
	}
	if routes, err := parseRoutes(c.Routes); err != nil {
		errs = append(errs, err)
	} else {
		c.routes = routes
	}
	if c.UserHeader == "" {
		c.UserHeader = defaultUserHeader
	}
	if c.TokenHeader == "" {
		c.TokenHeader = defaultTokenHeader
	}
	if c.Service == "" {
		c.Service = defaultService
	}
	if !users.ValidService(c.Service) {
		errs = append(errs, fmt.Errorf("service %q: 1 to 64 letters, digits and . _ -: the name of this gateway in the access lists of the users file", c.Service))
	}
	rel(&c.UsersFile)
	rel(&c.Policy)
	if c.Policy != "" && c.UsersFile == "" {
		errs = append(errs, errors.New("policy without users_file: the rules speak of the people on the users list, and without it a name is only the client's word"))
	}
	if c.UsersFile == "" && c.Listen != "" && !loopbackAddr(c.Listen) {
		errs = append(errs, fmt.Errorf("listen %q without users_file: the sender's name would be the client's word, from the %s header, so anyone on the network could sign as anyone; the gateway takes names from the header on a loopback address only, for a trial", c.Listen, c.UserHeader))
	}
	if err := llmgate.CheckChat(c.ChatLanguage, c.ChatContact); err != nil {
		errs = append(errs, err)
	}
	if err := llmgate.CheckChatAgents(c.ChatAgents, c.chatSteps()); err != nil {
		errs = append(errs, err)
	}
	if len(c.ChatAgents) > 0 && c.Policy == "" {
		errs = append(errs, errors.New("chat_agents without policy: a question to an assistant that has none of its systems is refused as the rules refuse, with a receipt: name the rules file"))
	}
	if c.Receipts == "" {
		errs = append(errs, errors.New("receipts: name the receipts file"))
	}
	rel(&c.Receipts)
	if c.Key == "" {
		errs = append(errs, errors.New("key: name the gateway key (esreceipt keygen -key FILE writes one): every receipt is signed with it"))
	}
	rel(&c.Key)
	if c.Gateway == "" {
		c.Gateway = defaultGateway
	}
	if !gateway.ValidName(c.Gateway) {
		errs = append(errs, fmt.Errorf("gateway %q: 1 to %d letters, digits and . _ : -", c.Gateway, gateway.MaxGatewayName))
	}
	rel(&c.BrowserKey)
	if c.BrowserKey != "" {
		key, err := browserext.LoadKey(c.BrowserKey)
		if err == nil {
			c.browser, err = browserext.Build(key)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("browser_key: %w", err))
		}
	}
	rel(&c.Head)
	if c.Head == "" && c.Key != "" && c.Receipts != "" {
		c.Head = gateway.DefaultHead(c.Key, c.Receipts, c.Gateway)
	}
	if c.MaxText < 0 {
		errs = append(errs, errors.New("max_text is negative"))
	}
	if err := llmgate.CheckTickets(c.Tickets); err != nil {
		errs = append(errs, err)
	}
	switch {
	case c.RotateMB == 0:
		c.RotateMB = defaultRotateMB
	case c.RotateMB < 0 || c.RotateMB > maxRotateMB:
		errs = append(errs, fmt.Errorf("rotate_mb %d: from 1 to %d MiB, the size at which the gateway rotates its receipts file", c.RotateMB, maxRotateMB))
	}
	if c.MetricsListen != "" {
		if _, _, err := net.SplitHostPort(c.MetricsListen); err != nil {
			errs = append(errs, fmt.Errorf("metrics_listen %q: %w", c.MetricsListen, err))
		}
	}
	switch {
	case c.MaxRequests == 0:
		c.MaxRequests = defaultMaxRequests
	case c.MaxRequests < 0 || c.MaxRequests > maxMaxRequests:
		errs = append(errs, fmt.Errorf("max_requests %d: from 1 to %d, how many requests to the models the gateway handles at once", c.MaxRequests, maxMaxRequests))
	}
	switch {
	case c.MaxRequestsPerPerson == 0:
		c.MaxRequestsPerPerson = min(defaultMaxPerPerson, max(c.MaxRequests, 1))
	case c.MaxRequestsPerPerson < 0 || c.MaxRequestsPerPerson > c.MaxRequests:
		errs = append(errs, fmt.Errorf("max_requests_per_person %d: from 1 to max_requests (%d), how many requests to the models one person may have at once", c.MaxRequestsPerPerson, c.MaxRequests))
	}
	errs = append(errs, checkLocal(&c)...)
	for i := range c.CollectorSpools {
		if c.CollectorSpools[i] == "" {
			errs = append(errs, fmt.Errorf("collector_spools[%d]: name the spool_dir of a collector that reads the receipts file", i))
		}
		rel(&c.CollectorSpools[i])
	}
	rel(&c.Log)
	if c.Private != nil {
		pc := c.Private
		p := &llmgate.Private{Finds: pc.Finds, Terms: pc.Terms, Markers: pc.Markers, NoMark: pc.Mark != nil && !*pc.Mark}
		if pc.StickyHours < 0 {
			errs = append(errs, errors.New("private: sticky_hours is negative"))
		}
		p.Sticky = time.Duration(pc.StickyHours * float64(time.Hour))
		rel(&pc.Fingerprints)
		if pc.Fingerprints != "" {
			if set, err := fingerprint.Load(pc.Fingerprints); err != nil {
				errs = append(errs, fmt.Errorf("private: fingerprints: %w", err))
			} else {
				p.Prints = set
			}
		}
		rel(&pc.Key)
		if pc.Key != "" {
			if b, err := os.ReadFile(pc.Key); err != nil {
				errs = append(errs, fmt.Errorf("private: key: %w", err))
			} else if p.Key = strings.TrimSpace(strings.TrimPrefix(string(b), "\uFEFF")); p.Key == "" || strings.ContainsAny(p.Key, "\r\n") {
				errs = append(errs, fmt.Errorf("private: key %s: one line with the local model's key", pc.Key))
			}
		}
		c.private = p
	}
	if c.Notify != nil {
		if err := checkNotify(c.Notify, c.Receipts, rel); err != nil {
			errs = append(errs, err)
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, nil
}

// checkLocal — предел и очередь к своей модели; чего настройки не говорят, ставит
// умолчание.
func checkLocal(c *Config) (errs []error) {
	switch {
	case c.MaxLocalRequests < 0 || c.MaxLocalRequests > c.MaxRequests:
		errs = append(errs, fmt.Errorf("max_local_requests %d: from 1 to max_requests (%d), how many requests the office's own model gets at once; 0 or nothing: as many as come", c.MaxLocalRequests, c.MaxRequests))
	case c.MaxLocalRequests == 0 && (c.MaxLocalQueue != 0 || c.LocalWaitSeconds != 0):
		errs = append(errs, errors.New("max_local_queue and local_wait_seconds need max_local_requests: without a limit no request waits for the office's own model"))
	case c.MaxLocalRequests > 0:
		c.LocalWaitSeconds = cmp.Or(c.LocalWaitSeconds, int(llmgate.DefaultLocalWait/time.Second))
	}
	if c.MaxLocalQueue < 0 || c.MaxLocalQueue > maxMaxRequests {
		errs = append(errs, fmt.Errorf("max_local_queue %d: from 1 to %d, how many requests may wait for the office's own model", c.MaxLocalQueue, maxMaxRequests))
	}
	if c.LocalWaitSeconds < 0 || c.LocalWaitSeconds > maxLocalWait {
		errs = append(errs, fmt.Errorf("local_wait_seconds %d: from 1 to %d, how long a request waits for its turn at the office's own model", c.LocalWaitSeconds, maxLocalWait))
	}
	return errs
}

// parseRoutes — маршруты из настроек; нет их — обычные.
func parseRoutes(rc []RouteConfig) ([]llmgate.Route, error) {
	if rc == nil {
		return llmgate.DefaultRoutes(), nil
	}
	var errs []error
	var routes []llmgate.Route
	for i, r := range rc {
		name := fmt.Sprintf("routes[%d] %s", i, r.Path)
		if r.Path == "" || r.API == "" || r.Upstream == "" {
			errs = append(errs, fmt.Errorf("%s: a route names its path, api and upstream, such as {\"path\": \"/openai\", \"api\": \"openai\", \"upstream\": \"https://api.openai.com/v1\"}", name))
			continue
		}
		if r.Path == "/healthz" {
			errs = append(errs, fmt.Errorf("%s: the path of the liveness check", name))
			continue
		}
		u, err := url.Parse(r.Upstream)
		switch {
		case err != nil:
			errs = append(errs, fmt.Errorf("%s: upstream %q: %w", name, r.Upstream, err))
			continue
		case u.Host == "" || (u.Scheme != "https" && u.Scheme != "http"):
			errs = append(errs, fmt.Errorf("%s: upstream %q: an https:// address of the model API", name, r.Upstream))
			continue
		case u.Scheme == "http" && !loopbackHost(u.Hostname()):
			errs = append(errs, fmt.Errorf("%s: upstream %q: plain HTTP only to a loopback address; requests carry prompts and the client's credentials", name, r.Upstream))
			continue
		}
		route := llmgate.Route{Path: r.Path, API: llmgate.API(r.API), Upstream: u, Local: r.Local, Labels: r.Labels}
		if r.Private != "" {
			pu, err := url.Parse(r.Private)
			switch {
			case err != nil:
				errs = append(errs, fmt.Errorf("%s: private %q: %w", name, r.Private, err))
				continue
			case pu.Host == "" || (pu.Scheme != "https" && pu.Scheme != "http"):
				errs = append(errs, fmt.Errorf("%s: private %q: an http(s) address of the local model", name, r.Private))
				continue
			case pu.Scheme == "http" && !loopbackHost(pu.Hostname()):
				errs = append(errs, fmt.Errorf("%s: private %q: plain HTTP only to a loopback address", name, r.Private))
				continue
			}
			route.Private = pu
		}
		if r.PrivateModel != "" && r.Private == "" {
			errs = append(errs, fmt.Errorf("%s: private_model %q without private: it is the model's name at the local model, whose address private gives", name, r.PrivateModel))
			continue
		}
		route.PrivateModel = r.PrivateModel
		if r.WhenDown != "" && r.WhenDown != llmgate.WhenDownLocal {
			errs = append(errs, fmt.Errorf("%s: when_down %q: %q, the local model answers while the upstream does not, or nothing", name, r.WhenDown, llmgate.WhenDownLocal))
			continue
		}
		if r.WhenDown != "" && r.Private == "" {
			errs = append(errs, fmt.Errorf("%s: when_down %q without private: private gives the address of the local model that answers while the upstream does not", name, r.WhenDown))
			continue
		}
		route.WhenDown = r.WhenDown
		routes = append(routes, route)
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	routes, err := llmgate.CheckRoutes(routes)
	if err != nil {
		return nil, fmt.Errorf("routes: %w", err)
	}
	return routes, nil
}

// loopbackAddr — адрес "хост:порт" этой же машины.
func loopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	return err == nil && loopbackHost(host)
}

func loopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func main() {
	// esgate users … — правка файла сотрудников, не шлюз (users.go).
	if len(os.Args) > 1 && os.Args[1] == "users" {
		os.Exit(usersCmd(os.Args[2:], os.Stdin, os.Stdout, os.Stderr, time.Now))
	}
	// esgate policy … — правила шлюза: показать, что можно человеку
	// (policy.go).
	if len(os.Args) > 1 && os.Args[1] == "policy" {
		os.Exit(policyCmd(os.Args[2:], os.Stdout, os.Stderr))
	}
	// esgate changed … — записка шлюзу о том, кто поменял файл (changed.go).
	if len(os.Args) > 1 && os.Args[1] == "changed" {
		os.Exit(changedCmd(os.Args[2:], os.Stderr))
	}
	// esgate cert … — сертификат сервера для офиса без своего УЦ (cert.go).
	if len(os.Args) > 1 && os.Args[1] == "cert" {
		os.Exit(certCmd(os.Args[2:], os.Stdout, os.Stderr))
	}
	// esgate check-agent … — умеет ли модель работать с инструментами
	// (checkagent.go).
	if len(os.Args) > 1 && os.Args[1] == "check-agent" {
		os.Exit(checkAgentCmd(os.Args[2:], os.Stdout, os.Stderr))
	}
	// esgate fingerprint … — отпечатки списков и шаблонов компании
	// (fingerprint.go).
	if len(os.Args) > 1 && os.Args[1] == "fingerprint" {
		os.Exit(fingerprintCmd(os.Args[2:], os.Stdout, os.Stderr))
	}
	// esgate browser … — ключ и ID расширения браузера (browser.go).
	if len(os.Args) > 1 && os.Args[1] == "browser" {
		os.Exit(browserCmd(os.Args[2:], os.Stdout, os.Stderr))
	}
	path := flag.String("config", "gate.json", "gateway config")
	showVersion := flag.Bool("version", false, "print the version and the commit it was built from")
	showPub := flag.Bool("pubkey", false, "print the gateway's public key (64 hex) and exit: it goes to gateway_key of the store's source")
	scan := flag.String("scan", "", "print what the private check of the config finds in a request body (a JSON file) and exit: 1 if it finds something, which goes to the local model where the config names one")
	checkOnly := flag.Bool("check", false, "check the settings the way the gateway does when it starts, print the routes and what it would warn about, and exit: 1 if it would not start")
	notifyTry := flag.Bool("notify-test", false, "send a test message to every target of the config's \"notify\" and exit: 1 if one did not take it")
	newToken := flag.Bool("new-token", false, "print a new personal token and its SHA-256 for token_sha256 in the users file, and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(version.String("esgate"))
		return
	}
	if *newToken {
		token, sum := users.NewToken()
		fmt.Println("token (give it to the person; it is shown only now):", token)
		fmt.Println("token_sha256 (put it in the users file):            ", sum)
		return
	}
	service, err := isService()
	fail(err)
	asService = service
	cfg, err := loadConfig(*path)
	if err != nil && service {
		// Служба без настроек пишет отказ в журнал по умолчанию: её stderr
		// не видит никто.
		openLog(serviceLog(service, "", *path))
	}
	fail(err)
	if *notifyTry {
		os.Exit(notifyTest(cfg, os.Stdout, os.Stderr))
	}
	if *scan != "" {
		body, err := os.ReadFile(*scan)
		fail(err)
		var p llmgate.Private
		if cfg.private != nil {
			p = *cfg.private
		}
		found, ok, err := llmgate.ScanFindings(p, body)
		fail(err)
		if !ok {
			fmt.Println("unreadable: the body is not JSON")
		}
		for _, f := range found {
			fmt.Printf("%s %d\n", f.Kind, f.N)
		}
		if !privateUsed(cfg) {
			fmt.Fprintln(os.Stderr, "note: "+noLocalModelNote(cfg))
		}
		if !ok || len(found) > 0 {
			os.Exit(1)
		}
		fmt.Println("nothing private")
		return
	}
	if *checkOnly {
		warnings, lines, err := check(cfg, *path)
		fail(err)
		fmt.Println("ok: the gateway starts with these settings")
		for _, r := range cfg.routes {
			fmt.Println(routeText(cfg, r))
		}
		for _, line := range lines {
			fmt.Println(line)
		}
		fmt.Print(warnings)
		return
	}
	if *showPub {
		key, err := gateway.LoadKey(cfg.Key)
		fail(err)
		fmt.Println(hex.EncodeToString(key.Public().(ed25519.PublicKey)))
		return
	}
	log, err := openLog(serviceLog(service, cfg.Log, *path))
	fail(err)
	// Настройки и каталог с ними, открытые всем, — отказ (P-430); после
	// журнала — чтобы отказ службы было где прочесть.
	fail(winacl.CheckConfig(*path))
	key, err := gateway.LoadKey(cfg.Key)
	fail(err)
	fail(prepareFiles(cfg))
	fail(gateway.CheckHead(cfg.Head, cfg.Receipts))
	// Сертификат TLS — до того, как шлюз начнёт слушать; замену файлов он
	// берёт на тех же условиях, что при запуске (P-475).
	var cert *tlsreload.Cert
	if cfg.TLSCert != "" {
		cert, err = tlsreload.Load(cfg.TLSCert, cfg.TLSKey, tlsreload.Options{
			Check: func(*tls.Certificate) error { return winacl.Check(cfg.TLSKey, tlsKeyWhy) },
			Log:   log,
		})
		fail(err)
	}

	// Список сотрудников — до того, как шлюз начнёт слушать. Его замену шлюз
	// берёт на тех же условиях, что при запуске.
	people, err := loadPeople(cfg, *path, log)
	fail(err)
	// Правила — тоже до того, как шлюз начнёт слушать, и их замену он берёт
	// на тех же условиях, что при запуске.
	rules, err := loadRules(cfg, cfg.Policy, log)
	fail(err)

	gc := gateConfig(cfg, people, rules, key)
	raised, err := openAlerts(cfg, &gc, log)
	fail(err)
	ln, g, err := open(cfg, gc, log)
	if service && errors.As(err, new(portError)) {
		// Служба, которая упала, поднимется снова сама, а та, что не запустилась, —
		// нет: занятый порт — первое, и диспетчер служб узнаёт о нём от неё.
		fail(runService(func(context.Context) error { return err }))
	}
	fail(err)
	if privateUnused(cfg) {
		log.Warn(privateUnusedNote, "config", *path)
	}
	if cfg.ChatNote && !privateUsed(cfg) && !labelsUsed(cfg) {
		log.Warn(chatNoteUnusedNote, "config", *path)
	}
	if cfg.MaxLocalRequests > 0 && !localUsed(cfg) {
		log.Warn(localUnusedNote, "config", *path)
	}
	if len(cfg.CollectorSpools) == 0 {
		log.Warn("collector_spools names no collector: the gateway rotates its receipts file and keeps the rotated files until they are deleted by hand", "rotate_mb", cfg.RotateMB)
	}
	run := func(ctx context.Context) error {
		// Тревоги последних запросов поднимает и остановка (Gateway.Wait):
		// очередь закрывается после неё.
		defer raised.Close()
		return serve(ctx, cfg, ln, cert, g, raised, log)
	}
	if service {
		fail(runService(run))
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fail(run(ctx))
}

// privateUnused — проверка личного выключена (mark: false), а ни один маршрут
// не называет локальную модель и не ставит меток: запросы никто не проверяет, и все
// идут в облако. Шлюз раньше запускался с этим молча, а -scan на тех же настройках
// отвечал «ушёл бы к локальной модели» (P-735).
func privateUnused(cfg *Config) bool {
	return !privateUsed(cfg) && !labelsUsed(cfg) && !marksPrivate(cfg)
}

// marksPrivate — запросы маршрутов без локальной модели проверяются и
// помечаются (п. 132).
func marksPrivate(cfg *Config) bool { return cfg.private == nil || !cfg.private.NoMark }

const privateUnusedNote = `"mark" of the "private" section is false, and no route names a local model ("private" of a route): requests are not checked, and every one goes to the model API of its route`

// noLocalModelNote — что станет с личным в запросе, когда уводить его некуда.
func noLocalModelNote(cfg *Config) string {
	if labelsUsed(cfg) {
		return `no route names a local model ("private" of a route): on a route with "labels" a label stands for what is found, and a request with what no label can stand for (marker, template, attachment, a body that cannot be read) is refused`
	}
	if marksPrivate(cfg) {
		return `no route names a local model ("private" of a route): a request with this in it is marked in its receipts and goes to the model API of its route all the same`
	}
	return privateUnusedNote
}

// marksText — конец строки -check о маршруте в облако без локальной модели.
func marksText(cfg *Config) string {
	if marksPrivate(cfg) {
		return ", private data is marked and goes there: no local model"
	}
	return ", not checked for private data"
}

const chatNoteUnusedNote = `chat_note is on, but no route sends a private request to a local model ("private" of a route) or puts labels in place of what is private ("labels"): no answer gets the note`

// privateUsed — хоть один маршрут уводит личное к локальной модели.
func privateUsed(cfg *Config) bool {
	for _, r := range cfg.routes {
		if r.Private != nil {
			return true
		}
	}
	return false
}

// labelsUsed — хоть один маршрут ставит метки вместо личного.
func labelsUsed(cfg *Config) bool {
	return slices.ContainsFunc(cfg.routes, func(r llmgate.Route) bool { return r.Labels })
}

// localUsed — хоть один маршрут ведёт к своей модели: по личному или весь.
func localUsed(cfg *Config) bool {
	return slices.ContainsFunc(cfg.routes, func(r llmgate.Route) bool { return r.Local || r.Private != nil })
}

const localUnusedNote = `max_local_requests is set, but no route leads to a model of the office's own ("private" or "local" of a route): there is nothing to wait for`

// localText — строка -check об очереди к своей модели (п. 171 и 172).
func localText(cfg *Config) string {
	wait := fmt.Sprintf("those who get a turn within %d seconds wait for it", cfg.LocalWaitSeconds)
	if n := cfg.MaxLocalQueue; n > 0 {
		wait = fmt.Sprintf("%d more wait up to %d seconds for their turn", n, cfg.LocalWaitSeconds)
	}
	return fmt.Sprintf("the office's own model gets %s at once; %s: private ones first, then questions, then the titles and tags of the chat", count(cfg.MaxLocalRequests, "request"), wait)
}

// chatText — строки -check о словах сотруднику из чата (п. 109).
func chatText(cfg *Config) []string {
	var lines []string
	if cfg.ChatLanguage != "" {
		line := "the chat's people get short refusals in " + cfg.ChatLanguage
		if cfg.ChatContact != "" {
			line += ", with the contact " + strconv.Quote(cfg.ChatContact)
		}
		lines = append(lines, line)
	}
	if cfg.ChatNote {
		lang := cfg.ChatLanguage
		if lang == "" {
			lang = "en"
		}
		lines = append(lines, "a question of the chat the local model answered instead of the cloud ends with a note, in "+lang)
	}
	for _, a := range cfg.ChatAgents {
		lines = append(lines, "the chat's assistant "+a.Model+" works with "+strings.Join(a.Servers, ", ")+": a question that comes without a tool of any of them is not asked, and an answer says which it did not reach")
	}
	if n := cfg.chatSteps(); cfg.Policy != "" && (cfg.ChatLanguage != "" || cfg.ChatSteps != nil || len(cfg.ChatAgents) > 0) {
		if n == 0 {
			lines = append(lines, "every request of the chat counts toward the limit of a day, those with the results of tools too")
		} else {
			lines = append(lines, "the limit of a day counts the questions of the chat's people: a request with the results of tools is a step of its question, up to "+strconv.Itoa(n)+" for each")
		}
	}
	return lines
}

// chatSteps — ChatSteps с умолчанием.
func (c *Config) chatSteps() int {
	if c.ChatSteps == nil {
		return llmgate.DefaultChatSteps
	}
	return *c.ChatSteps
}

// fromText — адреса службы (from) строкой: «10.0.0.5, 10.0.1.0/24».
func fromText(from []netip.Prefix) string {
	out := make([]string, len(from))
	for i, n := range from {
		if n.IsSingleIP() {
			out[i] = n.Addr().String()
		} else {
			out[i] = n.String()
		}
	}
	return strings.Join(out, ", ")
}

// receiptsWhy — чем опасен каталог квитанций, открытый всем.
const receiptsWhy = "whoever reads it reads every request to the models and every answer, and a file changed there breaks the gateway's chain"

// check — запустится ли шлюз с этими настройками: те же проверки, что при
// запуске, в том же порядке, но без журнала, без каталогов и без порта.
// warnings — строки, которые шлюз при запуске написал бы в журнал как
// предупреждения. Раньше править настройки советовали с -pubkey, а он кончает
// раньше проверок: битый список сотрудников, пропавший сертификат, имя
// заголовка, которое шлюз не берёт, — ключ печатался, а служба не вставала,
// и под Windows о ней было видно только «не запустилась» (P-736).
//
// lines — доверенные службы списка, которых пускает шлюз (Open WebUI): в
// каком заголовке каждая называет человека и с каких адресов; затем правила
// (п. 106): версия файла и каждое правило шлюза.
//
// Чего check не видит: прав учётной записи службы (его запускает
// администратор, а читает файлы служба) и занятого порта.
func check(cfg *Config, path string) (warnings string, lines []string, err error) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn}))
	if err := winacl.CheckConfig(path); err != nil {
		return "", nil, err
	}
	key, err := gateway.LoadKey(cfg.Key)
	if err != nil {
		return "", nil, err
	}
	// Каталог квитанций шлюз создаёт сам; проверка его не создаёт — созданный
	// администратором, он достался бы не службе.
	if dir := filepath.Dir(cfg.Receipts); exists(dir) {
		if err := winacl.Check(dir, receiptsWhy); err != nil {
			return "", nil, err
		}
	}
	if cfg.TLSKey != "" && exists(cfg.TLSKey) {
		if err := winacl.Check(cfg.TLSKey, tlsKeyWhy); err != nil {
			return "", nil, err
		}
	}
	if cfg.BrowserKey != "" {
		if err := winacl.Check(cfg.BrowserKey, browserKeyWhy); err != nil {
			return "", nil, err
		}
	}
	if cfg.Notify != nil {
		if dir := filepath.Dir(cfg.Notify.File); exists(dir) {
			if err := winacl.Check(dir, alertsWhy); err != nil {
				return "", nil, err
			}
		}
	}
	if err := gateway.CheckHead(cfg.Head, cfg.Receipts); err != nil {
		return "", nil, err
	}
	if cfg.TLSCert != "" {
		if _, err := tlsreload.Load(cfg.TLSCert, cfg.TLSKey, tlsreload.Options{
			Check: func(*tls.Certificate) error { return winacl.Check(cfg.TLSKey, tlsKeyWhy) },
			Log:   log,
		}); err != nil {
			return "", nil, err
		}
	}
	people, err := loadPeople(cfg, path, log)
	if err != nil {
		return "", nil, err
	}
	rules, err := loadRules(cfg, cfg.Policy, log)
	if err != nil {
		return "", nil, err
	}
	if _, err := llmgate.New(gateConfig(cfg, people, rules, key), log); err != nil {
		return "", nil, err
	}
	if people != nil {
		for _, p := range people.People() {
			if p.Vouches != "" && p.Allowed {
				line := "service " + p.Name + " names the person by email in " + p.Vouches + ", from " + fromText(p.From)
				if p.Domain != "" {
					line += "; people not on the users list too, by an email of " + p.Domain
				}
				if users.PublicMail(p.Domain) {
					log.Warn("a service lets in everybody with a mailbox of a public mail service, and anybody can open one: leave domain out of its entry, and put its people on the users list with their email",
						"service", p.Name, "domain", p.Domain, "users_file", cfg.UsersFile)
				}
				if p.Groups != "" {
					line += "; their groups in " + p.Groups + " and " + p.GroupIDs
				}
				lines = append(lines, line)
			}
		}
	}
	if rules != nil {
		lines = append(lines, rules.Rules().Text(rules.Path())...)
	}
	if len(cfg.Tickets) > 0 {
		lines = append(lines, "tickets: a task number in the person's text, such as "+cfg.Tickets[0]+"-142, goes into the receipts of the requests of the session, until the person names another; prefixes "+strings.Join(cfg.Tickets, ", "))
	}
	lines = append(lines, chatText(cfg)...)
	if cfg.private != nil && cfg.private.Prints != nil {
		values, docs := cfg.private.Prints.Counts()
		lines = append(lines, fmt.Sprintf("private: fingerprints %s: %s of the company's lists, %s", cfg.Private.Fingerprints, count(values, "value"), count(docs, "template")))
	}
	lines = append(lines, notifyText(cfg)...)
	lines = append(lines, browserText(cfg)...)
	if cfg.MaxLocalRequests > 0 {
		if localUsed(cfg) {
			lines = append(lines, localText(cfg))
		} else {
			log.Warn(localUnusedNote, "config", path)
		}
	}
	if cfg.ChatNote && !privateUsed(cfg) && !labelsUsed(cfg) {
		log.Warn(chatNoteUnusedNote, "config", path)
	}
	if privateUnused(cfg) {
		log.Warn(privateUnusedNote, "config", path)
	}
	if len(cfg.CollectorSpools) == 0 {
		log.Warn("collector_spools names no collector: the gateway rotates its receipts file and keeps the rotated files until they are deleted by hand", "rotate_mb", cfg.RotateMB)
	}
	return buf.String(), lines, nil
}

// loadPeople — список сотрудников шлюза, как его берут запуск и -check; nil —
// его в настройках path нет.
func loadPeople(cfg *Config, path string, log *slog.Logger) (*users.List, error) {
	if cfg.UsersFile == "" {
		log.Warn("no users file: the sender's name is the client's word, from the "+cfg.UserHeader+" header", "config", path)
		return nil, nil
	}
	people, err := users.Load(cfg.UsersFile, users.Options{
		Service: cfg.Service,
		Check:   func([]users.Entry) error { return winacl.CheckConfig(cfg.UsersFile) },
		Log:     log,
	})
	if err != nil {
		return nil, err
	}
	warnMixed(people.People(), cfg.UsersFile, log)
	return people, nil
}

// count — «1 value», «5 values».
func count(n int, one string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %ss", n, one)
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// gateConfig — настройки шлюза из файла настроек, список сотрудников, правила
// и ключ.
func gateConfig(cfg *Config, people *users.List, rules *policy.File, key ed25519.PrivateKey) llmgate.Config {
	var kinds []string
	var every time.Duration
	if cfg.Notify != nil {
		kinds, every = cfg.Notify.Kinds, time.Duration(cfg.Notify.EveryMinutes*float64(time.Minute))
	}
	return llmgate.Config{
		ExposedKinds: kinds, ExposedEvery: every,
		Routes: cfg.routes, UserHeader: cfg.UserHeader, Users: people, Rules: rules, TokenHeader: cfg.TokenHeader,
		ReceiptsPath: cfg.Receipts, HeadPath: cfg.Head, Key: key, Gateway: cfg.Gateway,
		MaxText: cfg.MaxText, Tickets: cfg.Tickets, Private: cfg.private,
		RotateBytes: int64(cfg.RotateMB) << 20, Collectors: cfg.CollectorSpools, MaxRequests: cfg.MaxRequests, MaxPerPerson: cfg.MaxRequestsPerPerson,
		MaxLocal: cfg.MaxLocalRequests, LocalQueue: cfg.MaxLocalQueue, LocalWait: time.Duration(cfg.LocalWaitSeconds) * time.Second,
		ChatLanguage: cfg.ChatLanguage, ChatContact: cfg.ChatContact, ChatNote: cfg.ChatNote, ChatAgents: cfg.ChatAgents, ChatSteps: cfg.chatSteps(),
	}
}

// tidyEvery — как часто шлюз смотрит, какие повёрнутые файлы квитанций
// сборщики уже отправили (llmgate.Gateway.Tidy).
var tidyEvery = time.Minute

// settingsEvery — как часто шлюз смотрит, не сменились ли правила и список людей.
var settingsEvery = setlog.Every

// routeText — строка -check о маршруте: куда идут его запросы.
func routeText(cfg *Config, r llmgate.Route) string {
	line := "route " + r.Path + " -> " + r.Upstream.String()
	if r.Local {
		line += " (a model on the office's own server)"
	}
	if r.Labels {
		line += ", labels in place of private data"
		if r.Private == nil {
			return line + "; a request with what no label can stand for is refused: no local model"
		}
	}
	if r.Private != nil {
		if r.Labels {
			line += "; what no label can stand for"
		} else {
			line += ", private requests"
		}
		line += " -> " + r.Private.String()
		if r.PrivateModel != "" {
			line += " as " + r.PrivateModel
		}
		if r.WhenDown != "" {
			line += ", and every request while " + r.Upstream.Host + " does not answer"
		}
	} else if !r.Local {
		line += marksText(cfg)
	}
	return line
}

// portError — порт не открылся: занят, или такого адреса у машины нет.
type portError struct{ error }

// open открывает порт и заводит шлюз — в этом порядке: счёт пределов и номера задач
// шлюз читает из своих квитанций, в большой день это секунды, и кто пришёл за это
// время, ждёт ответа, а не получает отказ (P-1133). Соединения держит система, разговор
// с ними начинает serve.
func open(cfg *Config, gc llmgate.Config, log *slog.Logger) (net.Listener, *llmgate.Gateway, error) {
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return nil, nil, portError{err}
	}
	g, err := llmgate.New(gc, log)
	if err != nil {
		ln.Close()
		return nil, nil, err
	}
	return ln, g, nil
}

// loop зовёт do сразу и потом раз в every, пока ctx не отменят.
func loop(ctx context.Context, every time.Duration, do func()) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		do()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// serve отвечает клиентам на порту ln (open), пока ctx не отменят, и
// останавливается так, чтобы квитанции ответа идущих запросов легли. cert —
// сертификат TLS; nil — без TLS.
func serve(ctx context.Context, cfg *Config, ln net.Listener, cert *tlsreload.Cert, g *llmgate.Gateway, raised *alerts, log *slog.Logger) error {
	mux := http.NewServeMux()
	mux.Handle("/", g)
	// Журнал клиентов в режиме наблюдения (OTLP/HTTP, п. 119): запросы идут
	// мимо шлюза, а их события — сюда.
	mux.HandleFunc(llmgate.TelemetryPrefix, g.Telemetry)
	mux.HandleFunc(llmgate.BrowserPrefix, g.Browser)
	browserHandlers(mux, cfg.browser)
	// Проба живости для мониторинга: ничего не говорит и ничего не пишет.
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "ok") })
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if cert != nil {
		tc.GetCertificate = cert.GetCertificate
	}
	srv := &http.Server{
		Handler: mux,
		// Сроков на чтение тела и запись ответа у сервера нет: ответ модели —
		// поток на минуты. Тело запроса ограничивает сам шлюз.
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		TLSConfig:         tc,
		ErrorLog:          quietlog.Server(log),
	}
	// Запросы, которые ждут, вернётся ли облако, остановку не держат.
	srv.RegisterOnShutdown(g.Stop)
	errc := make(chan error, 1)
	go func() {
		if cert != nil {
			// Пути пусты: сертификат даёт tc.GetCertificate. С путями
			// net/http прочёл бы файлы один раз (P-475).
			errc <- srv.ServeTLS(ln, "", "")
		} else {
			errc <- srv.Serve(ln)
		}
	}()
	var routes []string
	for _, r := range cfg.routes {
		routes = append(routes, r.Path+" → "+r.Upstream.String())
	}
	log.Info("esgate is listening", "addr", cfg.Listen, "tls", cert != nil, "routes", strings.Join(routes, ", "),
		"gateway", cfg.Gateway, "receipts", cfg.Receipts, "rotate_mb", cfg.RotateMB, "max_requests", cfg.MaxRequests, "max_requests_per_person", cfg.MaxRequestsPerPerson, "max_local_requests", cfg.MaxLocalRequests, "version", version.String("esgate"))
	if cfg.MetricsListen != "" {
		stopMetrics, addr, err := metrics.Listen(cfg.MetricsListen, raised.metrics(g.Metrics))
		if err != nil {
			_ = srv.Close()
			return fmt.Errorf("metrics_listen: %w", err)
		}
		defer stopMetrics()
		log.Info("metrics", "listen", addr)
	}
	// Чистка повёрнутых файлов квитанций и запись о смене правил и людей
	// (setlog, п. 165) — пока шлюз слушает.
	lctx, stopLoops := context.WithCancel(ctx)
	var loops sync.WaitGroup
	loops.Go(func() { loop(lctx, tidyEvery, g.Tidy) })
	if cfg.UsersFile != "" || cfg.Policy != "" {
		watch := setlog.New(setlog.Config{People: cfg.UsersFile, Rules: cfg.Policy, State: cfg.Head + ".settings", Write: g.Record, Log: log})
		loops.Go(func() { loop(lctx, settingsEvery, watch.Check) })
	}
	defer func() { stopLoops(); loops.Wait() }()

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	// Идущим ответам — полминуты дойти: их квитанции ответа лягут и при
	// обрыве, с пометкой, что ответ не дошёл до конца.
	log.Info("stopping")
	sctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := srv.Shutdown(sctx); err != nil {
		_ = srv.Close()
	}
	// Соединения закрыты, а квитанции ответа оборванных запросов ещё
	// пишутся: дождаться их, но не дольше нескольких секунд.
	done := make(chan struct{})
	go func() { g.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		log.Warn("some requests were still in flight at exit: their response receipts may be missing")
	}
	return nil
}

// serviceLog — куда писать журнал: настройка log, а у службы без неё —
// esgate.log рядом с файлом настроек.
func serviceLog(service bool, configured, configPath string) string {
	if configured != "" || !service {
		return configured
	}
	return filepath.Join(filepath.Dir(configPath), defaultLog)
}

// fileLog — журнал шлюза, когда он в файле: туда же — отказ, с которым шлюз
// останавливается (fail).
var fileLog *slog.Logger

// logFile — файл этого журнала (тестам — закрыть его).
var logFile *os.File

// asService — esgate запустил диспетчер служб Windows.
var asService bool

// prepareFiles создаёт каталог квитанций и проверяет, что каталог и ключ TLS
// закрыты от других пользователей машины. Под Windows режимы ничего не
// закрывают (P-428): новый каталог получает свой список доступа, открытый
// всем — отказ (internal/winacl); под Unix — прежний каталог 0700.
func prepareFiles(cfg *Config) error {
	dir := filepath.Dir(cfg.Receipts)
	if err := winacl.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := winacl.Check(dir, receiptsWhy); err != nil {
		return err
	}
	if cfg.TLSKey != "" {
		if err := winacl.Check(cfg.TLSKey, tlsKeyWhy); err != nil {
			return err
		}
	}
	if cfg.BrowserKey != "" {
		return winacl.Check(cfg.BrowserKey, browserKeyWhy)
	}
	return nil
}

// tlsKeyWhy — чем опасен ключ TLS, открытый всем: отказ при запуске и при
// замене сертификата.
const tlsKeyWhy = "whoever reads it can pose as this gateway to the office's machines and take their API keys and login tokens"

// openLog — журнал шлюза: в файл path (дописывается) или, без него, в
// stderr.
func openLog(path string) (*slog.Logger, error) {
	if path == "" {
		return slog.New(slog.NewTextHandler(os.Stderr, nil)), nil
	}
	if err := winacl.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o640)
	if err != nil {
		return nil, err
	}
	fileLog, logFile = slog.New(slog.NewTextHandler(f, nil)), f
	// Каталог журнала, открытый всем (P-428), — отказ; запись о нём идёт в
	// тот же журнал: у службы stderr не видит никто.
	if err := winacl.Check(filepath.Dir(path), "whoever reads it sees who sent requests through the gateway and when"); err != nil {
		return nil, err
	}
	return fileLog, nil
}

// fail — ошибка, с которой шлюз работать не может: в stderr и в журнал, если
// он в файле, и выход.
func fail(err error) {
	if err == nil {
		return
	}
	if fileLog != nil {
		fileLog.Error("esgate stops", "err", err)
		// И строкой как есть: в записи выше кавычки и \ экранированы, а
		// команду из отказа (icacls) человек копирует отсюда.
		if logFile != nil {
			fmt.Fprintln(logFile, "error:", err)
		}
	} else if asService {
		eventLogError(err)
	}
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}
