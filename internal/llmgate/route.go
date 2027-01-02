package llmgate

// Маршруты шлюза: какой адрес шлюза ведёт к какому API модели (DECISIONS,
// п. 54).
//
// Клиенту адрес API задают одной строкой — базовым адресом
// (ANTHROPIC_BASE_URL у Claude Code, base_url у Codex, OPENAI_BASE_URL у
// прочих), и к нему он приписывает пути запросов. Маршрут — то же самое на
// стороне шлюза: первый отрезок пути (/anthropic, /openai, /chatgpt) называет
// маршрут, остаток — путь запроса у API, базовый адрес которого знает
// маршрут. Клиенту базовым адресом ставится адрес шлюза с отрезком маршрута, и
// больше он про шлюз ничего не знает:
//
//	https://gate:8443/openai/chat/completions  →  https://api.openai.com/v1/chat/completions
//
// Наружу уходит не путь, который прислал клиент, а путь из таблицы ниже:
// неучтённого пути наружу у шлюза нет.

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"
)

// API — формат запросов и ответов маршрута.
type API string

const (
	// APIAnthropic — Anthropic Messages: Claude Code.
	APIAnthropic API = "anthropic"
	// APIOpenAI — OpenAI: Chat Completions и Responses. Им говорят клиенты с
	// ключом API OpenAI и Codex — и с ключом, и по подписке ChatGPT (у
	// подписки другой адрес API, тот же формат).
	APIOpenAI API = "openai"
)

// Route — маршрут шлюза.
type Route struct {
	// Path — отрезок пути шлюза: "/openai".
	Path string
	API  API
	// Upstream — базовый адрес API: путь запроса приписывается к нему
	// (https://api.openai.com/v1 + /chat/completions).
	Upstream *url.URL
	// Private — базовый адрес локальной модели того же формата (LiteLLM:
	// http://127.0.0.1:4000 у Anthropic, http://127.0.0.1:4000/v1 у OpenAI):
	// туда уходит запрос, в котором нашлось личное (private.go). nil —
	// маршрут личного не проверяет.
	Private *url.URL
	// PrivateModel — под каким именем модели запрос уходит к Private: шлюз
	// меняет "model" в теле (withModel), остальное — байт в байт. Нужно
	// локальной модели, которая отвечает только на свои имена (Ollama без
	// LiteLLM): клиент назвал модель облака. "" — тело уходит как есть
	// (DECISIONS, п. 116).
	PrivateModel string
	// Labels — личное уходит в облако метками, «[ИИН-1]», а в ответ встают
	// настоящие значения (labels.go; DECISIONS, п. 163). Только OpenAI Chat
	// Completions. Чего меткой не закрыть, идёт к Private, а нет её — никуда.
	Labels bool
	// WhenDown — что делать, когда API маршрута недоступно (down.go):
	// WhenDownLocal — запрос идёт к Private, как запрос с личным. "" — ничего:
	// клиент получает отказ. Без Private — ошибка настроек (DECISIONS, п. 148).
	WhenDown string
	// Local — модель маршрута стоит на своём сервере: запросы не выходят из
	// офиса (DECISIONS, п. 106). В квитанции — local, на странице —
	// «Локально». Проверки личного такому маршруту не нужно: Private с ним —
	// ошибка настроек.
	Local bool
}

// DefaultRoutes — маршруты, когда настройки их не называют: Claude Code,
// клиенты API OpenAI и Codex по подписке ChatGPT.
func DefaultRoutes() []Route {
	must := func(s string) *url.URL {
		u, err := url.Parse(s)
		if err != nil {
			panic(err)
		}
		return u
	}
	return []Route{
		{Path: "/anthropic", API: APIAnthropic, Upstream: must("https://api.anthropic.com")},
		{Path: "/openai", API: APIOpenAI, Upstream: must("https://api.openai.com/v1")},
		// Codex по подписке ChatGPT ходит не в API OpenAI, а сюда; ключ API
		// здесь не принимают, токен подписки — не принимает API.
		{Path: "/chatgpt", API: APIOpenAI, Upstream: must("https://chatgpt.com/backend-api/codex")},
	}
}

// kind — что за запрос и как читать его тело и ответ.
type kind int

const (
	kindMessages  kind = iota + 1 // Anthropic Messages и подсчёт токенов
	kindChat                      // OpenAI Chat Completions
	kindResponses                 // OpenAI Responses и сжатие разговора (compact)
	kindModels                    // список моделей: без тела, без квитанций
)

// countTokens — подсчёт токенов у Anthropic: ответ модели на него — число.
const countTokens = "/v1/messages/count_tokens"

type endpoint struct {
	path   string
	method string
	kind   kind
}

// endpoints — что шлюз пропускает у API каждого формата; путь — от базового
// адреса API. Остальное — 404.
//
// Список моделей идёт без квитанций: в нём ничего от отправителя нет, а без
// него не работают Codex (OpenAI требует его от шлюзов) и клиенты вроде Open
// WebUI. Подсчёт токенов несёт содержимое наружу — он с квитанциями.
var endpoints = map[API][]endpoint{
	APIAnthropic: {
		{"/v1/messages", http.MethodPost, kindMessages},
		{countTokens, http.MethodPost, kindMessages},
		{"/v1/models", http.MethodGet, kindModels},
	},
	APIOpenAI: {
		{"/chat/completions", http.MethodPost, kindChat},
		{"/responses", http.MethodPost, kindResponses},
		{"/responses/compact", http.MethodPost, kindResponses},
		{"/models", http.MethodGet, kindModels},
	},
}

// CheckRoutes проверяет маршруты и отдаёт их с базовыми адресами без косой
// черты в конце. Её зовёт New; esgate — ещё при чтении настроек, чтобы
// ошибка называла файл настроек.
func CheckRoutes(routes []Route) ([]Route, error) {
	if len(routes) == 0 {
		return nil, errors.New("llmgate: no routes")
	}
	out := make([]Route, len(routes))
	seen := map[string]bool{}
	for i, r := range routes {
		if !validRoutePath(r.Path) {
			return nil, fmt.Errorf("llmgate: route %q: a slash and 1 to 64 lowercase letters, digits and . _ -", r.Path)
		}
		if seen[r.Path] {
			return nil, fmt.Errorf("llmgate: route %s is named twice", r.Path)
		}
		if r.Path == TelemetryRoute {
			return nil, fmt.Errorf("llmgate: route %s: the path where the gateway takes the clients' telemetry", r.Path)
		}
		if r.Path == BrowserRoute {
			return nil, fmt.Errorf("llmgate: route %s: the path where the gateway takes what the browser extension saw", r.Path)
		}
		seen[r.Path] = true
		if _, ok := endpoints[r.API]; !ok {
			return nil, fmt.Errorf("llmgate: route %s: api %q: %q or %q", r.Path, r.API, APIAnthropic, APIOpenAI)
		}
		u, err := checkUpstream(r.Path, "upstream", r.Upstream)
		if err != nil {
			return nil, err
		}
		r.Upstream = u
		if r.Private != nil {
			if r.Local {
				return nil, fmt.Errorf("llmgate: route %s: a local route needs no private upstream: its requests stay on the office's server anyway", r.Path)
			}
			if r.Private, err = checkUpstream(r.Path, "private upstream", r.Private); err != nil {
				return nil, err
			}
		}
		if r.Labels {
			if r.Local {
				return nil, fmt.Errorf("llmgate: route %s: a local route needs no labels: its requests stay on the office's server anyway", r.Path)
			}
			if r.API != APIOpenAI {
				return nil, fmt.Errorf("llmgate: route %s: labels are for Chat Completions, api %q: in the code an agent reads and writes they would break it", r.Path, APIOpenAI)
			}
		}
		if r.PrivateModel != "" {
			if r.Private == nil {
				return nil, fmt.Errorf("llmgate: route %s: a private model without a private upstream: it names the model of the local one, where private requests go", r.Path)
			}
			if !validModelName(r.PrivateModel) {
				return nil, fmt.Errorf("llmgate: route %s: private model %q: the model's name at the local model, 1 to 200 printable characters without spaces at its ends", r.Path, r.PrivateModel)
			}
		}
		switch {
		case r.WhenDown == "":
		case r.WhenDown != WhenDownLocal:
			return nil, fmt.Errorf("llmgate: route %s: when down %q: %q, the office's own model, or nothing", r.Path, r.WhenDown, WhenDownLocal)
		case r.Private == nil:
			return nil, fmt.Errorf("llmgate: route %s: when down %q without a private upstream: it is the local model that answers while the upstream does not", r.Path, r.WhenDown)
		}
		out[i] = r
	}
	return out, nil
}

// validModelName — имя модели, каким его можно послать: печатные знаки,
// без пробелов по краям.
func validModelName(s string) bool {
	if s == "" || len(s) > 200 || strings.TrimSpace(s) != s || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

// checkUpstream — базовый адрес без косой черты в конце.
func checkUpstream(route, what string, u *url.URL) (*url.URL, error) {
	if u == nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, fmt.Errorf("llmgate: route %s: the %s must be an http(s) URL with a host", route, what)
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.User != nil || u.Opaque != "" {
		return nil, fmt.Errorf("llmgate: route %s: the %s must not carry a query, a fragment or credentials", route, what)
	}
	// Путь без косой черты в начале (так его собирает url.URL.JoinPath от
	// пустого пути) дал бы строку запроса, которую сервер не примет.
	if p := u.Path; p != "" && p[0] != '/' {
		return nil, fmt.Errorf("llmgate: route %s: the path of the %s %q must start with a slash", route, what, p)
	}
	c := *u
	c.Path, c.RawPath = strings.TrimRight(c.Path, "/"), ""
	return &c, nil
}

// validRoutePath — "/" и от 1 до 64 знаков из строчной латиницы, цифр и . _ -.
func validRoutePath(s string) bool {
	if len(s) < 2 || len(s) > 65 || s[0] != '/' {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return s != "/." && s != "/.."
}

// target — куда идёт запрос: маршрут и путь у его API.
type target struct {
	route *Route
	ep    endpoint
	// stranger — список моделей спросил тот, кого шлюз не знает (models).
	stranger bool
}

// aliases — другое имя пути у клиента: запрос идёт к API, в квитанции и в
// журнал под путём из endpoints. Antigravity в режиме шлюза (wireProtocol
// "openai") приписывает к адресу шлюза /v1/chat/completions, а базовый адрес
// маршрута OpenAI уже кончается версией API (…/v1, …/v1beta/openai) — P-440.
var aliases = map[API]map[string]string{
	APIOpenAI: {"/v1/chat/completions": "/chat/completions"},
}

// match ищет маршрут и путь запроса. Не нашлось — status и текст отказа.
func (g *Gateway) match(path, method string) (t target, status int, msg string) {
	prefix, rest := path, ""
	if i := strings.IndexByte(path[min(1, len(path)):], '/'); i >= 0 {
		prefix, rest = path[:i+1], path[i+1:]
	}
	r, ok := g.routes[prefix]
	if !ok {
		return t, http.StatusNotFound, fmt.Sprintf("this gateway has no route %q; its routes are %s", prefix, g.routeList)
	}
	if to, ok := aliases[r.API][rest]; ok {
		rest = to
	}
	for _, ep := range endpoints[r.API] {
		if ep.path != rest {
			continue
		}
		if ep.method != method {
			return target{route: r, ep: ep}, http.StatusMethodNotAllowed, "use " + ep.method
		}
		return target{route: r, ep: ep}, 0, ""
	}
	var paths []string
	for _, ep := range endpoints[r.API] {
		paths = append(paths, r.Path+ep.path)
	}
	return t, http.StatusNotFound, fmt.Sprintf("route %s serves %s only", r.Path, strings.Join(paths, ", "))
}
