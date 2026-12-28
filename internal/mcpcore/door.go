package mcpcore

// КТО ПРИШЁЛ (DECISIONS, пп. 67, 71, 156). Агента в сетевом режиме называет
// токен, а не слова клиента. Чат (Open WebUI) ходит к серверу одним токеном на
// всех своих людей, и токен этот — доверенной службы списка сотрудников
// (vouches): кто из людей зовёт инструмент, говорит её заголовок. Поэтому токен
// такой службы называет не её, а человека: дальше вызов идёт под его именем — с
// его отделом и правилами, в его очереди, в его пределах, и в квитанции стоит
// он, а рядом — служба, которая его назвала (via).
//
// Раньше служба входила сюда как она сама: один агент webui на всех людей чата,
// с одними правами и одним счётом, и по журналу нельзя было сказать, кто из них
// удалил сорок строк.
//
// Чем это отличается от шлюза (internal/llmgate, vouched), где сделано то же:
//   - к моделям пускают и человека, чья почта — домена компании, а записи в
//     списке нет (domain, п. 107). К базе — нет: отдела у него нет, правил для
//     него не написать, а отвечать за изменение некому;
//   - служба, которая человека не назвала, — отказ. Под своим именем она не
//     действует нигде: на ней нет человека;
//   - групп чата (service_groups правил) базы не читают: права здесь дают отдел
//     и имя из списка.
//
// Верить службе — верить тому, кто её ведёт: администратор чата может назваться
// любым человеком списка (docs/limitations.md). Поэтому к базе чат пускают
// отдельно — словом в access её записи, — а от большого изменения защищает
// решение другого человека (approve_over), а не имя в заголовке.

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

// caller — кто шлёт запрос: имя агента (по нему выбирается ядро) и доверенная
// служба, которая его назвала; via пуст — он пришёл со своим токеном.
type caller struct{ agent, via string }

// with — поля строки журнала о вызове этого агента.
func (c caller) with(args ...any) []any {
	who := []any{"agent", c.agent}
	if c.via != "" {
		who = append(who, "via", c.via)
	}
	return append(who, args...)
}

// refusal — отказ у двери: код ответа HTTP и слова клиенту. Квитанции о нём
// нет: вызов не начинался, а писать на диск по слову любого, кто дотянулся до
// порта, — дать ему заполнить журнал.
type refusal struct {
	status int
	text   string
}

// header — заголовок, без которого 401 не 401.
func (d *refusal) header(w http.ResponseWriter) {
	if d.status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Bearer realm="esmcp"`)
	}
}

// noToken — токена нет, он чужой, не к этому серверу или пришёл не с адреса
// своей службы: держателю сервер не говорит, что из этого.
var noToken = &refusal{status: http.StatusUnauthorized,
	text: "unauthorized: the Authorization header must carry the token of an agent of this server (Bearer)"}

// errAccess — пока вызов ждал, доступ того, кто его прислал, кончился (still).
var errAccess = errors.New("the access of whoever sent the call ended while it waited")

// moreRefused — слова quietlog о строках, которые не записаны.
const moreRefused = "more requests were refused before they became calls; their lines are not written"

// stranger — строка о том, кого сервер не знает.
func (h *HTTP) stranger(msg string, args ...any) {
	h.strangers.Line(h.log, h.now(), slog.LevelWarn, moreRefused, msg, args...)
}

// ErrorLog — журнал для http.Server.ErrorLog этого обработчика: соединение, где не
// вышло и рукопожатие TLS, — тоже незнакомец.
func (h *HTTP) ErrorLog() *log.Logger { return h.strangers.ErrorLog(h.log, h.now) }

// turned — строка о том, кого сервер знает и не пускает.
func (h *HTTP) turned(msg string, args ...any) {
	h.turnedAway.Line(h.log, h.now(), slog.LevelWarn, moreRefused, msg, args...)
}

// callerOf — кто шлёт запрос r, по заголовку Authorization: Bearer <токен>:
// агент из Agents; человек из списка сотрудников, у кого этот сервер в access;
// с токеном доверенной службы списка — человек, которого она назвала (vouched).
// Сверяются все записи, без раннего выхода: время ответа не говорит, близок ли
// токен к чьему-то.
func (h *HTTP) callerOf(r *http.Request) (caller, *refusal) {
	// Заголовок без пробелов по краям, и пробел в нём есть: после него —
	// хотя бы один знак, токен не пустой.
	scheme, token, ok := strings.Cut(strings.TrimSpace(r.Header.Get("Authorization")), " ")
	token = strings.TrimSpace(token)
	if ok && strings.EqualFold(scheme, "Bearer") {
		sum := sha256.Sum256([]byte(token))
		name, found := "", false
		for _, a := range h.cfg.Agents {
			if subtle.ConstantTimeCompare(sum[:], a.Token[:]) == 1 {
				name, found = a.Name, true
			}
		}
		if found {
			// Токен из Agents — программы: людей она не называет, и заголовок с
			// почтой у неё ничего не значит.
			return caller{agent: name}, nil
		}
		if h.cfg.Users != nil {
			if p, ok := h.cfg.Users.Person(token); ok {
				return h.listed(r, token, p)
			}
		}
	}
	h.stranger("a request without a valid token was refused", "peer", r.RemoteAddr)
	return caller{}, noToken
}

// listed — кто шлёт запрос с токеном записи p списка сотрудников. Личный токен
// называет своего человека и тогда, когда рядом пришёл заголовок с чужой
// почтой: заголовок значит что-то только у доверенной службы.
func (h *HTTP) listed(r *http.Request, token string, p users.Entry) (caller, *refusal) {
	switch {
	case p.Vouches != "":
		return h.vouched(r, token, p)
	case p.Allowed:
		return caller{agent: p.Name}, nil
	case p.Expired:
		h.turned("a person whose token is past its term was refused", "user", p.Name, "ended", p.Expires.Format(time.RFC3339), "peer", r.RemoteAddr)
	case p.Orphan:
		h.turned("an agent nobody answers for was refused: its owner is not a person on the users list", "user", p.Name, "owner", p.Owner, "peer", r.RemoteAddr)
	default:
		h.turned("a person without access to this server was refused", "user", p.Name, "peer", r.RemoteAddr)
	}
	return caller{}, noToken
}

// vouched — человек, которого назвала доверенная служба svc в своём заголовке:
// с адреса из её from, почта — чья-то в списке, доступ и срок у обоих
// (users.List.Vouched). Отказ — 403 со словами, что делать администратору; о
// чужих записях списка в нём ничего, это — в журнале сервера. Токен не с адреса
// службы — 401, как чужой: держатель его копии — не служба (п. 105, P-866).
func (h *HTTP) vouched(r *http.Request, token string, svc users.Entry) (caller, *refusal) {
	p, via, err := h.cfg.Users.Vouched(token, r.Header.Get(svc.Vouches), r.RemoteAddr)
	if err == nil && !p.Unlisted {
		return caller{agent: p.Name, via: via}, nil
	}
	if errors.Is(err, users.ErrNotFrom) {
		h.stranger("the token of a service that vouches for people came from an address not on its from list: whoever holds it is not the service", "service", svc.Name, "peer", r.RemoteAddr)
		return caller{}, noToken
	}
	why := "nobody on the users list has this email: the service may name such a person to the models (domain), not to this server"
	e := &users.VouchError{Kind: users.ErrNotListed, Service: h.cfg.Users.Service(), Via: svc.Name, Header: svc.Vouches, Named: p.Email}
	if err != nil {
		why = err.Error()
		if ve := (*users.VouchError)(nil); errors.As(err, &ve) {
			e = ve
		}
	}
	h.turned("a call a service vouched for was refused", "service", svc.Name, "named", e.Named, "user", e.Person, "why", why, "peer", r.RemoteAddr)
	return caller{}, &refusal{status: http.StatusForbidden, text: vouchText(e)}
}

// vouchText — отказ службе и человеку, которого она назвала: что не так и что
// сделать администратору. Почта, которой в списке нет, — всегда одни слова:
// почему её не взяли ещё (домен чужой; имя из неё занято кем-то другим), — о
// чужих записях, и человеку в чате их не говорят.
func vouchText(e *users.VouchError) string {
	switch e.Kind {
	case users.ErrNotNamed:
		return fmt.Sprintf("forbidden: %v. It may act here only for a person it names. Ask your administrator to make it send that header with each call (Open WebUI: ENABLE_FORWARD_USER_INFO_HEADERS=True)", e)
	case users.ErrNoAccess:
		whose := cmp.Or(e.Person, e.Via)
		return fmt.Sprintf("forbidden: %v. Ask your administrator to add %s to access of %s on the users list (esgate users access)", e, e.Service, whose)
	case users.ErrTermEnded:
		return fmt.Sprintf("forbidden: %v. Ask your administrator for a new one (esgate users renew)", e)
	case users.ErrNotListed, users.ErrForeignDomain, users.ErrBadName, users.ErrNameTaken:
		e = &users.VouchError{Kind: users.ErrNotListed, Service: e.Service, Via: e.Via, Named: e.Named}
		return fmt.Sprintf("forbidden: %v. Only people on that list may act here: each of them answers for what is done under their name. Ask your administrator to add this person with this email, a department and %s in access (esgate users add)", e, e.Service)
	}
	return "forbidden: " + e.Error() + ". Ask your administrator"
}

// still — тот же ли человек шлёт запрос r, когда вызов дождался своей очереди
// или решения: nil — тот же, и доступ при нём и при службе, которая его
// назвала. Иначе — отказ: чат мог лишиться доступа, человека могли убрать из
// списка, а его почту — отдать другому.
func (h *HTTP) still(r *http.Request, who caller) *refusal {
	again, refused := h.callerOf(r)
	if refused == nil && again == who {
		return nil
	}
	const ended = " ended while the call waited; nothing was done"
	if refused == noToken || who.via == "" {
		return &refusal{status: http.StatusUnauthorized, text: "unauthorized: the access of this token" + ended}
	}
	return &refusal{status: http.StatusForbidden, text: "forbidden: the access of " + who.agent + " through " + who.via + ended}
}

type viaKey struct{}

// withVia — агента вызова назвала доверенная служба via.
func withVia(ctx context.Context, via string) context.Context {
	return context.WithValue(ctx, viaKey{}, via)
}

// viaOf — служба, назвавшая агента вызова; "" — он пришёл со своим токеном или
// сервер работает по stdio.
func viaOf(ctx context.Context) string {
	via, _ := ctx.Value(viaKey{}).(string)
	return via
}

type clientKey struct{}

// withClient — клиент, который прислал вызов (clientInfo); nil — он себя не
// назвал.
func withClient(ctx context.Context, info json.RawMessage) context.Context {
	return context.WithValue(ctx, clientKey{}, info)
}

// clientOf — клиент вызова; false — сервер об этом не знает (stdio: клиент
// один, и ядро помнит его с initialize).
func clientOf(ctx context.Context) (json.RawMessage, bool) {
	info, ok := ctx.Value(clientKey{}).(json.RawMessage)
	return info, ok
}

// maxClients — сколько последних сеансов агента помнить по именам клиентов.
const maxClients = 256

// sessionClient — клиент прежней ревизии: он назвал себя один раз, в
// initialize, а дальше его узнают по сеансу.
type sessionClient struct {
	sid  string
	info json.RawMessage
}

// remember — клиент info назвал себя в initialize и получил сеанс sid.
func (s *agentSession) remember(sid string, info json.RawMessage) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.clients) >= maxClients {
		s.clients = slices.Delete(s.clients, 0, len(s.clients)-maxClients+1)
	}
	s.clients = append(s.clients, sessionClient{sid: sid, info: info})
}

// of — контекст вызова: кто назвал агента, какой клиент его прислал и в каком
// разговоре чата (h — заголовки запроса; им верят только у доверенной службы).
// Клиент — этого вызова, а не последнего: у человека их бывает несколько сразу
// (чат и Claude Code), ядро у них одно, и по имени, запомненному в ядре, вызов
// одного записывался бы как вызов другого (P-1153). Современная ревизия
// называет клиента в каждом запросе сама, прежняя — раз, в initialize; чей
// сеанс сервер не помнит (перезапуск), о том в квитанции не сказано ничего.
func (s *agentSession) of(who caller, h http.Header) context.Context {
	sid := h.Get(headerSession)
	var info json.RawMessage
	s.mu.Lock()
	for _, c := range s.clients {
		if sid != "" && c.sid == sid {
			info = c.info
		}
	}
	s.mu.Unlock()
	ctx := withClient(withVia(context.Background(), who.via), info)
	if who.via != "" {
		ctx = withTalk(ctx, talkOf(h))
	}
	return ctx
}
