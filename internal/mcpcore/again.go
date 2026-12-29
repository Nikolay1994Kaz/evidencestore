package mcpcore

// ОТВЕТ, КОТОРЫЙ ПОПРОСИЛИ ЗАНОВО (DECISIONS, п. 157; P-1158). Под ответом чата
// (Open WebUI) стоит кнопка «Попробовать снова», а вопрос можно исправить и послать
// ещё раз. И то и другое чат делает без следа прежнего ответа: модель видит один
// вопрос и проходит все шаги с начала. «Подними цену на 10 %» так поднимает её
// дважды, и ни модель, ни человек об этом не узнают: на экране — один вопрос и один
// ответ.
//
// Заметить это можно только здесь: место вопроса в разговоре и номер ответа чат шлёт
// в заголовках каждого вызова, а модели их не говорит. Повторённый и исправленный
// вопросы стоят там же, где первый, — после того же сообщения (Turn.After), а ответы
// на этом месте разные (Turn.Answer). Правило: в одном месте разговора данные
// меняет один ответ. Прежний что-то изменил — действие нового останавливается до
// системы с причиной asked-again, и агент говорит человеку, что уже сделано. Нужно
// ещё раз — новый вопрос внизу разговора: место у него своё.
//
// ЧЕЙ ЭТО БЫЛ ОТВЕТ, НЕ ВАЖНО (P-1177). Разговор открывают коллеге («Поделиться», с
// правом отвечать), и кнопка под чужим ответом есть и у него: вопрос идёт тот же, а
// почта — его. Поэтому место ищется у всех людей этого разговора. Копия разговора у
// другого человека — уже его разговор, и вопрос в ней — его.
//
// Строже, чем «то же самое изменение»: текст SQL модель пишет каждый раз заново
// (price * 1.1, price + price / 10), и сличать его — угадывать. Что прежний ответ
// только читал или не смог, новому не мешает.
//
// Верят заголовкам только у доверенной службы (vouches), как и почте. Чат, который
// места вопроса не называет, работает как раньше: установщик заголовок пишет сам, а
// для подключённого руками о нём сказано в справке (docs/chat.md).

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
)

// Заголовки Open WebUI 0.14: разговор и ответ он называет сам
// (ENABLE_FORWARD_USER_INFO_HEADERS), место вопроса — своим заголовком подключения,
// в котором стоит {{USER_MESSAGE_PARENT_ID}}. Пустой он у первого вопроса разговора;
// без него места нет.
const (
	headerChat   = "X-OpenWebUI-Chat-Id"
	headerAnswer = "X-OpenWebUI-Message-Id"
	headerAfter  = "X-OpenWebUI-User-Message-Parent-Id"
)

// talk — где в разговоре чата шёл вызов: номер разговора и ход в нём; turn == nil —
// чат места вопроса не назвал.
type talk struct {
	session string
	turn    *gateway.Turn
}

// channelPrefix — начало номера «разговора» у канала Open WebUI (routers/channels.py):
// он один на всех людей канала и навсегда.
const channelPrefix = "channel:"

// talkOf — где в разговоре шлёт вызов доверенная служба. У вопроса из канала места
// нет: чат его не называет, и все вопросы канала стояли бы на одном — на месте
// первого (P-1188); кнопки «Попробовать снова» в канале тоже нет.
func talkOf(h http.Header) talk {
	t := talk{session: messageID(h.Get(headerChat))}
	after := h.Values(headerAfter)
	answer := messageID(h.Get(headerAnswer))
	if len(after) != 1 || answer == "" || strings.HasPrefix(t.session, channelPrefix) {
		return t
	}
	at := messageID(after[0])
	if at == "" && (after[0] != "" || t.session == "") {
		return t // место не разобрать: первый вопрос узнаётся по разговору
	}
	t.turn = &gateway.Turn{After: at, Answer: answer}
	return t
}

// maxMessageID — длина номера разговора и сообщения: у Open WebUI это UUID, у
// временного разговора — номер соединения с приставкой.
const maxMessageID = 128

// messageID — номер из заголовка, каким он ляжет в квитанцию: буквы, цифры и . _ : -;
// "" — не номер. Чат, который подстановки не знает, прислал бы её саму
// ({{USER_MESSAGE_PARENT_ID}}), и все вопросы всех людей стояли бы на одном месте.
func messageID(s string) string {
	if len(s) > maxMessageID || strings.ContainsFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._:-", r))
	}) {
		return ""
	}
	return s
}

type talkKey struct{}

// withTalk — вызов идёт в разговоре t.
func withTalk(ctx context.Context, t talk) context.Context {
	return context.WithValue(ctx, talkKey{}, t)
}

// talkIn — разговор вызова; пустой — вызов не из чата.
func talkIn(ctx context.Context) talk {
	t, _ := ctx.Value(talkKey{}).(talk)
	return t
}

const (
	// answersKeep — сколько помнить, что ответ менял данные: разговор открывают и на
	// другой день.
	answersKeep = 7 * 24 * time.Hour
	// maxAnswers — сколько таких ответов помнится у одного человека: последние.
	maxAnswers = 64
)

// answered — ответ чата, который изменил данные: место вопроса, разговор и сам ответ
// (отпечатками, чтобы состояние не росло), первое его действие и когда.
type answered struct {
	Place    string `json:"p"`
	Chat     string `json:"c,omitempty"`
	Answer   string `json:"a"`
	ActionID string `json:"id"`
	At       int64  `json:"t"`           // мс, время последнего действия
	More     int    `json:"n,omitempty"` // сколько действий было ещё
}

// place — место вопроса в разговоре: сообщение, после которого он стоит. Номер
// сообщения один на весь чат, и копия разговора его сохраняет; у первого вопроса
// места раньше разговора нет.
func place(session string, t *gateway.Turn) string {
	if t.After != "" {
		return mark("after", t.After)
	}
	return chatMark(session)
}

// chatMark — отпечаток разговора; "" — чат его не назвал.
func chatMark(session string) string {
	if session == "" {
		return ""
	}
	return mark("chat", session)
}

// mark — короткий отпечаток.
func mark(kind, s string) string {
	sum := sha256.Sum256([]byte(kind + "\x00" + s))
	return hex.EncodeToString(sum[:8])
}

// touched — после исхода a данные изменены или могли измениться. counted — строки
// действий этого агента считаются (у них есть предел): ноль тогда и значит ноль.
func touched(a gateway.Action, counted bool) bool {
	switch a.Outcome {
	case "refused", "failed":
		return false
	case "committed":
		return a.Rows > 0 || a.RowsUnknown || !counted
	}
	return true // unknown и исходы системы (escaped)
}

// counted — строки действий агента, чьи пределы — lim, считаются до фиксации.
func (lim Limits) counted() bool { return lim.RowLimit > 0 || lim.WindowRows > 0 || lim.Approve }

// answered — что исход a действия, время которого at, добавляет к памяти об ответах
// чата. Откат, который зафиксирован, снимает то, что он вернул.
func (u *usage) answered(a gateway.Action, at time.Time, counted bool) {
	if a.Undoes != "" && a.Outcome == "committed" {
		u.Answers = slices.DeleteFunc(u.Answers, func(x answered) bool { return x.ActionID == a.Undoes && x.More == 0 })
	}
	if a.Turn == nil || !touched(a, counted) {
		return
	}
	x := answered{Place: place(a.Session, a.Turn), Chat: chatMark(a.Session), Answer: mark("answer", a.Turn.Answer), ActionID: a.ActionID, At: at.UnixMilli()}
	if i := slices.IndexFunc(u.Answers, func(y answered) bool { return y.Place == x.Place && y.Answer == x.Answer }); i >= 0 {
		x.ActionID, x.More = u.Answers[i].ActionID, u.Answers[i].More+1
		u.Answers = slices.Delete(u.Answers, i, i+1)
	}
	u.Answers = append(u.Answers, x)
	if n := len(u.Answers) - maxAnswers; n > 0 {
		u.Answers = slices.Delete(u.Answers, 0, n)
	}
}

// askedAgain — действие идёт в ответе, который дают заново, а прежний ответ на этом
// месте разговора данные уже изменил: отказ (причина asked-again, номер прежнего
// действия — в repeats) и слова агенту. nil — это не так.
//
// Зовётся дважды: до системы (Act) и сразу за намерением (Step.Intent). У одного
// человека действия идут по очереди (ActionLock), а у двоих — разом: оба могли пройти
// первую проверку, пока ни один ничего не сделал. Намерения же в цепочке по порядку,
// и уступает то, что записано позже.
func (c *Core) askedAgain(b Body) error {
	a := b.Common()
	if a.Turn == nil {
		return nil
	}
	now := c.now()
	s, err := c.current(now)
	if err != nil {
		// Не узнать — не пускать: второе такое же изменение никто бы не заметил.
		return fmt.Errorf("the receipts journal could not be read, so it cannot be checked whether an earlier answer to this question has changed the data already: %w", err)
	}
	at, chat, answer := place(a.Session, a.Turn), chatMark(a.Session), mark("answer", a.Turn.Answer)
	// earlier — другой ответ на том же месте: свой — и в копии разговора (номера
	// сообщений в ней те же), чужой — только в этом же разговоре.
	earlier := func(agent, inChat, there, other string) bool {
		return there == at && other != answer && (agent == a.Agent || chat != "" && inChat == chat)
	}
	refuse := func(agent, id, did, when string) error {
		a.Outcome, a.Cause, a.Repeats = "refused", CauseAskedAgain, id
		who := ""
		if agent != a.Agent {
			who = ", to another person of this conversation"
		}
		return fmt.Errorf("this question was answered before%s, and that answer %s the data already: action %s%s. "+
			"The person has asked for the answer again or corrected the question, and what that answer did stays done: an answer given again does not change the data a second time. "+
			"Tell the person what was done then and that nothing is changed now. If they want one more change, they write it as a new message in this conversation", who, did, id, when)
	}
	mine := uint64(math.MaxUint64) // намерения ещё нет: раньше него — любое
	if i := s.find(a.Agent, a.ActionID); i >= 0 {
		mine = s.Open[i].Seq
	}
	// Действие прежнего ответа, чей исход ещё не известен, могло и сделаться: своё —
	// прервано (Settle его ещё не выяснил), чужое — может, ещё идёт.
	for _, o := range s.Open {
		if o.Turn == nil || o.Seq >= mine || !earlier(o.Agent, chatMark(o.Session), place(o.Session, o.Turn), mark("answer", o.Turn.Answer)) {
			continue
		}
		if o.Agent != a.Agent {
			return refuse(o.Agent, o.ActionID, "may have changed", " (it is still running, or it was cut off in the middle: its outcome is not known yet)")
		}
		return refuse(o.Agent, o.ActionID, "may have changed", " (it was cut off in the middle, and its outcome is not known yet)")
	}
	var last answered
	whose := ""
	for agent, u := range s.Agents {
		for _, x := range u.Answers {
			if earlier(agent, x.Chat, x.Place, x.Answer) && now.Sub(time.UnixMilli(x.At)) <= answersKeep && x.At >= last.At {
				last, whose = x, agent
			}
		}
	}
	if whose == "" {
		return nil
	}
	more := ""
	if last.More > 0 {
		more = fmt.Sprintf(" and %d more", last.More)
	}
	return refuse(whose, last.ActionID, "has changed", " at "+time.UnixMilli(last.At).UTC().Format(time.DateTime)+" UTC"+more)
}
