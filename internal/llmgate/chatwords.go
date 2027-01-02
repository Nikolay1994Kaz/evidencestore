package llmgate

// СЛОВА СОТРУДНИКУ ИЗ ЧАТА (DECISIONS п. 109; P-785, P-795). Отказ, который
// видит человек в окне чата, — короткая фраза на языке настроек
// (Config.ChatLanguage), а не подробности для администратора: они остаются в
// журнале и в квитанции, как были. Пометка в конце ответа своей модели,
// которая ответила вместо облака (Config.ChatNote), — на том же языке. Языка
// нет — отказы прежние, подробные по-английски; пометка — по-английски.
//
// Только для запросов доверенной службы (Open WebUI): Claude Code и Codex
// получают прежние слова — там технические люди, и подробности им нужны.

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Nikolay1994Kaz/evidencestore/internal/policy"
	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

// chatWords — слова одного языка. В фразах с %s на месте адресата — контакт
// (contactOf): «» или «: IT, вн. 204».
type chatWords struct {
	// Предел исчерпан: на маршруте в облако, когда человеку открыта и своя
	// модель (limitCloudLocal), когда нет (limitCloud), на маршруте к своей
	// модели (limitLocal). %d — предел, %s — слово «вопрос» в числе.
	limitCloudLocal, limitCloud, limitLocal string
	question                                func(n int) string
	// То же о токенах (tokens.go): %s — предел.
	tokensCloudLocal, tokensCloud, tokensLocal string
	// noRule — нет правила: модель человеку не открыта.
	noRule string
	// account — служба назвала человека, а его не пускают: почты нет в
	// списке, чужой домен, имя не годится или занято, доступ или срок вышел.
	account string
	// service — отказ самой службе: токен не с её адреса, человека она не
	// назвала, у неё нет доступа или вышел срок, — чат настроен неверно.
	service string
	// noteFound, noteSticky — пометка в конце ответа своей модели: нашлось
	// личное (%s — виды через запятую) или разговор уже у своей модели.
	// noteDown — облако недоступно (down.go).
	noteFound, noteSticky, noteDown string
	// noteLabels — пометка в конце ответа облака: личное нового вопроса ушло метками
	// (labels.go). withheld — отказ: меткой его не закрыть, а своей модели нет. В обеих
	// %s — виды.
	noteLabels, withheld string
	kinds                map[string]string
	// agentShut, agentDown — помощник остался без всех своих баз (chatagent.go):
	// они человеку не открыты или чат до них не дошёл. noteShut, noteGone — то же о
	// части баз, в конце ответа. Первое %s — какие.
	agentShut, agentDown, noteShut, noteGone string
	// busy — своя модель занята (turn.go): её и спрашивали; busyPrivate — к ней ушёл
	// вопрос с личным, busyDown — вопрос, на который не отвечает облако. stopping — шлюз
	// перезапускают, пока вопрос ждёт.
	busy, busyPrivate, busyDown, stopping string
}

// chatLanguages — языки ChatLanguage.
var chatLanguages = map[string]*chatWords{
	"en": {
		limitCloudLocal: "The cloud's limit for today is used up: %d %s a day. Ask our own model: this limit is not for it. The cloud opens again tomorrow.",
		limitCloud:      "The cloud's limit for today is used up: %d %s a day. It opens again tomorrow.",
		limitLocal:      "This model's limit for today is used up: %d %s a day. It opens again tomorrow.",
		question: func(n int) string {
			if n == 1 {
				return "question"
			}
			return "questions"
		},
		tokensCloudLocal: "The cloud's limit for today is used up: %s tokens a day. Tokens are all the text it reads and writes for you, and a long conversation is read anew with every question. Ask our own model: this limit is not for it. The cloud opens again tomorrow.",
		tokensCloud:      "The cloud's limit for today is used up: %s tokens a day. Tokens are all the text it reads and writes for you, and a long conversation is read anew with every question. It opens again tomorrow.",
		tokensLocal:      "This model's limit for today is used up: %s tokens a day. Tokens are all the text it reads and writes for you, and a long conversation is read anew with every question. It opens again tomorrow.",
		noRule:           "This model is not open to you. Choose another model or ask your administrator%s.",
		account:          "Your chat account has no access to the AI. Ask your administrator%s.",
		service:          "The chat cannot reach the AI right now. Tell your administrator%s.",
		noteFound:        "— Answered by our own model: the conversation has what is not sent to the cloud (%s). To ask the cloud, start a new conversation without it.",
		noteSticky:       "— Answered by our own model: earlier in this conversation there was what is not sent to the cloud. To ask the cloud, start a new conversation.",
		noteDown:         "— Answered by our own model: the cloud does not answer right now. Your next questions go to the cloud again as soon as it does.",
		noteLabels:       "— What is private (%s) did not go to the cloud: labels stood for it there, and the values were put into the answer here.",
		withheld:         "The question was not sent: the conversation has what does not go to the cloud (%s). Start a new conversation without it. If this is a mistake, tell your administrator%s.",
		agentShut:        "This assistant works with systems that are not open to you: %s. Choose another model or ask your administrator%s.",
		agentDown:        "The assistant cannot reach its systems right now (%s), and it must not answer for them from memory. Try again in a few minutes. If that does not help, tell your administrator%s.",
		noteShut:         "— Without %s: not open to you, so nothing in this answer comes from there.",
		noteGone:         "— Without %s: no connection right now, so nothing in this answer comes from there.",
		busy:             "Our own model is busy right now. Ask again in a minute.",
		busyPrivate:      "Only our own model may answer this: the conversation has what is not sent to the cloud. It is busy right now. Ask again in a minute.",
		busyDown:         "The cloud does not answer right now, and our own model is busy. Ask again in a minute.",
		stopping:         "The AI is being restarted. Ask again in a minute.",
		kinds: map[string]string{
			FindSecret: "a password or key", FindIIN: "an IIN", FindCard: "a card number", FindIBAN: "an account number",
			FindPhone: "a phone number", FindDoc: "a passport number", FindEmail: "an email address",
			FindMarker: "a confidentiality mark", FindTerm: "a word from the company's list", FindAttachment: "a picture, a sound or a file",
			FindListed: "a name or number from the company's lists", FindTemplate: "text of a company's template",
			reasonCompressed: "a request the gateway could not read", reasonUnreadable: "a request the gateway could not read",
		},
	},
	"ru": {
		limitCloudLocal:  "Лимит облака на сегодня исчерпан: %d %s в сутки. Задайте вопрос нашей модели — для неё этого лимита нет. Облако снова откроется завтра.",
		limitCloud:       "Лимит облака на сегодня исчерпан: %d %s в сутки. Облако снова откроется завтра.",
		limitLocal:       "Лимит этой модели на сегодня исчерпан: %d %s в сутки. Она снова откроется завтра.",
		question:         func(n int) string { return plural(n, "вопрос", "вопроса", "вопросов") },
		tokensCloudLocal: "Лимит облака на сегодня исчерпан: %s токенов в сутки. Токены — весь текст, который оно читает и пишет для вас, а длинный разговор читается заново с каждым вопросом. Задайте вопрос нашей модели — для неё этого лимита нет. Облако снова откроется завтра.",
		tokensCloud:      "Лимит облака на сегодня исчерпан: %s токенов в сутки. Токены — весь текст, который оно читает и пишет для вас, а длинный разговор читается заново с каждым вопросом. Облако снова откроется завтра.",
		tokensLocal:      "Лимит этой модели на сегодня исчерпан: %s токенов в сутки. Токены — весь текст, который она читает и пишет для вас, а длинный разговор читается заново с каждым вопросом. Она снова откроется завтра.",
		noRule:           "Эта модель вам недоступна. Выберите другую модель или обратитесь к администратору%s.",
		account:          "Для вашей учётной записи чата доступ к ИИ не открыт. Обратитесь к администратору%s.",
		service:          "Чат сейчас не может обратиться к ИИ. Сообщите администратору%s.",
		noteFound:        "— Ответила наша модель: в разговоре есть то, что не отправляется в облако (%s). Чтобы спросить облако, начните новый разговор без этих данных.",
		noteSticky:       "— Ответила наша модель: раньше в этом разговоре было то, что не отправляется в облако. Чтобы спросить облако, начните новый разговор.",
		noteDown:         "— Ответила наша модель: облако сейчас не отвечает. Как только оно ответит, следующие вопросы снова пойдут туда.",
		noteLabels:       "— Личное (%s) в облако не ушло: там вместо него стояли метки, а значения подставлены в ответ уже здесь.",
		withheld:         "Вопрос не отправлен: в разговоре есть то, что не уходит в облако (%s). Начните новый разговор без этого. Если это ошибка, сообщите администратору%s.",
		agentShut:        "Этот помощник работает с системами, которые вам не открыты: %s. Выберите другую модель или обратитесь к администратору%s.",
		agentDown:        "Помощник сейчас не может подключиться к своим системам (%s), а отвечать за них по памяти он не должен. Попробуйте через несколько минут. Не поможет — сообщите администратору%s.",
		noteShut:         "— Без %s: вам это не открыто, и данных оттуда в ответе нет.",
		noteGone:         "— Без %s: связи сейчас нет, и данных оттуда в ответе нет.",
		busy:             "Наша модель сейчас занята. Задайте вопрос ещё раз через минуту.",
		busyPrivate:      "На это может ответить только наша модель: в разговоре есть то, что не отправляется в облако. Сейчас она занята. Задайте вопрос ещё раз через минуту.",
		busyDown:         "Облако сейчас не отвечает, а наша модель занята. Задайте вопрос ещё раз через минуту.",
		stopping:         "ИИ сейчас перезапускается. Задайте вопрос ещё раз через минуту.",
		kinds: map[string]string{
			FindSecret: "пароль или ключ", FindIIN: "ИИН", FindCard: "номер карты", FindIBAN: "номер счёта",
			FindPhone: "номер телефона", FindDoc: "номер паспорта", FindEmail: "адрес почты",
			FindMarker: "гриф", FindTerm: "слово из списка компании", FindAttachment: "картинка, звук или файл",
			FindListed: "имя или номер из списков компании", FindTemplate: "текст шаблона компании",
			reasonCompressed: "запрос, который шлюз не смог прочитать", reasonUnreadable: "запрос, который шлюз не смог прочитать",
		},
	},
}

// plural — слово при числе n: 1 вопрос, 2 вопроса, 5 вопросов.
func plural(n int, one, few, many string) string {
	switch {
	case n%10 == 1 && n%100 != 11:
		return one
	case n%10 >= 2 && n%10 <= 4 && (n%100 < 12 || n%100 > 14):
		return few
	}
	return many
}

// maxChatContact — длина контакта в словах отказа (ChatContact), знаков.
const maxChatContact = 200

// CheckChat — язык и контакт слов сотруднику из чата: language — "", en или
// ru; contact — без управляющих знаков и не длиннее maxChatContact. Ошибки —
// для файла настроек.
func CheckChat(language, contact string) error {
	var errs []error
	if _, ok := chatLanguages[language]; language != "" && !ok {
		errs = append(errs, fmt.Errorf("chat_language %q: en or ru, the language of the short words the chat's people get when the gateway refuses them or marks an answer", language))
	}
	switch {
	case !utf8.ValidString(contact):
		errs = append(errs, errors.New("chat_contact: not UTF-8"))
	case utf8.RuneCountInString(contact) > maxChatContact:
		errs = append(errs, fmt.Errorf("chat_contact: longer than %d characters", maxChatContact))
	case strings.ContainsFunc(contact, unicode.IsControl):
		errs = append(errs, errors.New("chat_contact: holds a control character (a line break, a tab): it goes into one line of a refusal"))
	case contact != strings.TrimSpace(contact):
		errs = append(errs, errors.New("chat_contact: spaces at its ends"))
	}
	if contact != "" && language == "" {
		errs = append(errs, errors.New("chat_contact without chat_language: the contact goes into the short words, and without a language the chat's people get the long ones"))
	}
	return errors.Join(errs...)
}

// contactOf — хвост фразы «обратитесь к администратору»: «: контакт» или «».
func (g *Gateway) contactOf() string {
	if g.cfg.ChatContact == "" {
		return ""
	}
	return ": " + g.cfg.ChatContact
}

// chatRefusalByRules — короткий отказ правил сотруднику из чата; "" — языка
// нет или запрос не из чата: тогда прежние слова (refusalText).
func (g *Gateway) chatRefusalByRules(who person, t *target, note *PolicyNote) string {
	w := g.chat
	if w == nil || who.via == "" {
		return ""
	}
	local, both, cloud, args := w.limitLocal, w.limitCloudLocal, w.limitCloud, []any{note.Limit, w.question(note.Limit)}
	switch note.Refused {
	case refusedLimit:
	case refusedTokens:
		local, both, cloud, args = w.tokensLocal, w.tokensCloudLocal, w.tokensCloud, []any{grouped(note.TokensLimit)}
	default: // refusedNoTools говорит agentRefusal
		return fmt.Sprintf(w.noRule, g.contactOf())
	}
	switch {
	case t.route.Local:
		return fmt.Sprintf(local, args...)
	case g.localOpen(who):
		return fmt.Sprintf(both, args...)
	}
	return fmt.Sprintf(cloud, args...)
}

// grouped — число по три цифры, через неразрывный пробел: 200 000.
func grouped(n int64) string {
	s := strconv.FormatInt(n, 10)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "\u00a0" + s[i:]
	}
	return s
}

// localOpen — человеку правила открывают маршрут к своей модели (local): на
// него можно уйти, когда облачный предел исчерпан. Предел и самого этого
// маршрута шлюз тут не смотрит.
func (g *Gateway) localOpen(who person) bool {
	if g.cfg.Rules == nil {
		return false
	}
	rs := g.cfg.Rules.Rules()
	for _, r := range g.cfg.Routes {
		if r.Local && rs.Decide(policy.Person{Name: who.name, Department: who.department, Groups: who.groups}, r.Path).Rule != 0 {
			return true
		}
	}
	return false
}

// chatRefusalOfService — короткий отказ человеку, которого назвала служба, а
// шлюз не пустил (users.Vouched); "" — языка нет: прежние слова. Отказ самой
// службе (токен не с её адреса, человека она не назвала, у неё самой нет
// доступа или вышел срок) — «чат настроен неверно»: человек тут ни при чём.
func (g *Gateway) chatRefusalOfService(err error) string {
	w := g.chat
	if w == nil {
		return ""
	}
	var ve *users.VouchError
	if errors.Is(err, users.ErrNotFrom) || errors.Is(err, users.ErrNotNamed) ||
		(errors.As(err, &ve) && ve.Person == "" && (errors.Is(err, users.ErrNoAccess) || errors.Is(err, users.ErrTermEnded))) {
		return fmt.Sprintf(w.service, g.contactOf())
	}
	return fmt.Sprintf(w.account, g.contactOf())
}

// noteFor — пометка в конце ответа своей модели (ChatNote, п. 109, P-795) для
// запроса, который она ответила вместо облака: сотрудник выбирал облако и
// должен знать, кто ответил. Только вопрос из чата — запрос доверенной службы
// (via) Chat Completions: так говорит Open WebUI. "" — пометки нет.
//
// Ответ облака на вопрос, личное которого ушло метками, — о том же: человек видит в
// ответе настоящие значения и должен знать, что облако их не видело.
//
// Следом — чего в ответе помощника с базами нет (chatagent.go): об этом сказано и без
// ChatNote.
func (g *Gateway) noteFor(ex *exchange, who person) string {
	if who.via == "" || ex.kind != kindChat {
		return ""
	}
	note := ""
	switch {
	case g.noteWords == nil:
	case ex.private != nil || ex.down != nil:
		note = g.noteOf(ex.private)
	case len(ex.hidden) > 0:
		note = "\n\n*" + fmt.Sprintf(g.noteWords.noteLabels, g.noteWords.kindsText(ex.hidden)) + "*"
	}
	return note + g.agentNote(who, ex.lost)
}

// kindsText — виды находок словами, через запятую.
func (w *chatWords) kindsText(kinds []string) string {
	var out []string
	for _, k := range kinds {
		name := w.kinds[k]
		if name == "" {
			name = k
		}
		if !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	return strings.Join(out, ", ")
}

// withheldText — слова отказа refuseWithheld: сотруднику из чата — на языке чата.
func (g *Gateway) withheldText(who person, kinds []string) string {
	if w := g.chat; w != nil && who.via != "" {
		return fmt.Sprintf(w.withheld, w.kindsText(kinds), g.contactOf())
	}
	return fmt.Sprintf("this request holds what does not go to the cloud and what no label can stand for there (%s), and the gateway knows no model of the office's own to answer it: take it out and start a new conversation, or ask your administrator", chatLanguages["en"].kindsText(kinds))
}

// noteOf — слова пометки: что нашлось (виды, без значений), что разговор уже у
// своей модели или (p == nil) что облако недоступно. Абзацем ниже ответа,
// курсивом (Markdown: Open WebUI его рисует).
func (g *Gateway) noteOf(p *PrivateNote) string {
	w := g.noteWords
	text := w.noteSticky
	if p == nil {
		text = w.noteDown
	} else if len(p.Found) > 0 {
		var kinds []string
		for _, f := range p.Found {
			kinds = append(kinds, f.Kind)
		}
		text = fmt.Sprintf(w.noteFound, w.kindsText(kinds))
	}
	return "\n\n*" + text + "*"
}
