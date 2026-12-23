package llmgate

// Номер задачи (DECISIONS, п. 125): к какой задаче учёта (Jira, YouTrack,
// Битрикс) относится запрос. Шлюз ищет номер в тексте, который написал
// человек, — «поправь оплату, PAY-142» — и только с приставками из настроек
// (Config.Tickets: PAY, CRM): без них за задачу сошли бы UTF-8 и GPT-4.
//
// Названный номер держится до конца сеанса клиента или до следующего номера в
// нём: человек называет задачу один раз, а агент шлёт за ней десятки
// запросов. У запроса, чей номер назван раньше, в квитанции — каким запросом.
//
// ЭТО СЛОВА ЧЕЛОВЕКА, а не учёта задач: он мог ошибиться номером или не
// назвать новую задачу. Квитанция говорит, откуда номер (by), страница пишет
// «по тексту запроса».
//
// Заголовком (ANTHROPIC_CUSTOM_HEADERS) номер не передаётся: там уже лежит
// личный токен, и настройка проекта, задавшая заголовок по-своему, стёрла бы
// его — вместо номера задачи шлюз получил бы отказ.
//
// Память сеансов — в процессе; после перезапуска она берётся из квитанций,
// что лежат на диске (restoreTickets).

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/prompttext"
)

// TicketNote — номер задачи в квитанции запроса.
type TicketNote struct {
	// ID — номер, как его знает учёт задач: приставка — как в настройках,
	// PAY-142.
	ID string `json:"id"`
	// By — откуда номер: text — назван в тексте этого запроса; session —
	// раньше в том же сеансе, запросом Req.
	By  string `json:"by"`
	Req string `json:"req,omitempty"`
}

// Значения TicketNote.By.
const (
	ticketByText    = "text"
	ticketBySession = "session"
)

const (
	// maxTicketPrefixes — приставок в настройках не больше; maxTicketPrefix —
	// длина одной в знаках.
	maxTicketPrefixes = 200
	maxTicketPrefix   = 32
	// maxTicketSessions — столько сеансов шлюз помнит; ticketKeep — сколько
	// помнить сеанс, в котором ничего не спрашивают: когда сеанс кончился,
	// шлюзу не говорит никто, а продолжить его клиент может и через неделю.
	maxTicketSessions = 100_000
	ticketKeep        = 30 * 24 * time.Hour
	// ticketRestoreBytes — сколько последних байт квитанций прочесть при
	// запуске ради номеров идущих сеансов.
	ticketRestoreBytes = 128 << 20
)

// CheckTickets проверяет приставки номеров задач: 1–32 знака, буквы любого
// алфавита, цифры и _, первой — буква; без повторов (без учёта регистра).
func CheckTickets(prefixes []string) error {
	if len(prefixes) > maxTicketPrefixes {
		return fmt.Errorf("tickets: %d prefixes, at most %d", len(prefixes), maxTicketPrefixes)
	}
	seen := map[string]bool{}
	for _, p := range prefixes {
		n := 0
		for i, r := range p {
			n++
			if i == 0 && !unicode.IsLetter(r) || !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '_' {
				return fmt.Errorf("tickets %q: a prefix of a task number, such as PAY of PAY-142: letters, digits and _, a letter first", p)
			}
		}
		if n == 0 || n > maxTicketPrefix || !utf8.ValidString(p) {
			return fmt.Errorf("tickets %q: a prefix of a task number is 1 to %d characters, such as PAY of PAY-142", p, maxTicketPrefix)
		}
		if seen[foldTicket(p)] {
			return fmt.Errorf("tickets %q: the prefix is named twice", p)
		}
		seen[foldTicket(p)] = true
	}
	return nil
}

// foldTicket — приставка без регистра, как её сличает (?i) поиска: «ſ» — то
// же, что «s».
func foldTicket(p string) string { return strings.ToLower(strings.ToUpper(p)) }

// tickets — номера задач шлюза: что искать и какой номер держит каждый сеанс.
type tickets struct {
	re *regexp.Regexp
	// canon — приставка без регистра → как она в настройках: «pay-142» и
	// «PAY-142» — одна задача.
	canon map[string]string

	mu   sync.Mutex
	held map[string]heldTicket
	max  int // сеансов в held не больше
}

// heldTicket — номер сеанса: какой, каким запросом назван и когда сеанс
// последний раз спрашивал.
type heldTicket struct {
	id, req string
	at      time.Time
}

// newTickets — поиск с приставками prefixes (проверенными CheckTickets); nil
// — приставок нет, и номеров шлюз не ищет.
func newTickets(prefixes []string) *tickets {
	if len(prefixes) == 0 {
		return nil
	}
	t := &tickets{canon: map[string]string{}, held: map[string]heldTicket{}, max: maxTicketSessions}
	alt := make([]string, len(prefixes))
	for i, p := range prefixes {
		t.canon[foldTicket(p)] = p
		alt[i] = p // буквы, цифры и _: знаков выражения в приставке нет
	}
	// Чёрточка — и та, на которую её меняет редактор (неразрывный дефис,
	// короткое тире). Цифр не больше девяти: длиннее — телефон или ИИН.
	t.re = regexp.MustCompile(`(?i)(` + strings.Join(alt, "|") + `)[-\x{2010}\x{2011}\x{2013}]([0-9]{1,9})`)
	return t
}

// find — номер задачи в словах человека said (parsedRequest.Said); "" — нет.
// Из кусков — последний, в котором номер есть: «почини PAY-1», прервал, «нет,
// CRM-8» — это CRM-8.
func (t *tickets) find(said string) string {
	for _, part := range slices.Backward(strings.Split(prompttext.Person(said), saidBreak)) {
		if id := t.in(part); id != "" {
			return id
		}
	}
	return ""
}

// in — первый номер задачи в тексте text; "" — нет. Номер стоит сам по себе:
// «XPAY-1», «MY_PAY-1» (другой проект), «PAY-142а» и «CRM-2026-12-22» — не
// номера, а ветка «fix/PAY-142_login» и ссылка «…/browse/PAY-142» — с номером.
func (t *tickets) in(text string) string {
	for _, m := range t.re.FindAllStringSubmatchIndex(text, -1) {
		before, _ := utf8.DecodeLastRuneInString(text[:m[0]])
		if m[0] > 0 && wordRune(before) {
			continue
		}
		after, n := utf8.DecodeRuneInString(text[m[1]:])
		if unicode.IsLetter(after) || unicode.IsDigit(after) {
			continue
		}
		if after == '-' || after == '.' { // дата, версия, номер из частей
			if next, k := utf8.DecodeRuneInString(text[m[1]+n:]); k > 0 && unicode.IsDigit(next) {
				continue
			}
		}
		if p, ok := t.canon[foldTicket(text[m[2]:m[3]])]; ok {
			return p + "-" + text[m[4]:m[5]]
		}
	}
	return ""
}

// Кто написал текст запроса: от этого зависит, назвал ли он номер.
type asker int

const (
	// askedNobody — не человек: субагент, сжатие разговора, шаг с одними
	// результатами инструментов. Номер — только тот, что держит сеанс.
	askedNobody asker = iota
	// askedQuoting — служебный запрос клиента или чата, который повторяет
	// вопрос человека (заголовок разговора): без номера у сеанса — из его
	// текста, но сеанс этот номер не держит: его назовёт сам вопрос.
	askedQuoting
	// askedPerson — вопрос человека.
	askedPerson
)

// askerOf — кто написал текст запроса с заголовками Claude Code class и
// agent; task — служебный запрос чата (Open WebUI).
func askerOf(class, agent string, task bool) asker {
	switch {
	case agent != "":
		return askedNobody
	case task, class == "auxiliary":
		return askedQuoting
	case class == "" || class == "main":
		return askedPerson
	}
	return askedNobody
}

// of — номер задачи запроса req человека user в сеансе session: названный в
// его тексте said или тот, что сеанс держит; nil — ни того, ни другого.
func (t *tickets) of(user, session, req, said string, who asker, now time.Time) *TicketNote {
	if t == nil {
		return nil
	}
	named := ""
	if who != askedNobody {
		named = t.find(said)
	}
	if session == "" {
		if named == "" {
			return nil
		}
		return &TicketNote{ID: named, By: ticketByText}
	}
	// Разговор — одного человека: номер сеанса даёт клиент, и чужой с тем же
	// номером своего не получает.
	key := user + "\x00" + session
	t.mu.Lock()
	defer t.mu.Unlock()
	if named != "" && who == askedPerson {
		t.hold(key, heldTicket{named, req, now}, now)
		return &TicketNote{ID: named, By: ticketByText}
	}
	if h, ok := t.held[key]; ok && now.Sub(h.at) < ticketKeep {
		h.at = now
		t.held[key] = h
		return &TicketNote{ID: h.id, By: ticketBySession, Req: h.req}
	}
	if named != "" {
		return &TicketNote{ID: named, By: ticketByText}
	}
	return nil
}

// hold — сеанс key держит номер h. Под t.mu. Мест нет — уходят забытые, а
// если свежи все — тот, где молчат дольше.
func (t *tickets) hold(key string, h heldTicket, now time.Time) {
	if _, ok := t.held[key]; !ok && len(t.held) >= t.max {
		old, at := "", now
		for k, v := range t.held {
			if now.Sub(v.at) >= ticketKeep {
				delete(t.held, k)
			} else if old == "" || v.at.Before(at) {
				old, at = k, v.at
			}
		}
		if len(t.held) >= t.max {
			delete(t.held, old)
		}
	}
	t.held[key] = h
}

// restoreTickets — номера идущих сеансов из квитанций запросов, что лежат на
// диске: текущий файл и повёрнутые, начиная с новых, не больше
// ticketRestoreBytes. Без этого перезапуск шлюза (обновление посреди дня)
// обрывал бы задачу у каждого открытого сеанса. Файл, который сборщик уже
// забрал и шлюз удалил, не прочесть: номер вернётся, когда его назовут снова.
func (g *Gateway) restoreTickets() (sessions int, err error) {
	now := g.cfg.Now()
	dir, base := filepath.Split(g.cfg.ReceiptsPath)
	if dir == "" {
		dir = "."
	}
	type file struct {
		path string
		at   time.Time
	}
	var files []file
	if ents, err := os.ReadDir(dir); err == nil {
		for _, e := range ents {
			if at, ok := rotatedAt(base, e.Name()); ok && now.Sub(at) < ticketKeep {
				files = append(files, file{filepath.Join(dir, e.Name()), at})
			}
		}
	}
	// Повёрнутые в одну секунду — «имя», «имя-2», … «имя-10».
	slices.SortFunc(files, func(a, b file) int {
		return cmp.Or(a.at.Compare(b.at), cmp.Compare(len(a.path), len(b.path)), cmp.Compare(a.path, b.path))
	})
	files = append(files, file{path: g.cfg.ReceiptsPath})
	// Сколько влезает в предел — от новых к старым, а читаются — от старых к
	// новым: номер, названный позже, заменяет прежний.
	first, left := len(files), int64(ticketRestoreBytes)
	for first > 0 && left > 0 {
		first--
		if fi, err := os.Stat(files[first].path); err == nil {
			left -= fi.Size()
		}
	}
	for i, f := range files[first:] {
		from := int64(0)
		if i == 0 {
			from = max(0, -left)
		}
		if err := g.tickets.restore(f.path, from, now); err != nil {
			return len(g.tickets.held), err
		}
	}
	return len(g.tickets.held), nil
}

// restore берёт номера сеансов из файла квитанций path, начиная с байта from.
// Строка, которая не читается (и обрезанная началом from), пропускается.
func (t *tickets) restore(path string, from int64, now time.Time) error {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil // квитанций ещё нет, или повёрнутый файл уже удалён
	}
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	_, err = gateway.ReadLines(f, min(from, fi.Size()), fi.Size(), func(line []byte, _ int64, long bool) {
		if long || !bytes.Contains(line, []byte(`"ticket":{`)) {
			return
		}
		r, err := gateway.ParseReceipt(line)
		if err != nil || r.Step != StepRequest || r.Time.After(now) || now.Sub(r.Time) >= ticketKeep {
			return
		}
		var b struct {
			Req     string      `json:"req"`
			Session string      `json:"session"`
			Class   string      `json:"class"`
			AgentID string      `json:"agent_id"`
			Task    bool        `json:"task"`
			Ticket  *TicketNote `json:"ticket"`
		}
		if json.Unmarshal(r.Body, &b) != nil || b.Ticket == nil || b.Ticket.ID == "" || b.Session == "" {
			return
		}
		req := b.Ticket.Req
		if b.Ticket.By != ticketBySession {
			if askerOf(b.Class, b.AgentID, b.Task) != askedPerson {
				return // этот номер сеанс и до перезапуска не держал
			}
			req = b.Req
		}
		key := r.Action + "\x00" + b.Session
		if h, ok := t.held[key]; ok && r.Time.Before(h.at) {
			return
		}
		t.hold(key, heldTicket{b.Ticket.ID, req, r.Time}, now)
	})
	return err
}
