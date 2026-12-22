package llmgate

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCheckTickets(t *testing.T) {
	for _, ok := range [][]string{
		nil, {"PAY"}, {"PAY", "CRM"}, {"P"}, {"PAY", "PAYMENTS"}, {"MY_PAY", "CRM2"}, {"ОПЛАТА", "ҚОЛДАУ"}, {strings.Repeat("я", maxTicketPrefix)},
	} {
		if err := CheckTickets(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	many := make([]string, maxTicketPrefixes+1)
	for i := range many {
		many[i] = fmt.Sprintf("P%d", i)
	}
	for name, c := range map[string]struct {
		prefixes []string
		want     string
	}{
		"empty":             {[]string{""}, "1 to 32 characters"},
		"a dash":            {[]string{"PAY-"}, "letters, digits and _"},
		"a space":           {[]string{"MY PAY"}, "letters, digits and _"},
		"a digit first":     {[]string{"1C"}, "a letter first"},
		"a number":          {[]string{"PAY-142"}, "letters, digits and _"},
		"a regexp":          {[]string{".*"}, "letters, digits and _"},
		"too long":          {[]string{strings.Repeat("A", maxTicketPrefix+1)}, "1 to 32 characters"},
		"twice":             {[]string{"pay", "CRM", "PAY"}, "named twice"},
		"not UTF-8":         {[]string{"PA\xff"}, "tickets"},
		"too many prefixes": {many, "at most 200"},
	} {
		if err := CheckTickets(c.prefixes); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	if _, err := New(Config{}, slog.New(slog.DiscardHandler)); err == nil {
		t.Error("an empty configuration passes")
	}
}

// ⭐ Номер задачи — только с приставкой из настроек и сам по себе: UTF-8,
// GPT-4, даты, версии и чужие проекты за задачу не сходят.
func TestTicketFind(t *testing.T) {
	tk := newTickets([]string{"PAY", "CRM", "PAYMENTS", "ОПЛАТА", "MY_CRM", "GPT4"})
	for text, want := range map[string]string{
		"Почини возврат, PAY-142":                "PAY-142",
		"pay-142: возврат":                       "PAY-142",
		"Pay-7.":                                 "PAY-7",
		"(PAY-142)":                              "PAY-142",
		"PAY-142, потом CRM-8":                   "PAY-142",
		"сначала CRM-8, потом PAY-142":           "CRM-8",
		"PAYMENTS-3":                             "PAYMENTS-3",
		"https://jira.example.kz/browse/PAY-142": "PAY-142",
		"https://jira.example.kz/browse/PAY-1?a": "PAY-1",
		"ветка fix/PAY-142-login":                "PAY-142",
		"ветка fix/pay-142_login":                "PAY-142",
		"оплата-15 не проходит":                  "ОПЛАТА-15",
		"MY_CRM-4":                               "MY_CRM-4",
		"GPT4-5":                                 "GPT4-5",
		"неразрывный дефис: PAY\u2011142":        "PAY-142",
		"короткое тире из редактора: PAY\u201399": "PAY-99",
		"PAY-142\nвторая строка":                  "PAY-142",
		"PAY-999999999":                           "PAY-999999999",
		"XPAY-1, а потом PAY-2":                   "PAY-2",

		"":                             "",
		"Файл в UTF-8, модель GPT-4":   "",
		"ISO-8601 и SHA-256":           "",
		"XPAY-142":                     "",
		"YOUR_CRM-8":                   "",
		"PAY-142а":                     "",
		"PAY-142x":                     "",
		"PAY 142":                      "",
		"PAY-":                         "",
		"PAY-много":                    "",
		"PAY--142":                     "",
		"PAY\u2014142":                 "", // длинное тире — уже не номер
		"CRM-2026-12-22":               "",
		"CRM-2.5":                      "",
		"PAY-1234567890":               "",
		"перепай-142":                  "",
		"оплата картой 15":             "",
		"PAYMENTS":                     "",
		"PAY\u0661":                    "",
		"PAY-\u0661\u0664\u0662 (٠-٩)": "",
	} {
		if got := tk.in(text); got != want {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}
}

// answerPlain — модель, которая на всё отвечает plainAnswer.
func answerPlain(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	io.WriteString(w, plainAnswer)
}

// ticketBench — шлюз с приставками PAY и CRM и своими часами.
type ticketBench struct {
	*bench
	clock *testClock
	req   string // req последнего запроса
	seen  int
}

func newTicketBench(t *testing.T, opts ...func(*Config)) *ticketBench {
	t.Helper()
	tb := &ticketBench{clock: &testClock{t: time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)}}
	opts = append([]func(*Config){func(c *Config) {
		c.Tickets, c.Now = []string{"PAY", "CRM"}, tb.clock.now
	}}, opts...)
	tb.bench = newBench(t, answerPlain, opts...)
	return tb
}

// restart — новый шлюз на тех же настройках и квитанциях.
func (tb *ticketBench) restart() string {
	tb.t.Helper()
	tb.g.Wait()
	log := &logLines{}
	g, err := New(tb.g.cfg, slog.New(slog.NewTextHandler(log, nil)))
	if err != nil {
		tb.t.Fatal(err)
	}
	tb.g = g
	tb.front = httptest.NewServer(g)
	tb.t.Cleanup(tb.front.Close)
	return log.buf.String()
}

// ask — вопрос text человека user в сеансе session: запрос Claude Code с
// заголовками hdr сверх обычных; ответ — номер из его квитанции.
func (tb *ticketBench) ask(user, session, text string, hdr ...string) *TicketNote {
	tb.t.Helper()
	body, _ := json.Marshal(map[string]any{"model": "m", "messages": []any{map[string]any{"role": "user", "content": text}}})
	return tb.send(user, session, string(body), hdr...)
}

func (tb *ticketBench) send(user, session, body string, hdr ...string) *TicketNote {
	tb.t.Helper()
	h := map[string]string{"x-es-user": user}
	if session != "" {
		h["X-Claude-Code-Session-Id"] = session
	}
	for i := 0; i < len(hdr); i += 2 {
		h[hdr[i]] = hdr[i+1]
	}
	if resp, raw := tb.post(msgPath, body, h); resp.StatusCode != http.StatusOK {
		tb.t.Fatalf("status %d: %s", resp.StatusCode, raw)
	}
	tb.clock.add(time.Second)
	return tb.last()
}

// last — номер из квитанции последнего запроса; её req — в tb.req.
func (tb *ticketBench) last() *TicketNote {
	tb.t.Helper()
	recs := tb.chain()
	for i := len(recs) - 1; i >= 0; i-- {
		if recs[i].Step == StepRequest {
			tb.req = recs[i].Request.Req
			return recs[i].Request.Ticket
		}
	}
	tb.t.Fatal("no request receipt")
	return nil
}

func (tb *ticketBench) want(what string, got *TicketNote, id, by, req string) {
	tb.t.Helper()
	switch {
	case id == "" && got != nil:
		tb.t.Errorf("%s: %+v, want no ticket", what, *got)
	case id != "" && (got == nil || *got != TicketNote{ID: id, By: by, Req: req}):
		tb.t.Errorf("%s: %+v, want %s by %s, request %q", what, got, id, by, req)
	}
}

// ⭐ Названный номер держится до конца сеанса или до следующего номера: у
// шагов агента, субагента и сжатия — тоже, и квитанция говорит, каким
// запросом он назван. Другой сеанс и чужой запрос с тем же номером сеанса
// его не получают.
func TestTicketIsKeptForTheSession(t *testing.T) {
	const toolStep = `{"model":"m","messages":[{"role":"user","content":"почини PAY-9"},{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"Bash","input":{}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"CRM-77 в журнале"}]}]}`
	tb := newTicketBench(t)
	tb.want("a question without a number", tb.ask("ivanov", "s1", "привет"), "", "", "")
	tb.want("the number is named", tb.ask("ivanov", "s1", "почини возврат, pay-142"), "PAY-142", ticketByText, "")
	named := tb.req
	tb.want("the next question", tb.ask("ivanov", "s1", "а теперь тесты"), "PAY-142", ticketBySession, named)
	tb.want("a step with a tool result", tb.send("ivanov", "s1", toolStep), "PAY-142", ticketBySession, named)
	for _, class := range []string{"subagent", "workflow", "compaction"} {
		tb.want(class, tb.ask("ivanov", "s1", "задача CRM-5 из описания", headerClass, class), "PAY-142", ticketBySession, named)
	}
	tb.want("a subagent by its id alone", tb.ask("ivanov", "s1", "проверь CRM-5", headerAgentID, "a1b2"), "PAY-142", ticketBySession, named)
	tb.want("another session", tb.ask("ivanov", "s2", "привет"), "", "", "")
	tb.want("a subagent of a session without a number", tb.ask("ivanov", "s2", "проверь CRM-5", headerAgentID, "a1b2"), "", "", "")
	tb.want("another person, the same session", tb.ask("petrova", "s1", "привет"), "", "", "")
	tb.want("the next number", tb.ask("ivanov", "s1", "готово, теперь CRM-8"), "CRM-8", ticketByText, "")
	next := tb.req
	tb.want("after the next number", tb.ask("ivanov", "s1", "и ещё"), "CRM-8", ticketBySession, next)

	// Без сеанса держать негде: номер — только у запроса, в котором назван.
	tb.want("no session, named", tb.ask("ivanov", "", "PAY-3"), "PAY-3", ticketByText, "")
	tb.want("no session, not named", tb.ask("ivanov", "", "дальше"), "", "", "")

	// Месяц молчания — сеанс забыт.
	tb.clock.add(ticketKeep)
	tb.want("a month later", tb.ask("ivanov", "s1", "и ещё"), "", "", "")
}

// Номер — из слов человека: не из напоминаний клиента (CLAUDE.md, файлы), не
// из пересказа разговора после сжатия, не из ответа модели.
func TestTicketIsThePersonsWord(t *testing.T) {
	tb := newTicketBench(t)
	for name, text := range map[string]string{
		"a reminder of the client":  "<system-reminder>\nCLAUDE.md: задачи — в Jira, пример PAY-1\n</system-reminder>\nпривет",
		"the output of a command":   "<bash-stdout>PAY-2 fix</bash-stdout>",
		"the retold conversation":   "This session is being continued from a previous conversation that ran out of context. The user asked about PAY-3.",
		"the environment of Codex":  "<environment_context>\n  <cwd>/src/PAY-4</cwd>\n</environment_context>",
		"the summary of Codex":      "Another language model started to solve this problem and produced a summary of its thinking process. PAY-5",
		"a command of Claude Code ": "<local-command-caveat>Caveat</local-command-caveat>\n<command-name>/model</command-name>\n<command-args>PAY-6</command-args>",
	} {
		tb.want(name, tb.ask("ivanov", "s", text), "", "", "")
	}
	// Пересказ — свой блок, вопрос человека — другой: номер — из вопроса.
	tb.want("the retelling and a question", tb.send("ivanov", "s", `{"messages":[{"role":"user","content":[{"type":"text","text":"This session is being continued from a previous conversation that ran out of context. PAY-3"},{"type":"text","text":"теперь CRM-9"}]}]}`), "CRM-9", ticketByText, "")
	tb.want("the model's words", tb.send("ivanov", "s2", `{"messages":[{"role":"assistant","content":"сделаю PAY-7"},{"role":"user","content":"ладно"}]}`), "", "", "")
	// Прерванный вопрос и следующий едут вместе; Codex после сжатия кладёт
	// прежние вопросы перед новым: номер — последний названный.
	tb.want("an interrupted question", tb.send("ivanov", "s4", `{"messages":[{"role":"user","content":[{"type":"text","text":"почини PAY-1"},{"type":"text","text":"[Request interrupted by user]"},{"type":"text","text":"нет, CRM-8"}]}]}`), "CRM-8", ticketByText, "")
	// Номер из каталога, открытого в редакторе, и из команды, которую Claude
	// Code выполнил сам, — тоже не слова человека, хоть и в соседних блоках.
	tb.want("blocks of the client", tb.send("ivanov", "s5", `{"messages":[{"role":"user","content":[{"type":"text","text":"<ide_opened_file>The user opened the file /src/PAY-1/x.go in the IDE.</ide_opened_file>"},{"type":"text","text":"<local-command-caveat>c</local-command-caveat>"},{"type":"text","text":"<command-name>/add-dir</command-name>\n<command-args>/src/PAY-2</command-args>"},{"type":"text","text":"что здесь?"}]}]}`), "", "", "")
	// Набранная человеком команда с номером — его слова.
	tb.want("a command the person typed", tb.ask("ivanov", "s3", "<command-message>fix</command-message>\n<command-name>/fix</command-name>\n<command-args>PAY-8</command-args>"), "PAY-8", ticketByText, "")
}

// Служебный запрос клиента (заголовок разговора) повторяет вопрос: номер у
// него есть, но сеанс его не держит — его назовёт сам вопрос.
func TestTicketOfAServiceRequest(t *testing.T) {
	tb := newTicketBench(t)
	tb.want("the title before the question", tb.ask("ivanov", "s", "<session>\nпочини PAY-1\n</session>", headerClass, "auxiliary"), "PAY-1", ticketByText, "")
	tb.want("the session does not hold it", tb.ask("ivanov", "s", "дальше"), "", "", "")
	tb.want("the question", tb.ask("ivanov", "s", "почини PAY-2", headerClass, "main"), "PAY-2", ticketByText, "")
	named := tb.req
	tb.want("the title after the question", tb.ask("ivanov", "s", "почини PAY-1", headerClass, "auxiliary"), "PAY-2", ticketBySession, named)
	tb.want("the session keeps its own", tb.ask("ivanov", "s", "дальше"), "PAY-2", ticketBySession, named)
}

// Чат (Open WebUI): сеанс — разговор; служебный запрос чата номер берёт, но
// не держит.
func TestTicketInTheChat(t *testing.T) {
	rb := newRulesBenchWebUI(t, groupsRules, webuiGroups, func(c *Config) { c.Tickets = []string{"PAY"} })
	const staff = "friend@office.kz"
	last := func() *TicketNote {
		recs := rb.chain()
		for i := len(recs) - 1; i >= 0; i-- {
			if recs[i].Step == StepRequest {
				return recs[i].Request.Ticket
			}
		}
		return nil
	}
	ask := func(chat, task, text string) *TicketNote {
		t.Helper()
		if code, raw := rb.askChat(staff, chat, task, "/local", `{"model":"m","messages":[{"role":"user","content":"`+text+`"}]}`); code != http.StatusOK {
			t.Fatalf("%d %s", code, raw)
		}
		return last()
	}
	if n := ask("c1", "title_generation", "Заголовок для: счёт по PAY-1"); n == nil || n.ID != "PAY-1" || n.By != ticketByText {
		t.Errorf("a title: %+v", n)
	}
	if n := ask("c1", "", "дальше"); n != nil {
		t.Errorf("the chat holds the number of a service request: %+v", n)
	}
	if n := ask("c1", "", "счёт по PAY-2"); n == nil || n.ID != "PAY-2" {
		t.Errorf("a question: %+v", n)
	}
	if n := ask("c1", "tags_generation", "Метки для: счёт по PAY-1"); n == nil || n.ID != "PAY-2" || n.By != ticketBySession {
		t.Errorf("tags: %+v", n)
	}
	if n := ask("c2", "", "дальше"); n != nil {
		t.Errorf("another chat: %+v", n)
	}
}

// ⭐ Номера идущих сеансов переживают перезапуск шлюза: из текущего файла
// квитанций и повёрнутых; позже названный — заменяет. Номер служебного
// запроса, которого сеанс не держал, не держится и после.
func TestTicketsSurviveARestart(t *testing.T) {
	tb := newTicketBench(t, func(c *Config) { c.RotateBytes = 1 }) // поворот после каждой квитанции
	tb.clock.t = tb.clock.t.Truncate(time.Second)
	ask := func(session, text string, hdr ...string) {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"messages": []any{map[string]any{"role": "user", "content": text}}})
		h := map[string]string{"x-es-user": "ivanov", "X-Claude-Code-Session-Id": session}
		for i := 0; i < len(hdr); i += 2 {
			h[hdr[i]] = hdr[i+1]
		}
		if resp, raw := tb.post(msgPath, string(body), h); resp.StatusCode != http.StatusOK {
			t.Fatalf("status %d: %s", resp.StatusCode, raw)
		}
		tb.g.Wait()
	}
	held := func(session string) string { return tb.g.tickets.held["ivanov\x00"+session].id }
	for i := 1; i <= 12; i++ { // все — в одну секунду: файлы «имя» … «имя-24»
		ask("s1", fmt.Sprintf("теперь PAY-%d", i))
	}
	ask("s2", "PAY-50")
	ask("s2", "дальше")
	ask("s3", "заголовок: PAY-60", headerClass, "auxiliary")
	tb.clock.add(time.Hour)
	ask("s2", "ещё дальше")
	if files, _ := filepath.Glob(tb.receipts + ".*"); len(files) < 24 {
		t.Fatalf("%d rotated files", len(files))
	}
	named := tb.g.tickets.held["ivanov\x00s2"]
	if log := tb.restart(); !strings.Contains(log, "the task numbers of the sessions are read from the receipts") || !strings.Contains(log, "sessions=2") {
		t.Errorf("log: %s", log)
	}
	if held("s1") != "PAY-12" || held("s2") != "PAY-50" || held("s3") != "" {
		t.Errorf("after a restart: s1 %q, s2 %q, s3 %q", held("s1"), held("s2"), held("s3"))
	}
	if got := tb.g.tickets.held["ivanov\x00s2"]; got.req != named.req || !got.at.Equal(named.at) {
		t.Errorf("s2 after a restart: %+v, want %+v", got, named)
	}
	// Месяц спустя прежние сеансы не поднимаются — ни из повёрнутых файлов,
	// ни из текущего.
	tb.clock.add(ticketKeep)
	if log := tb.restart(); strings.Contains(log, "task numbers") || len(tb.g.tickets.held) != 0 {
		t.Errorf("a month later: %v, log %s", tb.g.tickets.held, log)
	}
	one := newTicketBench(t)
	one.ask("ivanov", "s1", "PAY-1")
	one.clock.add(ticketKeep - time.Hour)
	one.ask("ivanov", "s2", "PAY-2")
	if one.restart(); len(one.g.tickets.held) != 2 {
		t.Errorf("from one file: %v", one.g.tickets.held)
	}
	one.clock.add(time.Hour)
	if one.restart(); len(one.g.tickets.held) != 1 || one.g.tickets.held["ivanov\x00s2"].id != "PAY-2" {
		t.Errorf("from one file a month later: %v", one.g.tickets.held)
	}
}

// Мест нет — уходит сеанс, где молчат дольше всех, а не тот, что спрашивает.
func TestTicketSessionsAreBounded(t *testing.T) {
	tk := newTickets([]string{"PAY"})
	tk.max = 3
	now := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	ask := func(session, text string) *TicketNote {
		now = now.Add(time.Minute)
		return tk.of("ivanov", session, "r", text, askedPerson, now)
	}
	ask("a", "PAY-1")
	ask("b", "PAY-2")
	ask("c", "PAY-3")
	ask("a", "дальше") // a спрашивал позже b
	ask("d", "PAY-4")
	if len(tk.held) != 3 {
		t.Fatalf("%d sessions are kept, want 3", len(tk.held))
	}
	if n := ask("b", "дальше"); n != nil {
		t.Errorf("the most silent session is kept: %+v", n)
	}
	if n := ask("a", "дальше"); n == nil || n.ID != "PAY-1" {
		t.Errorf("a session that asks is dropped: %+v", n)
	}
	// Номер у своего же сеанса меняется и на полной карте.
	if ask("c", "PAY-5"); len(tk.held) != 3 || tk.held["ivanov\x00a"].id != "PAY-1" {
		t.Errorf("a new number of a known session dropped another: %v", tk.held)
	}
}

// Без приставок в настройках номеров нет, как и раньше.
func TestNoTicketsAsBefore(t *testing.T) {
	b := newBench(t, answerPlain)
	b.post(msgPath, `{"messages":[{"role":"user","content":"PAY-142"}]}`, askHeaders)
	if recs := b.chain(); recs[0].Request.Ticket != nil || strings.Contains(string(recs[0].Body), "ticket") {
		t.Errorf("receipt: %s", recs[0].Body)
	}
}

// Что клиент сделал мимо шлюза: вопрос из телеметрии держит номер в своём
// сеансе, у сайта из браузера сеанса нет.
func TestTicketsOfWhatIsSeen(t *testing.T) {
	tb := newTelBench(t)
	cfg := tb.g.cfg
	cfg.Tickets = []string{"PAY"}
	g, err := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	tb.g = g
	tb.tel = httptest.NewServer(http.HandlerFunc(g.Telemetry))
	t.Cleanup(tb.tel.Close)
	site := httptest.NewServer(http.HandlerFunc(g.Browser))
	t.Cleanup(site.Close)

	tb.logs(promptBatch("s1", "p1", "почини PAY-142", 1))
	tb.logs(promptBatch("s1", "p2", "а тесты?", 3))
	for _, text := range []string{"объясни PAY-7", "ещё раз"} {
		req, _ := http.NewRequest(http.MethodPost, site.URL+BrowserSent, strings.NewReader(`{"site": "chatgpt.com", "page": "/", "version": "0.1.0", "browser": "Chrome 143", "text": "`+text+`"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("x-es-token", tb.aigerim)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Fatal(resp.Status)
		}
	}
	got := map[string]TicketNote{}
	first := ""
	for _, r := range tb.chain() {
		if r.Step == StepRequest && r.Request.Ticket != nil {
			got[r.Request.Prompt] = *r.Request.Ticket
			if r.Request.Prompt == "почини PAY-142" {
				first = r.Request.Req
			}
		}
	}
	want := map[string]TicketNote{
		"почини PAY-142": {ID: "PAY-142", By: ticketByText},
		"а тесты?":       {ID: "PAY-142", By: ticketBySession, Req: first},
		"объясни PAY-7":  {ID: "PAY-7", By: ticketByText},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("tickets %v, want %v", got, want)
	}
}

// Said — слова человека кусками, без пересказа прежнего разговора — во всех
// трёх форматах; в тексте квитанции (Text) пересказ остаётся.
func TestSaid(t *testing.T) {
	const retold = "This session is being continued from a previous conversation that ran out of context. PAY-1"
	const codex = "Another language model started to solve this problem and produced a summary of its thinking process. PAY-1"
	for name, c := range map[string]struct {
		k          kind
		body       string
		text, said string
	}{
		"messages, blocks": {kindMessages, `{"messages":[{"role":"user","content":[{"type":"text","text":"` + retold + `"},{"type":"text","text":"дальше"},{"type":"text","text":"и ещё"}]}]}`,
			retold + "\nдальше\nи ещё", "дальше\fи ещё"},
		"messages, a string": {kindMessages, `{"messages":[{"role":"user","content":"` + retold + `"}]}`, retold, ""},
		"chat": {kindChat, `{"messages":[{"role":"user","content":"` + codex + `"},{"role":"user","content":[{"type":"text","text":"раз"},{"type":"text","text":"два"}]},{"role":"user","content":"три"}]}`,
			codex + "\nраз\nдва\nтри", "раз\nдва\fтри"},
		"responses": {kindResponses, `{"input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"` + codex + `"}]},{"type":"message","role":"user","content":[{"type":"input_text","text":"дальше"}]}]}`,
			codex + "\nдальше", "дальше"},
		"responses, a string": {kindResponses, `{"input":"дальше"}`, "дальше", "дальше"},
	} {
		if p := parseRequest(c.k, []byte(c.body), 1<<10); p.Text != c.text || p.Said != c.said {
			t.Errorf("%s:\n text %q\n said %q\n want %q", name, p.Text, p.Said, c.said)
		}
	}
	// Предел — с конца: новый вопрос нужнее прежних, а кусок длиннее предела
	// обрезан по границе знака.
	for name, c := range map[string]struct{ body, said string }{
		"the first pieces go":      {`{"input":[{"role":"user","content":"раз"},{"role":"user","content":"два"},{"role":"user","content":"три"}]}`, "два\fтри"},
		"a piece beyond the limit": {`{"input":[{"role":"user","content":"раз"},{"role":"user","content":"вопрос на много"}]}`, "вопрос"},
	} {
		if p := parseRequest(kindResponses, []byte(c.body), 12); p.Said != c.said {
			t.Errorf("%s: said %q, want %q", name, p.Said, c.said)
		}
	}
}
