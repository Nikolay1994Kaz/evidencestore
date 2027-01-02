// Package showcase — ВИТРИНА (DECISIONS, п. 168): страница руководителя на журнале выдуманного
// офиса, в браузере, без установки.
//
// Выдуманы здесь только люди и тексты. Журнал пишется в том же виде, что у настоящего шлюза и
// серверов баз, подписывается ключами, сделанными при открытии страницы, и читает его та же
// программа (internal/view), что стоит в офисе: проверка подписей, счёт, отбор, права
// смотрящих — её. Поэтому строка, подменённая в журнале витрины, выходит «не цела» по той же
// причине, что и в настоящем.
//
// Офис один и тот же при каждом открытии (посев чисел постоянный), меняются только даты: его
// последний месяц кончается сейчас, а дальше запросы приходят, пока страница открыта.
package showcase

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/setlog"
	"github.com/Nikolay1994Kaz/evidencestore/internal/view"
)

// На сколько вперёд написано «живое». Назад журнал идёт с первого числа позапрошлого месяца:
// отчёт за прошлый месяц сравнивают с целым месяцем до него.
const ahead = 6 * time.Hour

// tr — одно и то же по-русски и по-английски.
type tr struct{ ru, en string }

// chain — цепочка квитанций одной программы: её файл и подпись.
type chain struct {
	file string
	pub  ed25519.PublicKey
	s    *gateway.Signer
	last time.Time // последняя запись: чей день в файле сейчас — новый день начинает новый файл, прежний повёрнут
}

// event — квитанция, которую офис напишет в миг at.
type event struct {
	at     time.Time
	to     *chain
	action string
	step   string
	body   any
}

// Office — офис: его файлы в папке dir.
type Office struct {
	dir    string
	en     bool
	rnd    *mrand.Rand
	gate   *chain
	pg     *chain
	onec   *chain
	crm    *chain
	queue  []event
	first  time.Time      // с какого дня журнал
	n      int            // номера запросов
	sums   map[string]int // «человек|день» → запросов к облаку под пределом: счёт правила
	tokens map[string]int // «человек|день» → токенов, которые облако прочло и написало
}

// say — текст на языке офиса.
func (o *Office) say(t tr) string {
	if o.en {
		return t.en
	}
	return t.ru
}

// Open — офис в папке dir к мигу now, по-русски или по-английски. Журнал до now уже написан,
// дальше его ведёт Advance. Дни и часы офиса — по поясу now.
func Open(dir string, now time.Time, english bool) (*Office, error) {
	o := &Office{dir: dir, en: english, rnd: mrand.New(mrand.NewPCG(2027, 1)), sums: map[string]int{}, tokens: map[string]int{}}
	for _, c := range []struct {
		to         **chain
		file, name string
	}{{&o.gate, "gate.jsonl", "esgate"}, {&o.pg, "pg.jsonl", "esmcp-warehouse"}, {&o.onec, "onec.jsonl", "esmcp-1c"}, {&o.crm, "crm.jsonl", "esmcp-crm"}} {
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		s, err := gateway.NewSigner(key, c.name, nil)
		if err != nil {
			return nil, err
		}
		*c.to = &chain{file: filepath.Join(dir, c.file), pub: pub, s: s}
	}
	if err := os.WriteFile(filepath.Join(dir, "users.json"), o.people(), 0o600); err != nil {
		return nil, err
	}
	o.plan(now)
	slices.SortStableFunc(o.queue, func(a, b event) int { return a.at.Compare(b.at) })
	return o, o.Advance(now)
}

// Users — файл со списком людей.
func (o *Office) Users() string { return filepath.Join(o.dir, "users.json") }

// Index — чьи файлы читать списку запросов; Actions — источники действий.
func (o *Office) Index() view.Config {
	return view.Config{Files: []string{o.gate.file + "*"}, Keys: gateway.OneKey(o.gate.pub)}
}

func (o *Office) Actions() []view.ActionSource {
	src := func(name tr, c *chain) view.ActionSource {
		return view.ActionSource{Name: o.say(name), Files: []string{c.file + "*"}, Keys: gateway.OneKey(c.pub)}
	}
	return []view.ActionSource{src(tr{"Склад (PostgreSQL)", "Warehouse (PostgreSQL)"}, o.pg), src(tr{"1С:Торговля", "1C:Trade"}, o.onec), src(tr{"CRM", "CRM"}, o.crm)}
}

// Advance пишет в файлы всё, что в офисе произошло к мигу now.
func (o *Office) Advance(now time.Time) error {
	n := 0
	for n < len(o.queue) && !o.queue[n].at.After(now) {
		n++
	}
	due := o.queue[:n]
	o.queue = o.queue[n:]
	out := map[*chain]*bytes.Buffer{}
	flush := func(c *chain) error {
		b := out[c]
		if b == nil || b.Len() == 0 {
			return nil
		}
		f, err := os.OpenFile(c.file, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return err
		}
		_, err = f.Write(b.Bytes())
		b.Reset()
		// Файлы шлюза читают по времени изменения, от старых к новым: у журнала, написанного
		// за один миг, оно — время его последней записи.
		return errors.Join(err, f.Close(), os.Chtimes(c.file, c.last, c.last))
	}
	for _, e := range due {
		raw, err := json.Marshal(e.body)
		if err != nil {
			return err
		}
		line, err := e.to.s.Sign(gateway.Draft{Time: e.at, Action: e.action, Step: e.step, Body: raw})
		if err != nil {
			return fmt.Errorf("showcase: %s %s: %w", e.action, e.step, err)
		}
		if day := e.to.last.Format("20060102"); !e.to.last.IsZero() && day != e.at.Format("20060102") {
			if err := flush(e.to); err != nil {
				return err
			}
			if err := os.Rename(e.to.file, e.to.file+"."+day+"-235959"); err != nil {
				return err
			}
		}
		e.to.last = e.at
		if out[e.to] == nil {
			out[e.to] = &bytes.Buffer{}
		}
		out[e.to].Write(append(line, '\n'))
	}
	for c := range out {
		if err := flush(c); err != nil {
			return err
		}
	}
	return nil
}

// Токены смотрящих: витрина открыта всем, и секретов здесь нет.
const (
	DirectorToken = "showcase-director"
	ManagerToken  = "showcase-manager"
	EmployeeToken = "showcase-employee"
)

func sum(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

// Отделы офиса.
var (
	sales      = tr{"Продажи", "Sales"}
	stock      = tr{"Склад", "Warehouse"}
	accounting = tr{"Бухгалтерия", "Accounting"}
	coders     = tr{"Разработка", "Development"}
	board      = tr{"Дирекция", "Management"}
)

// people — список сотрудников: кому что открыто и кто кого видит.
func (o *Office) people() []byte {
	type person struct {
		Name       string   `json:"name"`
		Token      string   `json:"token_sha256"`
		Access     []string `json:"access"`
		Department string   `json:"department,omitempty"`
		Sees       []string `json:"sees,omitempty"`
		Owner      string   `json:"owner,omitempty"`
		Vouches    string   `json:"vouches,omitempty"`
		From       []string `json:"from,omitempty"`
	}
	p := func(name string, dept tr, token string, access ...string) person {
		if token == "" {
			token = "showcase " + name
		}
		return person{Name: name, Token: sum(token), Access: access, Department: o.say(dept)}
	}
	director := p("akhmetova", board, DirectorToken, "view", "approve", "llm")
	director.Sees = []string{"*"}
	head := p("petrova", sales, ManagerToken, "view", "approve", "llm", "crm")
	head.Sees = []string{o.say(sales)}
	night := p("nightly-report", tr{}, "", "llm", "warehouse")
	night.Owner = "sidorov"
	raw, _ := json.MarshalIndent(map[string]any{"users": []person{director, head,
		p("ivanov", sales, EmployeeToken, "llm", "crm", "warehouse"), p("novikova", sales, "", "llm", "crm"),
		p("sidorov", stock, "", "llm", "warehouse", "1c"), p("kozlov", stock, "", "llm", "warehouse"), p("tarasov", stock, "", "llm"),
		p("kim", accounting, "", "llm", "1c"), p("orlov", coders, "", "llm"), p("dosova", coders, "", "llm"), night,
		{Name: "webui", Token: sum("showcase webui"), Access: []string{"llm"}, Vouches: "X-OpenWebUI-User-Email", From: []string{"127.0.0.1"}},
	}}, "", "  ")
	return raw
}

// m — тело квитанции.
type m = map[string]any

// ticket — номер задачи, над которой офис работает в день at: новая — раз в два дня, и в ней
// бывает несколько человек.
func (o *Office) ticket(at time.Time) string {
	return fmt.Sprintf("OPS-%d", 20+int(at.Sub(o.first).Hours()/24)/2)
}

func (o *Office) add(at time.Time, to *chain, action, step string, body any) {
	o.queue = append(o.queue, event{at, to, action, step, body})
}

// between — число от a до b.
func (o *Office) between(a, b int) int { return a + o.rnd.IntN(b-a+1) }

func (o *Office) seconds(a, b int) time.Duration {
	return time.Duration(o.between(a*1000, b*1000)) * time.Millisecond
}

// Как человек спрашивал: программа, маршрут, модель.
type door struct {
	client, version, route, api, upstream, model string
	via                                          string
	local                                        bool
}

var (
	claude = door{client: "claude-cli", version: "2.1.355", route: "/anthropic", api: "anthropic", upstream: "api.anthropic.com", model: "claude-opus-5-6"}
	codex  = door{client: "codex_cli_rs", version: "0.175.0", route: "/chatgpt", api: "openai", upstream: "chatgpt.com", model: "gpt-5.2-codex"}
	chat   = door{client: "open-webui", version: "0.14.3", route: "/cloud", api: "openai", upstream: "api.openai.com", model: "gpt-5.2", via: "webui"}
	home   = door{client: "open-webui", version: "0.14.3", route: "/local", api: "openai", upstream: "127.0.0.1:11434", model: "qwen3:32b", via: "webui", local: true}
)

// ownModel — куда шлюз уводит личное.
const ownModel = "qwen3:32b"

// rulesVersion — отпечаток файла правил, который называют квитанции.
var rulesVersion = sum("showcase rules")

// ask — вопрос и ответ одной парой квитанций; more и back — поля поверх обычных. Отдаёт номер
// запроса и миг ответа.
func (o *Office) ask(at time.Time, user string, d door, session, question, answer string, more, back m) (string, time.Time) {
	o.n++
	req := hex.EncodeToString([]byte{0x5e, byte(o.n >> 16), byte(o.n >> 8), byte(o.n), byte(o.rnd.IntN(256)), byte(o.rnd.IntN(256)), byte(o.rnd.IntN(256)), byte(o.rnd.IntN(256))})
	a := m{"req": req, "token_id": sum("showcase " + user)[:12], "client": m{"name": d.client, "version": d.version}, "route": d.route, "api": d.api, "upstream": d.upstream,
		"path": map[string]string{"anthropic": "/v1/messages", "openai": "/chat/completions"}[d.api], "model": d.model, "stream": true, "session": session, "prompt": question,
		"messages": o.between(1, 9), "bytes": len(question) + o.between(900, 42000), "sha256": sum(req)}
	if d.via != "" {
		a["via"] = d.via
	}
	if d.local {
		a["local"] = true
	} else {
		a["checked"] = true
	}
	b := m{"req": req, "status": 200, "answer": answer, "stop": "end_turn", "ms": o.between(1800, 14000), "complete": true, "bytes": len(answer) + o.between(300, 2600), "sha256": sum(answer + req)}
	in, out := len([]rune(question))/3+o.between(900, 16000), len([]rune(answer))/3+o.between(30, 400)
	cached := in * o.between(0, 4) // у Anthropic — сверх входа, у OpenAI — его часть
	if d.api != "anthropic" {
		cached /= 5
	}
	b["usage"] = m{"in": in, "out": out, "cache_read": cached}
	for k, v := range more {
		if v == nil {
			delete(a, k)
		} else {
			a[k] = v
		}
	}
	// Предел чата в облаке: пятьдесят вопросов и полмиллиона токенов в сутки на человека.
	key := user + at.Format("|20060102")
	if d == chat && a["policy"] == nil {
		o.sums[key]++
		a["policy"] = m{"version": rulesVersion, "rule": 1, "count": o.sums[key], "limit": 50}
	}
	if p, _ := a["policy"].(m); d == chat && p["limit"] != nil {
		p["tokens"], p["tokens_limit"] = o.tokens[key], 500000
	}
	for k, v := range back {
		if v == nil {
			delete(b, k)
		} else {
			b[k] = v
		}
	}
	if d == chat && b["usage"] != nil && a["private"] == nil {
		o.tokens[key] += in + out
		b["spent"] = m{"route": d.route, "tokens": o.tokens[key]}
	}
	ms, _ := b["ms"].(int)
	if b["status"] == 200 { // слова пошли раньше, чем кончились
		b["first_ms"] = 250 + ms/10
	}
	end := at.Add(time.Duration(ms) * time.Millisecond)
	o.add(at, o.gate, user, "request", a)
	o.add(end, o.gate, user, "response", b)
	return req, end
}

func finds(kv ...any) []m {
	var out []m
	for i := 0; i < len(kv); i += 2 {
		out = append(out, m{"kind": kv[i], "n": kv[i+1]})
	}
	return out
}

func (o *Office) session() string {
	return fmt.Sprintf("%08x-%04x", o.rnd.Uint32(), o.rnd.IntN(1<<16))
}

// plan расписывает жизнь офиса: с первого числа позапрошлого месяца до now и несколько часов
// после.
func (o *Office) plan(now time.Time) {
	day := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
	last := time.Date(now.Year(), now.Month()-1, 1, 0, 0, 0, 0, now.Location()) // прошлый месяц — в нём всё, что бывает раз
	first := last.AddDate(0, -1, 0)
	o.first = first
	o.settings(first, last, day)
	k := 0
	for date := first; date.Before(day); date = date.AddDate(0, 0, 1) {
		// К ИИ привыкают: в первый месяц вопросов меньше.
		n := o.between(8, 13)
		if date.Before(last) {
			n = o.between(4, 9)
		}
		if wd := date.Weekday(); wd == time.Saturday || wd == time.Sunday {
			n = o.between(0, 2)
		}
		for i := range n {
			o.scene(date.Add(9*time.Hour+time.Duration((i*540+o.between(0, 500))/max(n, 1))*time.Minute+o.seconds(0, 59)), k)
			k++
		}
		if date.Weekday() == time.Monday || date.Weekday() == time.Thursday {
			o.night(date.Add(2*time.Hour + o.seconds(0, 300)))
		}
	}
	o.mistake(last.AddDate(0, 0, 9).Add(14*time.Hour + 12*time.Minute))
	o.denied(last.AddDate(0, 0, 15).Add(16*time.Hour + 5*time.Minute))
	o.stopped(last.AddDate(0, 0, 20).Add(11*time.Hour + 40*time.Minute))
	// Сегодня: последние часы до этого мига и «живое» после него, в любое время суток.
	for at := now.Add(-4*time.Hour - o.seconds(0, 600)); at.Before(now.Add(-time.Minute)); at = at.Add(time.Duration(o.between(7, 22)) * time.Minute) {
		if !at.Before(day) {
			o.scene(at, k)
			k++
		}
	}
	for at := now.Add(20 * time.Second); at.Before(now.Add(ahead)); at = at.Add(o.seconds(25, 70)) {
		o.scene(at, k)
		k++
	}
}

// settings — первые записи о правилах и людях и несколько смен.
func (o *Office) settings(first, last, day time.Time) {
	rec := func(at time.Time, what string, b setlog.Body) {
		if !at.Before(day) {
			return
		}
		action := setlog.ActionPeople
		b.What, b.File = setlog.People, "/etc/evidencestore/users.json"
		if what == setlog.Rules {
			action, b.What, b.File = setlog.ActionRules, setlog.Rules, "/etc/evidencestore/rules.json"
		}
		for i := range b.By {
			b.By[i].Time = at.Add(-4 * time.Second)
		}
		o.add(at, o.gate, action, setlog.Step, b)
	}
	on := func(from time.Time, d, hour, minute int) time.Time {
		return from.AddDate(0, 0, d-1).Add(time.Duration(hour)*time.Hour + time.Duration(minute)*time.Minute)
	}
	raw := func(s string) json.RawMessage { return json.RawMessage(s) }
	by := func(with string) []setlog.By { return []setlog.By{{Name: "akhmetova", With: with}} }
	rule := func(rows int) json.RawMessage {
		return raw(fmt.Sprintf(`{"access":"write","actions_per_minute":10,"approve_over":50,"log_reads":true,"row_limit":%d,"service":"warehouse","undo":true,"who":"*","window":"1h","window_rows":2000}`, rows))
	}
	person := func(name string, dept tr, access, more string) json.RawMessage {
		return raw(fmt.Sprintf(`{"access":[%s],"department":%q%s,"name":%q}`, access, o.say(dept), more, name))
	}
	cloud := raw(`{"limit":"50/day","private":"labels","route":"/cloud","service":"llm","tokens":"500000/day","who":"*"}`)
	rec(on(first, 1, 8, 0), setlog.Rules, setlog.Body{First: true, Now: sum("r0"), Count: 2, Changes: []setlog.Change{{Rule: 1, Now: cloud}, {Rule: 2, Now: rule(1000)}}})
	rec(on(first, 1, 8, 0).Add(time.Second), setlog.People, setlog.Body{First: true, Now: sum("p0"), Count: 11, Changes: []setlog.Change{{Person: "akhmetova", Now: person("akhmetova", board, `"view","approve","llm"`, `,"sees":["*"]`)},
		{Person: "petrova", Now: person("petrova", sales, `"view","approve","llm","crm"`, fmt.Sprintf(`,"sees":[%q]`, o.say(sales)))}, {Person: "nightly-report", Now: raw(`{"access":["llm","warehouse"],"name":"nightly-report","owner":"sidorov"}`)}}, More: 8})
	rec(on(first, 24, 11, 0), setlog.People, setlog.Body{Was: sum("p0"), Now: sum("p1"), Count: 12, By: by("esgate users add"),
		Changes: []setlog.Change{{Person: "dosova", Now: person("dosova", coders, `"llm"`, "")}}})
	rec(on(last, 12, 15, 20), setlog.Rules, setlog.Body{Was: sum("r0"), Now: rulesVersion, Count: 2, By: by(o.say(tr{"предел ниже, ", "a lower limit, "}) + o.ticket(on(last, 12, 15, 20))),
		Changes: []setlog.Change{{Rule: 2, Was: rule(1000), Now: rule(500)}}})
	rec(on(last, 18, 10, 5), setlog.People, setlog.Body{Was: sum("p1"), Now: sum("p2"), Count: 12, By: by("esgate users access"),
		Changes: []setlog.Change{{Person: "kozlov", Was: person("kozlov", stock, `"llm","warehouse","1c"`, ""), Now: person("kozlov", stock, `"llm","warehouse"`, "")}}})
	rec(on(last, 25, 18, 40), setlog.People, setlog.Body{Was: sum("p2"), Now: sum("p3"), Count: 12, Hand: true,
		Changes: []setlog.Change{{Person: "tarasov", Was: person("tarasov", stock, `"llm"`, ""), Now: person("tarasov", stock, `"llm"`, `,"email":"tarasov@office.example"`)}}})
}
