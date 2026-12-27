package llmgate

// Правила шлюза (internal/policy, DECISIONS, п. 106): на каждый запрос —
// первое подошедшее правило по человеку и маршруту. Не подошло ни одно —
// отказ; предел в сутки исчерпан — отказ. Оба отказа — с квитанциями: человек
// шлюзу известен (список сотрудников его назвал), и руководитель видит, что
// он пытался отправить и почему не ушло. Номер правила и отпечаток файла
// правил — в квитанции каждого запроса.
//
// Предел считается по человеку и маршруту за сутки по часам шлюза
// (Config.Location): запросы, ушедшие по маршруту к его модели. Запрос, который
// проверка личного увела к локальной модели, в счёт не идёт — в облако он не
// попал. Счёт живёт в памяти и при запуске восстанавливается из квитанций
// этих суток (count в квитанции — каким по счёту был запрос). Попытка, которую
// облако не приняло и за которую ответила своя модель (down.go), в счёт не
// идёт: при запуске её отменяет квитанция замены (down.of).

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/policy"
)

// PolicyNote — что решили правила: в квитанции запроса.
type PolicyNote struct {
	// Version — отпечаток файла правил (SHA-256 его байтов, hex).
	Version string `json:"version"`
	// Rule — номер решившего правила; 0 (нет поля) — ни одно не подошло.
	Rule int `json:"rule,omitempty"`
	// Count — каким по счёту в сутки был запрос этого человека по маршруту
	// под пределом правила; нет — правило без предела или запрос не в счёт.
	Count int `json:"count,omitempty"`
	// Limit — предел правила в сутки, когда он есть.
	Limit int `json:"limit,omitempty"`
	// Refused — почему запрос не передан: no-rule — ни одно правило не
	// пустило, limit — предел в сутки исчерпан.
	Refused string `json:"refused,omitempty"`
}

const (
	refusedNoRule = "no-rule"
	refusedLimit  = "limit"
)

// RulesCheck — проверка версии правил шлюзом с маршрутами routes
// (policy.Options.Check): маршрут правила есть у шлюза; правилу с private
// маршрут умеет уводить личное к локальной модели (у него есть private) или
// сам ведёт к ней (local). У «*» — каждый маршрут.
func RulesCheck(routes []Route) func(*policy.Rules) error {
	byPath := map[string]Route{}
	var names []string
	for _, r := range routes {
		byPath[r.Path] = r
		names = append(names, r.Path)
	}
	return func(rs *policy.Rules) error {
		var errs []string
		for _, x := range rs.Own() {
			var under []Route
			if x.Route == policy.All {
				under = routes
			} else if r, ok := byPath[x.Route]; ok {
				under = []Route{r}
			} else {
				errs = append(errs, fmt.Sprintf("rule %d: route %s: the gateway has no such route (it has %s)", x.N, x.Route, strings.Join(names, ", ")))
				continue
			}
			if x.Private == policy.PrivateLocal {
				for _, r := range under {
					if r.Private == nil && !r.Local {
						errs = append(errs, fmt.Sprintf("rule %d: private %q, but the route %s has no private upstream (the local model) to send what is found to", x.N, x.Private, r.Path))
					}
				}
			}
		}
		if len(errs) > 0 {
			return fmt.Errorf("%s", strings.Join(errs, "; "))
		}
		return nil
	}
}

// dayCounts — счёт запросов под пределом: человек и маршрут → сколько за
// сутки day.
type dayCounts struct {
	mu  sync.Mutex
	day string
	n   map[countKey]int
}

type countKey struct{ user, route string }

// take — следующий по счёту запрос, если предел perDay не исчерпан: n — его
// номер; ok == false — исчерпан, счёт не тронут.
func (c *dayCounts) take(day, user, route string, perDay int) (n int, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.roll(day)
	k := countKey{user, route}
	if c.n[k] >= perDay {
		return c.n[k], false
	}
	c.n[k]++
	return c.n[k], true
}

// full — предел perDay исчерпан: следующий запрос take не пустит.
func (c *dayCounts) full(day, user, route string, perDay int) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.roll(day)
	return c.n[countKey{user, route}] >= perDay
}

// undo возвращает взятое take: квитанция запроса не легла, запрос не ушёл.
func (c *dayCounts) undo(day, user, route string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.day == day && c.n[countKey{user, route}] > 0 {
		c.n[countKey{user, route}]--
	}
}

// roll — новые сутки: счёт с нуля.
func (c *dayCounts) roll(day string) {
	if c.day != day || c.n == nil {
		c.day, c.n = day, map[countKey]int{}
	}
}

// dayOf — сутки времени t по часам шлюза.
func (g *Gateway) dayOf(t time.Time) string { return t.In(g.loc).Format(time.DateOnly) }

// dayStart — начало суток времени t по часам шлюза.
func (g *Gateway) dayStart(t time.Time) time.Time {
	y, m, d := t.In(g.loc).Date()
	return time.Date(y, m, d, 0, 0, 0, 0, g.loc)
}

// countWords — квитанция без обоих этих слов счёта не меняет: в ней нет ни номера по
// правилу, ни попытки, которую сменила своя модель.
var countWords = [][]byte{[]byte(`"count":`), []byte(`"down":{`)}

// restoreCounts — счёт этих суток из квитанций: текущий файл и повёрнутые
// сегодня (в повёрнутом раньше квитанций этих суток нет; повёрнутые сегодня
// Tidy под правилами не удаляет до конца суток). Для пары человек и
// маршрут — сколько квитанций запроса этих суток шло в счёт (count), кроме
// попыток, которые сменила своя модель: их место возвращено. Замена может лежать
// в другом файле, поэтому счёт складывается, когда прочитаны все. Наибольший
// count для этого не годится: место, которое вернули, следующий запрос берёт с
// тем же номером или бо́льшим (P-1100), — но меньше, чем он говорит за вычетом
// замен, счёт быть не может: часть строк могла пропасть. Файла нет — счёт с нуля;
// строка, которая не читается, пропускается: она не своя.
func (g *Gateway) restoreCounts() (pairs int, err error) {
	now := g.cfg.Now()
	day := g.dayOf(now)
	start := g.dayStart(now)
	files := []string{g.cfg.ReceiptsPath}
	dir, base := filepath.Split(g.cfg.ReceiptsPath)
	if dir == "" {
		dir = "."
	}
	if ents, err := os.ReadDir(dir); err == nil {
		for _, e := range ents {
			if at, ok := rotatedAt(base, e.Name()); ok && !at.Before(start) {
				files = append(files, filepath.Join(dir, e.Name()))
			}
		}
	}
	sort.Strings(files[1:])
	// taken — место n в счёте key, занятое запросом req (n == 0 — не занимал); of —
	// попытка, которой он на смену.
	type taken struct {
		of, req string
		key     countKey
		n       int
	}
	var all []taken
	replaced := map[string]bool{} // req попыток, которые сменила своя модель
	g.counts.mu.Lock()
	defer g.counts.mu.Unlock()
	g.counts.roll(day)
	for _, path := range files {
		err := restoreLines(path, 0, countWords, func(line []byte) (t taken, ok bool) {
			r, err := gateway.ParseReceipt(line)
			if err != nil || r.Step != StepRequest || r.Time.Before(start) || r.Time.After(now) {
				return t, false
			}
			var b struct {
				Req    string      `json:"req"`
				Route  string      `json:"route"`
				Policy *PolicyNote `json:"policy"`
				Down   *DownNote   `json:"down"`
			}
			if json.Unmarshal(r.Body, &b) != nil {
				return t, false
			}
			if b.Down != nil {
				t.of = b.Down.Of
			}
			if b.Policy != nil && b.Policy.Count > 0 && b.Route != "" {
				t.req, t.key, t.n = b.Req, countKey{r.Action, b.Route}, b.Policy.Count
			}
			return t, true
		}, func(t taken) {
			if t.of != "" {
				replaced[t.of] = true
			}
			if t.n > 0 {
				all = append(all, t)
			}
		})
		if err != nil {
			return 0, err
		}
	}
	type sum struct{ left, back, top int } // остались в счёте, возвращены, наибольший номер
	sums := map[countKey]sum{}
	for _, t := range all {
		s := sums[t.key]
		if replaced[t.req] {
			s.back++
		} else {
			s.left++
		}
		s.top = max(s.top, t.n)
		sums[t.key] = s
	}
	for k, s := range sums {
		if n := max(s.left, s.top-s.back); n > 0 {
			g.counts.n[k] = n
		}
	}
	return len(g.counts.n), nil
}

// rulesFor — что правила решили о запросе человека who по маршруту t, до
// проверки личного: nil — правил нет (шлюз без файла правил).
func (g *Gateway) rulesFor(who person, t *target) (*PolicyNote, policy.Decision) {
	if g.cfg.Rules == nil {
		return nil, policy.Decision{}
	}
	rs := g.cfg.Rules.Rules()
	d := rs.Decide(policy.Person{Name: who.name, Department: who.department, Groups: who.groups}, t.route.Path)
	note := &PolicyNote{Version: rs.Version(), Rule: d.Rule, Limit: d.PerDay}
	if d.Rule == 0 {
		note.Refused = refusedNoRule
	}
	return note, d
}

// refusalText — слова отказа по правилам для клиента.
func refusalText(who person, route string, note *PolicyNote, day string) string {
	if note.Refused == refusedLimit {
		return fmt.Sprintf("%s has used the %d requests a day that rule %d allows on %s; they open again tomorrow (%s is today): ask your administrator", who.name, note.Limit, note.Rule, route, day)
	}
	return fmt.Sprintf("no rule lets %s use %s: ask your administrator", who.name, route)
}
