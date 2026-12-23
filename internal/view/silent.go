package view

// КТО МОЛЧИТ (DECISIONS, п. 133). Список сотрудников страница раньше строила
// из квитанций: от кого не пришло ни одного запроса, того на ней не было
// вовсе, и машина, где наблюдение не встало или снято, выглядела так же, как
// человек, которого нет. Со списком сотрудников известно, кому к шлюзу можно:
// кто из них молчит, видно по имени.
//
// Молчание — не вина: человек в отпуске или обошёлся без ИИ. Страница
// называет его и последний запрос, а причину ищут на его машине.

import (
	"slices"
	"strings"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

// DefaultSilentDays — сколько дней без запросов — уже молчание; MaxSilentDays
// — предел настройки.
const (
	DefaultSilentDays = 7
	MaxSilentDays     = 365
)

// withSilent — сотрудники list, видимые смотрящему v, с отделами, и люди из
// списка, которым можно к шлюзу, а запросов от них нет: в конце, по имени.
func (s *Server) withSilent(v *viewer, list []UserStats) []UserStats {
	people := s.people()
	dept := users.Departments(people)
	at := make(map[string]int, len(people))
	for i, p := range people {
		at[p.Name] = i
	}
	quiet := s.now().Add(-time.Duration(s.silentDays) * 24 * time.Hour)
	out := make([]UserStats, 0, len(list)+len(people))
	known := make(map[string]bool, len(list))
	for _, u := range list {
		known[u.User] = true
		if !v.sees(u.User) {
			continue
		}
		if i, ok := at[u.User]; ok {
			p := people[i]
			u.Department, u.Owner = dept[u.User], p.Owner
			if s.expects(p.Can) {
				u.Silent, u.TokenExpired = u.Last.Before(quiet), p.Expired
			}
		}
		out = append(out, u)
	}
	n := len(out)
	for _, p := range people {
		if !known[p.Name] && s.expects(p.Can) && v.sees(p.Name) {
			out = append(out, UserStats{User: p.Name, Department: dept[p.Name], Models: map[string]int{}, Silent: true, TokenExpired: p.Expired})
		}
	}
	slices.SortFunc(out[n:], func(a, b UserStats) int { return strings.Compare(a.User, b.User) })
	return out
}

// expects — от человека, у которого can говорит о доступе, ждут запросов: имя
// шлюза в списке сотрудников известно, и он там есть. Агента без человека
// (owner, п. 124) не ждут (Entry.Can): скрипт, который месяц не запускали, —
// не машина, где наблюдение снято.
func (s *Server) expects(can func(service string) bool) bool {
	return s.gateway != "" && can(s.gateway)
}

// silence — скольким можно к шлюзу и сколько из них молчит (для показателей);
// ok false — шлюз в списке не назван или список запросов не ответил.
func (s *Server) silence() (expected, silent int, ok bool) {
	if s.gateway == "" {
		return 0, 0, false
	}
	list, err := s.src.ListUsers()
	if err != nil {
		return 0, 0, false
	}
	for _, p := range s.people() {
		if s.expects(p.Can) {
			expected++
		}
	}
	for _, u := range s.withSilent(sharedViewer, list) {
		if u.Silent {
			silent++
		}
	}
	return expected, silent, true
}
