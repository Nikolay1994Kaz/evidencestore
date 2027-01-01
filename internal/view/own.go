package view

// СВОЙ ЖУРНАЛ (DECISIONS, пп. 134, 154). Кому открыта страница, тот видит и свои
// запросы, а не только отделы из sees. С own_journal её открывает и любой
// сотрудник, которому можно к шлюзу: его личный токен показывает ему его
// запросы — и больше ничьи. Настройка, а не правило: токен лежит на его машине
// в файлах клиентов, и с ней копия токена открывала бы не только шлюз, но и
// историю этого человека. Свои — и запросы его агентов, у которых свой токен
// (owner): за них отвечает он.
//
// Токена своего человек обычно не видел: его машину настроила программа. Вход
// для него — ссылка с одноразовым билетом (passes): программа с токеном берёт
// билет и открывает браузер, страница меняет билет на токен. Самого токена в
// адресе, а с ним в истории браузера и в списке процессов машины, нет.

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

// ownViewer — сотрудник из списка people, которому открыт только его журнал: отделы из
// его sees — для тех, у кого есть страница.
func ownViewer(p users.Entry, people []users.Entry) *viewer {
	p.Sees = nil
	return newViewer(p, people)
}

// status — сводка для смотрящего. Своему журналу — о его запросах: ни файлов
// сервера, ни счёта и сбоев чужих. Tickets — называют ли в офисе номера задач:
// вкладка задач есть у каждого, а в ней — только свои.
func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	st, err := s.src.Summary()
	st.Settings = st.Settings && viewerOf(r.Context()).all
	if v := viewerOf(r.Context()); err == nil && v.own {
		var list []UserStats
		if list, err = s.src.ListUsers(); err == nil {
			st = Status{Store: st.Store, Read: st.Read, Tickets: st.Tickets, Restored: st.Restored.plain()}
			for _, u := range list {
				if !v.sees(u.User) {
					continue
				}
				if st.Requests += u.Requests; st.Since.IsZero() || u.First.Before(st.Since) {
					st.Since = u.First
				}
				if u.Last.After(st.Last) {
					st.Last = u.Last
				}
			}
		}
	}
	s.answer(w, st, err)
}

// actionsStatus — сводка источников действий: своему журналу — только их
// имена.
func (s *Server) actionsStatus(v *viewer) ActionsStatus {
	st := s.acts.Status()
	if !v.own {
		return st
	}
	own := ActionsStatus{Sources: make([]ActionSourceStatus, 0, len(st.Sources)), Read: st.Read, Restored: st.Restored.plain()}
	for _, src := range st.Sources {
		own.Sources = append(own.Sources, ActionSourceStatus{Name: src.Name, Files: []string{}})
	}
	return own
}

const (
	// passTTL — сколько живёт билет: браузер открывается сразу за ним.
	passTTL = time.Minute
	// maxPasses — билетов разом: больше — кто-то берёт их в цикле, и старые
	// забываются.
	maxPasses = 1000
)

// passes — одноразовые билеты входа: билет → чей токен и до какого мига.
type passes struct {
	mu sync.Mutex
	m  map[string]pass
}

type pass struct {
	token string
	until time.Time
}

// issue — новый билет для token.
func (t *passes) issue(token string, now time.Time) string {
	b := make([]byte, 32)
	rand.Read(b) // не отказывает: без случайности программа останавливается сама
	id := base64.RawURLEncoding.EncodeToString(b)
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.m == nil || len(t.m) >= maxPasses {
		t.m = map[string]pass{}
	}
	for k, x := range t.m {
		if !now.Before(x.until) {
			delete(t.m, k)
		}
	}
	t.m[id] = pass{token, now.Add(passTTL)}
	return id
}

// redeem — токен по билету id; второй раз тот же билет не подходит.
func (t *passes) redeem(id string, now time.Time) (token string, ok bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	x, ok := t.m[id]
	delete(t.m, id)
	if !ok || !now.Before(x.until) {
		return "", false
	}
	return x.token, true
}

// issuePass — билет входа тому, кто пришёл с токеном: им он откроет страницу
// в браузере, не показав в адресе самого токена.
func (s *Server) issuePass(w http.ResponseWriter, r *http.Request) {
	s.json(w, map[string]any{"pass": s.passes.issue(bearer(r), s.now()), "seconds": int(passTTL / time.Second)})
}

// redeemPass меняет билет на токен: его зовёт страница, открытая по ссылке с
// билетом. Токен после этого проверяется, как любой другой.
func (s *Server) redeemPass(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var in struct {
		Pass string `json:"pass"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&in); err != nil {
		s.fail(w, http.StatusBadRequest, "a JSON body with the pass is expected")
		return
	}
	token, ok := s.passes.redeem(in.Pass, s.now())
	if !ok {
		s.stats.add(&s.stats.refused, "pass")
		s.fail(w, http.StatusGone, "this link has been used or is over a minute old: open the page the same way once more")
		return
	}
	s.json(w, map[string]string{"token": token})
}
