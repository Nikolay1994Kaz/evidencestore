package mcp1c

// Тесты по разбору ветки агентами 06.12 (два исследователя, тестировщик на
// стенде): ответ, который не от сервиса, исход unknown в счёте окна,
// подтверждение отката fence, чтения, от которых клиент отказался.

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// committedRows — сколько строк подставная 1С зафиксировала на самом деле.
func committedRows(f *fake1C) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, a := range f.done {
		if a.Outcome == "committed" {
			n += a.Rows
		}
	}
	return n
}

// fenceFails — fence не проходит: 1С отвечает 500 сервиса (номер держит ещё
// идущее действие, блокировка не дана за 20 с, P-590).
func (e env) fenceFails() {
	e.f.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/fence/") {
			e.f.mu.Lock()
			e.f.calls = append(e.f.calls, r.Method+" "+r.URL.Path)
			e.f.mu.Unlock()
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "Конфликт блокировок при выполнении транзакции: Превышено максимальное время ожидания предоставления блокировки"})
			return
		}
		e.f.serve(w, r)
	})
}

// Исход unknown идёт в счёт окна всем бюджетом действия: столько 1С могла
// зафиксировать. Раньше — 0 строк, и следующее действие получало окно
// целиком: 30 строк в окне на 10.
func TestUnknownCountsTheBudget(t *testing.T) {
	e := newEnv(t, Config{WindowRows: 10, Window: 10 * time.Minute})
	e.f.rows = 10
	e.f.loseAnswer = true // 1С фиксирует 10 строк, ответ теряется
	e.fenceFails()
	for i := range 3 {
		text, isErr, _ := e.call(t, context.Background(), "execute", ops)
		if !isErr {
			t.Fatalf("action %d answered as done: %s", i, text)
		}
		if i == 0 {
			if o := lastOutcome(t, e); o.Outcome != "unknown" || o.Rows != 10 || !strings.Contains(text, "Do not repeat it") {
				t.Fatalf("the first action: %+v; %s", o.Action, text)
			}
		}
	}
	if got := committedRows(e.f); got > 10 {
		t.Fatalf("1C committed %d rows in the window of 10", got)
	}
	for i, s := range e.f.sent()[1:] {
		if s["budget"] != 0.0 {
			t.Fatalf("action %d went to 1C with the budget %v; want 0, the window was spent by the unknown outcome", i+1, s["budget"])
		}
	}

	// Бюджет — меньший из предела действия и остатка окна: в исходе — он.
	e = newEnv(t, Config{RowLimit: 3, WindowRows: 10, Window: 10 * time.Minute})
	e.f.loseAnswer = true
	e.fenceFails()
	e.call(t, context.Background(), "execute", ops)
	if o := lastOutcome(t, e); o.Outcome != "unknown" || o.Rows != 3 {
		t.Fatalf("%+v; want unknown with the 3 rows of its budget", o.Action)
	}
}

// Ответ на действие, который не от сервиса или не прочитан целиком, — не
// исход: его даёт fence. Раньше JSON с 5xx (так отвечают API-шлюзы и прокси
// перед веб-сервером 1С), ответ больше 16 МиБ и JSON не того вида шли как
// ошибка 1С — исход failed, хотя 1С зафиксировала.
func TestNotTheServicesAnswer(t *testing.T) {
	cases := []struct {
		name string
		code int
		body string
	}{
		{"504 with a gateway's JSON", http.StatusGatewayTimeout, `{"message":"upstream request timeout"}`},
		{"502 with an empty object", http.StatusBadGateway, `{}`},
		{"503 with null", http.StatusServiceUnavailable, `null`},
		{"500 with an error", http.StatusInternalServerError, `{"error":"Gateway Timeout"}`},
		{"200 with JSON of another kind", http.StatusOK, `{"status":"ok","rows":"n/a"}`},
		{"200 too long to read", http.StatusOK, `{"action_id":"x","outcome":"committed","changes":[{"presentation":"` + strings.Repeat("Ж", maxAnswer/2+1) + `"}]}`},
		{"302 to elsewhere", http.StatusFound, `{}`},
	}
	for _, c := range cases {
		for _, committed := range []bool{true, false} {
			name := c.name + ", after the commit"
			if !committed {
				name = c.name + ", before 1C took it"
			}
			t.Run(name, func(t *testing.T) {
				e := newEnv(t, Config{})
				var elsewhere atomic.Bool
				e.f.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if strings.HasSuffix(r.URL.Path, "/elsewhere") {
						elsewhere.Store(true)
						return
					}
					if !strings.HasSuffix(r.URL.Path, "/action") {
						e.f.serve(w, r)
						return
					}
					e.f.mu.Lock()
					e.f.calls = append(e.f.calls, r.Method+" "+r.URL.Path)
					e.f.mu.Unlock()
					if committed {
						id := actionID(r)
						e.f.mu.Lock()
						e.f.done[id] = answer{ActionID: id, Outcome: "committed", Rows: 2}
						e.f.mu.Unlock()
					}
					if c.code == http.StatusFound {
						w.Header().Set("Location", "/hs/es/elsewhere")
					}
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(c.code)
					w.Write([]byte(c.body))
				})
				text, isErr, _ := e.call(t, context.Background(), "execute", ops)
				o := lastOutcome(t, e)
				if !e.fenced() || elsewhere.Load() {
					t.Fatalf("fence %v, the redirect followed %v; %s", e.fenced(), elsewhere.Load(), text)
				}
				if committed && (isErr || o.Outcome != "committed" || o.Rows != 2) {
					t.Fatalf("1C committed; the receipt %+v; the agent: %s", o.Action, text)
				}
				if !committed && (!isErr || o.Outcome != "failed" || !strings.Contains(text, "did not run and will not")) {
					t.Fatalf("1C did not take it; the receipt %+v; the agent: %s", o.Action, text)
				}
			})
		}
	}
}

// actionID — номер действия из тела запроса /action.
func actionID(r *http.Request) string {
	var req struct {
		ActionID string `json:"action_id"`
	}
	json.NewDecoder(r.Body).Decode(&req)
	return req.ActionID
}

// Откат (failed, refused) — ответ о том запросе, что 1С получила; запрос мог
// дойти до неё дважды, и другой — зафиксироваться (этот ждал блокировку
// номера, пока шёл тот). fence говорит, что с действием на самом деле.
func TestRollbackIsConfirmed(t *testing.T) {
	for _, outcome := range []string{"failed", "refused"} {
		t.Run(outcome+", and another delivery committed", func(t *testing.T) {
			e := newEnv(t, Config{})
			e.onAction(func(w http.ResponseWriter, id string) {
				e.f.mu.Lock()
				e.f.done[id] = answer{ActionID: id, Outcome: "committed", Rows: 1}
				e.f.mu.Unlock()
				writeJSON(w, http.StatusOK, answer{ActionID: id, Outcome: outcome, Rows: 9,
					Error: "Конфликт блокировок при выполнении транзакции: Превышено максимальное время ожидания предоставления блокировки"})
			})
			text, isErr, _ := e.call(t, context.Background(), "execute", ops)
			if o := lastOutcome(t, e); isErr || o.Outcome != "committed" || o.Rows != 1 || !e.fenced() {
				t.Fatalf("%+v, fence %v; the agent: %s", o.Action, e.fenced(), text)
			}
		})
		t.Run(outcome+", and the fence fails", func(t *testing.T) {
			e := newEnv(t, Config{RowLimit: 4, WindowRows: 100, Window: time.Hour})
			if outcome == "failed" {
				e.f.fail = "Конфликт блокировок"
			} else {
				e.f.rows = 9
			}
			e.fenceFails()
			text, isErr, _ := e.call(t, context.Background(), "execute", ops)
			if o := lastOutcome(t, e); !isErr || o.Outcome != "unknown" || o.Rows != 4 || !strings.Contains(text, "Do not repeat it") {
				t.Fatalf("%+v; the agent: %s", o.Action, text)
			}
		})
	}
}

// 409 с исходом, которого у закрытого или зафиксированного номера не бывает
// (номер занят записью unknown: транзакцию действия зафиксировал обработчик
// конфигурации на полпути), — не «не выполнялось»: исход — от fence.
func TestConflictWithAnUnknownRecord(t *testing.T) {
	e := newEnv(t, Config{WindowRows: 50, Window: time.Hour})
	e.onAction(func(w http.ResponseWriter, id string) {
		e.f.mu.Lock()
		e.f.done[id] = answer{ActionID: id, Outcome: "unknown", Rows: 3}
		e.f.mu.Unlock()
		writeJSON(w, http.StatusConflict, answer{ActionID: id, Outcome: "unknown", Rows: 3, Error: "this action_id has already been used"})
	})
	text, isErr, _ := e.call(t, context.Background(), "execute", ops)
	if o := lastOutcome(t, e); !isErr || o.Outcome != "unknown" || o.Rows != 50 || !e.fenced() {
		t.Fatalf("%+v, fence %v; the agent: %s", o.Action, e.fenced(), text)
	}
}

// Чтение, от которого клиент отказался, ждёт ответа 1С (не дольше
// ReplyTimeout): 1С запрос не останавливает, и, брось сервер его ждать,
// агент отказами от своих вызовов нагрузил бы 1С запросами разом.
func TestAbandonedReadsWait(t *testing.T) {
	e := newEnv(t, Config{ReplyTimeout: 5 * time.Second})
	var mu sync.Mutex
	running, most := 0, 0
	e.f.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/query") && !strings.HasSuffix(r.URL.Path, "/schema") {
			e.f.serve(w, r)
			return
		}
		mu.Lock()
		running++
		most = max(most, running)
		mu.Unlock()
		time.Sleep(300 * time.Millisecond) // 1С считает и про обрыв клиента не знает
		mu.Lock()
		running--
		mu.Unlock()
		e.f.serve(w, r)
	})
	for i := range 4 {
		tool, args := "query", `{"text":"ВЫБРАТЬ 1"}`
		if i%2 == 1 {
			tool, args = "schema", `{}`
		}
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(30*time.Millisecond, cancel)
		start := time.Now()
		e.call(t, ctx, tool, args)
		cancel()
		if took := time.Since(start); took < 250*time.Millisecond {
			t.Fatalf("%s: the call ended %v after it began, before 1C answered", tool, took)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if most > 1 {
		t.Fatalf("%d reads of one agent ran in 1C at once", most)
	}
}
