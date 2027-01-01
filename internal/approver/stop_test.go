package approver

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/approval"
	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

// stops — остановка агентов, как её видит сервер esmcp: по файлу решений.
func (b *bench) stops() *approval.Stop {
	b.t.Helper()
	src := approval.Source{Path: b.own.Path, Keys: gateway.OneKey(b.own.Key.Public().(ed25519.PublicKey)), Gateway: "esapprove"}
	st, err := src.Stops().Now()
	if err != nil {
		b.t.Fatal(err)
	}
	return st
}

// halted — остановка на странице того, чей токен token; nil — агенты работают.
func (b *bench) halted(token string) *Halt {
	b.t.Helper()
	var out struct{ Stopped *Halt }
	if code := b.call(token, "GET", "/api/requests", nil, &out); code != 200 {
		b.t.Fatalf("the list for %s: %d", token, code)
	}
	return out.Stopped
}

// press — token останавливает агентов (on) или пускает их; ответ — код и слова.
func (b *bench) press(token string, on bool, comment string) (int, string) {
	b.t.Helper()
	var out map[string]any
	code := b.call(token, "POST", "/api/stop", map[string]any{"stop": on, "comment": comment}, &out)
	return code, fmt.Sprint(out["error"])
}

// ⭐ П. 164: остановить агентов может каждый, кто здесь решает, — и без причины; видят
// остановку все, серверы читают её из того же файла решений, а пустить снова может тот, кто
// остановил, или тот, кто видит всех. Перезапуск службы ничего не снимает.
func TestStopAgents(t *testing.T) {
	b := newBench(t)
	if b.halted("t-petrova") != nil || b.stops() != nil {
		t.Fatal("nobody has stopped anything")
	}
	var me struct{ Servers []string }
	if b.call("t-petrova", "GET", "/api/me", nil, &me); len(me.Servers) != 1 || me.Servers[0] != "Магазин" {
		t.Errorf("which servers stop: %v", me.Servers)
	}
	if code, why := b.press("t-petrova", false, ""); code != 409 || why != "the agents are not stopped" {
		t.Errorf("agents that work are let go on: %d %s", code, why)
	}
	if code, why := b.press("t-petrova", true, ""); code != 200 {
		t.Fatalf("%d %s", code, why)
	}
	if st := b.stops(); st == nil || st.By != "petrova" || st.TokenID != users.ID("t-petrova") || st.Comment != "" || !st.Time.Equal(b.now) {
		t.Fatalf("what the servers read: %+v", st)
	}
	for token, resume := range map[string]bool{"t-petrova": true, "t-ivanov": false, "t-sidorova": false, "t-director": true} {
		if h := b.halted(token); h == nil || h.By != "petrova" || !h.At.Equal(b.now) || h.Resume != resume {
			t.Errorf("%s sees %+v, want that they may let them go on: %v", token, h, resume)
		}
	}
	b.now = b.now.Add(time.Minute)
	if code, why := b.press("t-sidorova", true, "и я"); code != 409 || why != "the agents are already stopped, by petrova" {
		t.Errorf("stopped twice: %d %s", code, why)
	}
	if code, why := b.press("t-sidorova", false, ""); code != 403 || !strings.Contains(why, "petrova has stopped the agents: they, or a person who sees all departments, let them go on") {
		t.Errorf("somebody else lets them go on: %d %s", code, why)
	}
	b.start()
	if h := b.halted("t-petrova"); h == nil || h.By != "petrova" {
		t.Fatalf("after a restart of the service: %+v", h)
	}
	if code, why := b.press("t-director", false, " проверили:\nможно\x00 "); code != 200 {
		t.Fatalf("the one who sees everybody: %d %s", code, why)
	}
	if b.halted("t-petrova") != nil || b.stops() != nil {
		t.Error("the agents were let go on, and they are still stopped")
	}
	b.now = b.now.Add(time.Minute)
	if code, _ := b.press("t-petrova", true, "цены\u2028уехали"); code != 200 || b.stops().Comment != "цены уехали" {
		t.Errorf("stopped again, with a reason: %d %+v", code, b.stops())
	}
	if code, why := b.press("t-petrova", false, ""); code != 200 || b.stops() != nil {
		t.Errorf("the one who stopped them lets them go on: %d %s", code, why)
	}
	// Всё это — в цепочке решений по порядку, подписано, и решением о действии не стало.
	data, err := os.ReadFile(b.own.Path)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		r, err := gateway.ParseReceipt([]byte(line))
		if err != nil || r.Verify(b.own.Key.Public().(ed25519.PublicKey)) != nil {
			t.Fatalf("%v: %s", err, line)
		}
		var body struct{ By, Comment string }
		json.Unmarshal(r.Body, &body)
		got = append(got, r.Step+" "+body.By+" "+body.Comment)
	}
	if want := "stop petrova |resume director проверили: можно|stop petrova цены уехали|resume petrova "; strings.Join(got, "|") != want {
		t.Errorf("the chain: %q", got)
	}
	for _, line := range []string{`level=WARN msg="all agents are stopped" by=petrova comment="цены уехали"`, `level=INFO msg="the agents go on" by=director comment="проверили: можно"`} {
		if !strings.Contains(b.logged.String(), line) {
			t.Errorf("no %q in the log:\n%s", line, b.logged)
		}
	}
}

// Остановить не может тот, кто здесь не решает: сотрудник без service approve, агент, служба,
// чужой. И запрос, в котором не сказано, что делать, ничего не делает.
func TestWhoMayStopAgents(t *testing.T) {
	b := newBench(t)
	for token, want := range map[string]int{"t-kim": 401, "t-nightly": 403, "t-chat": 403, "": 401, "t-nobody": 401} {
		if code, _ := b.press(token, true, ""); code != want {
			t.Errorf("token %q: %d, want %d", token, code, want)
		}
	}
	long := strings.Repeat("ы", approval.MaxComment/2)
	for name, body := range map[string]string{"nothing": "", "no answer": `{}`, "a word": `{"stop": "yes"}`, "a field of something else": `{"stop": true, "sum": "x"}`,
		"a long reason": `{"stop": true, "comment": "` + long + `ы"}`, "a body without an end": `{"stop": true, "comment": "` + strings.Repeat("x", 20<<10) + `"}`} {
		var out map[string]any
		if code := b.call("t-director", "POST", "/api/stop", body, &out); code != 400 {
			t.Errorf("%s: %d %v", name, code, out)
		}
	}
	if code := b.call("t-director", "GET", "/api/stop", nil, nil); code == 200 {
		t.Error("a link stops the agents")
	}
	if b.stops() != nil {
		t.Error("one of them has stopped the agents")
	}
	if code, why := b.press("t-director", true, long); code != 200 || b.stops().Comment != long {
		t.Errorf("the longest reason: %d %s", code, why)
	}
}

// Остановка не записалась — её нет, и сказано об этом; не прочесть, остановлены ли агенты, —
// страница так и говорит, а не «работают».
func TestStopThatIsNotWritten(t *testing.T) {
	b := newBench(t)
	head := b.own.Head
	b.s.cfg.Chain.Head = t.TempDir() // каталог вместо файла
	if code, why := b.press("t-petrova", true, ""); code != 503 || !strings.Contains(why, "it could not be written, so nothing has changed") {
		t.Errorf("%d %s", code, why)
	}
	if b.halted("t-petrova") != nil || b.stops() != nil || !strings.Contains(b.logged.String(), `level=ERROR msg="the stop of the agents could not be written"`) {
		t.Errorf("a stop that was not written: %+v\n%s", b.halted("t-petrova"), b.logged)
	}
	b.s.cfg.Chain.Head = head
	os.Remove(b.own.Path)
	if err := os.Mkdir(b.own.Path, 0o700); err != nil {
		t.Fatal(err)
	}
	if code := b.call("t-petrova", "GET", "/api/requests", nil, nil); code != 503 {
		t.Errorf("the list: %d", code)
	}
	if code, why := b.press("t-petrova", true, ""); code != 503 || !strings.Contains(why, "whether the agents are stopped could not be read") {
		t.Errorf("the button: %d %s", code, why)
	}
	if !strings.Contains(b.page(), "esapprove_agents_stopped 0\n") {
		t.Error("the metric of a state that cannot be read")
	}
	cfg := b.s.cfg
	cfg.Chain.Path = filepath.Dir(b.own.Path)
	if _, err := New(cfg); err == nil {
		t.Error("the service started without knowing whether the agents are stopped")
	}
}

// Остановка видна в показателях, отказ пустить — тоже; имени в них нет.
func TestStopInTheMetrics(t *testing.T) {
	b := newBench(t)
	b.has("the agents work", `esapprove_agents_stopped 0`, `esapprove_refused_total{why="resume"} 0`)
	b.press("t-petrova", true, "")
	b.press("t-sidorova", false, "")
	b.has("stopped", `esapprove_agents_stopped 1`, `esapprove_refused_total{why="resume"} 1`)
	if strings.Contains(b.page(), "petrova") {
		t.Error("the metrics name the person")
	}
	b.press("t-petrova", false, "")
	b.has("they go on", `esapprove_agents_stopped 0`)
}
