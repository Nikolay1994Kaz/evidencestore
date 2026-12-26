package approver

import (
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Nikolay1994Kaz/evidencestore/internal/approval"
	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

// ⭐ П. 147: проверка при настройке (approval.Deciders) называет ровно тех, чьё
// решение страница примет. Списки случайные; о действии каждого агента каждый
// пробует решить через API, и принятые решения сверяются с тем, что проверка
// сказала заранее. Разойдись они — esmcp -check обещал бы человека, которого
// страница не послушает, или молчал бы о том, что решать некому.
func TestDecidersAreThoseThePageTakes(t *testing.T) {
	rnd := rand.New(rand.NewPCG(147, 1064))
	pick := func(of ...string) string { return of[rnd.IntN(len(of))] }
	tried, taken, nobody := 0, 0, 0
	for round := range 16 {
		names := []string{"petrova", "ivanov", "kim", "director"}
		type agent struct{ name, owner string }
		var lines []string
		var agents []agent
		for _, n := range names {
			line := fmt.Sprintf(`{"name": %q, "token_sha256": %q, "access": [%s]`, n, hash("t-"+n), pick(`"pg-shop"`, `"approve"`, `"approve"`, `"approve", "pg-shop"`))
			if d := pick("", "Продажи", "Склад"); d != "" {
				line += fmt.Sprintf(`, "department": %q`, d)
			}
			if s := pick("", `"Продажи"`, `"Склад"`, `"Продажи", "Склад"`, `"*"`); s != "" {
				line += `, "sees": [` + s + `]`
			}
			line += pick("", "", "", `, "expires": "2020-01-01"`, `, "expires": "2099-01-01"`) + "}"
			lines, agents = append(lines, line), append(agents, agent{n, ""})
			if rnd.IntN(2) == 0 {
				a := agent{n + "-agent", n}
				line := fmt.Sprintf(`{"name": %q, "token_sha256": %q, "access": ["pg-shop", "approve"], "owner": %q`, a.name, hash("t-"+a.name), n)
				if d := pick("", "", "Склад"); d != "" {
					line += fmt.Sprintf(`, "department": %q`, d)
				}
				lines, agents = append(lines, line+"}"), append(agents, a)
			}
		}
		// Доверенная служба и агенты из настроек сервера, которых в списке нет:
		// ответственного в них пишут руками.
		lines = append(lines, fmt.Sprintf(`{"name": "chat", "token_sha256": %q, "access": ["approve", "pg-shop"], "vouches": "X-User", "from": ["192.0.2.1"]}`, hash("t-chat")))
		agents = append(agents, agent{"chat", ""}, agent{"ci-bot", ""}, agent{"night-bot", pick("Petrova", "DIRECTOR", "kim")})

		b := newBench(t)
		path := filepath.Join(t.TempDir(), "users.json")
		if err := os.WriteFile(path, []byte(`{"users": [`+strings.Join(lines, ",\n")+`]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		list, err := users.Load(path, users.Options{Service: users.Approve})
		if err != nil {
			t.Fatal(err)
		}
		b.list = list
		b.start()
		deciders := approval.NewDeciders(list.People(), users.Approve)
		var holders []string // чьими токенами пробуют: все из списка
		for _, e := range list.People() {
			holders = append(holders, e.Name)
		}
		for i, a := range agents {
			who, why := deciders.About(a.name, a.owner)
			if (len(who) == 0) != (why != "") {
				t.Fatalf("who %q, why %q", who, why)
			}
			var took []string
			for j, h := range holders {
				// На каждую пробу — свой запрос: решённый другому уже не дадут.
				what := map[string]any{"sql": fmt.Sprintf("UPDATE t SET a = %d", i*100+j)}
				if a.owner != "" {
					what["owner"] = a.owner
				}
				ref := b.ask(fmt.Sprintf("20261226T100000Z-%04d%04d%04d", round, i, j), a.name, what, 120)
				var d Detail
				if b.call("t-"+h, "GET", "/api/requests/"+ref, nil, &d) == 200 &&
					b.call("t-"+h, "POST", "/api/requests/"+ref, map[string]any{"allow": true, "sum": d.Sum}, nil) == 200 {
					took = append(took, h)
				}
				tried++
			}
			if !slices.Equal(took, who) {
				t.Fatalf("round %d, %s of %q: the page took the decisions of %q, the check named %q (%s)\n%s", round, a.name, a.owner, took, who, why, strings.Join(lines, "\n"))
			}
			if taken += len(took); len(took) == 0 {
				nobody++
			}
		}
	}
	// Чтобы совпали не одни пустые ответы: в списках есть и те, и другие.
	if taken < 60 || nobody < 30 {
		t.Errorf("a poor sample: %d tried, %d taken, %d agents with nobody", tried, taken, nobody)
	}
	t.Logf("%d tried, %d taken, %d agents with nobody", tried, taken, nobody)
}
