package approver

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Nikolay1994Kaz/evidencestore/internal/quietlog"
	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

// Кто дотянулся до страницы, журнала её не заполняет: строк о запросах без годного токена —
// не больше quietlog.First за минуту, какой бы путь в них ни просили, остальные — счётом. О
// тех, кого служба знает и решать не пускает, — чей срок вышел, о токене агента — строка есть
// и среди чужих, и счёт у таких строк свой. Отказ считает каждый.
func TestStrangersDoNotFillTheLog(t *testing.T) {
	b := newBench(t)
	path := filepath.Join(t.TempDir(), "users.json")
	if err := os.WriteFile(path, []byte(strings.Replace(people, `{"users": [`, `{"users": [
	  {"name": "old", "token_sha256": "`+hash("t-old")+`", "access": ["approve"], "sees": ["*"], "expires": "2020-01-01T00:00:00Z"},`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	var err error
	if b.list, err = users.Load(path, users.Options{Service: "approve"}); err != nil {
		t.Fatal(err)
	}
	b.start()
	b.logged.Reset()
	ask := func(token string, want, n int) {
		t.Helper()
		for range n {
			if code := b.call(token, "GET", "/api/requests/"+strings.Repeat("x", 1<<16), nil, nil); code != want {
				t.Fatalf("token %q: %d, want %d", token, code, want)
			}
		}
	}
	lines := func(part string) int { return strings.Count(b.logged.String(), part) }
	ask("nobody", 401, quietlog.First+30)
	if n := lines(`msg="a request without a valid token"`); n != quietlog.First || b.logged.Len() > quietlog.First*2*quietlog.MaxText {
		t.Errorf("%d lines about strangers, %d bytes; want %d lines", n, b.logged.Len(), quietlog.First)
	}
	const ended, agent = "the token of a person who approves is past its term", "a token that is not a person's was used to approve"
	ask("t-old", 401, 1)
	ask("t-nightly", 403, 1)
	if lines(ended) != 1 || lines(agent) != 1 {
		t.Errorf("a token the service knows is lost among strangers:\n%.4000s", b.logged)
	}
	for token, code := range map[string]int{"t-old": 401, "t-nightly": 403} {
		ask(token, code, quietlog.First)
		if n := lines(ended) + lines(agent); n != quietlog.First {
			t.Errorf("%d lines about tokens that may not decide after a flood of %s, want %d", n, token, quietlog.First)
		}
	}
	b.now = b.now.Add(quietlog.Every)
	ask("nobody", 401, 1)
	ask("t-nightly", 403, 1)
	// Чужих — 30 без строки и ещё 21 запрос того, чей срок вышел; тех, кого служба знает, — 22.
	if lines("more requests whose token may not decide were refused; their lines are not written") != 2 || lines("requests=51 ") != 1 || lines("requests=22 ") != 1 {
		t.Errorf("a minute later:\n%.4000s", b.logged)
	}
	b.has("every refusal is counted", `esapprove_refused_total{why="token"} 72`, `esapprove_refused_total{why="not-person"} 22`)
}
