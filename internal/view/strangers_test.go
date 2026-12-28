package view

import (
	"bytes"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/quietlog"
	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

// Кто дотянулся до страницы, журнала её не заполняет: строк о запросах без годного токена —
// не больше quietlog.First за минуту, какой бы путь в них ни просили, остальные — счётом. О
// том, чей срок вышел, строка есть и среди чужих, и счёт у неё свой. Отказ считает каждый.
func TestStrangersDoNotFillTheLog(t *testing.T) {
	old, sum := users.NewToken()
	path := filepath.Join(t.TempDir(), "users.json")
	if err := os.WriteFile(path, []byte(`{"users": [{"name": "petrova", "token_sha256": "`+sum+`", "access": ["view"], "sees": ["*"], "expires": "2020-01-01T00:00:00Z"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	list, err := users.Load(path, users.Options{Service: "view"})
	if err != nil {
		t.Fatal(err)
	}
	log := &bytes.Buffer{}
	s, err := NewServerWith(newGate(t).index(), ServerConfig{Users: list, Log: slog.New(slog.NewTextHandler(log, nil))})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	ask := func(token string, n int) {
		t.Helper()
		for range n {
			r := httptest.NewRequest("GET", "/api/requests/"+strings.Repeat("x", 1<<16), nil)
			r.Header.Set("Authorization", "Bearer "+token)
			w := httptest.NewRecorder()
			if s.ServeHTTP(w, r); w.Code != 401 {
				t.Fatalf("token %q: %d", token, w.Code)
			}
		}
	}
	lines := func(part string) int { return strings.Count(log.String(), part) }
	const stranger, ended = `msg="a request without a valid token"`, "a manager's token is past its term"
	ask("nobody", quietlog.First+30)
	if n := lines(stranger); n != quietlog.First || log.Len() > quietlog.First*2*quietlog.MaxText {
		t.Errorf("%d lines about strangers, %d bytes; want %d lines", n, log.Len(), quietlog.First)
	}
	ask(old, 1)
	if lines(ended) != 1 {
		t.Errorf("a person whose token has ended is lost among strangers:\n%.4000s", log)
	}
	ask(old, quietlog.First+30)
	if n := lines(ended); n != quietlog.First {
		t.Errorf("%d lines about a token past its term, want %d", n, quietlog.First)
	}
	now = now.Add(quietlog.Every)
	ask(old, 1) // о том, чей срок вышел, строк две: и о нём, и о запросе без годного токена
	if lines("more requests without a valid token were refused; their lines are not written") != 2 || lines("requests=31 ") != 1 || lines("requests=81 ") != 1 {
		t.Errorf("a minute later:\n%.4000s", log)
	}
	if n := metricOf(s.Metrics(), "esview_refused_total", "why", "token"); n != 2*(quietlog.First+30)+2 {
		t.Errorf("%v refusals are counted, want %d", n, 2*(quietlog.First+30)+2)
	}
}
