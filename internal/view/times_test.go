package view

// Через сколько начался ответ и сколько из этого запрос ждал очереди к своей модели
// (llmgate, пп. 169 и 171) — в карточке запроса; в памяти и в Postgres одинаково. Квитанции
// прежних шлюзов этих полей не знают: нет их и в карточке.

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func writeTimed(g *gate) (timed, old string) {
	g.t.Helper()
	write := func(add bool) string {
		g.n++
		req := fmt.Sprintf("%stimed%04d", g.prefix, g.n)
		ask := map[string]any{"req": req, "route": "/local", "local": true, "api": "openai", "upstream": "127.0.0.1:4000", "path": "/chat/completions", "model": "qwen", "stream": true,
			"prompt": "привет", "messages": 1, "bytes": 100, "sha256": "0000000000000000000000000000000000000000000000000000000000000000"}
		answer := map[string]any{"req": req, "status": 200, "answer": "и вам", "ms": 9000, "complete": true, "bytes": 40}
		if add {
			ask["waited_ms"], answer["first_ms"] = 4000, 5200
		}
		g.write("ivanov", stepRequest, ask)
		g.write("ivanov", stepResponse, answer)
		return req
	}
	return write(true), write(false)
}

func checkTimed(t *testing.T, src Source, timed, old string) {
	t.Helper()
	d, ok, err := src.Open(timed)
	if err != nil || !ok || d.Millis != 9000 || d.First != 5200 || d.Waited != 4000 || !d.Intact {
		t.Errorf("ms %d, first %d, waited %d, intact %v (%s) %v %v", d.Millis, d.First, d.Waited, d.Intact, d.Problem, ok, err)
	}
	if d, ok, err = src.Open(old); err != nil || !ok || d.Millis != 9000 || !d.Intact {
		t.Fatalf("a receipt without the times: %+v %v %v", d, ok, err)
	}
	raw, err := json.Marshal(d)
	if err != nil || strings.Contains(string(raw), "first_ms") || strings.Contains(string(raw), "waited_ms") {
		t.Errorf("a receipt without the times has them on the page: %v %s", err, raw)
	}
}

func TestAnswerTimesInMemory(t *testing.T) {
	g := newGate(t)
	timed, old := writeTimed(g)
	checkTimed(t, g.index(), timed, old)
}

func TestAnswerTimesInPostgres(t *testing.T) {
	l := newLiveDB(t)
	g := newGate(t)
	timed, old := writeTimed(g)
	p := l.open(g, PGConfig{})
	poll(t, p)
	checkTimed(t, p, timed, old)
}
