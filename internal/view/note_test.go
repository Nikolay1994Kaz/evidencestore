package view

// Пометка в ответе (P-795): шлюз дописал сотруднику, что ответила своя
// модель, — квитанция ответа несёт note, а ответ в ней — модели, без
// пометки. Карточка это называет; в памяти и в Postgres одинаково.

import (
	"fmt"
	"testing"
)

// writeNoted — вопрос из чата с личным, который ответила своя модель, и ответ с
// пометкой; второй — тот же без пометки (шлюз её не дописал). Возвращает
// req обоих.
func writeNoted(g *gate) (noted, plain string) {
	g.t.Helper()
	write := func(note bool) string {
		g.n++
		req := fmt.Sprintf("%snoted%04d", g.prefix, g.n)
		g.write("friend", stepRequest, map[string]any{"req": req, "token_id": "0123456789ab", "via": "webui", "route": "/cloud", "api": "openai",
			"upstream": "127.0.0.1:4000", "path": "/chat/completions", "model": "gpt-cloud", "session": "chat-9", "prompt": "ИИН [iin]", "messages": 1,
			"bytes": 100, "sha256": "0000000000000000000000000000000000000000000000000000000000000000",
			"private": map[string]any{"found": []Find{{"iin", 1}}}})
		resp := map[string]any{"req": req, "status": 200, "answer": "12 штук", "ms": 80, "complete": true, "bytes": 40}
		if note {
			resp["note"] = true
		}
		g.write("friend", stepResponse, resp)
		return req
	}
	return write(true), write(false)
}

func checkNoted(t *testing.T, src Source, noted, plain string) {
	t.Helper()
	for req, want := range map[string]bool{noted: true, plain: false} {
		d, ok, err := src.Open(req)
		if err != nil || !ok {
			t.Fatalf("open %s: %v %v", req, ok, err)
		}
		if d.AnswerNote != want || d.Answer != "12 штук" || !d.Intact || d.RouteOf() != "local" {
			t.Errorf("%s: note %v answer %q intact %v (%s); want note %v", req, d.AnswerNote, d.Answer, d.Intact, d.Problem, want)
		}
	}
}

func TestAnswerNoteInMemory(t *testing.T) {
	g := newGate(t)
	noted, plain := writeNoted(g)
	checkNoted(t, g.index(), noted, plain)
}

func TestAnswerNoteInPostgres(t *testing.T) {
	l := newLiveDB(t)
	g := newGate(t)
	noted, plain := writeNoted(g)
	p := l.open(g, PGConfig{})
	poll(t, p)
	checkNoted(t, p, noted, plain)
}
