package llmgate

// Пометка своей модели в теле ответа (note.go, P-795): где встаёт и где
// тело уходит как есть.

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

const testNote = "\n\n*N <b>&*"

func TestAddNoteJSON(t *testing.T) {
	cases := []struct {
		name, in, want string // want "" — пометки нет
	}{
		{"one choice", `{"id":"c1","created":1765600000,"choices":[{"index":0,"message":{"role":"assistant","content":"12"},"finish_reason":"stop"}],"usage":{"prompt_tokens":9}}`,
			`{"choices":[{"finish_reason":"stop","index":0,"message":{"content":"12\n\n*N <b>&*","role":"assistant"}}],"created":1765600000,"id":"c1","usage":{"prompt_tokens":9}}`},
		{"a cut answer", `{"choices":[{"message":{"content":"12"},"finish_reason":"length"}]}`,
			`{"choices":[{"finish_reason":"length","message":{"content":"12\n\n*N <b>&*"}}]}`},
		{"two choices, one of them a tool call", `{"choices":[{"message":{"content":null,"tool_calls":[]},"finish_reason":"tool_calls"},{"message":{"content":"a"},"finish_reason":"stop"}]}`,
			`{"choices":[{"finish_reason":"tool_calls","message":{"content":null,"tool_calls":[]}},{"finish_reason":"stop","message":{"content":"a\n\n*N <b>&*"}}]}`},
		{"a big number stays", `{"created":12345678901234567890,"choices":[{"message":{"content":""},"finish_reason":"stop"}]}`,
			`{"choices":[{"finish_reason":"stop","message":{"content":"\n\n*N <b>&*"}}],"created":12345678901234567890}`},
		{"no \\u escapes added", `{"choices":[{"message":{"content":"a<b>&\u003c"},"finish_reason":"stop","logprobs":{"x":"<i>"}}]}`,
			`{"choices":[{"finish_reason":"stop","logprobs":{"x":"<i>"},"message":{"content":"a<b>&<\n\n*N <b>&*"}}]}`},
		{"a tool call", `{"choices":[{"message":{"content":"","tool_calls":[{"id":"x"}]},"finish_reason":"tool_calls"}]}`, ""},
		{"a function call", `{"choices":[{"message":{"content":"a"},"finish_reason":"function_call"}]}`, ""},
		{"no finish reason", `{"choices":[{"message":{"content":"a"},"finish_reason":null}]}`, ""},
		{"no finish reason at all", `{"choices":[{"message":{"content":"a"}}]}`, ""},
		{"content is not a string", `{"choices":[{"message":{"content":[{"type":"text","text":"a"}]},"finish_reason":"stop"}]}`, ""},
		{"content null", `{"choices":[{"message":{"content":null},"finish_reason":"stop"}]}`, ""},
		{"no choices", `{"id":"c1"}`, ""},
		{"choices empty", `{"choices":[]}`, ""},
		{"choices not a list", `{"choices":{}}`, ""},
		{"a message not an object", `{"choices":[{"message":"a","finish_reason":"stop"}]}`, ""},
		{"not JSON", `12 штук`, ""},
		{"a list", `[{"choices":[]}]`, ""},
		{"an error", `{"error":{"message":"x"}}`, ""},
	}
	for _, c := range cases {
		out, ok := addNoteJSON([]byte(c.in), testNote)
		if ok != (c.want != "") || ok && string(out) != c.want {
			t.Errorf("%s: %v %s\nwant %s", c.name, ok, out, c.want)
		}
	}
}

// streamOf — тело потока через noteStream; r — как оно приходит.
func streamOf(t *testing.T, r io.Reader) (string, bool, error) {
	t.Helper()
	ex := &exchange{note: testNote, stream: true}
	out, err := io.ReadAll(&noteStream{rc: io.NopCloser(r), ex: ex})
	return string(out), ex.noted.Load(), err
}

// noteChunk — кусок с пометкой, каким его пишет noteStream за кусками ответа
// chatAnswerStream.
const noteChunk = `data: {"choices":[{"delta":{"content":"\n\n*N <b>&*"},"finish_reason":null,"index":0}],"created":1765600000,"id":"c1","model":"qwen","object":"chat.completion.chunk"}` + "\n\n"

func TestNoteStream(t *testing.T) {
	done := "data: [DONE]\n\n"
	head := strings.TrimSuffix(chatAnswerStream, done)
	noted := head + noteChunk + done
	crlf := strings.ReplaceAll(chatAnswerStream, "\n", "\r\n")
	cases := []struct {
		name, in, want string
		note           bool
	}{
		{"a stream", chatAnswerStream, noted, true},
		{"CRLF", crlf, strings.TrimSuffix(crlf, "data: [DONE]\r\n\r\n") + noteChunk + "data: [DONE]\r\n\r\n", true},
		{"data without a space", strings.ReplaceAll(chatAnswerStream, "data: ", "data:"), strings.ReplaceAll(head, "data: ", "data:") + noteChunk + "data:[DONE]\n\n", true},
		{"the reason in the last chunk with text", strings.Replace(head, `"content":"штук"},"finish_reason":null`, `"content":"штук"},"finish_reason":"stop"`, 1) + done,
			strings.Replace(head, `"content":"штук"},"finish_reason":null`, `"content":"штук"},"finish_reason":"stop"`, 1) + noteChunk + done, true},
		{"a tool call", chatStream, chatStream, false},
		{"no [DONE]", head, head, false},
		{"no finish reason", strings.Replace(chatAnswerStream, `"finish_reason":"stop"`, `"finish_reason":null`, 1),
			strings.Replace(chatAnswerStream, `"finish_reason":"stop"`, `"finish_reason":null`, 1), false},
		{"a second [DONE]", chatAnswerStream + done, noted + done, true},
		{"comments and events stay", ": ping\n\nevent: x\n" + chatAnswerStream, ": ping\n\nevent: x\n" + noted, true},
		{"a tail without a line break", chatAnswerStream + "data: tail", noted + "data: tail", true},
	}
	for _, c := range cases {
		for _, how := range []struct {
			name string
			r    func(string) io.Reader
		}{
			{"whole", func(s string) io.Reader { return strings.NewReader(s) }},
			{"by byte", func(s string) io.Reader { return iotest.OneByteReader(strings.NewReader(s)) }},
			{"EOF with data", func(s string) io.Reader { return iotest.DataErrReader(strings.NewReader(s)) }},
			{"by 7 bytes", func(s string) io.Reader { return iotest.HalfReader(strings.NewReader(s)) }},
		} {
			out, note, err := streamOf(t, how.r(c.in))
			if err != nil || out != c.want || note != c.note {
				t.Errorf("%s, %s: note %v err %v\n got %q\nwant %q", c.name, how.name, note, err, out, c.want)
			}
		}
	}
	// Без id, model и created у кусков — кусок пометки без них.
	bare := "data: {\"choices\":[{\"delta\":{\"content\":\"a\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n"
	want := "data: {\"choices\":[{\"delta\":{\"content\":\"a\"},\"finish_reason\":\"stop\"}]}\n\n" +
		`data: {"choices":[{"delta":{"content":"\n\n*N <b>&*"},"finish_reason":null,"index":0}],"object":"chat.completion.chunk"}` + "\n\ndata: [DONE]\n\n"
	if out, note, err := streamOf(t, strings.NewReader(bare)); out != want || !note || err != nil {
		t.Errorf("bare chunks: %v %v\n%q", note, err, out)
	}
}

// Оборванный поток: что пришло — клиенту, и та же ошибка; пометки нет.
func TestNoteStreamCut(t *testing.T) {
	cut := errors.New("cut")
	head := strings.TrimSuffix(chatAnswerStream, "data: [DONE]\n\n")
	out, note, err := streamOf(t, io.MultiReader(strings.NewReader(head+"data: [DO"), iotest.ErrReader(cut)))
	if !errors.Is(err, cut) || out != head+"data: [DO" || note {
		t.Errorf("%v %v %q", err, note, out)
	}
}

// Строка длиннее maxNoteLine (с \n) идёт клиенту как есть, и пометки в
// этом ответе уже нет: [DONE] после неё — тоже как есть. Как бы ни
// приходило тело: строка целиком, по частям, без конца.
func TestNoteStreamLongLine(t *testing.T) {
	line := func(n int) string { return "data: " + strings.Repeat("x", n-7) + "\n" } // n байт с \n
	readers := map[string]func(string) io.Reader{
		"whole":  func(s string) io.Reader { return strings.NewReader(s) },
		"halves": func(s string) io.Reader { return iotest.HalfReader(strings.NewReader(s)) },
		"EOF with data": func(s string) io.Reader {
			return iotest.DataErrReader(strings.NewReader(s))
		},
	}
	for name, r := range readers {
		in := line(maxNoteLine) + "\n" + chatAnswerStream
		if out, note, err := streamOf(t, r(in)); err != nil || !note || out != line(maxNoteLine)+"\n"+strings.TrimSuffix(chatAnswerStream, "data: [DONE]\n\n")+noteChunk+"data: [DONE]\n\n" {
			t.Errorf("%s, a line of the cap: err %v note %v", name, err, note)
		}
		for _, long := range []string{line(maxNoteLine + 1), line(maxNoteLine + 100<<10)} {
			in := long + "\n" + chatAnswerStream
			if out, note, err := streamOf(t, r(in)); err != nil || out != in || note {
				t.Errorf("%s, a line of %d: err %v note %v, the body changed: %v", name, len(long), err, note, out != in)
			}
		}
		// Без \n до конца — как есть.
		in = chatAnswerStream + strings.Repeat("y", maxNoteLine+10)
		if out, _, err := streamOf(t, r(in)); err != nil || out != strings.TrimSuffix(chatAnswerStream, "data: [DONE]\n\n")+noteChunk+"data: [DONE]\n\n"+strings.Repeat("y", maxNoteLine+10) {
			t.Errorf("%s, a long tail: err %v", name, err)
		}
	}
}

// Строка без конца не копится: что пришло сверх maxNoteLine, идёт клиенту,
// не дожидаясь \n (поток без строк не держит память шлюза).
func TestNoteStreamDoesNotHoldALongLine(t *testing.T) {
	pr, pw := io.Pipe()
	defer pw.Close()
	go pw.Write([]byte(strings.Repeat("y", maxNoteLine+10))) // и ничего больше: поток ещё идёт
	b := &noteStream{rc: pr, ex: &exchange{note: testNote, stream: true}}
	got := make(chan int, 1)
	go func() {
		n, _ := io.ReadAtLeast(b, make([]byte, maxNoteLine+1), maxNoteLine+1)
		got <- n
	}()
	select {
	case n := <-got:
		if n < maxNoteLine+1 {
			t.Errorf("read %d", n)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a line without its end is held until it ends")
	}
}

func TestNoteJSONBody(t *testing.T) {
	ex := &exchange{note: testNote}
	out, err := io.ReadAll(&noteJSON{rc: io.NopCloser(iotest.OneByteReader(strings.NewReader(chatAnswer))), ex: ex})
	want := `{"choices":[{"finish_reason":"stop","index":0,"message":{"content":"12 штук\n\n*N <b>&*","role":"assistant"}}],"id":"c1","object":"chat.completion","usage":{"prompt_tokens":9,"completion_tokens":3}}`
	if err != nil || string(out) != want || !ex.noted.Load() {
		t.Errorf("%v %v\n got %s\nwant %s", err, ex.noted.Load(), out, want)
	}
	// Не разобралось — как есть.
	ex = &exchange{note: testNote}
	if out, err := io.ReadAll(&noteJSON{rc: io.NopCloser(strings.NewReader("12 штук")), ex: ex}); err != nil || string(out) != "12 штук" || ex.noted.Load() {
		t.Errorf("not JSON: %v %q", err, out)
	}
	// maxNoteJSON байт — с пометкой; длиннее — как есть, целиком.
	sized := func(n int) string {
		head, tail := `{"choices":[{"message":{"content":"`, `"},"finish_reason":"stop"}]}`
		return head + strings.Repeat("a", n-len(head)-len(tail)) + tail
	}
	ex = &exchange{note: testNote}
	if out, err := io.ReadAll(&noteJSON{rc: io.NopCloser(strings.NewReader(sized(maxNoteJSON))), ex: ex}); err != nil || !ex.noted.Load() || !strings.Contains(string(out), testNote[2:]) {
		t.Errorf("an answer of the cap: %v %v", err, ex.noted.Load())
	}
	for _, n := range []int{maxNoteJSON + 1, maxNoteJSON + 100<<10} {
		big := sized(n)
		ex = &exchange{note: testNote}
		if out, err := io.ReadAll(&noteJSON{rc: io.NopCloser(iotest.HalfReader(strings.NewReader(big))), ex: ex}); err != nil || string(out) != big || ex.noted.Load() {
			t.Errorf("an answer of %d: %v %v, the body changed: %v", n, err, ex.noted.Load(), string(out) != big)
		}
	}
	// Оборвался — что пришло, и та же ошибка.
	cut := errors.New("cut")
	ex = &exchange{note: testNote}
	out, err = io.ReadAll(&noteJSON{rc: io.NopCloser(io.MultiReader(strings.NewReader(`{"choices":`), iotest.ErrReader(cut))), ex: ex})
	if !errors.Is(err, cut) || string(out) != `{"choices":` || ex.noted.Load() {
		t.Errorf("a cut answer: %v %q", err, out)
	}
}

// Тело с пометкой — только у ответа 200, без сжатия и того вида, какой
// просил запрос; закрыть его — закрыть тело модели.
func TestNotedOnlyFor(t *testing.T) {
	resp := func(status int, ct, enc string) *http.Response {
		h := http.Header{"Content-Type": {ct}}
		if enc != "" {
			h.Set("Content-Encoding", enc)
		}
		return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(strings.NewReader(""))}
	}
	stream, whole := &exchange{note: testNote, stream: true}, &exchange{note: testNote}
	cases := []struct {
		name string
		resp *http.Response
		ex   *exchange
		ok   bool
	}{
		{"a stream", resp(200, "text/event-stream; charset=utf-8", ""), stream, true},
		{"whole", resp(200, "application/json", ""), whole, true},
		{"whole, with a charset", resp(200, "Application/JSON; charset=utf-8", ""), whole, true},
		{"no note", resp(200, "application/json", ""), &exchange{}, false},
		{"an error", resp(500, "application/json", ""), whole, false},
		{"not found", resp(404, "application/json", ""), whole, false},
		{"compressed", resp(200, "application/json", "gzip"), whole, false},
		{"a stream asked, JSON came", resp(200, "application/json", ""), stream, false},
		{"whole asked, a stream came", resp(200, "text/event-stream", ""), whole, false},
		{"text", resp(200, "text/plain", ""), whole, false},
		{"no content type", resp(200, "", ""), whole, false},
	}
	for _, c := range cases {
		if got := noted(c.resp, c.ex); (got != nil) != c.ok {
			t.Errorf("%s: %v", c.name, got != nil)
		}
	}
	closed := &closer{Reader: strings.NewReader(chatAnswer)}
	r := resp(200, "application/json", "")
	r.Body = closed
	if body := noted(r, whole); body == nil || body.Close() != nil || !closed.closed {
		t.Error("closing the body with the note leaves the model's body open")
	}
}

type closer struct {
	io.Reader
	closed bool
}

func (c *closer) Close() error { c.closed = true; return nil }
