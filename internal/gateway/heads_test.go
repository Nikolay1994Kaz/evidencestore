//go:build unix || windows

package gateway

// Память о голове цепочки (heads.go): правда — в файле, а не в ней.

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// ⭐ Байты головы — те же, что у json.Marshal: формат файла не сменился, и её
// читают и прежние версии.
func TestHeadBytes(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 142))
	word := func() string {
		return []string{"", "ivanov", "<b> & \"c\"", "квитанция\n", "\u2028", strings.Repeat("f", 64)}[rng.IntN(6)]
	}
	for range 4000 {
		h := Head{Receipts: word(), Gateway: word(), Key: word(), Seq: rng.Uint64N(1 << 40), Hash: word(), End: rng.Int64N(1 << 40), StateOf: word(),
			StateBase: word(), StateSum: rng.IntN(3), PartOf: word()}
		if rng.IntN(3) == 0 {
			h.StatePart, _ = json.Marshal(map[string]any{word(): nil, "n": word()})
		}
		if rng.IntN(2) == 0 {
			h.Next = &Next{Seq: rng.Uint64N(9), Hash: word(), Len: rng.IntN(9), Line: word(), File: word(), At: rng.Int64N(99), Before: word()}
		}
		switch rng.IntN(4) {
		case 0:
			h.State = json.RawMessage{}
		case 1:
		default:
			h.State, _ = json.Marshal(map[string]any{word(): word(), "n": rng.IntN(9), "list": []string{word(), word()}})
		}
		want, err := json.Marshal(h)
		if err != nil {
			t.Fatal(err)
		}
		got, err := h.bytes()
		if err != nil || string(got) != string(want) {
			t.Fatalf("%+v:\n%s\nwant\n%s\n%v", h, got, want, err)
		}
	}
}

// bigState — Fold, чьё состояние — номера квитанций и балласт больше smallHead.
func bigState(state json.RawMessage, r Receipt) (json.RawMessage, error) {
	var s struct {
		Seen []uint64
		Pad  string
	}
	if len(state) > 0 {
		if err := json.Unmarshal(state, &s); err != nil {
			return nil, err
		}
	}
	s.Seen, s.Pad = append(s.Seen, r.Seq), strings.Repeat("x", 2*smallHead)
	return json.Marshal(s)
}

func seen(t *testing.T, c *Chain) string {
	t.Helper()
	state, _, err := c.State()
	if err != nil {
		t.Fatal(err)
	}
	var s struct{ Seen []uint64 }
	json.Unmarshal(state, &s)
	return fmt.Sprint(s.Seen)
}

// ⭐ Процесс, который пишет цепочку один, голову не разбирает. Сменили её файл —
// другой процесс, копия из бэкапа — цепочка и состояние идут от файла.
func TestHeadIsTheFile(t *testing.T) {
	dir := t.TempDir()
	_, key, _ := ed25519.GenerateKey(nil)
	c := &Chain{Path: filepath.Join(dir, "r.jsonl"), Head: filepath.Join(dir, "head"), Key: key, Name: "gw", Fold: bigState}
	n := 0
	parsedHead = func() { n++ }
	defer func() { parsedHead = nil }()
	add := func() Appended {
		t.Helper()
		a, err := c.Append(Draft{Time: time.Now(), Action: "a", Step: "outcome", Body: json.RawMessage(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	files := func() [2]string {
		t.Helper()
		var out [2]string
		for i, p := range []string{c.Path, c.Head} {
			data, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			out[i] = string(data)
		}
		return out
	}
	for range 3 {
		add()
	}
	if got := seen(t, c); got != "[1 2 3]" || n != 0 {
		t.Fatalf("the state %s, the head was parsed %d times", got, n)
	}
	saved := files()
	add()
	// Каталог вернули из копии: четвёртой квитанции не было.
	for i, p := range []string{c.Path, c.Head} {
		if err := os.WriteFile(p, []byte(saved[i]), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if got := seen(t, c); got != "[1 2 3]" {
		t.Fatalf("after the files came back: the state %s", got)
	}
	if a := add(); a.Receipt.Seq != 4 || a.Rebuilt {
		t.Fatalf("the receipt after the files came back: seq %d, rebuilt %v", a.Receipt.Seq, a.Rebuilt)
	}
	// Другой процесс: байт столько же, а внутри другое.
	head := files()[1]
	other := strings.Replace(head, `"Seen":[1,2,3,4]`, `"Seen":[1,2,3,9]`, 1)
	if other == head {
		t.Fatalf("no such state in %.300s", head)
	}
	if err := os.WriteFile(c.Head, []byte(other), 0o600); err != nil {
		t.Fatal(err)
	}
	n = 0
	for range 3 {
		if got := seen(t, c); got != "[1 2 3 9]" {
			t.Errorf("a head of the same length written by another process: %s", got)
		}
	}
	if n != 1 {
		t.Errorf("the head of another process was parsed %d times, want once", n)
	}
	// Недописанная голова — не прежняя: состояние собирается заново по файлу.
	if err := os.WriteFile(c.Head, []byte(other[:len(other)-9]), 0o600); err != nil {
		t.Fatal(err)
	}
	if a := add(); a.Receipt.Seq != 5 || !a.Rebuilt {
		t.Errorf("after a cut head: seq %d, rebuilt %v", a.Receipt.Seq, a.Rebuilt)
	}
	if got := seen(t, c); got != "[1 2 3 4 5]" {
		t.Errorf("the rebuilt state: %s", got)
	}
}

// Сеансы одного процесса пишут и читают одну цепочку разом: гонки за памятью
// нет, и ни одна квитанция не потеряна.
func TestHeadsAreShared(t *testing.T) {
	dir := t.TempDir()
	_, key, _ := ed25519.GenerateKey(nil)
	var wg sync.WaitGroup
	const writers, times = 6, 15
	for range writers {
		c := &Chain{Path: filepath.Join(dir, "r.jsonl"), Head: filepath.Join(dir, "head"), Key: key, Name: "gw", Fold: bigState}
		wg.Go(func() {
			for range times {
				if _, err := c.Append(Draft{Time: time.Now(), Action: "a", Step: "outcome", Body: json.RawMessage(`{}`)}); err != nil {
					t.Error(err)
				}
				if _, _, err := c.State(); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	c := &Chain{Path: filepath.Join(dir, "r.jsonl"), Head: filepath.Join(dir, "head"), Key: key, Name: "gw", Fold: bigState}
	var want []uint64
	for i := range uint64(writers * times) {
		want = append(want, i+1)
	}
	if got := seen(t, c); got != fmt.Sprint(want) {
		t.Errorf("the state: %s", got)
	}
}
