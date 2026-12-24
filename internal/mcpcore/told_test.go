package mcpcore

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ⭐ П. 144: слова системы и числа строк в ответе на действие — в том же счёте,
// что чтения. В квитанции — ошибка без слов. Предел выбран — слов нет, а
// действие прошло. Не сосчитать — не говорить.
func TestTheAnswerOfAnActionIsCountedWithTheReads(t *testing.T) {
	at := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	now := func() time.Time { return at }
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	lim := Limits{LogReads: true, ReadBytes: 100, Window: time.Hour}
	c := readsCore(path, "dev", lim, now)
	bare := errors.New("P0001: raise_exception")
	act := func(numbers int, err error) (*sqlBody, error) {
		b := &sqlBody{SQL: "UPDATE t SET a = 1"}
		return b, c.Act(context.Background(), "execute", b, func(st *Step) error {
			if ierr := st.Intent(); ierr != nil {
				t.Fatal(ierr)
			}
			st.Numbers(numbers)
			if err == nil {
				st.Committed()
			}
			return err
		})
	}
	last := func() map[string]any { bs := bodies(t, path); return bs[len(bs)-1] }

	b, err := act(0, &Words{Err: bare, Said: "the order is shipped"})
	if err == nil || !strings.HasSuffix(err.Error(), "P0001: raise_exception: the order is shipped") || !errors.Is(err, bare) || b.Told != 20 || b.Untold {
		t.Fatalf("%+v %v", b, err)
	}
	if r := last(); r["error"] != "P0001: raise_exception" || r["told"] != float64(20) {
		t.Fatalf("the receipt: %v", r)
	}
	if b, err := act(60, nil); err != nil || b.Told != 60 || b.Untold {
		t.Fatalf("the numbers of a committed action: %+v %v", b, err)
	}
	// 80 из 100: ещё 20 — можно, 21 — нельзя, и отказ в счёт не идёт.
	if b, err := act(21, nil); err != nil || b.Told != 0 || !b.Untold {
		t.Fatalf("21 bytes over 80 of 100: %+v %v", b, err)
	}
	if b, err := act(0, &Words{Err: bare, Said: strings.Repeat("x", 21)}); !strings.HasSuffix(err.Error(), "raise_exception") || !b.Untold {
		t.Fatalf("21 bytes of words over 80 of 100: %+v %v", b, err)
	}
	if b, err := act(20, nil); err != nil || b.Told != 20 {
		t.Fatalf("up to the limit: %+v %v", b, err)
	}
	// Чтение видит тот же счёт, и новый сеанс — тоже.
	if _, asked, err := readOf(readsCore(path, "dev", lim, now), "x", 1, nil); err == nil || asked || !strings.Contains(err.Error(), "gave 0 rows and 1 KB") {
		t.Fatalf("a read after the actions: %v (asked %v)", err, asked)
	}
	// И наоборот: чтения выбрали предел строк — чисел в ответе нет.
	rows := filepath.Join(t.TempDir(), "rows.jsonl")
	c = readsCore(rows, "dev", Limits{LogReads: true, ReadRows: 5, Window: time.Hour}, now)
	if _, _, err := readOf(c, "x", 5, nil); err != nil {
		t.Fatal(err)
	}
	if b, err := act(8, nil); err != nil || !b.Untold {
		t.Fatalf("the rows are used up: %+v %v", b, err)
	}
	// Окно прошло — снова можно. Действие без слов и чисел в счёт не идёт.
	at = at.Add(time.Hour + 2*time.Hour/readBuckets)
	if b, err := act(8, nil); err != nil || b.Told != 8 {
		t.Fatalf("after the window: %+v %v", b, err)
	}
	if b, err := act(0, errors.New("refused by the server itself")); err == nil || b.Told != 0 || b.Untold {
		t.Fatalf("an error without words: %+v %v", b, err)
	}
	// Правило без учёта чтений: слова — агенту, счёта нет.
	c = readsCore(filepath.Join(t.TempDir(), "plain.jsonl"), "dev", Limits{}, now)
	if b, err := act(5, &Words{Err: bare, Said: "why"}); !strings.HasSuffix(err.Error(), "raise_exception: why") || b.Told != 0 || b.Untold {
		t.Fatalf("without log_reads: %+v %v", b, err)
	}
	// Только учёт, без предела: всё сказано и всё в квитанции.
	c = readsCore(filepath.Join(t.TempDir(), "log.jsonl"), "dev", Limits{LogReads: true}, now)
	if b, err := act(5000, nil); err != nil || b.Told != 5000 || b.Untold {
		t.Fatalf("log_reads alone: %+v %v", b, err)
	}
}
