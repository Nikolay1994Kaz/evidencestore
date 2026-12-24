package lastseen

import (
	"bytes"
	"fmt"
	"sync"
	"testing"
)

// ⭐ Сверяются байты, а не длина и не место; помнятся последние версии, а не
// одна: сеанс, который прочёл файл до чужой записи, находит свою и свежую не
// вытесняет.
func TestTheLastVersions(t *testing.T) {
	var c Cache[int]
	if _, ok := c.Find("head", []byte("a1")); ok {
		t.Fatal("an empty memory knows a file")
	}
	for i := 1; i <= versions+1; i++ {
		c.Add("head", fmt.Appendf(nil, "a%d", i), i)
	}
	for i := 1; i <= versions+1; i++ {
		v, ok := c.Find("head", fmt.Appendf(nil, "a%d", i)) // другое место, те же байты
		if want := i > 1; ok != want || ok && v != i {
			t.Errorf("version %d: %d %v", i, v, ok)
		}
	}
	if _, ok := c.Find("head", []byte("b5")); ok {
		t.Error("other bytes of the same length are found")
	}
	if _, ok := c.Find("other", []byte("a5")); ok {
		t.Error("the bytes of one file are found under the name of another")
	}
	c.Forget("head")
	if _, ok := c.Find("head", []byte("a5")); ok {
		t.Error("a forgotten file is remembered")
	}
	// Пока сеанс сверял прочитанное, легли ещё три записи; та же запись во
	// второй раз второго места не занимает.
	c.Add("head", []byte("mine"), 1)
	for i := range 3 {
		c.Add("head", fmt.Appendf(nil, "of another %d", i), 2)
		c.Add("head", fmt.Appendf(nil, "of another %d", i), 2)
	}
	if v, ok := c.Find("head", []byte("mine")); !ok || v != 1 {
		t.Errorf("a version three writes ago: %d %v", v, ok)
	}
	c.Add("empty", []byte{}, 7)
	if v, ok := c.Find("empty", nil); !ok || v != 7 {
		t.Errorf("an empty file: %d %v", v, ok)
	}
}

// Память не растёт с числом файлов.
func TestManyFiles(t *testing.T) {
	var c Cache[int]
	for i := range 10 * files {
		c.Add(fmt.Sprint(i), []byte("x"), i)
		if v, ok := c.Find(fmt.Sprint(i), []byte("x")); !ok || v != i {
			t.Fatalf("file %d: %d %v", i, v, ok)
		}
		if len(c.m) > files {
			t.Fatalf("%d files are remembered", len(c.m))
		}
	}
}

// Сеансы пишут и читают разом (go test -race), и находят только своё.
func TestSharedByTheSessions(t *testing.T) {
	var c Cache[string]
	var wg sync.WaitGroup
	for w := range 8 {
		wg.Go(func() {
			for i := range 300 {
				data := bytes.Repeat(fmt.Appendf(nil, "%d-%d ", w, i), 50)
				c.Add("head", data, string(data))
				if v, ok := c.Find("head", bytes.Clone(data)); ok && v != string(data) {
					t.Errorf("found %.20q for %.20q", v, data)
				}
			}
		})
	}
	wg.Wait()
}
