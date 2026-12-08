//go:build unix || windows

package gateway

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// appendTo — квитанция шлюза esgate с головой head.
func appendTo(t *testing.T, path, head string, key ed25519.PrivateKey, action string) Appended {
	t.Helper()
	a, err := AppendHead(path, head, key, "esgate", Draft{Time: at, Action: action, Step: "request"})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// linesOf — непустые строки файла.
func linesOf(t *testing.T, path string) [][]byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out [][]byte
	for _, l := range bytes.Split(data, []byte("\n")) {
		if len(l) > 0 {
			out = append(out, l)
		}
	}
	return out
}

// ⭐ Шаг 2.4: шлюз поворачивает свой файл квитанций сам. Повёрнутый файл
// хранит прежние квитанции, следующая ложится в новый файл на прежнем месте
// и сцеплена с последней из повёрнутого: цепочка одна, без поломки.
func TestRotateReceiptsKeepsTheChain(t *testing.T) {
	key := receiptKey(t, 71)
	path := filepath.Join(t.TempDir(), "gate.jsonl")
	head := DefaultHead(filepath.Join(t.TempDir(), "gw.key"), path, "esgate")
	appendTo(t, path, head, key, "a-1")
	last := appendTo(t, path, head, key, "a-2")
	to := path + ".20261208-090000"
	if err := RotateReceipts(path, head, to); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("на месте файла после поворота: %v", err)
	}
	a := appendTo(t, path, head, key, "a-3")
	if a.Receipt.Seq != 3 || a.Receipt.Prev != last.Receipt.Hash || a.Skipped != 0 || a.Claimed != 0 {
		t.Fatalf("после поворота: seq %d, prev %s, skipped %d, claimed %d", a.Receipt.Seq, a.Receipt.Prev, a.Skipped, a.Claimed)
	}
	if n, m := len(linesOf(t, to)), len(linesOf(t, path)); n != 2 || m != 1 {
		t.Fatalf("в повёрнутом %d строк, в новом %d", n, m)
	}
	tr := NewReceiptTracker(keySet(t, key))
	for _, f := range []string{to, path} {
		for _, l := range linesOf(t, f) {
			if v := tr.Check(l, noTime); !v.Clean() {
				t.Fatalf("%s: %+v", f, v)
			}
		}
	}
}

// Поворот не заменяет и не трогает чужого: имя занято, файла нет, на месте
// файла ссылка, файл повернули раньше, пока замок ждали.
func TestRotateReceiptsRefuses(t *testing.T) {
	key := receiptKey(t, 72)
	dir := t.TempDir()
	path := filepath.Join(dir, "gate.jsonl")
	head := DefaultHead(filepath.Join(t.TempDir(), "gw.key"), path, "esgate")
	appendTo(t, path, head, key, "a-1")
	before, _ := os.ReadFile(path)

	taken := path + ".20261208-090000"
	os.WriteFile(taken, []byte("занято\n"), 0o600)
	if err := RotateReceipts(path, head, taken); err == nil {
		t.Fatal("имя занято, а поворот прошёл")
	}
	if got, _ := os.ReadFile(taken); string(got) != "занято\n" {
		t.Fatalf("занятое имя переписано: %q", got)
	}
	if got, _ := os.ReadFile(path); !bytes.Equal(got, before) {
		t.Fatal("файл квитанций тронут отказом")
	}

	if err := RotateReceipts(filepath.Join(dir, "нет.jsonl"), "", filepath.Join(dir, "нет.jsonl.1")); err == nil {
		t.Fatal("файла нет, а поворот прошёл")
	}

	// Пока замок ждали, файл повернул другой писатель: на месте — новый, и
	// его не трогают.
	beforeRotateLock = func(p string) {
		if err := os.Rename(p, p+".other"); err != nil {
			t.Error(err)
		}
		os.WriteFile(p, []byte("новый\n"), 0o600)
	}
	err := RotateReceipts(path, head, path+".20261208-090001")
	beforeRotateLock = nil
	if err == nil {
		t.Fatal("файл на месте сменился, а поворот прошёл")
	}
	if got, _ := os.ReadFile(path); string(got) != "новый\n" {
		t.Fatalf("новый файл тронут: %q", got)
	}
	if _, err := os.Stat(path + ".20261208-090001"); !os.IsNotExist(err) {
		t.Fatalf("повёрнут не тот файл: %v", err)
	}

	if runtime.GOOS == "windows" {
		return // ссылку под Windows создаёт только администратор
	}
	link := filepath.Join(dir, "link.jsonl")
	if err := os.Symlink(path+".other", link); err != nil {
		t.Fatal(err)
	}
	if err := RotateReceipts(link, "", link+".1"); err == nil {
		t.Fatal("на месте файла ссылка, а поворот прошёл")
	}
}
