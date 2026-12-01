package gateway

// Запись квитанции, которой не хватило байтов (диск полон на границе блока,
// предел размера файла): раньше обрывок оставался в файле, а строка, которой
// не хватило одного перевода строки, — целой квитанцией, которой Append не
// видел, и следующая квитанция повторяла её seq (проверка ветки, третий
// заход 30.11). Тесты — и под Windows: там обрезка идёт вторым дескриптором.

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

var errNoSpace = errors.New("no space left on device")

// cutShort — запись, которой не хватило последнего байта, перевода строки.
func cutShort(f *os.File, b []byte) (int, error) {
	n, err := f.Write(b[:len(b)-1])
	if err != nil {
		return n, err
	}
	return n, errNoSpace
}

// verdicts — файл глазами хранилища: сколько чистых квитанций у каждого seq
// и сколько строк не чистые.
func verdicts(t *testing.T, path string, pub ed25519.PublicKey) (clean map[uint64]int, bad int) {
	t.Helper()
	keys, err := NewKeySet(Key{Pub: pub})
	if err != nil {
		t.Fatal(err)
	}
	tr := NewReceiptTracker(keys)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	clean = map[uint64]int{}
	for _, l := range bytes.Split(data, []byte("\n")) {
		if len(bytes.TrimSpace(l)) == 0 {
			continue
		}
		if v := tr.Check(l, noTime); v.Clean() {
			clean[v.Seq]++
		} else {
			bad++
		}
	}
	return clean, bad
}

func shortHead(t *testing.T) (path, head string) {
	t.Helper()
	dir := t.TempDir()
	path = filepath.Join(dir, "receipts.jsonl")
	return path, DefaultHead(filepath.Join(dir, "gw.key"), path, "gw")
}

func appendStep(path, head string, key ed25519.PrivateKey, action string) (Appended, error) {
	return AppendHead(path, head, key, "gw", Draft{Time: at, Action: action, Step: "intent"})
}

// Недописанное отрезано: файл — каким был, и следующая квитанция берёт тот
// же seq, без раздвоения и без поломанной строки.
func TestAppendCutsOffAShortWrite(t *testing.T) {
	key := receiptKey(t, 52)
	path, head := shortHead(t)
	if _, err := appendStep(path, head, key, "a-1"); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	writeFile = cutShort
	a, err := appendStep(path, head, key, "a-2")
	writeFile = (*os.File).Write
	if err == nil || a.Line != nil {
		t.Fatalf("err %v, line %q: want an error and no line", err, a.Line)
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(after, before) {
		t.Fatalf("the write cut short stayed in the file: %q", after[len(before):])
	}
	next, err := appendStep(path, head, key, "a-3")
	if err != nil || next.Receipt.Seq != 2 || next.Torn || next.TornOwn {
		t.Fatalf("the next receipt: err %v, seq %d, torn %v, torn own %v", err, next.Receipt.Seq, next.Torn, next.TornOwn)
	}
	if clean, bad := verdicts(t, path, pubOf(key)); bad != 0 || len(clean) != 2 || clean[1] != 1 || clean[2] != 1 {
		t.Fatalf("clean receipts %v, not clean %d", clean, bad)
	}
}

// Отрезать не вышло, а строка легла вся, кроме перевода строки: Append
// отдаёт строку вместе с ошибкой (она могла лечь), и следующий Append
// принимает её звеном — закрывает переводом строки и идёт от неё, а не
// повторяет её seq.
func TestAppendTakesItsOwnReceiptWithoutNewline(t *testing.T) {
	key := receiptKey(t, 53)
	path, head := shortHead(t)
	if _, err := appendStep(path, head, key, "a-1"); err != nil {
		t.Fatal(err)
	}
	writeFile = cutShort
	truncateFile = func(*os.File, string, int64) error { return errNoSpace }
	a, err := appendStep(path, head, key, "a-2")
	writeFile, truncateFile = (*os.File).Write, truncateTo
	if err == nil || a.Line == nil || a.Receipt.Seq != 2 {
		t.Fatalf("err %v, line %q, seq %d: want the line with the error", err, a.Line, a.Receipt.Seq)
	}
	next, err := appendStep(path, head, key, "a-3")
	if err != nil || next.Receipt.Seq != 3 || !next.TornOwn || next.Torn {
		t.Fatalf("the next receipt: err %v, seq %d, torn %v, torn own %v", err, next.Receipt.Seq, next.Torn, next.TornOwn)
	}
	if clean, bad := verdicts(t, path, pubOf(key)); bad != 0 || len(clean) != 3 || clean[1] != 1 || clean[2] != 1 || clean[3] != 1 {
		t.Fatalf("clean receipts %v, not clean %d", clean, bad)
	}
}
