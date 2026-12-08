package mcpcore

// Замок действий и узнавание файла квитанций под Windows (ledger_windows.go).

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
)

// Второй дескриптор того же файла замка замок не берёт, пока первый его
// держит, и берёт сразу после; закрытый дескриптор замок отпускает.
func TestWindowsActionLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl.lock")
	a, err := openLock(path)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := openLock(path)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if ok, err := tryLock(a); !ok || err != nil {
		t.Fatalf("first lock: %v %v", ok, err)
	}
	if ok, err := tryLock(b); ok || err != nil {
		t.Fatalf("second lock while the first holds it: %v %v", ok, err)
	}
	unlock(a)
	if ok, err := tryLock(b); !ok || err != nil {
		t.Fatalf("second lock after unlock: %v %v", ok, err)
	}
	b.Close()
	if ok, err := tryLock(a); !ok || err != nil {
		t.Fatalf("lock after the holder closed: %v %v", ok, err)
	}
	unlock(a)
}

// Номер файла: тот же у файла после переименования, другой — у нового файла
// на прежнем месте.
func TestWindowsFileID(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "receipts.jsonl")
	if err := os.WriteFile(path, []byte("one\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	id := func(p string) uint64 {
		t.Helper()
		f, err := gateway.OpenReceipts(p, os.O_RDONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		return fileID(f)
	}
	first := id(path)
	if first == 0 {
		t.Fatal("no file id")
	}
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("two\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := id(path + ".1"); got != first {
		t.Fatalf("renamed file: %d, want %d", got, first)
	}
	if got := id(path); got == first || got == 0 {
		t.Fatalf("new file at the old path: %d (old %d)", got, first)
	}
}
