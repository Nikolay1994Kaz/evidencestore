//go:build unix

package gateway

import (
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Вызов, прерванный сигналом, повторяется, пока не выйдет; другая ошибка
// возвращается сразу, без повтора (P-468).
func TestAgainRepeatsOnlyAnInterruptedCall(t *testing.T) {
	calls := 0
	err := again(func() error {
		if calls++; calls <= 3 {
			return unix.EINTR
		}
		return nil
	})
	if err != nil || calls != 4 {
		t.Fatalf("three interruptions, then success: %d calls, %v", calls, err)
	}
	for _, want := range []error{unix.EWOULDBLOCK, unix.EBADF, unix.ENOLCK} {
		calls = 0
		// После десятого вызова — успех: вечный повтор не повесит тест.
		err := again(func() error {
			if calls++; calls > 10 {
				return nil
			}
			return want
		})
		if err != want || calls != 1 {
			t.Fatalf("%v: %d calls, got %v", want, calls, err)
		}
	}
	calls = 0
	if err := again(func() error { calls++; return nil }); err != nil || calls != 1 {
		t.Fatalf("success at once: %d calls, %v", calls, err)
	}
}

// Замок писателей под сигналами: второй писатель ждёт, пока первый держит
// замок, сигналы его ожидания не обрывают, и замок достаётся ему без ошибки,
// когда первый закрыл файл.
func TestLockFileWaitsThroughSignals(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	first, err := openFile(path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o640)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	if err := lockFile(first); err != nil {
		t.Fatal(err)
	}
	second, err := openFile(path, os.O_RDWR|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	caught := make(chan os.Signal, 64)
	signal.Notify(caught, syscall.SIGUSR1)
	defer signal.Stop(caught)
	locked := make(chan error, 1)
	go func() { locked <- lockFile(second) }()
	for i := 0; i < 30; i++ {
		if err := syscall.Kill(os.Getpid(), syscall.SIGUSR1); err != nil {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	select {
	case err := <-locked:
		t.Fatalf("the second writer took the lock while the first held it (%v)", err)
	default:
	}
	if len(caught) == 0 {
		t.Fatal("no signal arrived: the case checks nothing")
	}
	first.Close()
	select {
	case err := <-locked:
		if err != nil {
			t.Fatalf("the lock after the first writer closed the file: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the second writer did not get the lock")
	}
}
