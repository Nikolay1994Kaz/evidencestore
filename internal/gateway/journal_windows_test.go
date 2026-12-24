//go:build windows

package gateway

// Файл квитанций под Windows (journal_windows.go): то, чем Windows
// отличается от Unix, — замок писателей, открытие без перехода по ссылке,
// ротация открытого файла и дыры разреженного файла. Остальная логика
// AppendHead общая, и её стерегут тесты journal_test.go на Unix.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// winLines — непустые строки файла, как receiptLines в journal_test.go:
// склейка пишет квитанцию ещё раз с переводом строки впереди, и пустая строка
// после склеенной — не строка.
func winLines(t *testing.T, path string) [][]byte {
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

// Писатели ждут друг друга: квитанции из многих потоков (у каждого свой
// дескриптор файла, как у разных процессов) ложатся одной цепочкой без
// повторов seq и без склеенных строк.
func TestWindowsWritersWaitForEachOther(t *testing.T) {
	key := receiptKey(t, 61)
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	head := DefaultHead(filepath.Join(t.TempDir(), "gw.key"), path, "esgate")
	const workers, each = 8, 25
	var wg sync.WaitGroup
	for w := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range each {
				if _, err := AppendHead(path, head, key, "esgate", Draft{Time: at, Action: fmt.Sprintf("w%d-%d", w, i), Step: "request"}); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()
	lines := winLines(t, path)
	if len(lines) != workers*each {
		t.Fatalf("%d lines, want %d", len(lines), workers*each)
	}
	tr := NewReceiptTracker(keySet(t, key))
	for i, l := range lines {
		v := tr.Check(l, noTime)
		if !v.Clean() || v.Seq != uint64(i+1) {
			t.Fatalf("line %d: %+v", i+1, v)
		}
	}
}

// Замок писателей стоит за концом файла: пока писатель держит его, файл
// читается целиком (сборщик не получает отказ посреди чтения) и
// переименовывается (ротация), а второй писатель ждёт.
func TestWindowsLockLeavesTheFileReadable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	if err := os.WriteFile(path, []byte("line one\nline two\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	first, err := openFile(path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o640)
	if err != nil {
		t.Fatal(err)
	}
	if err := lockFile(first); err != nil {
		t.Fatal(err)
	}
	r, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(r)
	r.Close()
	if err != nil || string(got) != "line one\nline two\n" {
		t.Fatalf("a reader under the writers' lock: %q, %v", got, err)
	}

	locked := make(chan error, 1)
	go func() {
		second, err := openFile(path, os.O_RDWR|os.O_APPEND, 0)
		if err != nil {
			locked <- err
			return
		}
		defer second.Close()
		locked <- lockFile(second)
	}()
	select {
	case err := <-locked:
		t.Fatalf("the second writer took the lock while the first held it (%v)", err)
	case <-time.After(300 * time.Millisecond):
	}
	// Ротация, пока файл открыт писателем: FILE_SHARE_DELETE.
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatalf("the open receipts file cannot be renamed: %v", err)
	}
	first.Close()
	select {
	case err := <-locked:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the second writer did not get the lock after the first closed the file")
	}
}

// Голову читают без замка, пока её пишут: квитанция ложится, хотя прежняя голова
// открыта, и читатель дочитывает прежнюю (P-1045). Чужая программа, которая
// открыла голову без FILE_SHARE_DELETE, не даёт её заменить, пока не закроет:
// квитанция ждёт, а не отказывает.
func TestWindowsHeadIsReplacedWhileItIsOpen(t *testing.T) {
	key := receiptKey(t, 66)
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	head := DefaultHead(filepath.Join(t.TempDir(), "gw.key"), path, "esgate")
	write := func(action string) error {
		_, err := AppendHead(path, head, key, "esgate", Draft{Time: at, Action: action, Step: "request"})
		return err
	}
	if err := write("a-1"); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(head)
	if err != nil {
		t.Fatal(err)
	}
	r, err := openFile(head, os.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer func(d time.Duration) { replaceWait = d }(replaceWait)
	replaceWait = 0 // ждать здесь нечего: читатель голову не отпустит
	if err := write("a-2"); err != nil {
		t.Fatalf("a receipt while a session reads the head: %v", err)
	}
	if got, err := io.ReadAll(r); err != nil || !bytes.Equal(got, before) {
		t.Fatalf("the reader got another head in the middle: %q, %v", got, err)
	}

	stranger, err := os.Open(head) // без FILE_SHARE_DELETE
	if err != nil {
		t.Fatal(err)
	}
	if err := write("a-3"); !errors.Is(err, windows.ERROR_ACCESS_DENIED) && !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
		t.Fatalf("a receipt while a stranger holds the head: %v", err)
	}
	// Здесь — прямо replace: AppendHead до замены головы сбрасывает файл
	// квитанций на диск, и на медленном диске чужая программа отпускала голову
	// раньше первой попытки, — ждать было нечего (P-1060).
	same, err := os.ReadFile(head)
	if err != nil {
		t.Fatal(err)
	}
	next := head + ".next"
	if err := os.WriteFile(next, same, 0o600); err != nil {
		t.Fatal(err)
	}
	replaceWait = 10 * time.Second
	time.AfterFunc(300*time.Millisecond, func() { stranger.Close() })
	if err := replace(next, head); err != nil {
		t.Fatalf("a head that a stranger lets go a moment later: %v", err)
	}
	if err := write("a-3"); err != nil {
		t.Fatalf("a receipt after the stranger let the head go: %v", err)
	}
	h, _, ok, err := readHead(head)
	if err != nil || !ok || h.Seq != 3 {
		t.Fatalf("the head: %+v, %v, %v", h, ok, err)
	}
}

// Голова указывает сразу за последней квитанцией, хоть файл и начинался с
// чужих строк: следующая квитанция читает файл от этого места, а не сначала.
func TestWindowsHeadEndsAtTheReceipt(t *testing.T) {
	key := receiptKey(t, 64)
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	if err := os.WriteFile(path, []byte("an old line of someone else\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	head := DefaultHead(filepath.Join(t.TempDir(), "gw.key"), path, "esgate")
	for i := range 3 {
		a, err := AppendHead(path, head, key, "esgate", Draft{Time: at, Action: fmt.Sprintf("a-%d", i), Step: "request"})
		if err != nil {
			t.Fatal(err)
		}
		h, _, ok, err := readHead(head)
		fi, _ := os.Stat(path)
		if err != nil || !ok || h.End != fi.Size() || h.Seq != a.Receipt.Seq {
			t.Fatalf("after receipt %d: head %+v (ok %v, %v), file %d bytes", i+1, h, ok, err, fi.Size())
		}
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		c := newChainScan("esgate", pubOf(key))
		ends := c.endsAt(f, h, fi.Size())
		f.Close()
		if !ends {
			t.Fatalf("after receipt %d: the line that ends at the head is not the receipt", i+1)
		}
	}
}

// Писатель без замка дописал байты без перевода строки между проверкой
// хвоста и записью: квитанция склеилась, и AppendHead пишет её ещё раз
// (TestAppendRewritesAGluedReceipt на Unix).
func TestWindowsGluedReceiptIsWrittenAgain(t *testing.T) {
	key := receiptKey(t, 65)
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	if _, err := AppendHead(path, "", key, "esgate", Draft{Time: at, Action: "a-1", Step: "request"}); err != nil {
		t.Fatal(err)
	}
	beforeWrite = func(p string) {
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			t.Error(err)
			return
		}
		f.Write([]byte("x"))
		f.Close()
	}
	defer func() { beforeWrite = nil }()
	a, err := AppendHead(path, "", key, "esgate", Draft{Time: at, Action: "a-2", Step: "request"})
	beforeWrite = nil
	if err != nil || !a.Glued {
		t.Fatalf("the glued receipt is not seen: %v", err)
	}
	lines := winLines(t, path)
	if len(lines) != 3 || !bytes.Equal(lines[1], append([]byte("x"), a.Line...)) || !bytes.Equal(lines[2], a.Line) {
		t.Fatalf("the file: %q", lines)
	}
}

// После ротации переименованием цепочка идёт дальше в новом файле.
func TestWindowsAppendAfterRotation(t *testing.T) {
	key := receiptKey(t, 62)
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	head := DefaultHead(filepath.Join(t.TempDir(), "gw.key"), path, "esgate")
	var last Appended
	for _, a := range []string{"a-1", "a-2"} {
		var err error
		if last, err = AppendHead(path, head, key, "esgate", Draft{Time: at, Action: a, Step: "request"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	a, err := AppendHead(path, head, key, "esgate", Draft{Time: at, Action: "a-3", Step: "request"})
	if err != nil {
		t.Fatal(err)
	}
	if a.Receipt.Seq != 3 || a.Receipt.Prev != last.Receipt.Hash {
		t.Fatalf("after a rotation: seq %d, prev %s", a.Receipt.Seq, a.Receipt.Prev)
	}
}

// Символическая ссылка на месте файла квитанций или головы — отказ: шлюз не
// пишет туда, куда она ведёт.
func TestWindowsRefusesALinkAtThePath(t *testing.T) {
	key := receiptKey(t, 63)
	dir := t.TempDir()
	target := filepath.Join(dir, "elsewhere.jsonl")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "receipts.jsonl")
	if err := os.Symlink(target, path); err != nil {
		t.Skipf("no symbolic links here (they need a privilege or developer mode): %v", err)
	}
	_, err := AppendHead(path, "", key, "esgate", Draft{Time: at, Action: "a-1", Step: "request"})
	if err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("a link at the receipts path: %v", err)
	}
	if data, _ := os.ReadFile(target); len(data) != 0 {
		t.Fatalf("the receipt went where the link leads: %q", data)
	}

	plain := filepath.Join(dir, "plain.jsonl")
	headDir := t.TempDir()
	headTarget := filepath.Join(headDir, "other-head")
	if err := os.WriteFile(headTarget, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	head := filepath.Join(headDir, "gw.key.head")
	if err := os.Symlink(headTarget, head); err != nil {
		t.Fatal(err)
	}
	if _, err := AppendHead(plain, head, key, "esgate", Draft{Time: at, Action: "a-1", Step: "request"}); err == nil || !errors.Is(err, errReparse) {
		t.Fatalf("a link at the head: %v", err)
	}
}

// Дыра разреженного файла перешагивается, а не читается, как на Unix
// (TestReadLinesStepsOverAHole). Файл без дыр — весь с данными.
func TestWindowsNextDataStepsOverAHole(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.Write([]byte("first\n")); err != nil {
		t.Fatal(err)
	}
	if got, ok := NextData(f, 3, 6); got != 3 || !ok {
		t.Fatalf("a file without holes: NextData(3) = %d, %v", got, ok)
	}
	if got, ok := NextData(f, 6, 6); got != 6 || ok {
		t.Fatalf("at the end: NextData = %d, %v", got, ok)
	}
	var n uint32
	if err := windows.DeviceIoControl(windows.Handle(f.Fd()), windows.FSCTL_SET_SPARSE, nil, 0, nil, 0, &n, nil); err != nil {
		t.Skipf("no sparse files on this volume: %v", err)
	}
	const hole = 8 << 30
	if err := f.Truncate(6 + hole); err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte("\nsecond\n"), 6+hole); err != nil {
		t.Fatal(err)
	}
	fi, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := NextData(f, 1<<20, fi.Size()); !ok || got < 6+hole-(1<<20) || got > 6+hole {
		t.Fatalf("NextData over the hole = %d, %v (the data is at %d)", got, ok, 6+hole)
	}
	var lines []string
	start := time.Now()
	done, err := ReadLines(f, 0, fi.Size(), func(line []byte, _ int64, long bool) {
		if long {
			line = []byte("(long)")
		}
		lines = append(lines, string(line))
	})
	if err != nil || done != fi.Size() || strings.Join(lines, ",") != "first,(long),second" {
		t.Fatalf("%q, done %d of %d: %v", lines, done, fi.Size(), err)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("the hole was read: %v", took)
	}
}

// Узнавание файла (fileKey): тот же ключ у файла после переименования, другой
// — у нового файла на прежнем месте. По нему голова цепочки решает, тот ли
// это файл, куда ложилась квитанция (Next.File).
func TestWindowsFileKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "receipts.jsonl")
	if err := os.WriteFile(path, []byte("one\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	key := func(p string) string {
		t.Helper()
		f, err := OpenReceipts(p, os.O_RDONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		return fileKey(f)
	}
	first := key(path)
	if first == "" {
		t.Fatal("no file key")
	}
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("two\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := key(path + ".1"); got != first {
		t.Fatalf("renamed file: %s, want %s", got, first)
	}
	if got := key(path); got == first || got == "" {
		t.Fatalf("new file at the old path: %s (old %s)", got, first)
	}
}

// В ключе — весь номер NTFS, тот же, что файловая система отдаёт по
// FileIdInfo (у NTFS — младшие 8 байт из 16). Старшей половины мало: она
// одна у файлов, чьи записи MFT переиспользованы одинаковое число раз, и за
// «тот же файл» сошёл бы чужой файл каталога.
func TestWindowsFileKeyIsTheWholeNumber(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	if err := os.WriteFile(path, []byte("one\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := OpenReceipts(path, os.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	// FILE_ID_INFO: серийный номер тома и 128-битный номер файла.
	var info struct {
		VolumeSerialNumber uint64
		FileID             [16]byte
	}
	const fileIDInfo = 18 // FILE_INFO_BY_HANDLE_CLASS FileIdInfo
	if err := windows.GetFileInformationByHandleEx(windows.Handle(f.Fd()), fileIDInfo, (*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		t.Fatal(err)
	}
	if binary.LittleEndian.Uint64(info.FileID[8:]) != 0 {
		t.Skip("the volume has 128-bit file ids (ReFS): 64 bits are not the whole of one")
	}
	id := binary.LittleEndian.Uint64(info.FileID[:8])
	want := fmt.Sprintf(":%x:%x", uint32(id>>32), uint32(id))
	if got := fileKey(f); !strings.HasSuffix(got, want) {
		t.Fatalf("file key %s, the file system says the file is %#x", got, id)
	}
}
