package main

// P-428: под Windows шлюз не запускается с каталогом квитанций, журналом или
// ключом TLS, открытыми всем пользователям машины, а новый каталог квитанций
// создаёт закрытым.

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Nikolay1994Kaz/evidencestore/internal/winacl"
	"golang.org/x/sys/windows"
)

// likeProgramData — каталог с правами C:\ProgramData.
func likeProgramData(t *testing.T) string {
	t.Helper()
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" +
		u.User.Sid.String() + ")(A;OICI;0x1200a9;;;BU)(A;CI;0x6;;;BU)")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestWindowsGatewayFilesClosedToOthers(t *testing.T) {
	d := likeProgramData(t)

	// Каталог квитанций, которого ещё нет, — создаётся закрытым.
	cfg := &Config{Receipts: filepath.Join(d, "receipts", "gate.jsonl")}
	if err := prepareFiles(cfg); err != nil {
		t.Fatalf("new receipts directory: %v", err)
	}
	if err := winacl.Check(filepath.Dir(cfg.Receipts), ""); err != nil {
		t.Fatal(err)
	}

	// Созданный раньше и унаследовавший права ProgramData — отказ.
	old := filepath.Join(d, "old-receipts")
	if err := os.Mkdir(old, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := prepareFiles(&Config{Receipts: filepath.Join(old, "gate.jsonl")}); !errors.Is(err, winacl.ErrOpen) {
		t.Fatalf("open receipts directory: %v, want ErrOpen", err)
	}

	// Ключ TLS, открытый Users, — отказ.
	tlsKey := filepath.Join(d, "tls.key")
	if err := os.WriteFile(tlsKey, []byte("key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := prepareFiles(&Config{Receipts: cfg.Receipts, TLSKey: tlsKey}); !errors.Is(err, winacl.ErrOpen) {
		t.Fatalf("open TLS key: %v, want ErrOpen", err)
	}

	// Журнал в открытом каталоге — отказ, и запись о нём — в самом журнале
	// (у службы stderr не видит никто).
	closeLog := func() {
		if logFile != nil {
			logFile.Close()
		}
		fileLog, logFile = nil, nil
	}
	t.Cleanup(closeLog)
	logPath := filepath.Join(old, "esgate.log")
	if _, err := openLog(logPath); !errors.Is(err, winacl.ErrOpen) {
		t.Fatalf("log in an open directory: %v, want ErrOpen", err)
	}
	if fileLog == nil {
		t.Fatal("the refusal has nowhere to go: no file log")
	}
	fileLog.Error("esgate stops", "err", "probe")
	if b, _ := os.ReadFile(logPath); !strings.Contains(string(b), "probe") {
		t.Fatalf("the log file does not get the refusal: %q", b)
	}
	closeLog()
	// Журнал в новом каталоге — закрыт и без отказа.
	if _, err := openLog(filepath.Join(d, "log", "esgate.log")); err != nil {
		t.Fatalf("log in a new directory: %v", err)
	}
}
