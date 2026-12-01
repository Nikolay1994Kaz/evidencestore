package main

// P-429, P-430, P-432: под Windows esview не запускается с журналом,
// настройками или ключом TLS, открытыми всем пользователям машины, и
// отказ пишет в свой журнал.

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

func TestWindowsViewFilesClosedToOthers(t *testing.T) {
	open := likeProgramData(t)
	closed := t.TempDir() // профиль пользователя: Users там нет

	closeLog := func() {
		if logFile != nil {
			logFile.Close()
		}
		fileLog, logFile = nil, nil
	}
	t.Cleanup(closeLog)

	// Журнал в открытом каталоге — отказ, и запись о нём — в самом журнале.
	old := filepath.Join(open, "log")
	if err := os.Mkdir(old, 0o700); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(old, "esview.log")
	if _, err := openLog(logPath); !errors.Is(err, winacl.ErrOpen) {
		t.Fatalf("log in an open directory: %v, want ErrOpen", err)
	}
	if fileLog == nil {
		t.Fatal("the refusal has nowhere to go: no file log")
	}
	fileLog.Error("esview stops", "err", "probe")
	if b, _ := os.ReadFile(logPath); !strings.Contains(string(b), "probe") {
		t.Fatalf("the log file does not get the refusal: %q", b)
	}
	closeLog()
	// Новый каталог журнала — закрыт.
	if _, err := openLog(filepath.Join(open, "newlog", "esview.log")); err != nil {
		t.Fatalf("log in a new directory: %v", err)
	}
	if err := winacl.Check(filepath.Join(open, "newlog"), ""); err != nil {
		t.Fatal(err)
	}
	closeLog()

	// Настройки в открытом каталоге — отказ; в закрытом — нет.
	cfgOpen := filepath.Join(open, "view.json")
	cfgClosed := filepath.Join(closed, "view.json")
	for _, p := range []string{cfgOpen, cfgClosed} {
		if err := os.WriteFile(p, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := checkFiles(cfgOpen, &Config{}); !errors.Is(err, winacl.ErrOpen) {
		t.Fatalf("config in an open directory: %v, want ErrOpen", err)
	}
	if err := checkFiles(cfgClosed, &Config{}); err != nil {
		t.Fatalf("config in a closed directory: %v", err)
	}
	// Ключ TLS, открытый Users, — отказ.
	tlsKey := filepath.Join(open, "tls.key")
	if err := os.WriteFile(tlsKey, []byte("key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkFiles(cfgClosed, &Config{TLSKey: tlsKey}); !errors.Is(err, winacl.ErrOpen) {
		t.Fatalf("open TLS key: %v, want ErrOpen", err)
	}
}
