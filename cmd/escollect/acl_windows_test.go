package main

// Шаг 3.1: служба сборщика пишет журнал в файл. Каталог журнала, открытый
// всем пользователям машины, — отказ (кто кладёт туда файлы, подложит на
// место журнала ссылку), и запись об отказе — в самом журнале: у службы
// stderr не видит никто. Новый каталог журнала создаётся закрытым.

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

func TestWindowsCollectorLogClosedToOthers(t *testing.T) {
	d := likeProgramData(t)
	closeLog := func() {
		if logFile != nil {
			logFile.Close()
		}
		fileLog, logFile = nil, nil
	}
	t.Cleanup(closeLog)

	old := filepath.Join(d, "old-log")
	if err := os.Mkdir(old, 0o700); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(old, "escollect.log")
	if _, err := openLog(logPath); !errors.Is(err, winacl.ErrOpen) {
		t.Fatalf("log in an open directory: %v, want ErrOpen", err)
	}
	if fileLog == nil {
		t.Fatal("the refusal has nowhere to go: no file log")
	}
	fileLog.Error("escollect stops", "err", "probe")
	if b, _ := os.ReadFile(logPath); !strings.Contains(string(b), "probe") {
		t.Fatalf("the log file does not get the refusal: %q", b)
	}
	closeLog()

	newLog := filepath.Join(d, "log", "escollect.log")
	if _, err := openLog(newLog); err != nil {
		t.Fatalf("log in a new directory: %v", err)
	}
	if err := winacl.Check(filepath.Dir(newLog), ""); err != nil {
		t.Fatalf("the new log directory is not closed: %v", err)
	}
}
