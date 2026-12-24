//go:build windows

package winacl

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/windows"
)

func me(t *testing.T) string {
	t.Helper()
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	return u.User.Sid.String()
}

// setDACL ставит объекту защищённый список доступа из SDDL.
func setDACL(t *testing.T, path, sddl string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
}

// likeProgramData — каталог с правами C:\ProgramData: всё в нём Users читают,
// а в подкаталогах ещё и создают файлы и каталоги.
func likeProgramData(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	setDACL(t, dir, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;"+me(t)+")(A;OICI;0x1200a9;;;BU)(A;CI;0x6;;;BU)")
	return dir
}

func TestWindowsMkdirAllIsClosed(t *testing.T) {
	parent := likeProgramData(t)
	spool := filepath.Join(parent, "escollect", "spool")
	if err := MkdirAll(spool, 0o700); err != nil {
		t.Fatal(err)
	}
	// Каталог над ним — обычный: наследует Users, и Check это видит.
	if err := Check(filepath.Dir(spool), ""); !errors.Is(err, ErrOpen) {
		t.Fatalf("Check of the inheriting directory: %v, want ErrOpen", err)
	}
	if err := Check(spool, ""); err != nil {
		t.Fatalf("Check of the new directory: %v", err)
	}
	// Файлы и подкаталоги в нём получают его права, а не ProgramData.
	f := filepath.Join(spool, "seg")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(spool, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{f, sub} {
		if err := Check(p, ""); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
	// Каталог, который уже есть, MkdirAll не трогает: его открытость — дело Check.
	open := filepath.Join(parent, "open")
	if err := os.Mkdir(open, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := MkdirAll(open, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Check(open, ""); !errors.Is(err, ErrOpen) {
		t.Fatalf("existing open directory: %v, want ErrOpen", err)
	}
	// Файл на месте каталога — ошибка.
	if err := MkdirAll(f, 0o700); err == nil {
		t.Fatal("MkdirAll over a file: no error")
	}
}

func TestWindowsCreateExclIsClosed(t *testing.T) {
	dir := likeProgramData(t)
	p := filepath.Join(dir, "key")
	f, err := CreateExcl(p)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if err := Check(p, ""); err != nil {
		t.Fatalf("Check of a new file: %v", err)
	}
	if _, err := CreateExcl(p); !errors.Is(err, os.ErrExist) {
		t.Fatalf("CreateExcl over an existing file: %v, want ErrExist", err)
	}
}

func TestWindowsCheckDirectory(t *testing.T) {
	base := "(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + me(t) + ")"
	for _, c := range []struct {
		name, sddl string
		open       bool
	}{
		{"owner, SYSTEM, administrators", "D:P" + base, false},
		{"a service account (NETWORK SERVICE) full", "D:P" + base + "(A;OICI;FA;;;NS)", false},
		{"Everyone may only traverse", "D:P" + base + "(A;;0x100020;;;WD)", false},
		{"Users read files inside (inherit only)", "D:P" + base + "(A;OIIO;FR;;;BU)", true},
		{"Users create files", "D:P" + base + "(A;CI;0x2;;;BU)", true},
		{"Users create subdirectories", "D:P" + base + "(A;CI;0x4;;;BU)", true},
		{"Users delete inside", "D:P" + base + "(A;;0x40;;;BU)", true},
		{"Authenticated Users change permissions", "D:P" + base + "(A;;WD;;;AU)", true},
		{"Everyone generic write", "D:P" + base + "(A;;GW;;;WD)", true},
		{"no access list", "D:NO_ACCESS_CONTROL", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			setDACL(t, dir, c.sddl)
			err := Check(dir, "")
			if c.open && !errors.Is(err, ErrOpen) {
				t.Fatalf("Check: %v, want ErrOpen", err)
			}
			if !c.open && err != nil {
				t.Fatalf("Check: %v", err)
			}
		})
	}
}

// Команды из сообщения, выполненные как написано, закрывают каталог, который
// унаследовал права ProgramData, и файлы, что уже лежат в нём; права
// создателя остаются.
func TestWindowsCheckCommandsCloseIt(t *testing.T) {
	parent := likeProgramData(t)
	dir := filepath.Join(parent, "spool")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(dir, "seg")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := Check(dir, "why")
	if !errors.Is(err, ErrOpen) {
		t.Fatalf("Check: %v, want ErrOpen", err)
	}
	m := regexp.MustCompile(`Close it: (icacls "[^"]+" /inheritance:d), then (icacls "[^"]+" /remove:g(?: \*S-[0-9-]+)+)$`).FindStringSubmatch(err.Error())
	if m == nil {
		t.Fatalf("no commands in the message: %v", err)
	}
	if !strings.Contains(m[2], "*S-1-5-32-545") {
		t.Fatalf("the commands do not remove Users: %s", m[2])
	}
	for _, cmd := range m[1:] {
		// Как набрал бы человек в cmd.exe: строка уходит как есть (exec.Command
		// экранировал бы кавычки по правилам для argv, cmd.exe их не понимает).
		c := exec.Command("cmd")
		c.SysProcAttr = &syscall.SysProcAttr{CmdLine: "cmd /c " + cmd}
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", cmd, err, out)
		}
	}
	for _, p := range []string{dir, f} {
		if err := Check(p, ""); err != nil {
			t.Errorf("after the commands, %s: %v", p, err)
		}
	}
	if b, err := os.ReadFile(f); err != nil || string(b) != "x" {
		t.Fatalf("the creator lost its file: %q %v", b, err)
	}
}

// P-430: настройки проверяются вместе с каталогом, где лежат.
func TestWindowsCheckConfig(t *testing.T) {
	open := likeProgramData(t)
	closed := filepath.Join(open, "closed")
	if err := MkdirAll(closed, 0o700); err != nil {
		t.Fatal(err)
	}
	inClosed := filepath.Join(closed, "gate.json")
	inOpen := filepath.Join(open, "gate.json")
	for _, p := range []string{inClosed, inOpen} {
		if err := os.WriteFile(p, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := CheckConfig(inClosed); err != nil {
		t.Fatalf("config in a closed directory: %v", err)
	}
	if err := CheckConfig(inOpen); !errors.Is(err, ErrOpen) {
		t.Fatalf("config in an open directory: %v, want ErrOpen", err)
	}
	// Закрытый файл в открытом каталоге — всё равно отказ: рядом с ним кладут файлы.
	setDACL(t, inOpen, "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;"+me(t)+")")
	if err := CheckConfig(inOpen); !errors.Is(err, ErrOpen) || !strings.Contains(err.Error(), filepath.Dir(inOpen)) {
		t.Fatalf("closed config in an open directory: %v, want ErrOpen about the directory", err)
	}
}

// ⭐ Папку в ProgramData заводит любой пользователь машины и остаётся её
// владельцем: список доступа он закроет от остальных, а настройки в ней —
// его. Свои — SYSTEM, администраторы и тот, кто запустил программу.
func TestWindowsCheckOwner(t *testing.T) {
	dir := t.TempDir()
	if err := CheckOwner(dir, ""); err != nil {
		t.Fatalf("a folder of this account: %v", err)
	}
	owner := func(sddl string) error {
		sd, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			t.Fatal(err)
		}
		sid, _, err := sd.Owner()
		if err != nil {
			t.Fatal(err)
		}
		return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, sid, nil, nil, nil)
	}
	if err := owner("O:BA"); err != nil {
		t.Skipf("this account may not give its folder to the administrators: %v", err)
	}
	if err := CheckOwner(dir, ""); err != nil {
		t.Errorf("a folder of the administrators: %v", err)
	}
	// Чужой владелец: гостевая группа машины. Поставить его может только
	// администратор с правом восстановления — на машине CI он есть.
	if err := exec.Command("icacls", dir, "/setowner", "*S-1-5-32-546").Run(); err != nil {
		t.Skipf("icacls /setowner: %v", err)
	}
	if err := CheckOwner(dir, "a reason"); !errors.Is(err, ErrOpen) || !strings.Contains(err.Error(), "a reason") || !strings.Contains(err.Error(), "/setowner") {
		t.Errorf("a folder of somebody else: %v, want ErrOpen with the reason and the command", err)
	}
	if err := exec.Command("icacls", dir, "/setowner", "*S-1-5-32-544").Run(); err != nil {
		t.Error(err)
	}
}
