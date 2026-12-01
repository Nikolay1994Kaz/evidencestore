//go:build windows

package gateway

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"github.com/Nikolay1994Kaz/evidencestore/internal/winacl"
	"golang.org/x/sys/windows"
)

func currentUserSID(t *testing.T) string {
	t.Helper()
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	return u.User.Sid.String()
}

// setDACL ставит объекту защищённый (без наследования сверху) список доступа из SDDL.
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

// Каталог как C:\ProgramData: всё в нём наследует чтение для BUILTIN\Users.
func usersReadableDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	me := currentUserSID(t)
	setDACL(t, dir, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;"+me+")(A;OICI;FR;;;BU)")
	return dir
}

// P-425: ключ, созданный в каталоге, который все пользователи машины
// читают, этого права не наследует — только создатель, SYSTEM, администраторы.
func TestWindowsKeyIsClosedToOthers(t *testing.T) {
	dir := usersReadableDir(t)
	// Каталог действительно отдаёт чтение Users всему, что в нём создаётся.
	other := filepath.Join(dir, "other.key")
	if err := os.WriteFile(other, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := winacl.Check(other, ""); !errors.Is(err, ErrKeyExposed) {
		t.Fatalf("file made with os.WriteFile in a Users-readable directory: %v, want ErrKeyExposed", err)
	}

	key := filepath.Join(dir, "gate.key")
	pub, err := GenerateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := LoadKey(key)
	if err != nil {
		t.Fatalf("LoadKey of a fresh key: %v", err)
	}
	if !pub.Equal(priv.Public()) {
		t.Fatal("public key does not match the stored one")
	}

	sd, err := windows.GetNamedSecurityInfo(key, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	ctl, _, err := sd.Control()
	if err != nil {
		t.Fatal(err)
	}
	if ctl&windows.SE_DACL_PROTECTED == 0 {
		t.Error("the key's access list inherits from the directory")
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		t.Fatalf("DACL: %v %v", dacl, err)
	}
	allowed := map[string]bool{"S-1-5-18": true, "S-1-5-32-544": true, currentUserSID(t): true}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			t.Fatal(err)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
		if !allowed[sid] {
			t.Errorf("the key is open to %s", sid)
		}
	}

	// Ключ, который уже есть, не перезаписывается.
	if _, err := GenerateKey(key); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("GenerateKey over an existing key: %v, want ErrExist", err)
	}
}

// P-425: ключ, который могут прочитать все пользователи, шлюз не берёт;
// отдельная учётная запись (служба) с правом чтения — не повод для отказа.
func TestWindowsKeyOpenToOthersIsRefused(t *testing.T) {
	me := currentUserSID(t)
	base := "(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + me + ")"
	for _, c := range []struct {
		name, sddl string
		exposed    bool
		sid        string // группа, которую сообщение велит убрать
	}{
		{"owner, SYSTEM, administrators", "D:P" + base, false, ""},
		{"plus a service account (NETWORK SERVICE) reading", "D:P" + base + "(A;;FR;;;NS)", false, ""},
		{"plus Users with attributes only", "D:P" + base + "(A;;0x80;;;BU)", false, ""},
		{"plus Users reading", "D:P" + base + "(A;;FR;;;BU)", true, "S-1-5-32-545"},
		{"plus Everyone reading", "D:P" + base + "(A;;FR;;;WD)", true, "S-1-1-0"},
		{"plus Authenticated Users full", "D:P" + base + "(A;;FA;;;AU)", true, "S-1-5-11"},
		{"plus Users generic read", "D:P" + base + "(A;;GR;;;BU)", true, ""},
		{"plus Guests reading", "D:P" + base + "(A;;FR;;;BG)", true, ""},
		{"plus INTERACTIVE reading", "D:P" + base + "(A;;FR;;;IU)", true, ""},
		{"no access list", "D:NO_ACCESS_CONTROL", true, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			key := filepath.Join(t.TempDir(), "gate.key")
			if _, err := GenerateKey(key); err != nil {
				t.Fatal(err)
			}
			setDACL(t, key, c.sddl)
			_, err := LoadKey(key)
			if c.exposed && !errors.Is(err, ErrKeyExposed) {
				t.Fatalf("LoadKey: %v, want ErrKeyExposed", err)
			}
			// Сообщение называет, у кого снять чтение, по SID — не по имени,
			// которое зависит от языка Windows.
			if c.sid != "" && !strings.Contains(err.Error(), "/remove:g *"+c.sid) {
				t.Fatalf("the message does not say how to close the key: %v", err)
			}
			if !c.exposed && err != nil {
				t.Fatalf("LoadKey: %v", err)
			}
		})
	}
}
