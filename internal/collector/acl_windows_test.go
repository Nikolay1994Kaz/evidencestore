package collector

// P-427: под Windows сборщик не запускается с ключом или буфером, открытым
// всем пользователям машины, а новый буфер создаёт закрытым.

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Nikolay1994Kaz/evidencestore/internal/winacl"
	"golang.org/x/sys/windows"
)

// usersOpenDir — каталог с правами C:\ProgramData: Users читают всё в нём и
// создают в подкаталогах файлы.
func usersOpenDir(t *testing.T) string {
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

func TestWindowsCollectorRefusesWhatOthersCanReach(t *testing.T) {
	certs := simCerts(t)
	fs := newFakeStore(certs.storeSK)
	logDir := t.TempDir()
	base := Config{
		Server: "https://store.invalid", CA: filepath.Join(certs.dir, "ca.crt"),
		Cert: filepath.Join(certs.dir, "abs-core.crt"), Key: filepath.Join(certs.dir, "abs-core.key"),
		StoreKey: fs.pub, File: filepath.Join(logDir, "audit.log"), FromStart: true,
	}
	open := usersOpenDir(t)

	t.Run("new spool under ProgramData-like rights is closed", func(t *testing.T) {
		cfg := base
		cfg.SpoolDir = filepath.Join(open, "abs-core")
		c, err := New(&cfg, quiet)
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
		if err := winacl.Check(cfg.SpoolDir, ""); err != nil {
			t.Fatalf("spool made by the collector: %v", err)
		}
	})

	t.Run("spool open to Users", func(t *testing.T) {
		cfg := base
		cfg.SpoolDir = filepath.Join(open, "made-before")
		if err := os.Mkdir(cfg.SpoolDir, 0o700); err != nil { // наследует Users
			t.Fatal(err)
		}
		if c, err := New(&cfg, quiet); !errors.Is(err, winacl.ErrOpen) {
			if c != nil {
				c.Close()
			}
			t.Fatalf("New: %v, want ErrOpen", err)
		}
		// Буфер не тронут: в нём ничего не создано.
		if ents, _ := os.ReadDir(cfg.SpoolDir); len(ents) != 0 {
			t.Fatalf("the refused collector wrote into its spool: %d entries", len(ents))
		}
	})

	t.Run("key open to Users", func(t *testing.T) {
		cfg := base
		cfg.SpoolDir = filepath.Join(t.TempDir(), "spool")
		b, err := os.ReadFile(base.Key)
		if err != nil {
			t.Fatal(err)
		}
		cfg.Key = filepath.Join(open, "abs-core.key") // наследует Users
		if err := os.WriteFile(cfg.Key, b, 0o600); err != nil {
			t.Fatal(err)
		}
		if c, err := New(&cfg, quiet); !errors.Is(err, winacl.ErrOpen) {
			if c != nil {
				c.Close()
			}
			t.Fatalf("New: %v, want ErrOpen", err)
		}
	})
}
