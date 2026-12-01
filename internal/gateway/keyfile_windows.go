//go:build windows

package gateway

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// createKeyFile создаёт файл ключа, которого ещё нет, со своим списком
// доступа (P-425): создатель, SYSTEM и администраторы, без наследования от
// каталога. Режим 0600 под Windows ничего не закрывает — файл получил бы
// права каталога, а в C:\ProgramData их наследуют все пользователи машины
// (BUILTIN\Users: чтение).
func createKeyFile(path string) (*os.File, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("%s: who is creating the key: %w", path, err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + u.User.Sid.String() + ")")
	if err != nil {
		return nil, fmt.Errorf("%s: access list for the key: %w", path, err)
	}
	sa := &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	// CREATE_NEW — как O_EXCL: ключ, который уже есть, не перезаписывается.
	h, err := windows.CreateFile(p, windows.GENERIC_WRITE, 0, sa, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}

const (
	fileReadData   = 0x1 // FILE_READ_DATA
	inheritOnlyAce = 0x8 // INHERIT_ONLY_ACE: к самому файлу не относится
)

// checkKeyAccess отказывает, если ключ может прочитать кто угодно на машине
// или в домене (P-425): кто прочёл ключ, подписывает квитанции от имени
// шлюза. Смотрятся разрешающие записи списка доступа с правом читать данные.
func checkKeyAccess(path string) error {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("%s: reading its access list: %w", path, err)
	}
	dacl, _, err := sd.DACL()
	if errors.Is(err, windows.ERROR_OBJECT_NOT_FOUND) || (err == nil && dacl == nil) {
		return fmt.Errorf("%w: %s has no access list, so anyone can read it; whoever reads it signs receipts as this gateway. "+
			"Give it one: icacls \"%s\" /inheritance:r /grant:r *S-1-5-18:F *S-1-5-32-544:F \"<the gateway's account>:R\"",
			ErrKeyExposed, path, path)
	}
	if err != nil {
		return fmt.Errorf("%s: reading its access list: %w", path, err)
	}
	var names, sids []string
	seen := map[string]bool{}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return fmt.Errorf("%s: reading its access list: %w", path, err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Header.AceFlags&inheritOnlyAce != 0 {
			continue
		}
		if ace.Mask&(fileReadData|windows.GENERIC_READ|windows.GENERIC_ALL) == 0 {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if broadSID(sid) && !seen[sid.String()] {
			seen[sid.String()] = true
			names = append(names, accountName(sid))
			sids = append(sids, "*"+sid.String())
		}
	}
	if len(names) == 0 {
		return nil
	}
	// Две команды, а не одна: icacls снимает /remove:g раньше, чем
	// /inheritance:d превращает унаследованное в явное, и унаследованное
	// чтение Users осталось бы (проверено на Windows Server 2025). Права
	// службы и администраторов эти команды не трогают.
	return fmt.Errorf("%w: %s can be read by %s; whoever reads it signs receipts as this gateway. "+
		"Close it: icacls \"%s\" /inheritance:d, then icacls \"%s\" /remove:g %s",
		ErrKeyExposed, path, strings.Join(names, ", "), path, path, strings.Join(sids, " "))
}

// broadSID — группа, в которую входит кто угодно с машины или из домена.
func broadSID(sid *windows.SID) bool {
	for _, t := range []windows.WELL_KNOWN_SID_TYPE{
		windows.WinWorldSid,             // Everyone
		windows.WinAuthenticatedUserSid, // Authenticated Users
		windows.WinBuiltinUsersSid,      // Users
		windows.WinBuiltinGuestsSid,     // Guests
		windows.WinAnonymousSid,         // ANONYMOUS LOGON
		windows.WinInteractiveSid,       // INTERACTIVE
		windows.WinNetworkSid,           // NETWORK
	} {
		if w, err := windows.CreateWellKnownSid(t); err == nil && sid.Equals(w) {
			return true
		}
	}
	// Domain Users (…-513) и Domain Guests (…-514): S-1-5-21-a-b-c-RID.
	if sid.IdentifierAuthority() == windows.SECURITY_NT_AUTHORITY && sid.SubAuthorityCount() == 5 && sid.SubAuthority(0) == 21 {
		rid := sid.SubAuthority(4)
		return rid == 513 || rid == 514
	}
	return false
}

func accountName(sid *windows.SID) string {
	if acc, dom, _, err := sid.LookupAccount(""); err == nil {
		if dom != "" {
			return dom + `\` + acc
		}
		return acc
	}
	return sid.String()
}
