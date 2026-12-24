//go:build windows

package winacl

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// privateSD — защищённый (без наследования сверху) список доступа:
// создатель, SYSTEM, администраторы. inherit — "OICI" для каталога: те же
// права получают файлы и подкаталоги в нём.
func privateSD(inherit string) (*windows.SECURITY_DESCRIPTOR, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("who is running: %w", err)
	}
	me := u.User.Sid.String()
	return windows.SecurityDescriptorFromString(
		"D:P(A;" + inherit + ";FA;;;SY)(A;" + inherit + ";FA;;;BA)(A;" + inherit + ";FA;;;" + me + ")")
}

func attrs(sd *windows.SECURITY_DESCRIPTOR) *windows.SecurityAttributes {
	return &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}
}

// CreateExcl создаёт файл, которого ещё нет (как O_EXCL), со своим списком
// доступа: создатель, SYSTEM, администраторы. От каталога файл ничего не
// наследует.
func CreateExcl(path string) (*os.File, error) {
	sd, err := privateSD("")
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	h, err := windows.CreateFile(p, windows.GENERIC_WRITE, 0, attrs(sd), windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}

// MkdirAll создаёт каталог path и недостающие над ним. Сам path, если его ещё
// не было, получает свой список доступа (создатель, SYSTEM, администраторы;
// его наследует всё, что в нём появится); каталоги над ним — обычные. perm
// под Windows не значит ничего. Каталог, который уже есть, не меняется — его
// проверяет Check.
func MkdirAll(path string, perm os.FileMode) error {
	if fi, err := os.Stat(path); err == nil {
		if !fi.IsDir() {
			return &os.PathError{Op: "mkdir", Path: path, Err: errors.New("not a directory")}
		}
		return nil
	}
	if parent := filepath.Dir(path); parent != path {
		if err := os.MkdirAll(parent, perm); err != nil {
			return err
		}
	}
	sd, err := privateSD("OICI")
	if err != nil {
		return &os.PathError{Op: "mkdir", Path: path, Err: err}
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return &os.PathError{Op: "mkdir", Path: path, Err: err}
	}
	if err := windows.CreateDirectory(p, attrs(sd)); err != nil {
		if fi, serr := os.Stat(path); serr == nil && fi.IsDir() {
			return nil // создал другой между проверкой и созданием
		}
		return &os.PathError{Op: "mkdir", Path: path, Err: err}
	}
	return nil
}

const (
	fileReadData    = 0x1     // FILE_READ_DATA; у каталога — список файлов
	fileWriteData   = 0x2     // FILE_WRITE_DATA; у каталога — создать файл
	fileAppendData  = 0x4     // FILE_APPEND_DATA; у каталога — создать подкаталог
	fileDeleteChild = 0x40    // FILE_DELETE_CHILD
	deleteAccess    = 0x10000 // DELETE
	writeDAC        = 0x40000 // WRITE_DAC
	writeOwner      = 0x80000 // WRITE_OWNER

	// Права, которых у широких групп быть не должно: читать, менять,
	// удалять, создавать в каталоге, менять права и владельца.
	dangerous = fileReadData | fileWriteData | fileAppendData | fileDeleteChild | deleteAccess | writeDAC | writeOwner |
		windows.GENERIC_READ | windows.GENERIC_WRITE | windows.GENERIC_ALL

	inheritOnlyAce = 0x8 // INHERIT_ONLY_ACE: к самому объекту не относится
)

// Check отказывает (ErrOpen), если файл или каталог path открыт группе, в
// которую входит кто угодно на машине или в домене: читать, менять, удалять,
// создавать в нём файлы, менять его права. У каталога смотрятся и записи,
// которые достанутся файлам в нём. why — чем открытость опасна, для
// сообщения. Сообщение называет группы и две команды icacls, которые их
// снимают, — по SID: имена групп зависят от языка Windows.
func Check(path, why string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		// Каталог закрыт и от самой программы (служба с правами только на
		// свои файлы): кому он открыт, не проверить — пусть ей дадут его
		// прочесть, только его самого, без наследования.
		who := "<the account this program runs as>"
		if u, uerr := windows.GetCurrentProcessToken().GetTokenUser(); uerr == nil {
			who = accountName(u.User.Sid)
		}
		return fmt.Errorf("%s: %s may not read its access list, so it cannot check who else can reach it; let it: icacls \"%s\" /grant \"%s:RX\"",
			path, who, path, who)
	}
	if err != nil {
		return fmt.Errorf("%s: reading its access list: %w", path, err)
	}
	dacl, _, err := sd.DACL()
	if errors.Is(err, windows.ERROR_OBJECT_NOT_FOUND) || (err == nil && dacl == nil) {
		grant := "*S-1-5-18:F *S-1-5-32-544:F"
		if fi.IsDir() {
			grant = "*S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F"
		}
		return fmt.Errorf("%w: %s has no access list, so anyone can read and change it; %s. "+
			"Give it one: icacls \"%s\" /inheritance:r /grant:r %s, then grant the account this program runs as",
			ErrOpen, path, why, path, grant)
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
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			continue
		}
		// У файла запись «только для наследования» ничего не даёт; у каталога
		// она достанется файлам и подкаталогам в нём.
		if !fi.IsDir() && ace.Header.AceFlags&inheritOnlyAce != 0 {
			continue
		}
		if uint32(ace.Mask)&dangerous == 0 {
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
	// право осталось бы (проверено на Windows Server 2025). Права
	// программы и администраторов эти команды не трогают.
	return fmt.Errorf("%w: %s can be read or changed by %s; %s. "+
		"Close it: icacls \"%s\" /inheritance:d, then icacls \"%s\" /remove:g %s",
		ErrOpen, path, strings.Join(names, ", "), why, path, path, strings.Join(sids, " "))
}

// CheckOwner отказывает (ErrOpen), если владелец файла или каталога path — не
// SYSTEM, не администраторы машины и не тот, кто запустил программу. Check
// видит, кому path открыт сейчас, но права меняет владелец, а каталог в
// C:\ProgramData может завести заранее любой пользователь машины. why — чем
// это опасно, для сообщения.
func CheckOwner(path, why string) error {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("%s: reading its owner: %w", path, err)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return fmt.Errorf("%s: reading its owner: %w", path, err)
	}
	if owner.IsWellKnown(windows.WinLocalSystemSid) || owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
		return nil
	}
	if u, err := windows.GetCurrentProcessToken().GetTokenUser(); err == nil && owner.Equals(u.User.Sid) {
		return nil
	}
	return fmt.Errorf("%w: %s belongs to %s, not to SYSTEM or the administrators; %s. "+
		"If it is yours to keep, take it over: icacls \"%s\" /setowner \"*S-1-5-32-544\"",
		ErrOpen, path, accountName(owner), why, path)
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
