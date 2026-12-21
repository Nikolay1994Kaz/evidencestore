//go:build windows

package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/Nikolay1994Kaz/evidencestore/internal/clientsetup"
)

const usage = `essetup sets up an employee's Windows machine for the evidencestore gateway:
the machine trusts the gateway's certificate, and Claude Code and Codex send
their requests through the gateway with the employee's personal token.

  essetup                         with the employee's file (NAME.essetup) in the same folder: a double click is enough
  essetup -file ivanov.essetup
  essetup -gateway https://gate.office.example:8443 -token estk_... [-ca-cert office-ca.crt] [-mcp pg-shop:8444,1c-trade:8445]
  essetup -remove

The employee's file is made on the office server, with the person's token:
esgate users add ... -setup ivanov.essetup -gateway https://gate.office.example:8443 -ca office-ca.crt

The program needs administrator rights and asks Windows for them itself.
Started from a window that has them already (a script), it asks nothing and
does not wait for a key at the end.

  essetup -user -file \\fileserver\essetup$\ivanov.essetup -no-pause

-user needs no administrator rights: it writes only the settings in the
person's own profile, which they can change, and is for a logon script of a
group policy (essetup-logon.cmd; docs/llm-gateway.md, Many machines).

`

// winMachine — эта машина с Windows.
type winMachine struct{}

func newMachine() (machine, error) { return winMachine{}, nil }

// userHome — профиль того, кто запустил программу.
func userHome() string {
	home, _ := os.UserHomeDir()
	return home
}

func (winMachine) Rights() (ask, refused string) {
	return "Administrator rights are needed: the settings go where a user of the machine cannot change them. Windows asks for them now.",
		"administrator rights were not given (%v): start the program again and answer Yes, or ask your administrator to start it"
}

// Токен на Windows — в переменной среды машины (SetToken); файлы профиля и
// так принадлежат профилю (права его папки), а папка управляемых настроек —
// администраторам.
func (winMachine) InlineToken() bool                                             { return false }
func (winMachine) Give(f *os.File, name string, o owner, mode os.FileMode) error { return nil }
func (winMachine) ForOwner(f *os.File, name string, o owner) error               { return nil }
func (winMachine) ProfileNote(home string) string                                { return "" }

// Owner — профиль есть и это папка; владельца у файла на Windows отдавать не
// нужно.
func (winMachine) Owner(home string) (owner, error) {
	fi, err := os.Stat(home)
	if err != nil {
		return owner{}, fmt.Errorf("the profile %s: %w", home, err)
	}
	if !fi.IsDir() {
		return owner{}, fmt.Errorf("the profile %s is not a folder", home)
	}
	return owner{}, nil
}

// Readable — прежний файл профиля обычный. Жёсткую ссылку на файл, который
// писать нельзя, обычный пользователь Windows не сделает; ссылки и точки
// соединения отсекает os.Root и проверка файла (files.go).
func (winMachine) Readable(fi os.FileInfo, o owner) bool { return fi.Mode().IsRegular() }

// Owns — на Windows папки профиля и так его (права папки), а ссылку и точку
// соединения из профиля отсекает os.Root.
func (winMachine) Owns(fi os.FileInfo, o owner) bool { return true }

// Fresh — отдавать папку владельцу на Windows не нужно.
func (winMachine) Fresh(fi, profile os.FileInfo) bool { return false }

var (
	crypt32  = windows.NewLazySystemDLL("crypt32.dll")
	user32   = windows.NewLazySystemDLL("user32.dll")
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")

	procCertSetProperty       = crypt32.NewProc("CertSetCertificateContextProperty")
	procCertGetProperty       = crypt32.NewProc("CertGetCertificateContextProperty")
	procSendMessageTimeout    = user32.NewProc("SendMessageTimeoutW")
	procGetConsoleProcessList = kernel32.NewProc("GetConsoleProcessList")
)

const (
	// CERT_FRIENDLY_NAME_PROP_ID: «понятное имя» сертификата в хранилище.
	certFriendlyNameProp = 11
	// CRYPT_E_NOT_FOUND: перечисление хранилища дошло до конца.
	cryptENotFound = windows.Errno(0x80092004)
	// Среда машины: её читают программы, запущенные после изменения.
	envKey = `SYSTEM\CurrentControlSet\Control\Session Manager\Environment`
)

func (winMachine) Elevated() bool { return windows.GetCurrentProcessToken().IsElevated() }

// Elevate — запуск себя же глаголом runas: Windows спрашивает согласие (или
// пароль администратора) и открывает копии своё окно. Отказ человека —
// ошибка ERROR_CANCELLED.
func (winMachine) Elevate(args []string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	file, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return err
	}
	line, err := windows.UTF16PtrFromString(windows.ComposeCommandLine(args))
	if err != nil {
		return err
	}
	cwd, err := windows.UTF16PtrFromString(filepath.Dir(exe))
	if err != nil {
		return err
	}
	err = windows.ShellExecute(0, verb, file, line, cwd, windows.SW_SHOWNORMAL)
	if errors.Is(err, windows.ERROR_CANCELLED) {
		return errors.New("the request of Windows was declined")
	}
	return err
}

// ClaudeFile — управляемые настройки Claude Code: файл в Program Files,
// который пользователь машины не меняет.
func (winMachine) ClaudeFile() string {
	return filepath.Join(os.Getenv("ProgramFiles"), "ClaudeCode", "managed-settings.d", "evidencestore.json")
}

// roots — доверенные корни машины.
func roots() (windows.Handle, error) {
	name, _ := windows.UTF16PtrFromString("ROOT")
	store, err := windows.CertOpenStore(windows.CERT_STORE_PROV_SYSTEM, 0, 0, windows.CERT_SYSTEM_STORE_LOCAL_MACHINE, uintptr(unsafe.Pointer(name)))
	// Имя хранилища ушло в вызов числом: до его конца оно должно жить.
	runtime.KeepAlive(name)
	return store, err
}

// each обходит сертификаты хранилища; fn не освобождает и не хранит ctx.
// stop — прервать обход.
func each(store windows.Handle, fn func(ctx *windows.CertContext) (stop bool, err error)) error {
	var ctx *windows.CertContext
	for {
		next, err := windows.CertEnumCertificatesInStore(store, ctx)
		if err != nil {
			// Конец перечисления; у пустого хранилища — ERROR_NO_MORE_FILES.
			if errors.Is(err, cryptENotFound) || errors.Is(err, windows.ERROR_NO_MORE_FILES) {
				return nil
			}
			return err
		}
		if next == nil {
			return nil
		}
		ctx = next
		stop, err := fn(ctx)
		if stop || err != nil {
			windows.CertFreeCertificateContext(ctx)
			return err
		}
	}
}

func encoded(ctx *windows.CertContext) []byte {
	return unsafe.Slice(ctx.EncodedCert, ctx.Length)
}

// friendlyName — «понятное имя» сертификата; "" — его нет.
func friendlyName(ctx *windows.CertContext) string {
	var size uint32
	if r, _, _ := procCertGetProperty.Call(uintptr(unsafe.Pointer(ctx)), certFriendlyNameProp, 0, uintptr(unsafe.Pointer(&size))); r == 0 || size < 2 {
		return ""
	}
	buf := make([]uint16, (size+1)/2)
	if r, _, _ := procCertGetProperty.Call(uintptr(unsafe.Pointer(ctx)), certFriendlyNameProp, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size))); r == 0 {
		return ""
	}
	return windows.UTF16ToString(buf)
}

func subject(ctx *windows.CertContext) string {
	buf := make([]uint16, 512)
	n := windows.CertGetNameString(ctx, windows.CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nil, &buf[0], uint32(len(buf)))
	if n <= 1 {
		return "(no name)"
	}
	return windows.UTF16ToString(buf[:n])
}

// AddRoot кладёт сертификат в доверенные корни машины. Имя — чтобы удаление
// убрало этот корень и никакой другой; корень, который лежал там и до
// настройки, остаётся без имени — и после удаления.
func (winMachine) AddRoot(der []byte) (bool, error) {
	if len(der) == 0 {
		return false, errors.New("an empty certificate")
	}
	store, err := roots()
	if err != nil {
		return false, err
	}
	defer windows.CertCloseStore(store, 0)
	there := false
	if err := each(store, func(ctx *windows.CertContext) (bool, error) {
		there = bytes.Equal(encoded(ctx), der)
		return there, nil
	}); err != nil {
		return false, err
	}
	if there {
		return false, nil
	}
	ctx, err := windows.CertCreateCertificateContext(windows.X509_ASN_ENCODING|windows.PKCS_7_ASN_ENCODING, &der[0], uint32(len(der)))
	if err != nil {
		return false, err
	}
	defer windows.CertFreeCertificateContext(ctx)
	name, _ := windows.UTF16FromString(clientsetup.RootName)
	blob := windows.CryptDataBlob{Size: uint32(len(name) * 2), Data: (*byte)(unsafe.Pointer(&name[0]))}
	if r, _, e := procCertSetProperty.Call(uintptr(unsafe.Pointer(ctx)), certFriendlyNameProp, 0, uintptr(unsafe.Pointer(&blob))); r == 0 {
		return false, fmt.Errorf("the certificate's name is not set: %w", e)
	}
	if err := windows.CertAddCertificateContextToStore(store, ctx, windows.CERT_STORE_ADD_NEW, nil); err != nil {
		return false, err
	}
	return true, nil
}

// RemoveRoots убирает корни с именем настройки. Удаление освобождает
// переданный ему контекст, поэтому удаляется копия: обход идёт дальше по
// своему.
func (winMachine) RemoveRoots() ([]string, error) {
	store, err := roots()
	if err != nil {
		return nil, err
	}
	defer windows.CertCloseStore(store, 0)
	var removed []string
	err = each(store, func(ctx *windows.CertContext) (bool, error) {
		if friendlyName(ctx) != clientsetup.RootName {
			return false, nil
		}
		name := subject(ctx)
		if err := windows.CertDeleteCertificateFromStore(windows.CertDuplicateCertificateContext(ctx)); err != nil {
			return true, fmt.Errorf("the CA %s is not removed from the trusted roots: %w", name, err)
		}
		removed = append(removed, name)
		return false, nil
	})
	return removed, err
}

func (winMachine) HasToken() bool {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, envKey, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	v, _, err := k.GetStringValue(clientsetup.TokenEnv)
	return err == nil && v != ""
}

// SetToken — переменная среды машины. Запущенным программам о перемене
// сообщается (WM_SETTINGCHANGE): Проводник перечитывает среду, и окно,
// открытое после этого из «Пуска», переменную видит.
func (winMachine) SetToken(token string) error {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, envKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if token == "" {
		if err := k.DeleteValue(clientsetup.TokenEnv); err != nil && !errors.Is(err, registry.ErrNotExist) {
			return err
		}
	} else if err := k.SetStringValue(clientsetup.TokenEnv, token); err != nil {
		return err
	}
	const (
		hwndBroadcast   = 0xffff
		wmSettingChange = 0x001a
		smtoAbortIfHung = 0x0002
	)
	what, _ := windows.UTF16PtrFromString("Environment")
	var result uintptr
	// Не дошло до какого-то окна — не отказ: переменная уже в среде машины.
	procSendMessageTimeout.Call(hwndBroadcast, wmSettingChange, 0, uintptr(unsafe.Pointer(what)), smtoAbortIfHung, 5000, uintptr(unsafe.Pointer(&result)))
	return nil
}

// OwnConsole — к консоли подключена одна эта программа: окно открыто для неё
// (двойной щелчок, запуск с правами администратора) и закроется с ней.
func (winMachine) OwnConsole() bool {
	var list [4]uint32
	n, _, _ := procGetConsoleProcessList.Call(uintptr(unsafe.Pointer(&list[0])), uintptr(len(list)))
	return n == 1
}
