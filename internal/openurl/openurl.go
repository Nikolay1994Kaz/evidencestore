// Package openurl открывает адрес в браузере человека — тем, чем его открывает
// сама система.
package openurl

import (
	"fmt"
	"net"
	"net/url"
	"os/exec"
	"runtime"
)

// Command — программа системы goos, открывающая адрес, и её аргументы.
func Command(goos, address string) (name string, args []string) {
	switch goos {
	case "windows":
		// Не «cmd /c start»: cmd понял бы & и ^ в адресе по-своему.
		return "rundll32", []string{"url.dll,FileProtocolHandler", address}
	case "darwin":
		return "open", []string{address}
	}
	return "xdg-open", []string{address}
}

// Open открывает адрес; ошибка — открыть нечем или не вышло.
func Open(address string) error {
	name, args := Command(runtime.GOOS, address)
	if err := exec.Command(name, args...).Run(); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

// Page — адрес страницы без пути, каким его назвал человек: https или, на этой
// же машине, http. По нему уходит личный токен: открытым текстом по сети — нет.
func Page(address string) (base string, err error) {
	u, err := url.Parse(address)
	bad := fmt.Errorf("%q: the page's address without a path, such as https://view.office.example:8096 (plain http for this machine only)", address)
	if err != nil || u.Host == "" || u.Hostname() == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return "", bad
	}
	ip := net.ParseIP(u.Hostname())
	local := u.Hostname() == "localhost" || ip != nil && ip.IsLoopback()
	if u.Scheme != "https" && !(u.Scheme == "http" && local) {
		return "", bad
	}
	return u.Scheme + "://" + u.Host, nil
}
