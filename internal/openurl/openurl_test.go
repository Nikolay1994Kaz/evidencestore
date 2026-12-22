package openurl

import (
	"strings"
	"testing"
)

func TestCommand(t *testing.T) {
	const address = "https://view.office.example:8096/#ticket=a&b"
	for goos, want := range map[string]string{
		"windows": "rundll32 url.dll,FileProtocolHandler " + address,
		"darwin":  "open " + address,
		"linux":   "xdg-open " + address,
	} {
		name, args := Command(goos, address)
		if got := name + " " + strings.Join(args, " "); got != want {
			t.Errorf("%s: %s, want %s", goos, got, want)
		}
	}
}

// Личный токен уходит на названный адрес: открытым текстом — только на эту же
// машину, и ничего, кроме имени и порта, в адресе нет.
func TestPage(t *testing.T) {
	for address, want := range map[string]string{
		"https://view.office.example:8096":  "https://view.office.example:8096",
		"https://view.office.example:8096/": "https://view.office.example:8096",
		"http://127.0.0.1:8096":             "http://127.0.0.1:8096",
		"http://localhost:8096/":            "http://localhost:8096",
		"http://[::1]:8096":                 "http://[::1]:8096",
		"http://view.office.example:8096":   "",
		"http://127.0.0.1.example:8096":     "",
		"ftp://127.0.0.1":                   "",
		"view.office.example:8096":          "",
		"https://view.office.example/x":     "",
		"https://u:p@view.office.example":   "",
		"https://view.office.example/#a":    "",
		"https://:8096":                     "",
		"":                                  "",
	} {
		got, err := Page(address)
		if got != want || (err == nil) != (want != "") {
			t.Errorf("%s: %q, %v, want %q", address, got, err, want)
		}
	}
}
