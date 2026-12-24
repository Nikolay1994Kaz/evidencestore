package main

// Файл сервера — что установщик офисного сервера записал о своей установке:
// /etc/evidencestore/server.json (deploy/linux/install-server.sh) или
// C:\ProgramData\evidencestore\server.json (deploy/windows/install-server.ps1).
// Из него esgate users берёт то, что на этой машине одно и то же в каждой
// команде: путь списка сотрудников, адрес шлюза, как его зовут машины офиса,
// сертификат УЦ и порты серверов MCP для файла сотрудника (DECISIONS, п. 113 и
// 143). Названное в команде — главнее. Без файла команда ведёт себя как
// прежде: параметры обязательны.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/Nikolay1994Kaz/evidencestore/internal/winacl"
)

// serverFile — путь файла сервера; "" — на этой системе его нет.
var serverFile = func() string {
	switch runtime.GOOS {
	case "linux":
		return "/etc/evidencestore/server.json"
	case "windows":
		if dir := os.Getenv("ProgramData"); filepath.IsAbs(dir) {
			return filepath.Join(dir, "evidencestore", "server.json")
		}
	}
	return ""
}()

// serverDefaults — то из файла сервера, что читает esgate users. Остальные
// ключи файла — установщика.
type serverDefaults struct {
	// UsersFile — список сотрудников этой установки.
	UsersFile string `json:"users_file"`
	// Names — имена и адреса, которыми эту машину зовут машины офиса.
	Names []string `json:"names"`
	// Gateway — адрес шлюза, как его зовут машины сотрудников, без пути.
	Gateway string `json:"gateway"`
	// CA — файл сертификата УЦ, выпустившего сертификат шлюза; "" — машины
	// доверяют этому УЦ и так (публичный УЦ).
	CA string `json:"ca"`
	// Servers — серверы MCP этой машины, до которых доходят машины офиса: имя
	// (оно же — в access людей) и порт. Пишут install-mcp.sh и install-mcp.ps1.
	Servers map[string]int `json:"servers"`
}

// here — шлюз gateway стоит на этой же машине: порты её серверов годятся и
// для файла сотрудника с этим адресом.
func (d *serverDefaults) here(gateway string) bool {
	if gateway == d.Gateway {
		return true
	}
	u, err := url.Parse(gateway)
	return err == nil && slices.ContainsFunc(d.Names, func(n string) bool { return strings.EqualFold(n, u.Hostname()) })
}

// readServerDefaults — файл сервера path; nil — файла нет (или path пуст).
// Файл, который не читается, — отказ: молча взять вместо него ничего значило
// бы спросить параметр, который администратор уже однажды назвал.
func readServerDefaults(path string) (*serverDefaults, error) {
	if path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if errors.Is(err, os.ErrPermission) && runtime.GOOS == "windows" {
		return nil, fmt.Errorf("%w: only the administrators read it: run this in a window opened with \"Run as administrator\"", err)
	}
	if err != nil {
		return nil, err
	}
	// Папку в C:\ProgramData может завести любой пользователь машины, и файл в
	// ней назвал бы администратору чужой шлюз: свои — только закрытые от
	// остальных и принадлежащие администраторам (под Unix проверять нечего: в
	// /etc пишет только root).
	const why = "it names the gateway and the list of employees to this command"
	for _, p := range []string{path, filepath.Dir(path)} {
		if err := winacl.CheckOwner(p, why); err != nil {
			return nil, err
		}
		if err := winacl.Check(p, why); err != nil {
			return nil, err
		}
	}
	var d serverDefaults
	if err := json.Unmarshal(raw, &d); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for name, port := range d.Servers {
		if port < 1 || port > 65535 {
			return nil, fmt.Errorf("%s: servers: %s: %d is not a port", path, name, port)
		}
	}
	return &d, nil
}
