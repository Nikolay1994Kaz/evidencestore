package main

// Файл сервера — что установщик офисного сервера на Linux
// (deploy/linux/install-server.sh) записал о своей установке:
// /etc/evidencestore/server.json. Из него esgate users берёт то, что на этой
// машине одно и то же в каждой команде: путь списка сотрудников, адрес
// шлюза, как его зовут машины офиса, и сертификат УЦ для файла сотрудника
// (DECISIONS, п. 113). Названное в команде — главнее. Без файла команда
// ведёт себя как прежде: параметры обязательны.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime"
)

// serverFile — путь файла сервера; "" — на этой системе его нет. Только
// Linux: путь из /etc на Windows — папка в корне диска, которую может завести
// любой пользователь машины.
var serverFile = func() string {
	if runtime.GOOS == "linux" {
		return "/etc/evidencestore/server.json"
	}
	return ""
}()

// serverDefaults — то из файла сервера, что читает esgate users. Остальные
// ключи файла — установщика.
type serverDefaults struct {
	// UsersFile — список сотрудников этой установки.
	UsersFile string `json:"users_file"`
	// Gateway — адрес шлюза, как его зовут машины сотрудников, без пути.
	Gateway string `json:"gateway"`
	// CA — файл сертификата УЦ, выпустившего сертификат шлюза; "" — машины
	// доверяют этому УЦ и так (публичный УЦ).
	CA string `json:"ca"`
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
	if err != nil {
		return nil, err
	}
	var d serverDefaults
	if err := json.Unmarshal(raw, &d); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &d, nil
}
