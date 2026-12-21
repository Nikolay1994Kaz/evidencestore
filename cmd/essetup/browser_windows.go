package main

import (
	"errors"

	"golang.org/x/sys/windows/registry"
)

// hostKeys — где Chrome, Edge и Chromium ищут host native messaging
// человека: значение по умолчанию ключа — путь к описанию host.
var hostKeys = map[string]string{
	"Chrome":   `Software\Google\Chrome\NativeMessagingHosts\` + hostName,
	"Edge":     `Software\Microsoft\Edge\NativeMessagingHosts\` + hostName,
	"Chromium": `Software\Chromium\NativeMessagingHosts\` + hostName,
}

// registerHost называет host браузерам в реестре человека (HKCU): прав
// администратора не нужно. Браузеры, которых нет, найдут его, когда их
// поставят.
func registerHost(_, path string, _ []byte) ([]string, error) {
	var where []string
	for name, key := range hostKeys {
		k, _, err := registry.CreateKey(registry.CURRENT_USER, key, registry.SET_VALUE)
		if err != nil {
			return where, err
		}
		err = k.SetStringValue("", path)
		k.Close()
		if err != nil {
			return where, err
		}
		where = append(where, name)
	}
	return where, nil
}

func unregisterHost(string) ([]string, error) {
	var where []string
	var errs []error
	for name, key := range hostKeys {
		err := registry.DeleteKey(registry.CURRENT_USER, key)
		switch {
		case err == nil:
			where = append(where, name)
		case !errors.Is(err, registry.ErrNotExist):
			errs = append(errs, err)
		}
	}
	return where, errors.Join(errs...)
}
