//go:build !windows

package main

import (
	"errors"
	"os"
	"path/filepath"
)

// hostDirs — папки браузеров в профиле home, где они ищут описания host
// native messaging (~/.config/<браузер>/NativeMessagingHosts).
func hostDirs(home string) map[string]string {
	return map[string]string{
		"Chrome":   filepath.Join(home, ".config", "google-chrome"),
		"Chromium": filepath.Join(home, ".config", "chromium"),
		"Edge":     filepath.Join(home, ".config", "microsoft-edge"),
	}
}

// registerHost кладёт описание host браузерам, профиль которых есть у
// человека: браузер, поставленный позже, получит его при следующем входе.
func registerHost(home, _ string, manifest []byte) ([]string, error) {
	var where []string
	for name, dir := range hostDirs(home) {
		if !fileExists(dir) {
			continue
		}
		hosts := filepath.Join(dir, "NativeMessagingHosts")
		if err := os.MkdirAll(hosts, 0o700); err != nil {
			return where, err
		}
		if err := writeFileAtomic(filepath.Join(hosts, hostManifest), manifest, 0o644); err != nil {
			return where, err
		}
		where = append(where, name)
	}
	if len(where) == 0 {
		where = append(where, "no Chrome, Chromium or Edge profile here yet: the next run names it to them")
	}
	return where, nil
}

func unregisterHost(home string) ([]string, error) {
	var where []string
	var errs []error
	for name, dir := range hostDirs(home) {
		err := os.Remove(filepath.Join(dir, "NativeMessagingHosts", hostManifest))
		switch {
		case err == nil:
			where = append(where, name)
		case !errors.Is(err, os.ErrNotExist):
			errs = append(errs, err)
		}
	}
	return where, errors.Join(errs...)
}
