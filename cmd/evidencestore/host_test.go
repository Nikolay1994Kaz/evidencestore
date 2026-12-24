package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Nikolay1994Kaz/evidencestore/internal/config"
)

func hostArgs(d string, more ...string) []string {
	return append([]string{"-dir", filepath.Join(d, "etc"), "-data", filepath.Join(d, "data"), "-roots", filepath.Join(d, "roots"),
		"-backup", filepath.Join(d, "keyring"), "-mirror", filepath.Join(d, "mirror"), "-host", "127.0.0.1, localhost",
		"-tsa-files", filepath.Join("..", "..", "configs", "tsa")}, more...)
}

func hostStand(t *testing.T) (dir, cfgPath, pub string) {
	t.Helper()
	d := t.TempDir()
	var out bytes.Buffer
	if err := cmdHostInit(hostArgs(d, "-listen", "127.0.0.1:18777"), &out); err != nil {
		t.Fatal(err)
	}
	return d, filepath.Join(d, "etc", dockerConfigName), strings.TrimSpace(out.String())
}

// host init заводит хранилище в названных каталогах: конфиг загружается, адрес
// и адрес для сборщиков — с названным портом, на экране — открытый ключ.
func TestHostInit(t *testing.T) {
	d, cfgPath, pub := hostStand(t)
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listen != "127.0.0.1:18777" || cfg.DataDir != filepath.Join(d, "data") || cfg.Keys.BackupDir != filepath.Join(d, "keyring") || len(cfg.Sources) != 0 {
		t.Errorf("конфиг: %+v", cfg)
	}
	if got := readString(t, filepath.Join(d, "etc", "store.pub")); got != pub || len(pub) == 0 {
		t.Errorf("ключ на экране %q, в store.pub %q", pub, got)
	}
	if got := readString(t, filepath.Join(d, "etc", "server.url")); got != "https://127.0.0.1:18777" {
		t.Errorf("адрес для сборщиков %q", got)
	}
	if err := cmdHostInit(hostArgs(d), io.Discard); err == nil || !strings.Contains(err.Error(), "set up already") {
		t.Errorf("второй раз: %v", err)
	}
}

func readString(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

func TestHostInitRefuses(t *testing.T) {
	for _, c := range []struct {
		more []string
		want string
	}{
		{[]string{"-data", "data"}, "-data"},
		{[]string{"-mirror", ""}, "-mirror"},
		{[]string{"-host", " , "}, "-host"},
		{[]string{"-tsa", "none"}, "-tsa"},
		{[]string{"-listen", "8465"}, "-listen"},
	} {
		d := t.TempDir()
		err := cmdHostInit(hostArgs(d, c.more...), io.Discard)
		if err == nil || !strings.Contains(err.Error(), "host init: "+c.want) {
			t.Errorf("%v: %v", c.more, err)
		}
		if left, _ := os.ReadDir(d); len(left) > 0 {
			t.Errorf("%v: отказ, а записано %v", c.more, left)
		}
	}
	// Прежний запуск оборвался: в отказе — эти каталоги, а не контейнера.
	d := t.TempDir()
	if err := os.MkdirAll(filepath.Join(d, "etc", "ca"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := cmdHostInit(hostArgs(d), io.Discard); err == nil || !strings.Contains(err.Error(), filepath.Join(d, "keyring")) || strings.Contains(err.Error(), "container") {
		t.Errorf("оборванная установка: %v", err)
	}
}

// host add-source: сертификат сборщика ложится в папку и закреплён в конфиге;
// второй раз с тем же ключом шлюза ничего не меняется, с другим — отказ.
func TestHostAddSource(t *testing.T) {
	d, cfgPath, _ := hostStand(t)
	issued := filepath.Join(d, "issued")
	if err := os.Mkdir(issued, 0o700); err != nil {
		t.Fatal(err)
	}
	key := "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
	add := func(key string) (string, error) {
		var out bytes.Buffer
		err := cmdHostAddSource([]string{"-config", cfgPath, "-name", "esmcp-pg-shop", "-gateway-key", key, "-subject-field", "action", "-retention-months", "12", "-out", issued}, &out)
		return strings.TrimSpace(out.String()), err
	}
	if out, err := add(key); err != nil || out != "added" {
		t.Fatalf("%q, %v", out, err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	src, ok := cfg.Source("esmcp-pg-shop")
	if !ok || src.ContentType != "receipt/v2" || src.GatewayKey != key || src.SubjectField != "action" || src.RetentionMonths != 12 {
		t.Fatalf("источник: %+v", src)
	}
	pair, err := tls.LoadX509KeyPair(filepath.Join(issued, "esmcp-pg-shop.crt"), filepath.Join(issued, "esmcp-pg-shop.key"))
	if err != nil {
		t.Fatal(err)
	}
	crt, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || config.CertFingerprint(crt.Raw) != src.CertSHA256 || crt.Subject.CommonName != "esmcp-pg-shop" {
		t.Errorf("сертификат не тот, что закреплён: %v", err)
	}
	before := readString(t, cfgPath)
	if out, err := add(strings.ToUpper(key)); err != nil || out != "kept" || readString(t, cfgPath) != before {
		t.Errorf("второй раз: %q, %v", out, err)
	}
	if _, err := add("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"); err == nil || !strings.Contains(err.Error(), "another gateway key") || readString(t, cfgPath) != before {
		t.Errorf("другой ключ: %v", err)
	}
	// Сертификат не записался — источника в конфиге нет: он принимал бы
	// сборщика, которому нечем войти.
	if err := cmdHostAddSource([]string{"-config", cfgPath, "-name", "esgate", "-gateway-key", key, "-out", cfgPath}, io.Discard); err == nil || readString(t, cfgPath) != before {
		t.Errorf("сертификат писать некуда: %v", err)
	}
	if left, _ := filepath.Glob(cfgPath + ".*"); len(left) > 0 {
		t.Errorf("остались %v", left)
	}
}
