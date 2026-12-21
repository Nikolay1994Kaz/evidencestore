package crx

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func newKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// Собранный CRX читается с тем же ID, что у ключа; изменённый архив или
// чужая подпись — отказ.
func TestPackRead(t *testing.T) {
	key := newKey(t)
	zip := []byte("PK\x03\x04 not really a zip, the signature covers any bytes")
	crx, err := Pack(zip, key)
	if err != nil {
		t.Fatal(err)
	}
	id, got, err := Read(crx)
	if err != nil || id != ID(PublicKey(key)) || string(got) != string(zip) || len(id) != 32 {
		t.Fatalf("read: %q %q %v", id, got, err)
	}
	bad := append([]byte(nil), crx...)
	bad[len(bad)-1] ^= 1
	if _, _, err := Read(bad); err == nil {
		t.Fatal("a changed archive is read")
	}
	other, _ := Pack(zip, newKey(t))
	if id2, _, err := Read(other); err != nil || id2 == id {
		t.Fatalf("another key: %q %v", id2, err)
	}
	for _, b := range [][]byte{nil, []byte("Cr24"), crx[:20], append([]byte("Cr24\x02\x00\x00\x00"), crx[8:]...)} {
		if _, _, err := Read(b); err == nil {
			t.Fatalf("read %q", b)
		}
	}
}

// Сверка с самим Chrome: CRX, который упаковал Chrome (--pack-extension) тем
// же ключом, читается с нашим ID — подписанное собирается так же, как у
// браузера. Без Chrome на машине — пропуск (ES_CHROME — путь к нему).
func TestChromeAgrees(t *testing.T) {
	chrome := os.Getenv("ES_CHROME")
	if chrome == "" {
		chrome, _ = exec.LookPath("google-chrome")
	}
	if chrome == "" {
		t.Skip("no google-chrome here (ES_CHROME names one)")
	}
	dir := t.TempDir()
	key := newKey(t)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	ext := filepath.Join(dir, "ext")
	os.Mkdir(ext, 0o755)
	os.WriteFile(filepath.Join(ext, "manifest.json"), []byte(`{"manifest_version":3,"name":"t","version":"1.0"}`), 0o644)
	cmd := exec.Command(chrome, "--user-data-dir="+filepath.Join(dir, "profile"), "--no-first-run", "--no-message-box",
		"--pack-extension="+ext, "--pack-extension-key="+filepath.Join(dir, "key.pem"))
	done := make(chan error, 1)
	go func() { out, err := cmd.CombinedOutput(); _ = out; done <- err }()
	select {
	case err := <-done:
		if err != nil {
			t.Skipf("chrome did not pack: %v", err)
		}
	case <-time.After(60 * time.Second):
		cmd.Process.Kill()
		t.Skip("chrome did not pack in a minute")
	}
	crx, err := os.ReadFile(ext + ".crx")
	if err != nil {
		t.Skipf("chrome did not pack: %v", err)
	}
	id, zip, err := Read(crx)
	if err != nil || id != ID(PublicKey(key)) || len(zip) == 0 {
		t.Fatalf("the CRX of chrome: %q %v", id, err)
	}
	ours, err := Pack(zip, key)
	if err != nil {
		t.Fatal(err)
	}
	if id2, _, err := Read(ours); err != nil || id2 != id {
		t.Fatalf("ours: %q %v", id2, err)
	}
}
