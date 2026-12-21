package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func certRun(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := certCmd(args, &out, &errb)
	return code, out.String(), errb.String()
}

// ⭐ P-694: esgate cert выпускает сертификат сервера, которому клиент верит,
// получив один сертификат центра, — на каждое из названных имён и ни на
// какое другое; ключа центра в каталоге нет.
func TestCertForAnOfficeWithoutACA(t *testing.T) {
	dir := t.TempDir()
	code, out, errs := certRun("-name", "gate.office.example", "-name", "127.0.0.1", "-dir", dir)
	if code != 0 {
		t.Fatalf("cert: %d %s", code, errs)
	}
	for _, want := range []string{"gate.office.example, 127.0.0.1", "install-server.ps1 -TlsCert gate.crt -TlsKey gate.key", "setup-client.ps1 -CaCert office-ca.crt", "good until 20"} {
		if !strings.Contains(out, want) {
			t.Errorf("the output does not say %q:\n%s", want, out)
		}
	}
	files, _ := os.ReadDir(dir)
	var got []string
	for _, f := range files {
		got = append(got, f.Name())
	}
	if strings.Join(got, " ") != "gate.crt gate.key office-ca.crt" {
		t.Fatalf("the files: %v (the CA's key must not be kept)", got)
	}
	caPEM, _ := os.ReadFile(filepath.Join(dir, "office-ca.crt"))
	block, _ := pem.Decode(caPEM)
	ca, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !ca.IsCA || ca.KeyUsage&x509.KeyUsageCertSign == 0 {
		t.Fatalf("office-ca.crt is not a CA: %v", err)
	}
	pair, err := tls.LoadX509KeyPair(filepath.Join(dir, "gate.crt"), filepath.Join(dir, "gate.key"))
	if err != nil {
		t.Fatalf("gate.crt and gate.key are not a pair: %v", err)
	}
	leaf, _ := x509.ParseCertificate(pair.Certificate[0])
	if leaf.IsCA || len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		t.Errorf("the server's certificate: CA %v, usage %v", leaf.IsCA, leaf.ExtKeyUsage)
	}

	// Сервер с этим сертификатом и клиент, который знает только центр.
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") }))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
	srv.StartTLS()
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	get := func(host string) error {
		c := &http.Client{Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: host},
			DialContext:     (&net.Dialer{}).DialContext,
		}}
		defer c.CloseIdleConnections()
		resp, err := c.Get("https://127.0.0.1:" + port + "/")
		if err != nil {
			return err
		}
		resp.Body.Close()
		return nil
	}
	for _, host := range []string{"gate.office.example", "127.0.0.1"} {
		if err := get(host); err != nil {
			t.Errorf("a client that trusts the CA does not trust the server as %s: %v", host, err)
		}
	}
	if err := get("other.office.example"); err == nil {
		t.Error("the certificate is taken for a name it was not issued for")
	}

	// Центр ручается только за имя сервера (ограничение имён, критичное) и не
	// ограничивает адреса: Claude Code не принимает центр с ограничением по
	// адресам. Сертификат на другое имя, выпущенный этим центром, клиент не
	// примет — проверка цепочки тем же центром с другим листом.
	if !ca.PermittedDNSDomainsCritical || strings.Join(ca.PermittedDNSDomains, ",") != "gate.office.example" || len(ca.PermittedIPRanges) != 0 || len(ca.ExcludedIPRanges) != 0 {
		t.Fatalf("the CA's name constraint: dns %v (critical %v), ip %v / %v", ca.PermittedDNSDomains, ca.PermittedDNSDomainsCritical, ca.PermittedIPRanges, ca.ExcludedIPRanges)
	}
	if !strings.Contains(out, "The CA vouches for gate.office.example only") {
		t.Errorf("the output does not name the constraint:\n%s", out)
	}

	// Второй запуск файлы не трогает.
	before, _ := os.ReadFile(filepath.Join(dir, "gate.key"))
	if code, _, errs := certRun("-name", "gate.office.example", "-dir", dir); code != 1 || !strings.Contains(errs, "is there already") {
		t.Errorf("a second run: %d %s", code, errs)
	}
	if after, _ := os.ReadFile(filepath.Join(dir, "gate.key")); !bytes.Equal(before, after) {
		t.Error("a second run changed the key")
	}
}

// Сервер только по адресу: центр не ручается ни за одно имя сайта
// (ограничение доменом .invalid), а сертификат на адрес клиент принимает.
func TestCertForAnAddressOnly(t *testing.T) {
	dir := t.TempDir()
	code, out, errs := certRun("-name", "192.168.10.11", "-dir", dir)
	if code != 0 {
		t.Fatalf("cert: %d %s", code, errs)
	}
	if !strings.Contains(out, "vouches for no site's name at all") {
		t.Errorf("the output does not say the CA vouches for no name:\n%s", out)
	}
	caPEM, _ := os.ReadFile(filepath.Join(dir, "office-ca.crt"))
	block, _ := pem.Decode(caPEM)
	ca, err := x509.ParseCertificate(block.Bytes)
	if err != nil || strings.Join(ca.PermittedDNSDomains, ",") != "invalid" || !ca.PermittedDNSDomainsCritical {
		t.Fatalf("the CA: %v, dns %v", err, ca.PermittedDNSDomains)
	}
	leafPEM, _ := os.ReadFile(filepath.Join(dir, "gate.crt"))
	lb, _ := pem.Decode(leafPEM)
	leaf, _ := x509.ParseCertificate(lb.Bytes)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "192.168.10.11"}); err != nil {
		t.Fatalf("the server's certificate for its address: %v", err)
	}
}

func TestCertCommandErrors(t *testing.T) {
	for name, c := range map[string]struct {
		args []string
		code int
		want string
	}{
		"no name":            {nil, 1, "-name: the server's DNS name or address"},
		"the gateway's URL":  {[]string{"-name", "https://gate.office.example:8443"}, 1, "a scheme, a port or a path"},
		"a name with a port": {[]string{"-name", "gate:8443"}, 1, "a scheme, a port or a path"},
		"not a DNS name":     {[]string{"-name", "шлюз.офис"}, 1, "not a DNS name"},
		"a space":            {[]string{"-name", "gate office"}, 1, "not a DNS name"},
		"an empty name":      {[]string{"-name", " "}, 1, "empty"},
		"a bare argument":    {[]string{"gate.office.example"}, 2, "the names go with -name"},
		"an unknown flag":    {[]string{"-host", "gate"}, 2, "esgate cert -name gate.office.example"},
	} {
		dir := t.TempDir()
		code, _, errs := certRun(append(c.args, "-dir", dir)...)
		if name == "a bare argument" {
			code, _, errs = certRun(append([]string{"-dir", dir}, c.args...)...)
		}
		if code != c.code || !strings.Contains(errs, c.want) {
			t.Errorf("%s: %d %s; want %d and %q", name, code, errs, c.code, c.want)
		}
		if files, _ := os.ReadDir(dir); len(files) != 0 {
			t.Errorf("%s: a refused command wrote %d files", name, len(files))
		}
	}
}
