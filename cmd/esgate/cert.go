package main

// esgate cert — сертификат шлюза и страницы для офиса, где своего
// удостоверяющего центра нет (P-694). Установщик Windows требует сертификат
// от центра, которому верят машины офиса, а взять его на пробу негде: до
// 09.12 справка отсылала к «своему УЦ», и первый запуск упирался в OpenSSL.
//
// Команда заводит центр, выпускает им сертификат сервера и ключ центра не
// сохраняет: сертификат центра уходит в доверенные корни машин офиса
// (setup-client.ps1 -CaCert), и с его ключом можно было бы выпустить
// сертификат любого сайта, которому эти машины поверят. Без ключа — нельзя;
// цена — новый сертификат сервера идёт с новым центром, и его раздают
// машинам заново.

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/Nikolay1994Kaz/evidencestore/internal/pki"
)

const certUsage = `esgate cert — a certificate for the gateway and the manager's page, for an office without a CA of its own

  esgate cert -name gate.office.example [-name 10.0.0.5] [-dir DIR]

-name is how the office's machines call the server: its DNS name or its
address; give every one they use. The CA vouches for those DNS names only
(a name constraint), so the machines that trust it trust it for no other
site. The command writes three files to DIR:

  gate.crt, gate.key   the server's certificate and key:  install-server.ps1 -TlsCert gate.crt -TlsKey gate.key
  office-ca.crt        the CA that issued it, for every employee's machine:  setup-client.ps1 -CaCert office-ca.crt

The CA's key is not kept, so no other certificate can be issued in its name.
An office with a CA of its own issues the server's certificate there instead.
`

// names — флаг -name, сколько угодно раз.
type names []string

func (n *names) String() string     { return strings.Join(*n, ",") }
func (n *names) Set(s string) error { *n = append(*n, strings.TrimSpace(s)); return nil }

// certCmd выполняет esgate cert …; код выхода: 0 — сделано, 1 — отказ, 2 —
// команда не та.
func certCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("esgate cert", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, certUsage) }
	var hosts names
	fs.Var(&hosts, "name", "the server's DNS name or address, as the office's machines call it; may be given several times")
	dir := fs.String("dir", ".", "where the files go")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "error: %q: the names go with -name\n", fs.Arg(0))
		return 2
	}
	if err := certIssue(hosts, *dir, stdout); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	return 0
}

func certIssue(hosts []string, dir string, stdout io.Writer) error {
	if len(hosts) == 0 {
		return errors.New("-name: the server's DNS name or address, as the office's machines call it (esgate cert -name gate.office.example)")
	}
	for _, h := range hosts {
		if err := validHost(h); err != nil {
			return err
		}
	}
	ca, crt, key := filepath.Join(dir, "office-ca.crt"), filepath.Join(dir, "gate.crt"), filepath.Join(dir, "gate.key")
	for _, f := range []string{ca, crt, key} {
		if _, err := os.Lstat(f); err == nil {
			return fmt.Errorf("%s is there already: a new certificate comes with a new CA, which every machine has to be given again; move the old files away to make one", f)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	// Центр ручается только за имена сервера (ограничение имён): корень,
	// который ушёл в доверенные машин офиса, не годится ни для какого другого
	// сайта. Адреса IP не ограничиваются: Claude Code не принимает такой
	// центр (pki.NewCAFor).
	var dns []string
	for _, h := range hosts {
		if net.ParseIP(h) == nil {
			dns = append(dns, strings.ToLower(h))
		}
	}
	center, err := pki.NewCAFor("evidencestore office CA for "+hosts[0], dns)
	if err != nil {
		return err
	}
	server, err := center.Server(hosts...)
	if err != nil {
		return err
	}
	center.Key = nil // ключ центра не сохраняется и дальше не нужен
	if err := pki.WriteCert(ca, center.Cert); err != nil {
		return err
	}
	if err := pki.WriteCert(crt, server.Cert); err != nil {
		return err
	}
	if err := pki.WriteKey(key, server.Key); err != nil {
		return err
	}
	fmt.Fprintf(stdout, `The certificate of %s, good until %s:

  %s, %s   the server's certificate and key:  install-server.ps1 -TlsCert gate.crt -TlsKey gate.key
  %s   the CA that issued it, for every employee's machine:  setup-client.ps1 -CaCert office-ca.crt

The employees' machines must call the server by one of these names: a request to another name is refused by the client.
Delete gate.key from this folder once the server is installed: the installer keeps its own copy, closed to all but the services.
The CA's key is not kept: a new certificate comes with a new CA, to be given to the machines again.
`, strings.Join(hosts, ", "), server.Cert.NotAfter.Format("2006-01-02"), crt, key, ca)
	if len(dns) > 0 {
		fmt.Fprintf(stdout, "The CA vouches for %s only (a name constraint): the machines that trust it trust it for no other site.\n", strings.Join(dns, ", "))
	} else {
		fmt.Fprintln(stdout, "The server has no DNS name here, so the CA vouches for no site's name at all (a name constraint), only for addresses. Better: give the server a DNS name in the office's domain and make the certificate for it.")
	}
	return nil
}

// validHost — имя или адрес сервера, как его пишут в сертификат: без схемы,
// порта и пути (чаще всего сюда вставляют адрес шлюза целиком).
func validHost(h string) error {
	bad := func(why string) error {
		return fmt.Errorf("-name %q: %s; give the server's name or address alone, such as gate.office.example or 10.0.0.5", h, why)
	}
	if h == "" {
		return bad("empty")
	}
	if net.ParseIP(h) != nil {
		return nil
	}
	if strings.Contains(h, "://") || strings.ContainsAny(h, "/:") {
		return bad("an address with a scheme, a port or a path")
	}
	if len(h) > 253 {
		return bad("longer than 253 characters")
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return bad("not a DNS name")
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return bad("not a DNS name (Latin letters, digits, '-' and '.')")
			}
		}
	}
	return nil
}
