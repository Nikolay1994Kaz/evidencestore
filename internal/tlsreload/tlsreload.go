// Package tlsreload — сертификат TLS из файлов PEM, сервера или клиента,
// который подхватывает их замену без перезапуска (P-475).
//
// http.Server, получив пути к файлам (ListenAndServeTLS), читает их один
// раз, при запуске, а сертификат продлевают, часто каждые 60–90 дней: без
// перезапуска сервер отдавал бы старый, пока тот не истечёт. Здесь сервер
// берёт сертификат у Cert.GetCertificate, а ListenAndServeTLS зовётся с
// пустыми путями: с путями net/http прочёл бы файлы сам и клиенту без имени
// сервера (SNI) отдавал бы прочитанное при запуске. Так же и в
// tls.Config.Certificates: сертификат оттуда сервер отдаёт клиенту без SNI,
// не спросив GetCertificate.
//
// Клиент берёт сертификат у Cert.GetClientCertificate. Его зовут только при
// установке соединения: продлённый сертификат идёт с ближайшего нового,
// а открытые прежним живут, пока их не закроет одна из сторон.
package tlsreload

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Every — как часто файлы сверяются с сертификатом в работе: при установке
// соединения, если с прошлой сверки прошло не меньше.
const Every = 10 * time.Second

// Options — что Cert делает, кроме чтения файлов.
type Options struct {
	// Check — проверка новой пары, уже разобранной, та же, что программа
	// делает при запуске: у esgate и esview — ключ не открыт всем
	// пользователям Windows, у сборщика — ещё и сертификат того же
	// источника. Пара, её не прошедшая, в работу не идёт. При запуске её
	// делает сама программа, до Load или после. nil — без неё.
	Check func(next *tls.Certificate) error
	// Log — куда писать о замене и о том, почему она не принята; nil — никуда.
	Log *slog.Logger
	// Now — часы; nil — time.Now.
	Now func() time.Time
}

// Cert — сертификат и ключ из файлов. Соединение получает пару,
// прочитанную последней удачно. Не чаще раза в Every файлы читаются снова;
// изменились — новая пара проверяется, как при запуске, и идёт в работу.
// Файл не прочитался, ключ не от сертификата, проверка не пройдена — в работе
// остаётся прежняя пара, причина — в журнал (строка на каждую новую причину),
// а попытка повторяется при следующей сверке, даже если файлы с прошлой
// неудачи не менялись: проверка смотрит не только на байты (права на файл).
type Cert struct {
	certFile, keyFile string
	opts              Options

	cur atomic.Pointer[tls.Certificate] // пара в работе

	mu      sync.Mutex           // сверка: её ведёт одно соединение
	next    time.Time            // следующая сверка — не раньше
	sum     [2][sha256.Size]byte // хэши файлов пары в работе
	lastErr string               // причина последнего отказа, уже записанная; "" — отказа нет
}

// Load читает пару, как tls.LoadX509KeyPair; ошибка — программа не
// запускается.
func Load(certFile, keyFile string, opts Options) (*Cert, error) {
	if opts.Log == nil {
		opts.Log = slog.New(slog.DiscardHandler)
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	c := &Cert{certFile: certFile, keyFile: keyFile, opts: opts}
	certPEM, keyPEM, err := c.read()
	if err != nil {
		return nil, err
	}
	cert, err := c.parse(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	c.cur.Store(cert)
	c.sum = sums(certPEM, keyPEM)
	c.next = opts.Now().Add(Every)
	return c, nil
}

// GetCertificate — для tls.Config.GetCertificate сервера: пара в работе, а
// если подошёл срок сверки — сначала сверка.
func (c *Cert) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c.sweep()
	return c.cur.Load(), nil
}

// GetClientCertificate — для tls.Config.GetClientCertificate клиента: то
// же, что GetCertificate.
func (c *Cert) GetClientCertificate(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	c.sweep()
	return c.cur.Load(), nil
}

// Current — пара в работе, без сверки.
func (c *Cert) Current() *tls.Certificate { return c.cur.Load() }

// sweep сверяет файлы с парой в работе, если подошёл срок. Сверку ведёт одно
// соединение; пришедшие в это время её не ждут и получают пару в работе.
func (c *Cert) sweep() {
	if !c.mu.TryLock() {
		return
	}
	defer c.mu.Unlock()
	now := c.opts.Now()
	if now.Before(c.next) {
		return
	}
	c.next = now.Add(Every)
	replaced, err := c.replace()
	switch {
	case err != nil:
		if err.Error() != c.lastErr {
			c.opts.Log.Warn("TLS certificate not reloaded: the previous one stays in use", "cert", c.certFile, "err", err)
		}
		c.lastErr = err.Error()
	case replaced:
		c.lastErr = ""
		c.opts.Log.Info("TLS certificate reloaded", describe(c.certFile, c.cur.Load())...)
	case c.lastErr != "":
		c.lastErr = ""
		c.opts.Log.Info("TLS certificate files read again: the certificate in use did not change", "cert", c.certFile)
	}
}

// replace читает файлы и, если они не те, что у пары в работе, ставит в
// работу новую пару; replaced — поставлена.
func (c *Cert) replace() (replaced bool, err error) {
	certPEM, keyPEM, err := c.read()
	if err != nil {
		return false, err
	}
	sum := sums(certPEM, keyPEM)
	if sum == c.sum {
		return false, nil
	}
	cert, err := c.parse(certPEM, keyPEM)
	if err != nil {
		return false, err
	}
	if c.opts.Check != nil {
		if err := c.opts.Check(cert); err != nil {
			return false, err
		}
	}
	c.cur.Store(cert)
	c.sum = sum
	return true, nil
}

// read — содержимое обоих файлов.
func (c *Cert) read() (certPEM, keyPEM []byte, err error) {
	if certPEM, err = os.ReadFile(c.certFile); err != nil {
		return nil, nil, err
	}
	if keyPEM, err = os.ReadFile(c.keyFile); err != nil {
		return nil, nil, err
	}
	return certPEM, keyPEM, nil
}

// parse — пара из PEM, как у tls.LoadX509KeyPair, с именами файлов в ошибке.
func (c *Cert) parse(certPEM, keyPEM []byte) (*tls.Certificate, error) {
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("%s, %s: %w", c.certFile, c.keyFile, err)
	}
	return &cert, nil
}

// sums — хэши файлов пары: по ним сверка узнаёт, что файлы заменили. Время
// изменения ненадёжно: cp -p и распаковка архива ставят файлу время
// исходного, а на части файловых систем оно с точностью до секунды.
func sums(certPEM, keyPEM []byte) [2][sha256.Size]byte {
	return [2][sha256.Size]byte{sha256.Sum256(certPEM), sha256.Sum256(keyPEM)}
}

// describe — что о новой паре сказать в журнале: имена и срок сертификата.
func describe(file string, cert *tls.Certificate) []any {
	attrs := []any{"cert", file}
	leaf := cert.Leaf
	if leaf == nil { // GODEBUG x509keypairleaf=0
		var err error
		if leaf, err = x509.ParseCertificate(cert.Certificate[0]); err != nil {
			return attrs
		}
	}
	names := slices.Clone(leaf.DNSNames)
	for _, ip := range leaf.IPAddresses {
		names = append(names, ip.String())
	}
	return append(attrs, "names", strings.Join(names, ","), "not_after", leaf.NotAfter.UTC())
}
