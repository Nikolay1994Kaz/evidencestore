package pgwire

// Вход: чего клиент не делает по просьбе того, кто отвечает вместо сервера
// (P-465). Сервер здесь — заглушка на другом конце net.Pipe.

import (
	"bufio"
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// from — соединение, у которого другой конец назван адресом remote.
type from struct {
	net.Conn
	remote net.Addr
}

func (c from) RemoteAddr() net.Addr { return c.remote }

var (
	far      = &net.TCPAddr{IP: net.IPv4(10, 0, 0, 7), Port: 5432}
	loopback = &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5432}
)

// login — вход клиента с паролем secret по соединению с адресом remote;
// server играет сервер: next читает очередное сообщение клиента (тип и тело;
// тип 0 — клиент закрыл соединение), send пишет сообщение сервера.
func login(t *testing.T, remote net.Addr, server func(next func() (byte, []byte), send func(typ byte, body ...byte))) error {
	t.Helper()
	client, srv := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer srv.Close()
		srv.SetDeadline(time.Now().Add(10 * time.Second))
		var n [4]byte
		io.ReadFull(srv, n[:]) // стартовое сообщение
		io.CopyN(io.Discard, srv, int64(binary.BigEndian.Uint32(n[:]))-4)
		server(func() (byte, []byte) {
			var head [5]byte
			if _, err := io.ReadFull(srv, head[:]); err != nil {
				return 0, nil
			}
			body := make([]byte, binary.BigEndian.Uint32(head[1:])-4)
			io.ReadFull(srv, body)
			return head[0], body
		}, func(typ byte, body ...byte) { srv.Write(msg(typ, body...)) })
	}()
	c := &Conn{nc: from{client, remote}, r: bufio.NewReader(client), params: map[string]string{}}
	client.SetDeadline(time.Now().Add(10 * time.Second))
	err := c.startup(Config{User: "u", Database: "d", Password: "secret"})
	client.Close()
	<-done
	return err
}

// auth — тело сообщения сервера о входе: код и то, что за ним.
func auth(code byte, rest string) []byte { return append([]byte{0, 0, 0, code}, rest...) }

// Пароль открытым текстом уходит только туда, где его не прочесть по пути.
func TestClearTextPasswordStaysOffTheOpenNetwork(t *testing.T) {
	for _, tc := range []struct {
		name   string
		remote net.Addr
		sent   bool
	}{
		{"another host, no TLS", far, false},
		{"another host over IPv6, no TLS", &net.TCPAddr{IP: net.ParseIP("2001:db8::7")}, false},
		{"not a network this client knows", nil, false},
		{"this host", loopback, true},
		{"this host over IPv6", &net.TCPAddr{IP: net.IPv6loopback}, true},
		{"a unix socket", &net.UnixAddr{Name: "/var/run/postgresql/.s.PGSQL.5432", Net: "unix"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got []byte
			err := login(t, tc.remote, func(next func() (byte, []byte), send func(byte, ...byte)) {
				send('R', auth(3, "")...)
				if typ, body := next(); typ == 'p' {
					got = body
					send('R', auth(0, "")...)
					send('Z', 'I')
				}
			})
			if tc.sent {
				if err != nil || string(got) != "secret\x00" {
					t.Fatalf("the password did not go: %q, %v", got, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "clear text") || got != nil {
				t.Fatalf("the password went over an open network: %q, %v", got, err)
			}
		})
	}
	// Шифрованное соединение — тоже можно: его не прочесть.
	if c := (&Conn{nc: tls.Client(from{nil, far}, &tls.Config{})}); !c.private() {
		t.Error("a TLS connection to another host is taken for an open one")
	}
	// MD5 и SCRAM пароля по сети не несут: им сеть не важна.
	var got []byte
	err := login(t, far, func(next func() (byte, []byte), send func(byte, ...byte)) {
		send('R', append(auth(5, ""), 1, 2, 3, 4)...)
		if typ, body := next(); typ == 'p' {
			got = body
			send('R', auth(0, "")...)
			send('Z', 'I')
		}
	})
	if err != nil || !strings.HasPrefix(string(got), "md5") || strings.Contains(string(got), "secret") {
		t.Fatalf("MD5 to another host: %q, %v", got, err)
	}
}

// scramServer — сервер SCRAM, знающий пароль password: отвечает на первое
// сообщение клиента и возвращает свою подпись под обменом.
func scramServer(t *testing.T, password string, next func() (byte, []byte), send func(byte, ...byte)) (signature string) {
	t.Helper()
	send('R', auth(10, "SCRAM-SHA-256\x00\x00")...)
	typ, body := next()
	_, first, ok := strings.Cut(string(body), "n,,") // механизм, длина, «n,,» и само сообщение
	if typ != 'p' || !ok {
		t.Errorf("client-first: %q %q", typ, body)
		return ""
	}
	_, nonce, _ := strings.Cut(first, "r=")
	salt := []byte("0123456789abcdef")
	serverFirst := "r=" + nonce + "srv,s=" + base64.StdEncoding.EncodeToString(salt) + ",i=4096"
	send('R', auth(11, serverFirst)...)
	typ, body = next()
	final, _, ok := strings.Cut(string(body), ",p=")
	if typ != 'p' || !ok {
		t.Errorf("client-final: %q %q", typ, body)
		return ""
	}
	salted, err := pbkdf2.Key(sha256.New, password, salt, 4096, sha256.Size)
	if err != nil {
		t.Error(err)
	}
	return base64.StdEncoding.EncodeToString(mac(mac(salted, "Server Key"), first+","+serverFirst+","+final))
}

// SCRAM проверяет и сервер: вход принят только после его подписи.
func TestScramLoginNeedsTheServerSignature(t *testing.T) {
	ok := func(send func(byte, ...byte)) {
		send('R', auth(0, "")...)
		send('Z', 'I')
	}
	for _, tc := range []struct {
		name   string
		server func(next func() (byte, []byte), send func(byte, ...byte))
		want   string // "" — вход принят
	}{
		{"the server knows the password", func(next func() (byte, []byte), send func(byte, ...byte)) {
			send('R', auth(12, "v="+scramServer(t, "secret", next, send))...)
			ok(send)
		}, ""},
		{"accepted right after the client's first message", func(next func() (byte, []byte), send func(byte, ...byte)) {
			send('R', auth(10, "SCRAM-SHA-256\x00\x00")...)
			next()
			ok(send)
		}, "in the middle of SCRAM"},
		{"accepted after the client's proof, without the signature", func(next func() (byte, []byte), send func(byte, ...byte)) {
			scramServer(t, "secret", next, send)
			ok(send)
		}, "in the middle of SCRAM"},
		{"the signature of a server with another password", func(next func() (byte, []byte), send func(byte, ...byte)) {
			send('R', auth(12, "v="+scramServer(t, "guess", next, send))...)
			ok(send)
		}, "does not know the password"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := login(t, far, tc.server)
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("error %v, want %q", err, tc.want)
			}
		})
	}
	// Вход без пароля (trust) и после MD5 подписи не ждёт: её там нет.
	if err := login(t, far, func(next func() (byte, []byte), send func(byte, ...byte)) { ok(send) }); err != nil {
		t.Fatalf("a login without a password: %v", err)
	}
}

// Число итераций называет сервер, а считает клиент: больше предела — отказ
// сразу, без счёта.
func TestScramIterationLimit(t *testing.T) {
	s, _ := newScram("p", []byte("abc"))
	s.first()
	began := time.Now()
	_, err := s.final([]byte("r=abcd,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=10000001"))
	if err == nil || !strings.Contains(err.Error(), "10000001 SCRAM iterations") {
		t.Fatalf("10 000 001 iterations: %v", err)
	}
	if took := time.Since(began); took > time.Second {
		t.Fatalf("the refusal took %s: the iterations were counted first", took)
	}
	if _, err := s.final([]byte("r=abcd,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=2147483647")); err == nil {
		t.Fatal("two milliard iterations were taken")
	}
	if _, err := s.final([]byte("r=abcd,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=100000")); err != nil {
		t.Fatalf("100 000 iterations: %v", err)
	}
}
