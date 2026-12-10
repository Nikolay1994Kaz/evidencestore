package pgwire

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// Вектор RFC 7677, раздел 3: пользователь user, пароль pencil.
func TestScramRFC7677(t *testing.T) {
	s, err := newScram("pencil", []byte("rOprNGfwEbeRWgbNEkqO"))
	if err != nil {
		t.Fatal(err)
	}
	s.user = "user"
	if got := string(s.first()); got != "n,,n=user,r=rOprNGfwEbeRWgbNEkqO" {
		t.Fatalf("client-first: %s", got)
	}
	final, err := s.final([]byte("r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096"))
	if err != nil {
		t.Fatal(err)
	}
	want := "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="
	if string(final) != want {
		t.Fatalf("client-final:\n got %s\nwant %s", final, want)
	}
	if err := s.verify([]byte("v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=")); err != nil {
		t.Fatal(err)
	}
	// Сервер без пароля сложить подпись не может: чужая подпись — отказ.
	if err := s.verify([]byte("v=7rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=")); err == nil {
		t.Fatal("a wrong server signature passed")
	}
}

func TestScramRefusesBadServerFirst(t *testing.T) {
	for _, first := range []string{
		"r=other,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096", // nonce не продолжает наш
		"r=abc,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096",   // сервер не добавил своей части
		"r=abcd,s=,i=4096",                          // нет соли
		"r=abcd,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=0",     // нет итераций
	} {
		s, _ := newScram("p", []byte("abc"))
		s.first()
		if _, err := s.final([]byte(first)); err == nil {
			t.Errorf("accepted %q", first)
		}
	}
}

func TestParseDSN(t *testing.T) {
	c, err := ParseDSN("host=/tmp/sock port=5433 user=tap dbname=shop application_name='es tap' replication=database")
	if err != nil {
		t.Fatal(err)
	}
	if c.Network != "unix" || c.Address != "/tmp/sock/.s.PGSQL.5433" || c.User != "tap" || c.Database != "shop" || c.AppName != "es tap" || !c.Replication {
		t.Fatalf("%+v", c)
	}
	c, err = ParseDSN(`host=db.example user=u password='a b\'c' sslmode=verify-full`)
	if err != nil {
		t.Fatal(err)
	}
	if c.Network != "tcp" || c.Address != "db.example:5432" || c.Host != "db.example" || c.Password != "a b'c" || c.Database != "u" {
		t.Fatalf("%+v", c)
	}
	for _, bad := range []string{"user=u sslmode=prefer", "host=h", "user=u port=x", "user=u nope=1", "user=u password='x"} {
		if _, err := ParseDSN(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestLSN(t *testing.T) {
	l, err := ParseLSN("16/B374D848")
	if err != nil || l != 0x16B374D848 || l.String() != "16/B374D848" {
		t.Fatalf("%v %x %s", err, uint64(l), l)
	}
	for _, bad := range []string{"", "16", "x/1", "1/100000000"} {
		if _, err := ParseLSN(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestLiteralAndIdent(t *testing.T) {
	if Literal("it's") != "'it''s'" || Ident(`a"b`) != `"a""b"` {
		t.Fatal(Literal("it's"), Ident(`a"b`))
	}
	// С чертой — E'…' и черта удвоена: литерал не зависит от
	// standard_conforming_strings (P-256). Как его читает база — TestLive.
	if got := Literal(`x\`); got != ` E'x\\'` {
		t.Fatal(got)
	}
	if got := Literal(`a\'b`); got != ` E'a\\''b'` {
		t.Fatal(got)
	}
}

// В команде репликации значения — в её кавычках, без E'…': черта там не
// особый знак. Как её читает база — TestLive (публикация с чертой в имени).
func TestReplicationCommandQuotesForItsGrammar(t *testing.T) {
	got, err := replicationCommand("s", 0, []string{"proto_version", "1", "publication_names", `pub\it's`})
	if err != nil || got != `START_REPLICATION SLOT "s" LOGICAL 0/0 ("proto_version" '1', "publication_names" 'pub\it''s')` {
		t.Fatal(got, err)
	}
	if _, err := replicationCommand("s", 0, []string{"odd"}); err == nil {
		t.Fatal("an odd number of options")
	}
}

// По тяжести решают (FATAL на COMMIT — исход неизвестен), а S переводится по
// lc_messages сервера: берётся V, тяжесть без перевода (R1 заход 3).
func TestParseErrorTakesTheUntranslatedSeverity(t *testing.T) {
	e := parseError([]byte("SВАЖНО\x00VFATAL\x00C57P01\x00Mзавершение\x00\x00"))
	if e.Severity != "FATAL" || e.Code != "57P01" {
		t.Fatalf("%+v", e)
	}
}

func TestParseError(t *testing.T) {
	e := parseError([]byte("SERROR\x00C42501\x00Mpermission denied\x00Hask\x00\x00"))
	if e.Code != "42501" || e.Message != "permission denied" || e.Hint != "ask" || !strings.Contains(e.Error(), "42501") {
		t.Fatalf("%+v", e)
	}
}

func TestRows(t *testing.T) {
	cols, err := parseRowDescription(append([]byte{0, 1, 'a', 0}, make([]byte, 18)...))
	if err != nil || len(cols) != 1 || cols[0] != "a" {
		t.Fatal(cols, err)
	}
	row, err := parseDataRow([]byte{0, 2, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 2, 'o', 'k'})
	if err != nil || row[0] != nil || *row[1] != "ok" {
		t.Fatal(row, err)
	}
	if _, err := parseDataRow([]byte{0, 1, 0, 0, 0, 9, 'x'}); err == nil {
		t.Fatal("a truncated row passed")
	}
}

// Вход по TLS не удался: Dial возвращает ошибку и закрывает соединение.
// Сервер здесь — заглушка: читает SSLRequest и отвечает, как сказано в reply
// ("" — рвёт соединение молча). До исправления P-231 каждый из путей ронял
// процесс: отложенное закрытие шло по nil.
func TestDialTLSFailureIsAnError(t *testing.T) {
	for _, tc := range []struct{ name, reply, dsn, want string }{
		{"the server has TLS off", "N", "sslmode=require", "refused TLS"},
		{"the server drops the connection", "", "sslmode=require", "EOF"},
		{"no root file", "S", "sslmode=verify-full sslrootcert=/nonexistent/root.crt", "sslrootcert"},
		{"not a TLS server", "Sthis is not a TLS handshake", "sslmode=require", "pgwire: TLS"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			closed := make(chan struct{}) // заглушка увидела конец соединения
			go func() {
				defer close(closed)
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				var req [8]byte
				if _, err := io.ReadFull(c, req[:]); err != nil || tc.reply == "" {
					return
				}
				c.Write([]byte(tc.reply))
				io.Copy(io.Discard, c) // до тех пор, пока клиент не закроет соединение
			}()
			cfg, err := ParseDSN(fmt.Sprintf("host=127.0.0.1 port=%d user=u dbname=d %s", ln.Addr().(*net.TCPAddr).Port, tc.dsn))
			if err != nil {
				t.Fatal(err)
			}
			c, err := Dial(context.Background(), cfg)
			if err == nil {
				c.Close()
				t.Fatal("connected")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q, expected one with %q", err, tc.want)
			}
			select {
			case <-closed:
			case <-time.After(5 * time.Second):
				t.Fatal("the connection was left open")
			}
		})
	}
}

// Отмена запроса идёт новым соединением; TLS на нём не удался — Cancel
// возвращает ошибку и закрывает соединение, а не роняет процесс: таймер
// MCP-сервера после неудачной отмены закрывает соединение с запросом сам.
func TestCancelTLSFailureIsAnError(t *testing.T) {
	for _, tc := range []struct{ name, reply, want string }{
		{"the server has TLS off", "N", "refused TLS"},
		{"the server drops the connection", "", "EOF"},
		{"not a TLS server", "Sthis is not a TLS handshake", "pgwire: TLS"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			closed := make(chan struct{}) // заглушка увидела конец соединения
			go func() {
				defer close(closed)
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				var req [8]byte
				if _, err := io.ReadFull(c, req[:]); err != nil || tc.reply == "" {
					return
				}
				c.Write([]byte(tc.reply))
				io.Copy(io.Discard, c)
			}()
			cfg, err := ParseDSN(fmt.Sprintf("host=127.0.0.1 port=%d user=u dbname=d sslmode=require", ln.Addr().(*net.TCPAddr).Port))
			if err != nil {
				t.Fatal(err)
			}
			c := &Conn{cfg: cfg, pid: 7, secret: 9}
			err = c.Cancel()
			if err == nil {
				t.Fatal("no error")
			}
			if !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "cancel") {
				t.Fatalf("error %q, expected a cancel error with %q", err, tc.want)
			}
			select {
			case <-closed:
			case <-time.After(5 * time.Second):
				t.Fatal("the connection was left open")
			}
		})
	}
	// Сервер не дал ключа отмены — просить нечем.
	if err := (&Conn{}).Cancel(); err == nil {
		t.Fatal("cancelled without a key")
	}
}

// msg — сообщение сервера: тип, длина, тело.
func msg(typ byte, body ...byte) []byte {
	return append([]byte{typ, 0, 0, 0, byte(len(body) + 4)}, body...)
}

// Пачка уходит одной записью: на каждую команду Parse, Bind, Describe,
// Execute, в конце один Sync. Ответ разбирается по командам; после ошибки
// сервер пропускает остальное, и состояние транзакции — из ReadyForQuery.
func TestPipelineFramesAndAnswers(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan string, 1) // типы сообщений пачки, как их прочла заглушка
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var n [4]byte
		io.ReadFull(c, n[:]) // стартовое сообщение
		io.CopyN(io.Discard, c, int64(n[0])<<24|int64(n[1])<<16|int64(n[2])<<8|int64(n[3])-4)
		c.Write(append(msg('R', 0, 0, 0, 0), msg('Z', 'I')...)) // вход без пароля
		var types []byte
		for {
			var head [5]byte
			if _, err := io.ReadFull(c, head[:]); err != nil {
				return
			}
			body := make([]byte, int(head[1])<<24|int(head[2])<<16|int(head[3])<<8|int(head[4])-4)
			io.ReadFull(c, body)
			types = append(types, head[0])
			if head[0] == 'P' && !strings.Contains(string(body), "SELECT") {
				types = append(types, '?') // Parse без текста команды
			}
			if head[0] == 'S' {
				break
			}
		}
		got <- string(types)
		var answer []byte
		answer = append(answer, msg('1')...)
		answer = append(answer, msg('2')...)
		answer = append(answer, msg('T', append([]byte{0, 1, 'a', 0}, make([]byte, 18)...)...)...)
		answer = append(answer, msg('D', 0, 1, 0, 0, 0, 1, '7')...)
		answer = append(answer, msg('C', []byte("SELECT 1\x00")...)...)
		answer = append(answer, msg('E', []byte("SERROR\x00C42601\x00Mcannot insert multiple commands into a prepared statement\x00\x00")...)...)
		answer = append(answer, msg('Z', 'E')...)
		c.Write(answer)
		io.Copy(io.Discard, c)
	}()
	cfg, err := ParseDSN(fmt.Sprintf("host=127.0.0.1 port=%d user=u dbname=d", ln.Addr().(*net.TCPAddr).Port))
	if err != nil {
		t.Fatal(err)
	}
	c, err := Dial(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if c.TxStatus() != TxIdle {
		t.Fatalf("after the start: %c", c.TxStatus())
	}
	res, err := c.Pipeline([]string{"SELECT 7 AS a", "SELECT 1; SELECT 2"}, nil)
	if types := <-got; types != "PBDEPBDES" {
		t.Fatalf("the pipeline went as %q", types)
	}
	var pg *PgError
	if !errors.As(err, &pg) || pg.Code != "42601" || len(res) != 1 || res[0].Columns[0] != "a" || *res[0].Rows[0][0] != "7" || res[0].Tag != "SELECT 1" {
		t.Fatalf("%+v %v", res, err)
	}
	if c.TxStatus() != TxFailed {
		t.Fatalf("after the error: %c", c.TxStatus())
	}
	if _, err := c.Pipeline([]string{"SELECT 1\x00"}, nil); err == nil {
		t.Fatal("a zero byte went through")
	}
}

// Через пулер (Config.Pooler) при входе идут только пользователь, база,
// client_encoding и application_name: остальное PgBouncer отвергает
// («unsupported startup parameter») или молча выбрасывает. Прямое соединение
// шлёт и вид текста значений, и Params.
func TestStartupParametersThroughAPooler(t *testing.T) {
	login := func(cfg Config) string {
		t.Helper()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		got := make(chan string, 1)
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			var n [4]byte
			if _, err := io.ReadFull(c, n[:]); err != nil {
				return
			}
			body := make([]byte, int(n[0])<<24|int(n[1])<<16|int(n[2])<<8|int(n[3])-4)
			if _, err := io.ReadFull(c, body); err != nil {
				return
			}
			got <- strings.ReplaceAll(string(body[4:]), "\x00", " ")
			c.Write(append(msg('R', 0, 0, 0, 0), msg('Z', 'I')...)) // AuthenticationOk, ReadyForQuery
		}()
		cfg.Network, cfg.Address, cfg.User, cfg.Database, cfg.AppName = "tcp", ln.Addr().String(), "bot", "shop", "esmcp/bot"
		cfg.Params = map[string]string{"statement_timeout": "65000"}
		c, err := Dial(context.Background(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		c.nc.Close()
		return <-got
	}
	if got := login(Config{Pooler: true}); got != "user bot database shop client_encoding UTF8 application_name esmcp/bot  " {
		t.Errorf("through a pooler: %q", got)
	}
	direct := login(Config{})
	for _, want := range []string{"DateStyle ISO, YMD ", "extra_float_digits 3 ", "IntervalStyle postgres ", "array_nulls on ", "statement_timeout 65000 "} {
		if !strings.Contains(direct, want) {
			t.Errorf("a direct connection lacks %q: %q", want, direct)
		}
	}
}

// server — заглушка сервера: принимает вход без пароля, читает одну пачку до
// Sync и пишет answer.
func server(t *testing.T, answer func(w io.Writer)) Config {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var n [4]byte
		io.ReadFull(c, n[:]) // стартовое сообщение
		io.CopyN(io.Discard, c, int64(binary.BigEndian.Uint32(n[:]))-4)
		c.Write(append(msg('R', 0, 0, 0, 0), msg('Z', 'I')...)) // вход без пароля
		for {
			var head [5]byte
			if _, err := io.ReadFull(c, head[:]); err != nil {
				return
			}
			io.CopyN(io.Discard, c, int64(binary.BigEndian.Uint32(head[1:]))-4)
			if head[0] == 'S' {
				break
			}
		}
		w := bufio.NewWriterSize(c, 1<<20)
		answer(w)
		w.Flush()
		io.Copy(io.Discard, c)
	}()
	cfg, err := ParseDSN(fmt.Sprintf("host=127.0.0.1 port=%d user=u dbname=d", ln.Addr().(*net.TCPAddr).Port))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// rows пишет ответ команды: одна колонка, n строк со значением value (в
// первом знаке — номер строки по кругу), тег SELECT n.
func rows(w io.Writer, n int, value []byte) {
	w.Write(msg('1'))
	w.Write(msg('2'))
	w.Write(msg('T', append([]byte{0, 1, 'a', 0}, make([]byte, 18)...)...))
	row := []byte{'D', 0, 0, 0, 0, 0, 1, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(row[1:], uint32(4+2+4+len(value)))
	binary.BigEndian.PutUint32(row[7:], uint32(len(value)))
	row = append(row, value...)
	for i := 0; i < n; i++ {
		row[11] = byte('0' + i%10)
		w.Write(row)
	}
	w.Write(msg('C', []byte(fmt.Sprintf("SELECT %d\x00", n))...))
}

// Из ответа команды в память идёт не больше, чем просили: строк и байт
// (P-462). Строки сверх предела не занимают памяти и на время чтения.
func TestPipelineKeepsNoMoreThanAsked(t *testing.T) {
	const big, width = 200_000, 1000 // 200 МБ строк в ответе одной команды
	wide := bytes.Repeat([]byte("x"), width)
	line := 2 + 4 + width // длина сообщения со строкой
	cfg := server(t, func(w io.Writer) {
		rows(w, 5, []byte("x")) // 0: предел строк меньше ответа
		rows(w, 5, []byte("x")) // 1: предел строк — ровно ответ
		rows(w, big, wide)      // 2: ничего не держать
		rows(w, 5, wide)        // 3: предел байт — ровно две строки
		rows(w, 5, wide)        // 4: предел байт — на байт меньше двух строк
		rows(w, 5, wide)        // 5: и строк, и байт: раньше кончаются строки
		rows(w, 3, []byte("x")) // 6: без предела
		// 7: за строкой, которая не вошла (15 байт при пределе 14, из них 7
		// заняты), — короткая, и она бы вошла: не берётся и она.
		w.Write(msg('1'))
		w.Write(msg('2'))
		w.Write(msg('T', append([]byte{0, 1, 'a', 0}, make([]byte, 18)...)...))
		w.Write(msg('D', 0, 1, 0, 0, 0, 1, '0'))
		w.Write(msg('D', 0, 1, 0, 0, 0, 9, '1', '2', '3', '4', '5', '6', '7', '8', '9'))
		w.Write(msg('D', 0, 1, 0, 0, 0, 1, '2'))
		w.Write(msg('C', []byte("SELECT 3\x00")...))
		rows(w, 2, []byte("x")) // 8: ни байта, строк — сколько угодно
		rows(w, 2, []byte("x")) // 9: ни строки, байт — сколько угодно
		rows(w, 3, []byte("x")) // 10: предела для неё нет в списке
		w.Write(msg('Z', 'I'))
	})
	c, err := Dial(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	keep := []Keep{{Rows: 2, Bytes: -1}, {Rows: 5, Bytes: -1}, {}, {Rows: -1, Bytes: 2 * line}, {Rows: -1, Bytes: 2*line - 1},
		{Rows: 1, Bytes: 2 * line}, KeepAll, {Rows: -1, Bytes: 14}, {Rows: -1, Bytes: 0}, {Rows: 0, Bytes: -1}}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	res, err := c.Pipeline(make([]string, 11), keep)
	runtime.ReadMemStats(&after)
	if err != nil || len(res) != 11 {
		t.Fatalf("%d results, %v", len(res), err)
	}
	want := []struct {
		rows int
		more bool
		tag  string
	}{{2, true, "SELECT 5"}, {5, false, "SELECT 5"}, {0, true, fmt.Sprintf("SELECT %d", big)}, {2, true, "SELECT 5"}, {1, true, "SELECT 5"},
		{1, true, "SELECT 5"}, {3, false, "SELECT 3"}, {1, true, "SELECT 3"}, {0, true, "SELECT 2"}, {0, true, "SELECT 2"}, {3, false, "SELECT 3"}}
	for i, w := range want {
		r := res[i]
		if len(r.Rows) != w.rows || r.More != w.more || r.Tag != w.tag || len(r.Columns) != 1 {
			t.Errorf("statement %d: %d rows, more %v, tag %q; want %d, %v, %q", i, len(r.Rows), r.More, r.Tag, w.rows, w.more, w.tag)
		}
		for j, row := range r.Rows { // держатся первые строки, по порядку
			if len(row) != 1 || row[0] == nil || (*row[0])[0] != byte('0'+j) {
				t.Errorf("statement %d, row %d: %v", i, j, row)
			}
		}
	}
	if got := after.TotalAlloc - before.TotalAlloc; got > 20<<20 {
		t.Errorf("%d MiB allocated while reading an answer of which nothing is kept", got>>20)
	}
	if c.TxStatus() != TxIdle {
		t.Fatalf("after the pipeline: %c", c.TxStatus())
	}
}

// P-725: текст ошибки базы — не длиннее maxErrorText на поле. PostgreSQL
// повторяет в ошибке то, что ему дали, до 1 ГиБ, а ошибку держат дальше:
// ответ агенту, память сеанса. Обрез — по границе символа, с числом байт.
func TestPipelineErrorTextIsKeptClipped(t *testing.T) {
	long := strings.Repeat("ы", maxErrorText) // вдвое длиннее предела в байтах; предел — не на границе символа «ы» + 1
	e := parseError([]byte("SERROR\x00C22P02\x00Mx" + long + "\x00D" + long + "\x00H" + long + "\x00\x00"))
	for name, got := range map[string]string{"message": e.Message, "detail": e.Detail, "hint": e.Hint} {
		if len(got) > maxErrorText+80 || !utf8.ValidString(got) || !strings.Contains(got, "more bytes of the database's text are cut") {
			t.Errorf("%s: %d bytes, valid UTF-8 %v, ends %q", name, len(got), utf8.ValidString(got), got[max(0, len(got)-60):])
		}
	}
	if !strings.HasPrefix(e.Message, "xыыы") || !strings.Contains(e.Message, fmt.Sprintf("(%d more bytes", 1+len(long)-(maxErrorText-1))) {
		t.Errorf("the message: starts %q, ends %q", e.Message[:9], e.Message[len(e.Message)-60:])
	}
	short := strings.Repeat("a", maxErrorText)
	if e := parseError([]byte("SERROR\x00C22P02\x00M" + short + "\x00\x00")); e.Message != short || e.Code != "22P02" {
		t.Errorf("a text of exactly the limit was changed: %d bytes", len(e.Message))
	}
}

// P-724: по ответу видно, отдаёт ли команда строки клиенту. База описывает
// строки (RowDescription) и у SELECT без столбцов; у SELECT … INTO тег тоже
// «SELECT n», а описания нет (NoData). По этому esmcp узнаёт создание таблицы.
func TestPipelineSaysWhetherRowsWereDescribed(t *testing.T) {
	cfg := server(t, func(w io.Writer) {
		w.Write(msg('1')) // SELECT со столбцом
		w.Write(msg('2'))
		w.Write(msg('T', append([]byte{0, 1, 'a', 0}, make([]byte, 18)...)...))
		w.Write(msg('D', 0, 1, 0, 0, 0, 1, '7'))
		w.Write(msg('C', []byte("SELECT 1\x00")...))
		w.Write(msg('1')) // SELECT без столбцов: описание есть, столбцов нет
		w.Write(msg('2'))
		w.Write(msg('T', 0, 0))
		w.Write(msg('D', 0, 0))
		w.Write(msg('C', []byte("SELECT 1\x00")...))
		w.Write(msg('1')) // SELECT … INTO: строк клиенту нет
		w.Write(msg('2'))
		w.Write(msg('n'))
		w.Write(msg('C', []byte("SELECT 3\x00")...))
		w.Write(msg('1')) // UPDATE
		w.Write(msg('2'))
		w.Write(msg('n'))
		w.Write(msg('C', []byte("UPDATE 2\x00")...))
		w.Write(msg('Z', 'T'))
	})
	c, err := Dial(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	res, err := c.Pipeline([]string{"SELECT 7 AS a", "SELECT FROM t", "EXECUTE into_t", "UPDATE t SET a = 1"}, nil)
	if err != nil || len(res) != 4 {
		t.Fatalf("%+v %v", res, err)
	}
	for i, want := range []bool{true, true, false, false} {
		if res[i].Described != want {
			t.Errorf("answer %d (%s): described %v, want %v", i, res[i].Tag, res[i].Described, want)
		}
	}
}
