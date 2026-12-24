// Package pgwire — клиент протокола PostgreSQL (версия 3.0) в том объёме,
// который нужен сборщику изменений и MCP-серверу: подключение (unix-сокет или
// TCP, по желанию TLS), вход (trust, пароль, MD5, SCRAM-SHA-256), простой
// протокол запросов и поток логической репликации.
//
// ЗАЧЕМ СВОЙ. Как и с RFC 3161 (internal/tsa): у проекта нет зависимостей,
// кроме golang.org/x, а нужная часть протокола мала и описана в документации
// PostgreSQL («Frontend/Backend Protocol», «Streaming Replication Protocol»).
// Расширенного протокола (Parse/Bind), COPY и уведомлений здесь нет.
package pgwire

import (
	"bufio"
	"context"
	"crypto/md5"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Config — куда и кем подключаться.
type Config struct {
	Network  string // "unix" или "tcp"
	Address  string // путь сокета или host:port
	Host     string // имя сервера для проверки сертификата
	User     string
	Password string
	Database string
	AppName  string
	// Replication — соединение репликации (replication=database): по нему
	// идут IDENTIFY_SYSTEM и START_REPLICATION, обычные запросы тоже работают.
	Replication bool
	// SSLMode: "disable" (по умолчанию), "require" (шифрование без проверки
	// сертификата) или "verify-full" (проверка по SSLRootCert или системным корням).
	SSLMode     string
	SSLRootCert string
	Timeout     time.Duration // на подключение и вход; 0 — 15 с
	// Params — ещё параметры входа (имя → значение): они сильнее умолчаний
	// базы и роли, и DISCARD ALL возвращает к ним, а не к умолчаниям.
	Params map[string]string
	// Pooler — адрес ведёт к пулеру соединений (PgBouncer), а не к базе:
	// при входе идут только пользователь, база, client_encoding и
	// application_name. Остальное (DateStyle, extra_float_digits,
	// IntervalStyle, array_nulls, Params) пулер либо отвергает («unsupported
	// startup parameter»), либо молча выбрасывает, а в режиме по транзакциям
	// сеанса базы у клиента и нет: такие настройки ставит сам клиент в начале
	// каждой своей транзакции (SET LOCAL).
	Pooler bool
}

// ParseDSN разбирает строку вида "host=/var/run/postgresql port=5432 user=u
// dbname=d password=p sslmode=require application_name=x". Значение с
// пробелами — в одинарных кавычках. host, начинающийся с "/", — каталог
// unix-сокета. Пароля нет — берётся PGPASSWORD.
func ParseDSN(dsn string) (Config, error) {
	kv, err := splitDSN(dsn)
	if err != nil {
		return Config{}, err
	}
	host, port := "localhost", "5432"
	c := Config{SSLMode: "disable"}
	for k, v := range kv {
		switch k {
		case "host":
			host = v
		case "port":
			port = v
		case "user":
			c.User = v
		case "password":
			c.Password = v
		case "dbname":
			c.Database = v
		case "application_name":
			c.AppName = v
		case "sslmode":
			c.SSLMode = v
		case "sslrootcert":
			c.SSLRootCert = v
		case "replication":
			c.Replication = v == "database" || v == "true" || v == "1"
		default:
			return Config{}, fmt.Errorf("pgwire: unknown connection parameter %q", k)
		}
	}
	if _, err := strconv.ParseUint(port, 10, 16); err != nil {
		return Config{}, fmt.Errorf("pgwire: port %q is not a number", port)
	}
	if strings.HasPrefix(host, "/") {
		c.Network, c.Address = "unix", host+"/.s.PGSQL."+port
	} else {
		c.Network, c.Address, c.Host = "tcp", net.JoinHostPort(host, port), host
	}
	if c.User == "" {
		return Config{}, errors.New("pgwire: user is required")
	}
	if c.Database == "" {
		c.Database = c.User
	}
	if c.Password == "" {
		c.Password = os.Getenv("PGPASSWORD")
	}
	switch c.SSLMode {
	case "disable", "require", "verify-full":
	default:
		return Config{}, fmt.Errorf("pgwire: sslmode %q: use disable, require or verify-full", c.SSLMode)
	}
	return c, nil
}

// DSNPassword — пароль, названный в самой строке: PGPASSWORD не в счёт.
func DSNPassword(dsn string) string {
	kv, _ := splitDSN(dsn)
	return kv["password"]
}

func splitDSN(s string) (map[string]string, error) {
	out := map[string]string{}
	for i := 0; i < len(s); {
		for i < len(s) && s[i] == ' ' {
			i++
		}
		if i == len(s) {
			break
		}
		eq := strings.IndexByte(s[i:], '=')
		if eq <= 0 {
			return nil, fmt.Errorf("pgwire: connection string: expected key=value at %q", s[i:])
		}
		key := s[i : i+eq]
		i += eq + 1
		var val strings.Builder
		if i < len(s) && s[i] == '\'' {
			i++
			closed := false
			for i < len(s) {
				if s[i] == '\\' && i+1 < len(s) {
					val.WriteByte(s[i+1])
					i += 2
					continue
				}
				if s[i] == '\'' {
					closed = true
					i++
					break
				}
				val.WriteByte(s[i])
				i++
			}
			if !closed {
				return nil, fmt.Errorf("pgwire: connection string: unterminated quote in %s", key)
			}
		} else {
			for i < len(s) && s[i] != ' ' {
				val.WriteByte(s[i])
				i++
			}
		}
		out[key] = val.String()
	}
	return out, nil
}

// PgError — ошибка, которую прислал сервер.
type PgError struct {
	Severity, Code, Message, Detail, Hint string
	// Schema, Table, Column, Constraint — о чём ошибка, именами из справочника
	// базы, отдельно от текста (PostgreSQL 9.3+); есть не у всякой.
	Schema, Table, Column, Constraint string
}

func (e *PgError) Error() string {
	s := fmt.Sprintf("postgres: %s: %s (SQLSTATE %s)", e.Severity, e.Message, e.Code)
	if e.Detail != "" {
		s += "; " + e.Detail
	}
	return s
}

// ErrTimeout — за отведённое время сервер ничего не прислал (ReadReplication).
var ErrTimeout = errors.New("pgwire: no message within the timeout")

// maxMessage — предел одного сообщения сервера. Значение поля в PostgreSQL —
// до 1 ГиБ; больше сообщение быть не может.
const maxMessage = 1<<30 + 1<<20

// Conn — одно соединение. Не для одновременного использования из нескольких горутин.
type Conn struct {
	nc     net.Conn
	r      *bufio.Reader
	params map[string]string // ParameterStatus сервера
	stream bool              // идёт поток репликации (CopyBoth)
	tx     byte              // состояние транзакции из последнего ReadyForQuery (TxStatus)
	// cfg и ключ отмены (BackendKeyData) — для Cancel: после входа не меняются,
	// поэтому Cancel можно звать с другого потока.
	cfg         Config
	pid, secret uint32
}

// Dial подключается и проходит вход.
func Dial(ctx context.Context, cfg Config) (_ *Conn, err error) {
	if cfg.Timeout == 0 {
		cfg.Timeout = 15 * time.Second
	}
	d := net.Dialer{Timeout: cfg.Timeout}
	nc, err := d.DialContext(ctx, cfg.Network, cfg.Address)
	if err != nil {
		return nil, fmt.Errorf("pgwire: connect %s: %w", cfg.Address, err)
	}
	defer func() {
		if err != nil {
			nc.Close()
		}
	}()
	nc.SetDeadline(time.Now().Add(cfg.Timeout))
	if cfg.SSLMode == "require" || cfg.SSLMode == "verify-full" {
		// Отдельная переменная: при ошибке startTLS возвращает nil, а отложенное
		// закрытие выше должно закрыть исходное соединение.
		secured, err := startTLS(nc, cfg)
		if err != nil {
			return nil, err
		}
		nc = secured
	}
	c := &Conn{nc: nc, r: bufio.NewReaderSize(nc, 64<<10), params: map[string]string{}, cfg: cfg}
	if err := c.startup(cfg); err != nil {
		return nil, err
	}
	nc.SetDeadline(time.Time{})
	return c, nil
}

// private — пароль с этого соединения не прочесть по пути: оно шифровано
// (sslmode require и verify-full) или не выходит за пределы машины
// (unix-сокет, адрес петли).
func (c *Conn) private() bool {
	if _, ok := c.nc.(*tls.Conn); ok {
		return true
	}
	switch a := c.nc.RemoteAddr().(type) {
	case *net.UnixAddr:
		return true
	case *net.TCPAddr:
		return a.IP.IsLoopback()
	}
	return false
}

func startTLS(nc net.Conn, cfg Config) (net.Conn, error) {
	// SSLRequest: длина 8, код 80877103; ответ — один байт 'S' или 'N'.
	req := binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, 8), 80877103)
	if _, err := nc.Write(req); err != nil {
		return nil, err
	}
	var ans [1]byte
	if _, err := io.ReadFull(nc, ans[:]); err != nil {
		return nil, err
	}
	if ans[0] != 'S' {
		return nil, errors.New("pgwire: the server refused TLS (sslmode asks for it)")
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: cfg.Host}
	if cfg.SSLMode == "require" {
		tc.InsecureSkipVerify = true // «require» у PostgreSQL — шифрование без проверки сертификата
	} else if cfg.SSLRootCert != "" {
		pem, err := os.ReadFile(cfg.SSLRootCert)
		if err != nil {
			return nil, fmt.Errorf("pgwire: sslrootcert: %w", err)
		}
		tc.RootCAs = x509.NewCertPool()
		if !tc.RootCAs.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("pgwire: sslrootcert %s holds no certificate", cfg.SSLRootCert)
		}
	}
	conn := tls.Client(nc, tc)
	if err := conn.Handshake(); err != nil {
		return nil, fmt.Errorf("pgwire: TLS: %w", err)
	}
	return conn, nil
}

// TextParams — настройки, с которыми текст значений пишется и читается
// одинаково (startup): параметры входа любого соединения, а через пулер
// (Config.Pooler) — то, что клиент ставит себе сам в каждой транзакции.
var TextParams = [][2]string{{"DateStyle", "ISO, YMD"}, {"extra_float_digits", "3"}, {"IntervalStyle", "postgres"}, {"array_nulls", "on"}}

func (c *Conn) startup(cfg Config) error {
	body := binary.BigEndian.AppendUint32(nil, 196608) // протокол 3.0
	add := func(k, v string) { body = append(append(append(append(body, k...), 0), v...), 0) }
	add("user", cfg.User)
	add("database", cfg.Database)
	add("client_encoding", "UTF8")
	// Текст значений пишется и читается одинаково в любом сеансе, от умолчаний
	// базы и роли не зависит (параметры входа сильнее их, и DISCARD ALL
	// возвращает к ним): даты, числа, интервалы, массивы. Образы строк сборщик
	// получает текстом в своём сеансе, а откат читает их в своём: при
	// IntervalStyle = sql_standard у одного '-1 2:00:00' — это «−1 день −2 часа»,
	// у другого — «−1 день +2 часа»; при array_nulls = off '{NULL,a}' читается
	// со строкой "NULL" вместо NULL, и сверка после отката, сравнивая две
	// одинаково прочитанные стороны, этого не видит. Умолчания роли агент ставит
	// себе сам, базы — старые приложения (P-257).
	if !cfg.Pooler {
		for _, kv := range TextParams {
			add(kv[0], kv[1])
		}
		keys := make([]string, 0, len(cfg.Params))
		for k := range cfg.Params {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			add(k, cfg.Params[k])
		}
	}
	if cfg.AppName != "" {
		add("application_name", cfg.AppName)
	}
	if cfg.Replication {
		add("replication", "database")
	}
	body = append(body, 0)
	if _, err := c.nc.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(body)+4)), body...)); err != nil {
		return err
	}
	var scram *scramClient
	proved := false // сервер доказал SCRAM-подписью, что знает пароль
	for {
		typ, msg, err := c.read()
		if err != nil {
			return err
		}
		switch typ {
		case 'E':
			return parseError(msg)
		case 'R':
			if len(msg) < 4 {
				return errors.New("pgwire: short authentication message")
			}
			switch code := binary.BigEndian.Uint32(msg); code {
			case 0: // AuthenticationOk
				// SCRAM проверяет обе стороны, и «вход принят» посреди обмена, до
				// подписи сервера, говорит не сервер, знающий пароль, а тот, кто
				// встал вместо него (P-465).
				if scram != nil && !proved {
					return errors.New("pgwire: the server accepted the login in the middle of SCRAM, without proving that it knows the password: this is not the database server")
				}
			case 3: // пароль открытым текстом
				// По нешифрованной сети пароль прочтёт любой на пути, а просит
				// его в таком виде и тот, кто встал вместо сервера (P-465).
				if !c.private() {
					return errors.New("pgwire: the server asks for the password in clear text over an unencrypted connection: refused. " +
						"Use sslmode=require or verify-full, or scram-sha-256 on the server")
				}
				if err := c.send('p', append([]byte(cfg.Password), 0)); err != nil {
					return err
				}
			case 5: // MD5: "md5" + md5(md5(пароль+имя) + соль)
				if len(msg) < 8 {
					return errors.New("pgwire: short MD5 salt")
				}
				inner := md5.Sum([]byte(cfg.Password + cfg.User))
				outer := md5.Sum(append([]byte(hex.EncodeToString(inner[:])), msg[4:8]...))
				if err := c.send('p', append([]byte("md5"+hex.EncodeToString(outer[:])), 0)); err != nil {
					return err
				}
			case 10: // SASL: список механизмов
				if !strings.Contains("\x00"+string(msg[4:]), "\x00SCRAM-SHA-256\x00") {
					return errors.New("pgwire: the server offers no SCRAM-SHA-256")
				}
				if scram, err = newScram(cfg.Password, nil); err != nil {
					return err
				}
				first := scram.first()
				p := append([]byte("SCRAM-SHA-256\x00"), binary.BigEndian.AppendUint32(nil, uint32(len(first)))...)
				if err := c.send('p', append(p, first...)); err != nil {
					return err
				}
			case 11: // SASLContinue
				if scram == nil {
					return errors.New("pgwire: SASL continue without a start")
				}
				final, err := scram.final(msg[4:])
				if err != nil {
					return err
				}
				if err := c.send('p', final); err != nil {
					return err
				}
			case 12: // SASLFinal: подпись сервера
				if scram == nil {
					return errors.New("pgwire: SASL final without a start")
				}
				if err := scram.verify(msg[4:]); err != nil {
					return err
				}
				proved = true
			default:
				return fmt.Errorf("pgwire: authentication method %d is not supported", code)
			}
		case 'S':
			if k, v, ok := strings.Cut(strings.TrimRight(string(msg), "\x00"), "\x00"); ok {
				c.params[k] = v
			}
		case 'K': // BackendKeyData: номер процесса сервера и ключ для запроса отмены
			if len(msg) >= 8 {
				c.pid, c.secret = binary.BigEndian.Uint32(msg), binary.BigEndian.Uint32(msg[4:])
			}
		case 'N':
		case 'Z':
			c.ready(msg)
			return nil
		default:
			return fmt.Errorf("pgwire: unexpected message %q during startup", typ)
		}
	}
}

// Cancel просит сервер прервать запрос, который сейчас идёт по этому
// соединению (CancelRequest по отдельному соединению, как делает psql по
// Ctrl-C). Единственный метод, который можно звать с другого потока, пока
// Query ждёт ответа: Query тогда вернёт ошибку сервера 57014. Запрос уже
// кончился — отмена ничего не делает. Ответа на неё сервер не даёт: nil —
// просьба дошла, а не «запрос прерван».
func (c *Conn) Cancel() error {
	if c.pid == 0 {
		return errors.New("pgwire: the server gave no key to cancel with")
	}
	const wait = 5 * time.Second
	d := net.Dialer{Timeout: wait}
	nc, err := d.Dial(c.cfg.Network, c.cfg.Address)
	if err != nil {
		return fmt.Errorf("pgwire: cancel: %w", err)
	}
	defer func() { nc.Close() }()
	nc.SetDeadline(time.Now().Add(wait))
	if c.cfg.SSLMode == "require" || c.cfg.SSLMode == "verify-full" {
		// Ключ отмены — по тому же шифрованию, что и само соединение. Отдельная
		// переменная: при ошибке startTLS возвращает nil, а отложенное закрытие
		// выше должно закрыть исходное соединение (как в Dial, P-231).
		secured, err := startTLS(nc, c.cfg)
		if err != nil {
			return fmt.Errorf("pgwire: cancel: %w", err)
		}
		nc = secured
	}
	req := binary.BigEndian.AppendUint32(nil, 16)
	req = binary.BigEndian.AppendUint32(req, 80877102) // код CancelRequest
	req = binary.BigEndian.AppendUint32(req, c.pid)
	req = binary.BigEndian.AppendUint32(req, c.secret)
	if _, err := nc.Write(req); err != nil {
		return fmt.Errorf("pgwire: cancel: %w", err)
	}
	// Сервер молча закрывает соединение, когда просьба обработана.
	io.Copy(io.Discard, nc)
	return nil
}

// Param — значение параметра сервера из ParameterStatus (server_version и т. п.).
func (c *Conn) Param(name string) string { return c.params[name] }

// Close прощается с сервером и закрывает соединение.
func (c *Conn) Close() error {
	if !c.stream {
		c.nc.SetWriteDeadline(time.Now().Add(time.Second))
		c.send('X', nil)
	}
	return c.nc.Close()
}

func (c *Conn) send(typ byte, body []byte) error {
	_, err := c.nc.Write(frame(make([]byte, 0, 5+len(body)), typ, body))
	return err
}

// frame дописывает к buf сообщение клиента: тип, длина, тело.
func frame(buf []byte, typ byte, body []byte) []byte {
	buf = append(buf, typ)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(body)+4))
	return append(buf, body...)
}

func (c *Conn) read() (byte, []byte, error) {
	typ, n, err := c.head()
	if err != nil {
		return 0, nil, err
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(c.r, body); err != nil {
		return 0, nil, err
	}
	return typ, body, nil
}

// head — тип следующего сообщения сервера и длина его тела; тело ещё в
// соединении: его читают (read) или пропускают, не занимая под него память.
func (c *Conn) head() (typ byte, n int, err error) {
	var head [5]byte
	if _, err := io.ReadFull(c.r, head[:]); err != nil {
		return 0, 0, err
	}
	size := binary.BigEndian.Uint32(head[1:])
	if size < 4 || size > maxMessage {
		return 0, 0, fmt.Errorf("pgwire: message %q of %d bytes", head[0], size)
	}
	return head[0], int(size - 4), nil
}

func parseError(msg []byte) *PgError {
	e := &PgError{}
	for len(msg) > 1 {
		end := 1
		for end < len(msg) && msg[end] != 0 {
			end++
		}
		val := string(msg[1:end])
		switch msg[0] {
		case 'S':
			if e.Severity == "" {
				e.Severity = val
			}
		case 'V':
			// Тяжесть без перевода (PostgreSQL 9.6+): S переводится по
			// lc_messages сервера, а по тяжести решают (FATAL на COMMIT).
			e.Severity = val
		case 'C':
			e.Code = val
		case 'M':
			e.Message = clipText(val)
		case 'D':
			e.Detail = clipText(val)
		case 'H':
			e.Hint = clipText(val)
		case 's':
			e.Schema = nameOf(val)
		case 't':
			e.Table = nameOf(val)
		case 'c':
			e.Column = nameOf(val)
		case 'n':
			e.Constraint = nameOf(val)
		}
		if end >= len(msg) {
			break
		}
		msg = msg[end+1:]
	}
	return e
}

// maxErrorText — сколько байт текста ошибки базы (сообщение, подробности,
// подсказка — каждого) остаётся у клиента. PostgreSQL повторяет в ошибке то,
// что ему дали («invalid input syntax for type integer: "…"»), — до 1 ГиБ; а
// ошибку держат дальше: ответ агенту, квитанция, память сеанса (P-725).
const maxErrorText = 8 << 10

// maxName — самое длинное имя в справочнике PostgreSQL, байт (NAMEDATALEN - 1).
const maxName = 63

// nameOf — имя из справочника базы. Длиннее имён там не бывает: это не имя, а
// текст, который туда поставила функция (RAISE … USING CONSTRAINT = …).
func nameOf(s string) string {
	if len(s) > maxName {
		return ""
	}
	return s
}

// clipText — начало s не длиннее maxErrorText, по границе символа, и сколько
// байт отрезано.
func clipText(s string) string {
	if len(s) <= maxErrorText {
		return s
	}
	cut := maxErrorText
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + fmt.Sprintf("… (%d more bytes of the database's text are cut)", len(s)-cut)
}

// Result — ответ на одну команду запроса.
type Result struct {
	Columns []string
	// Described — база описала строки ответа (RowDescription), пусть и без
	// столбцов: команда отдаёт строки клиенту. У SELECT … INTO и CREATE TABLE
	// AS тег тоже «SELECT n», а строк клиенту нет, и описания нет (P-724).
	Described bool
	Rows      [][]*string // nil — NULL
	Tag       string      // "UPDATE 3", "SELECT 1" …
	// More — команда вернула строки сверх предела (Pipeline, keep): в Rows
	// их нет. Сколько строк было всего, говорит Tag.
	More bool
}

// Keep — сколько ответа одной команды держать в памяти: не больше Rows
// строк и не больше Bytes байт в них (по длине сообщений сервера со
// строками). Меньше нуля — без предела; ноль — ничего.
type Keep struct{ Rows, Bytes int }

// KeepAll — ответ команды целиком.
var KeepAll = Keep{Rows: -1, Bytes: -1}

// fits — строка в n байт войдёт в ответ, где уже rows строк и bytes байт.
func (k Keep) fits(rows, bytes, n int) bool {
	return (k.Rows < 0 || rows < k.Rows) && (k.Bytes < 0 || bytes+n <= k.Bytes)
}

// Query исполняет текст простым протоколом. В тексте может быть несколько
// команд через ";": на каждую — свой Result. При ошибке сервера возвращаются
// результаты команд до неё и *PgError; соединение остаётся рабочим. Чужой
// текст сюда не передают: COMMIT в нём закроет транзакцию того, кто её открыл
// (P-239) — для чужого текста есть Pipeline.
func (c *Conn) Query(sql string) ([]Result, error) {
	if c.stream {
		return nil, errors.New("pgwire: the connection is streaming replication")
	}
	if strings.IndexByte(sql, 0) >= 0 {
		return nil, errors.New("pgwire: a query cannot hold a zero byte")
	}
	if err := c.send('Q', append([]byte(sql), 0)); err != nil {
		return nil, err
	}
	var out []Result
	var cur *Result
	var failed error
	for {
		typ, msg, err := c.read()
		if err != nil {
			return out, err
		}
		switch typ {
		case 'T':
			cols, err := parseRowDescription(msg)
			if err != nil {
				return out, err
			}
			cur = &Result{Columns: cols, Described: true}
		case 'D':
			row, err := parseDataRow(msg)
			if err != nil {
				return out, err
			}
			if cur == nil {
				cur = &Result{}
			}
			cur.Rows = append(cur.Rows, row)
		case 'C':
			if cur == nil {
				cur = &Result{}
			}
			cur.Tag = strings.TrimRight(string(msg), "\x00")
			out = append(out, *cur)
			cur = nil
		case 'I':
			out = append(out, Result{})
		case 'E':
			if failed == nil {
				failed = parseError(msg)
			}
		case 'W':
			c.stream = true
			return out, nil
		case 'Z':
			c.ready(msg)
			return out, failed
		case 'N', 'S', 'A':
		default:
			return out, fmt.Errorf("pgwire: unexpected message %q in a query answer", typ)
		}
	}
}

// Pipeline исполняет команды расширенным протоколом одной пачкой: на каждую —
// Parse, Bind, Describe и Execute, в конце один Sync, и всё — одной записью в
// соединение и одним ответом. На каждую исполненную команду — свой Result, как
// у Query.
//
// В отличие от Query, текст каждой команды — ровно одна команда: две через ";"
// сервер отвергает ещё при разборе (42601, «cannot insert multiple commands
// into a prepared statement»), ничего не исполнив. Так в текст нельзя
// вставить COMMIT, который закроет чужую транзакцию, вместе с тем, что пойдёт
// после него.
//
// После первой ошибки сервер пропускает остальное до Sync: возвращаются
// результаты команд до неё и *PgError. Внутри открытой транзакции Sync её не
// фиксирует, а ошибка оставляет сломанной (TxFailed); вне транзакции пачка —
// одна неявная транзакция, которую Sync фиксирует или откатывает целиком.
// Параметров у команд нет: значения — в тексте (Literal).
//
// keep[i] — сколько строк ответа на команду sqls[i] держать в памяти
// (команде без своего keep, и при keep = nil, — KeepAll). Строки сверх
// предела читаются из соединения и тут же бросаются, память под них не
// берётся; у такого ответа More = true. Чужая команда возвращает столько
// строк, сколько захочет: без предела весь ответ лежал в памяти до того, как
// вызвавший отрезал от него нужное (P-462). Держится начало ответа: строки
// по порядку, пока очередная входит в предел.
func (c *Conn) Pipeline(sqls []string, keep []Keep) ([]Result, error) {
	if c.stream {
		return nil, errors.New("pgwire: the connection is streaming replication")
	}
	var buf []byte
	for _, sql := range sqls {
		if strings.IndexByte(sql, 0) >= 0 {
			return nil, errors.New("pgwire: a query cannot hold a zero byte")
		}
		parse := append([]byte{0}, sql...) // безымянный оператор: имя "" и текст
		parse = append(parse, 0, 0, 0)     // конец текста, 0 типов параметров
		buf = frame(buf, 'P', parse)
		buf = frame(buf, 'B', make([]byte, 8)) // портал "" ← оператор "", без параметров, ответ текстом
		buf = frame(buf, 'D', []byte{'P', 0})  // описать портал: колонки ('T') или их нет ('n')
		buf = frame(buf, 'E', make([]byte, 5)) // исполнить портал "", все строки
	}
	buf = frame(buf, 'S', nil)
	if _, err := c.nc.Write(buf); err != nil {
		return nil, err
	}
	var out []Result
	var cur *Result
	var failed error
	kept := 0 // байт в строках ответа на нынешнюю команду; с её концом ('C') — снова 0
	for {
		typ, n, err := c.head()
		if err != nil {
			return out, err
		}
		if typ == 'D' {
			if cur == nil {
				cur = &Result{}
			}
			// Команды отвечают по порядку, каждая — одним 'C' или 'I': ответов
			// в out столько, сколько команд уже исполнено.
			k := KeepAll
			if len(out) < len(keep) {
				k = keep[len(out)]
			}
			// Что держится — начало ответа: после первой строки, которая не
			// вошла, не берётся ни одна, даже короткая.
			if cur.More || !k.fits(len(cur.Rows), kept, n) {
				if _, err := c.r.Discard(n); err != nil {
					return out, err
				}
				cur.More = true
				continue
			}
			kept += n
		}
		msg := make([]byte, n)
		if _, err := io.ReadFull(c.r, msg); err != nil {
			return out, err
		}
		switch typ {
		case '1', '2', 'n': // ParseComplete, BindComplete, NoData
		case 'T':
			cols, err := parseRowDescription(msg)
			if err != nil {
				return out, err
			}
			cur = &Result{Columns: cols, Described: true}
		case 'D':
			row, err := parseDataRow(msg)
			if err != nil {
				return out, err
			}
			cur.Rows = append(cur.Rows, row)
		case 'C':
			if cur == nil {
				cur = &Result{}
			}
			cur.Tag = strings.TrimRight(string(msg), "\x00")
			out = append(out, *cur)
			cur, kept = nil, 0
		case 'I':
			out = append(out, Result{})
			cur = nil
		case 'E':
			if failed == nil {
				failed = parseError(msg)
			}
			cur = nil
		case 'Z':
			c.ready(msg)
			return out, failed
		case 'N', 'S', 'A':
		default:
			// COPY и прочее, что требует от клиента ответа по ходу: соединение
			// в таком состоянии дальше не годится.
			return out, fmt.Errorf("pgwire: unexpected message %q in a pipeline answer", typ)
		}
	}
}

// Состояние транзакции в ReadyForQuery.
const (
	TxIdle   = 'I' // вне транзакции
	TxOpen   = 'T' // внутри транзакции
	TxFailed = 'E' // внутри транзакции, сломанной ошибкой: до ROLLBACK сервер ничего не исполнит
)

// ready запоминает состояние транзакции из ReadyForQuery.
func (c *Conn) ready(msg []byte) {
	if len(msg) > 0 {
		c.tx = msg[0]
	}
}

// TxStatus — состояние транзакции, о котором сервер сказал в последнем
// ответе: TxIdle, TxOpen или TxFailed; 0 — сервер ещё не отвечал. По нему
// видно, осталась ли открытой транзакция, в которой исполнялся чужой текст:
// COMMIT или ROLLBACK внутри текста закрывают её, не спрашивая того, кто её
// открыл.
func (c *Conn) TxStatus() byte { return c.tx }

// QueryRow — первая строка первого результата; ok = false — строк нет.
func (c *Conn) QueryRow(sql string) (row []*string, ok bool, err error) {
	res, err := c.Query(sql)
	if err != nil {
		return nil, false, err
	}
	if len(res) == 0 || len(res[0].Rows) == 0 {
		return nil, false, nil
	}
	return res[0].Rows[0], true, nil
}

func parseRowDescription(msg []byte) ([]string, error) {
	if len(msg) < 2 {
		return nil, errors.New("pgwire: short row description")
	}
	n := int(binary.BigEndian.Uint16(msg))
	msg = msg[2:]
	cols := make([]string, 0, n)
	for i := 0; i < n; i++ {
		end := 0
		for end < len(msg) && msg[end] != 0 {
			end++
		}
		if end+1+18 > len(msg) {
			return nil, errors.New("pgwire: truncated row description")
		}
		cols = append(cols, string(msg[:end]))
		msg = msg[end+1+18:]
	}
	return cols, nil
}

func parseDataRow(msg []byte) ([]*string, error) {
	if len(msg) < 2 {
		return nil, errors.New("pgwire: short data row")
	}
	n := int(binary.BigEndian.Uint16(msg))
	msg = msg[2:]
	row := make([]*string, 0, n)
	for i := 0; i < n; i++ {
		if len(msg) < 4 {
			return nil, errors.New("pgwire: truncated data row")
		}
		l := int32(binary.BigEndian.Uint32(msg))
		msg = msg[4:]
		if l < 0 {
			row = append(row, nil)
			continue
		}
		if int(l) > len(msg) {
			return nil, errors.New("pgwire: truncated data row")
		}
		v := string(msg[:l])
		row = append(row, &v)
		msg = msg[l:]
	}
	return row, nil
}

// Literal — строковый литерал SQL при любом standard_conforming_strings:
// одинарные кавычки удвоены, а строка с обратной косой чертой — в виде E'…'
// с удвоенной чертой (так же делает PQescapeLiteral в libpq, и пробел перед
// E — оттуда же: литерал не слипается с предыдущим словом). Раньше черта
// шла как есть: при standard_conforming_strings = off (умолчание базы или
// роли — его ставят старые приложения, а роли агента — он сам) значение
// с чертой в конце съедало закрывающую кавычку, и следующее значение
// становилось текстом SQL. Значения строк в SQL отката пишет агент, а
// esundo запускает человек с правами владельца (P-256).
func Literal(s string) string {
	q := strings.ReplaceAll(s, "'", "''")
	if !strings.Contains(q, `\`) {
		return "'" + q + "'"
	}
	return " E'" + strings.ReplaceAll(q, `\`, `\\`) + "'"
}

// Ident — идентификатор SQL в двойных кавычках.
func Ident(s string) string { return `"` + strings.ReplaceAll(s, `"`, `""`) + `"` }

// LSN — позиция в журнале PostgreSQL.
type LSN uint64

func (l LSN) String() string { return fmt.Sprintf("%X/%X", uint32(l>>32), uint32(l)) }

// ParseLSN разбирает запись "16/B374D848".
func ParseLSN(s string) (LSN, error) {
	hi, lo, ok := strings.Cut(s, "/")
	h, err1 := strconv.ParseUint(hi, 16, 32)
	l, err2 := strconv.ParseUint(lo, 16, 32)
	if !ok || err1 != nil || err2 != nil {
		return 0, fmt.Errorf("pgwire: %q is not an LSN", s)
	}
	return LSN(h<<32 | l), nil
}

// pgEpoch — начало отсчёта времени в протоколе репликации: 2000-01-01 UTC.
var pgEpoch = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)

// StartReplication начинает поток логической репликации из слота. from — с
// какой позиции: сервер берёт большее из неё и той, что слот подтвердил, и не
// шлёт транзакции, зафиксированные раньше; 0 — с подтверждённой слотом.
// options — параметры плагина парами "имя", "значение". Соединение должно быть
// открыто с Replication.
func (c *Conn) StartReplication(slot string, from LSN, options ...string) error {
	sql, err := replicationCommand(slot, from, options)
	if err != nil {
		return err
	}
	if _, err := c.Query(sql); err != nil {
		return err
	}
	if !c.stream {
		return errors.New("pgwire: the server did not start a replication stream")
	}
	return nil
}

// replicationCommand — текст START_REPLICATION. Значения параметров — в
// кавычках грамматики команд репликации: там только удвоенная кавычка, ни
// E'…', ни черты как особого знака нет. Literal с его E'…' (P-256) здесь —
// ошибка разбора: публикация с чертой в имени не читалась (R1 заход 2).
func replicationCommand(slot string, from LSN, options []string) (string, error) {
	if len(options)%2 != 0 {
		return "", errors.New("pgwire: plugin options come in pairs")
	}
	var opts []string
	for i := 0; i < len(options); i += 2 {
		opts = append(opts, Ident(options[i])+" '"+strings.ReplaceAll(options[i+1], "'", "''")+"'")
	}
	sql := "START_REPLICATION SLOT " + Ident(slot) + " LOGICAL " + from.String()
	if len(opts) > 0 {
		sql += " (" + strings.Join(opts, ", ") + ")"
	}
	return sql, nil
}

// ReplMessage — сообщение потока: либо данные журнала, либо «я жив» от сервера.
type ReplMessage struct {
	Keepalive      bool
	ReplyRequested bool   // сервер ждёт отчёт сейчас (иначе оборвёт по wal_sender_timeout)
	WALStart       LSN    // начало данных (только у данных)
	WALEnd         LSN    // конец журнала на сервере
	Data           []byte // сообщение плагина (pgoutput)
}

// ReadReplication ждёт следующее сообщение потока не дольше timeout (0 — без
// предела). Нет сообщения — ErrTimeout, и поток остаётся целым: ожидание
// обрывается только до первого байта сообщения, начатое читается до конца.
func (c *Conn) ReadReplication(timeout time.Duration) (ReplMessage, error) {
	if !c.stream {
		return ReplMessage{}, errors.New("pgwire: replication is not started")
	}
	for {
		if timeout > 0 {
			c.nc.SetReadDeadline(time.Now().Add(timeout))
		}
		_, err := c.r.Peek(1)
		c.nc.SetReadDeadline(time.Time{})
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return ReplMessage{}, ErrTimeout
			}
			return ReplMessage{}, err
		}
		typ, msg, err := c.read()
		if err != nil {
			return ReplMessage{}, err
		}
		switch typ {
		case 'd':
			if len(msg) == 0 {
				return ReplMessage{}, errors.New("pgwire: empty copy data")
			}
			switch msg[0] {
			case 'w':
				if len(msg) < 25 {
					return ReplMessage{}, errors.New("pgwire: short XLogData")
				}
				return ReplMessage{
					WALStart: LSN(binary.BigEndian.Uint64(msg[1:])),
					WALEnd:   LSN(binary.BigEndian.Uint64(msg[9:])),
					Data:     msg[25:],
				}, nil
			case 'k':
				if len(msg) < 18 {
					return ReplMessage{}, errors.New("pgwire: short keepalive")
				}
				return ReplMessage{Keepalive: true, WALEnd: LSN(binary.BigEndian.Uint64(msg[1:])), ReplyRequested: msg[17] != 0}, nil
			default:
				return ReplMessage{}, fmt.Errorf("pgwire: unknown replication message %q", msg[0])
			}
		case 'E':
			return ReplMessage{}, parseError(msg)
		case 'c', 'C':
			// CopyDone; при остановке сервера — сразу CommandComplete.
			return ReplMessage{}, io.EOF // сервер закончил поток
		case 'N', 'S':
		default:
			return ReplMessage{}, fmt.Errorf("pgwire: unexpected message %q in the replication stream", typ)
		}
	}
}

// WaitReplication ждёт, пока в потоке появится что читать, не дольше timeout.
// Ничего не читает: nil — следующий ReadReplication вернётся сразу; нет
// данных — ErrTimeout.
func (c *Conn) WaitReplication(timeout time.Duration) error {
	if !c.stream {
		return errors.New("pgwire: replication is not started")
	}
	c.nc.SetReadDeadline(time.Now().Add(timeout))
	_, err := c.r.Peek(1)
	c.nc.SetReadDeadline(time.Time{})
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return ErrTimeout
	}
	return err
}

// SendStandbyStatus сообщает серверу, до какой позиции журнал у нас надёжно
// сохранён: всё до неё сервер может больше не держать для слота.
func (c *Conn) SendStandbyStatus(flushed LSN) error {
	if !c.stream {
		return errors.New("pgwire: replication is not started")
	}
	b := make([]byte, 0, 34)
	b = append(b, 'r')
	b = binary.BigEndian.AppendUint64(b, uint64(flushed)) // записано
	b = binary.BigEndian.AppendUint64(b, uint64(flushed)) // сброшено на диск
	b = binary.BigEndian.AppendUint64(b, uint64(flushed)) // применено
	b = binary.BigEndian.AppendUint64(b, uint64(time.Since(pgEpoch)/time.Microsecond))
	b = append(b, 0)
	return c.send('d', b)
}
