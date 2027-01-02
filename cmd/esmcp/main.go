// esmcp — MCP-сервер, через который ИИ-агент ходит в PostgreSQL
// (internal/mcpserver). Два режима.
//
// По stdio клиент MCP запускает его подпроцессом и говорит с ним по
// stdin/stdout; журнал сервера идёт в stderr. Один процесс — один агент
// (agent в настройках).
//
//	esmcp -config mcp.json
//
// Сетевой режим (listen в настройках, DECISIONS, п. 67): служба на сервере
// рядом с базой принимает клиентов MCP по HTTPS (Streamable HTTP, точка /mcp).
// Клиент на ПК сотрудника ничего не запускает: ходит по адресу с токеном, а
// ключ шлюза, пароль роли и квитанции остаются на сервере. Агентов много: у
// каждого свой токен (agents), имя агента — из записи токена.
//
//	esmcp -new-token                  # токен агенту, его SHA-256 — в agents
//	                                  # (личный токен сотрудника — esgate -new-token, в users_file)
//
// Подключается своей ролью сервера (mcp_roles в настройках сборщика): права
// этой роли и есть то, что можно SQL агента. Роль — только сервера: при
// запуске он отказывается работать суперпользователем или ролью, которой
// может стать другая роль со входом. Настройки с паролем агенту читать нельзя:
// esmcp — под другим пользователем ОС, в контейнере или на другой машине
// (DECISIONS, пп. 39, 67). Базу готовит скрипт escollect -setup-sql (роли,
// права, публикация).
//
// На каждое действие сервер пишет в свой файл квитанций (receipt/v2) намерение
// с номером транзакции до её COMMIT и исход после, подписанные ключом шлюза
// (key): по намерению сборщик берёт транзакцию целиком как действие агента
// (DECISIONS, п. 42). Ключ читает только esmcp: агенту — ни его, ни файла.
//
//	esmcp -config mcp.json -pubkey    # открытый ключ шлюза: в gateway_keys сборщика и gateway_key хранилища
//
// "system": "1c" — тот же сервер для 1С:Предприятия (internal/mcp1c,
// DECISIONS, п. 73): вместо dsn — раздел "1c" с адресом HTTP-сервиса
// расширения «Улики» и пользователем 1С сервера. Квитанции, пределы, токены и
// сетевой режим — те же.
//
// "system": "http" — система с HTTP API: CRM, учёт, трекер задач
// (internal/mcphttp, DECISIONS, п. 130). Раздел "http" называет файл описания —
// что есть у агента, — адрес системы и файлы с ключами (httpsys.go).
//
// Раздел "notify" (1С и HTTP) — кому сказать о действии, исход которого
// неизвестен или которое ждёт решения человека (notify.go).
//
//	esmcp -config mcp.json -notify-test   # каждому получателю — сообщение проверки
//
// Кто что может (п. 118) — в файле правил (policy; тот же, что у шлюза к
// моделям, internal/policy): правила службы service говорят, кому только
// читать, кому и менять, с какими пределами и можно ли откатывать. Решает
// первое подошедшее правило по человеку — его имени и отделу из списка
// сотрудников; агент из agents и агент stdio — по имени. Не подошло ни
// одно — нельзя ничего. Правило спрашивается на каждый вызов: правка файла
// действует со следующего вызова, без перезапуска.
//
//	esmcp -config mcp.json -check [-rules new-rules.json]   # проверить настройки и правила до замены
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"github.com/Nikolay1994Kaz/evidencestore/internal/approval"
	"github.com/Nikolay1994Kaz/evidencestore/internal/config"
	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/mcp1c"
	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpcore"
	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpserver"
	"github.com/Nikolay1994Kaz/evidencestore/internal/metrics"
	"github.com/Nikolay1994Kaz/evidencestore/internal/pgundo"
	"github.com/Nikolay1994Kaz/evidencestore/internal/pgwire"
	"github.com/Nikolay1994Kaz/evidencestore/internal/policy"
	"github.com/Nikolay1994Kaz/evidencestore/internal/tlsreload"
	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
	"github.com/Nikolay1994Kaz/evidencestore/internal/utf8file"
	"github.com/Nikolay1994Kaz/evidencestore/internal/version"
	"github.com/Nikolay1994Kaz/evidencestore/internal/winacl"
)

// Config — настройки сервера.
type Config struct {
	// System — куда ходит агент: "postgres" (по умолчанию), "1c" (раздел OneC
	// вместо DSN) или "http" (раздел HTTP).
	System string `json:"system"`
	// OneC — 1С:Предприятие (System "1c").
	OneC *OneC `json:"1c"`
	// HTTP — система с HTTP API (System "http").
	HTTP *HTTPSystem `json:"http"`
	// DSN — подключение ролью сервера: "host=db user=esmcp_bot dbname=shop
	// sslmode=verify-full". Пароль — здесь или в PGPASSWORD.
	DSN string `json:"dsn"`
	// Pooler — dsn ведёт к пулеру соединений (PgBouncer; пул по сессиям или
	// по транзакциям), а не прямо к базе. Сервер тогда не шлёт параметров
	// входа, которых пулер не пропускает, а ставит их и чистит соединение
	// базы сам, внутри каждой своей транзакции. Без него через пулер сервер
	// не входит («unsupported startup parameter»). Сверка и откат раздела
	// undo через пулер идут так же: каждый их запрос — внутри транзакции,
	// которая начинается с тех же настроек (DECISIONS, п. 50).
	Pooler bool `json:"pooler"`
	// PoolerActions — сколько действий агентов разом держат транзакцию в базе
	// через пулер (P-1016): пул роли сервера должен быть больше. По умолчанию
	// 8 — при пуле PgBouncer по умолчанию, 20, остаётся и чтениям.
	PoolerActions *int `json:"pooler_actions"`
	// MaxConnections — сколько соединений с базой сервер держит самое большее, у всех
	// агентов вместе (mcpcore, places.go; DECISIONS, п. 172). В чате агент — каждый
	// сотрудник, а соединения у базы общие с программами компании. По умолчанию 20.
	// Через пулер их считает он.
	MaxConnections *int `json:"max_connections"`
	// Agent — имя агента в квитанциях (stdio). В сетевом режиме его нет:
	// имя каждого агента — в agents.
	Agent string `json:"agent"`
	// Owner — кто отвечает за этого агента (stdio): имя человека, как в списке
	// сотрудников; в квитанции каждого вызова. С approvals обязателен: себе
	// одобрения не дают, и сервер должен знать, чей это агент. В сетевом
	// режиме — owner в agents и в списке сотрудников.
	Owner string `json:"owner"`

	// Сетевой режим (DECISIONS, п. 67). Listen — адрес, на котором сервер
	// принимает клиентов MCP (HTTPS, точка /mcp); пусто — stdio.
	Listen string `json:"listen"`
	// TLSCert, TLSKey — сертификат и ключ сервера; вне адреса петли
	// обязательны: по сети идут токены агентов, их SQL и строки базы.
	// Продлённый сертификат берётся без перезапуска (internal/tlsreload).
	TLSCert string `json:"tls_cert"`
	TLSKey  string `json:"tls_key"`
	// MetricsListen — адрес страницы /metrics для Prometheus (хост:порт),
	// только в сетевом режиме: по stdio серверов столько, сколько сеансов. Без
	// пароля и без TLS, поэтому на петле. Пусто — страницы нет.
	MetricsListen string `json:"metrics_listen"`
	// Agents — кто ходит к серверу: имя агента и SHA-256 его токена
	// (esmcp -new-token). Токен — у клиента агента, хэш — здесь.
	Agents []AgentToken `json:"agents"`
	// UsersFile — общий список сотрудников (internal/users, п. 71): к серверу
	// ходят и те, у кого в access есть Service, со своим личным токеном, тем
	// же, что у шлюза к моделям. Имя агента — имя человека. Файл
	// перечитывается без перезапуска. Имена и токены не те же, что в Agents.
	UsersFile string `json:"users_file"`
	// Service — имя этого сервера в правилах (policy) и в access списка
	// сотрудников: "pg-shop".
	Service string `json:"service"`
	// AllowedOrigins — значения заголовка Origin, с которыми запрос
	// принимается (клиент в браузере). Пусто — запрос с Origin отвергается.
	AllowedOrigins []string `json:"allowed_origins"`
	// IdleClose — через сколько без вызовов закрывать соединение агента с
	// базой; по умолчанию 5m, "0s" — не закрывать.
	IdleClose *config.Duration `json:"idle_close"`

	// Receipts — файл квитанций шлюза (receipt/v2); его читает escollect:
	// источник postgres — ради намерений, второй источник — чтобы отдать
	// квитанции хранилищу.
	Receipts string `json:"receipts"`
	// Key — ключ шлюза (PKCS#8 PEM, Ed25519; esreceipt keygen): им подписана
	// каждая квитанция.
	Key string `json:"key"`
	// Gateway — имя цепочки квитанций (1–128 знаков из латиницы, цифр и
	// . _ : -). По умолчанию "esmcp". У каждого агента в общем файле — своё;
	// агенты одного сетевого сервера ведут одну цепочку по очереди, как сеансы
	// одного агента.
	Gateway string `json:"gateway"`
	// Head — где сервер держит голову своей цепочки квитанций (gateway.Head):
	// туда пишет только он, как и ключ. По умолчанию — рядом с ключом; если
	// каталог ключа только на чтение (Docker), — путь в каталоге, куда пишет
	// только сервер.
	Head string `json:"head"`
	// PGSource — имя источника базы в хранилище: на него ссылается намерение
	// ({"source": pg_source, "subject": xid}). По умолчанию "postgres"; то же
	// имя — в receipts.source у сборщика.
	PGSource string `json:"pg_source"`
	// Policy — файл правил (internal/policy, DECISIONS, п. 118), тот же, что
	// у шлюза: правила службы Service говорят, кому читать, кому менять и с
	// какими пределами. Обязателен: без правил сервер не работает.
	Policy string `json:"policy"`
	// Approvals — где решения людей об одобрении действий (esapprove,
	// DECISIONS, п. 127): без раздела правило с approve_over — ошибка.
	Approvals *Approvals `json:"approvals"`
	// Notify — кому сказать о действиях, за которыми должен прийти человек
	// (1С и HTTP; о PostgreSQL говорит сборщик). Нет раздела — никому.
	Notify *Notify `json:"notify"`
	// Прежние пределы (max_rows, action_row_limit, actions_per_minute,
	// window_rows, window) — теперь в правилах; в настройках — отказ запуска
	// с подсказкой, куда их перенести.
	MaxRows          json.RawMessage `json:"max_rows"`
	ActionRowLimit   json.RawMessage `json:"action_row_limit"`
	ActionsPerMinute json.RawMessage `json:"actions_per_minute"`
	WindowRows       json.RawMessage `json:"window_rows"`
	Window           json.RawMessage `json:"window"`
	// StatementTimeout — сколько может идти SQL агента: дольше — запрос
	// отменяется на сервере базы, действие откатывается. По умолчанию 1m.
	// LockTimeout — сколько оператор агента ждёт чужую блокировку; по
	// умолчанию 10s. "0s" — без предела.
	StatementTimeout *config.Duration `json:"statement_timeout"`
	LockTimeout      *config.Duration `json:"lock_timeout"`
	// ReplyTimeout — сколько сервер ждёт ответа базы на свой запрос (BEGIN,
	// счёт строк, COMMIT, запросы отката): дольше — соединение закрывается, а
	// на COMMIT исход действия — «неизвестно» и тревога людям. Так кончается
	// вызов, когда база замерла, не закрыв соединения, или COMMIT ждёт
	// синхронную реплику, которой нет. По умолчанию — statement_timeout и ещё
	// 15s (свои запросы база и сама обрывает через statement_timeout + 5s);
	// без statement_timeout и при "0s" — без предела.
	ReplyTimeout *config.Duration `json:"reply_timeout"`
	// Undo — откуда брать до-образы для инструментов отката (тот же раздел,
	// что у esundo -config). Нет секции — инструментов undo_preview и
	// undo_apply у агента нет.
	Undo *pgundo.Settings `json:"undo"`
	// Log — файл журнала сервера (дописывается). Пусто — stderr, а у службы
	// Windows — esmcp.log рядом с файлом настроек: stderr службы не видит
	// никто.
	Log string `json:"log"`

	agents []mcpcore.HTTPAgent // Agents, разобранные
	stats  *mcpcore.Stats      // счёт для MetricsListen; nil — страницы нет
}

// Approvals — раздел "approvals": служба одобрений esapprove, чьим решениям
// сервер верит.
type Approvals struct {
	// Receipts — файл квитанций esapprove: в нём решения. Серверу — на чтение.
	Receipts string `json:"receipts"`
	// GatewayKey — открытый ключ esapprove (esapprove -pubkey); GatewayKeys —
	// ключи со сроками (смена ключа), как у источника хранилища. Одно из двух.
	GatewayKey  string             `json:"gateway_key"`
	GatewayKeys []gateway.KeyEntry `json:"gateway_keys"`
	// Gateway — имя цепочки esapprove; по умолчанию "esapprove".
	Gateway string `json:"gateway"`
	// URL — адрес страницы esapprove: агент называет его человеку, он же — в
	// тревоге. Пусто — без адреса.
	URL string `json:"url"`
	// Wait — сколько самое большее вызов с номером одобрения ждёт решения,
	// пока его нет (DECISIONS, п. 128): решили — он сам выполняет изменение. По
	// умолчанию defaultWait; "0s" — не ждёт. С клиентом, который ждёт ответа
	// меньше (Codex — минуту), сервер ждёт меньше: mcpcore.WaitHeader.
	Wait *config.Duration `json:"wait"`

	keys *gateway.KeySet // ключи, разобранные
}

// OneC — раздел "1c": HTTP-сервис расширения «Улики» в публикации базы и
// пользователь 1С сервера.
type OneC struct {
	// URL — корень сервиса: https://host/<публикация>/hs/es.
	URL string `json:"url"`
	// User и Password — пользователь 1С сервера (Basic): без прав
	// администратора и без входа в клиент 1С, иначе сервер не начнёт работать.
	// Пароль — здесь или в ESMCP_1C_PASSWORD.
	User     string `json:"user"`
	Password string `json:"password"`
	// CA — сертификаты, которым верить у веб-сервера 1С (PEM), если он не под
	// общеизвестным центром. Путь — от файла настроек.
	CA string `json:"ca"`
	// Source — имя источника журнала регистрации 1С в хранилище: намерение
	// ссылается на действие как {"source": Source, "subject": action_id}.
	// По умолчанию "1c".
	Source string `json:"source"`
	// ActionTimeout — сколько ждать ответа 1С на действие (оно идёт в 1С
	// целиком), ReplyTimeout — на прочие вызовы. По умолчанию 2m и 1m.
	ActionTimeout *config.Duration `json:"action_timeout"`
	ReplyTimeout  *config.Duration `json:"reply_timeout"`
}

// AgentToken — агент сетевого режима и SHA-256 его токена. Owner — кто за
// него отвечает: имя человека, как в списке сотрудников; в квитанции каждого
// его вызова. Пусто — не назван.
type AgentToken struct {
	Name        string `json:"name"`
	TokenSHA256 string `json:"token_sha256"`
	Owner       string `json:"owner"`
}

// moved — прежние поля пределов, которые есть в настройках: теперь они в
// правилах (п. 118).
func (c *Config) moved() []string {
	var out []string
	for _, f := range []struct {
		name string
		v    json.RawMessage
	}{{"max_rows", c.MaxRows}, {"action_row_limit", c.ActionRowLimit}, {"actions_per_minute", c.ActionsPerMinute},
		{"window_rows", c.WindowRows}, {"window", c.Window}} {
		if f.v != nil {
			out = append(out, f.name)
		}
	}
	return out
}

// replyMargin — на столько предел ожидания ответа базы на свои запросы
// сервера по умолчанию длиннее statement_timeout: база обрывает их сама через
// statement_timeout + 5 с, и предел сервера срабатывает, только когда она
// молчит и после этого.
const replyMargin = 15 * time.Second

// defaultIdleClose — через сколько без вызовов закрывается соединение агента
// с базой в сетевом режиме.
const defaultIdleClose = 5 * time.Minute

// defaultMaxConnections — сколько соединений с базой у всех агентов вместе
// (Config.MaxConnections): пятая часть того, что PostgreSQL даёт по умолчанию.
const defaultMaxConnections = 20

// maxOpen — у скольких агентов соединение с системой открыто разом: у PostgreSQL их до двух
// на агента — для действия и для забора его номера. 0 — без предела.
func (c *Config) maxOpen() int {
	if c.System != "postgres" || c.Pooler || c.MaxConnections == nil {
		return 0
	}
	return *c.MaxConnections / 2
}

// door — настройки сетевой двери: кто за ней, откуда зовут и сколько соединений она держит.
func (c *Config) door(people *users.List, core func(agent string) *mcpcore.Core, log *slog.Logger) mcpcore.HTTPConfig {
	return mcpcore.HTTPConfig{Agents: c.agents, Users: people, Origins: c.AllowedOrigins, IdleClose: c.IdleClose.D(), MaxOpen: c.maxOpen(), Core: core, Log: log}
}

// defaultWait — сколько вызов с номером одобрения ждёт решения человека
// (approvals.wait): Claude Code уводит такой вызов в фон, и час ожидания
// работе не мешает.
const defaultWait = time.Hour

func loadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if data, err = utf8file.Text(data); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	var c Config
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	var errs []error
	dir := filepath.Dir(path)
	switch c.System {
	case "", "postgres":
		c.System = "postgres"
		if c.DSN == "" {
			errs = append(errs, errors.New("dsn is required"))
		}
		if c.OneC != nil {
			errs = append(errs, errors.New(`1c is for "system": "1c"`))
		}
	case "1c":
		errs = append(errs, c.oneC(dir)...)
	case "http":
		errs = append(errs, c.httpSystem(dir)...)
	default:
		errs = append(errs, fmt.Errorf(`system %q: "postgres", "1c" or "http"`, c.System))
	}
	if c.HTTP != nil && c.System != "http" {
		errs = append(errs, errors.New(`http is for "system": "http"`))
	}
	for _, p := range []*string{&c.TLSCert, &c.TLSKey, &c.UsersFile, &c.Log, &c.Policy} {
		if *p != "" && !filepath.IsAbs(*p) {
			*p = filepath.Join(dir, *p)
		}
	}
	if !users.ValidService(c.Service) {
		errs = append(errs, fmt.Errorf("service %q: the name of this server in the rules file (and in the access lists of users_file), 1 to 64 letters, digits and . _ - (such as pg-shop)", c.Service))
	}
	if c.Policy == "" {
		errs = append(errs, errors.New("policy: name the rules file (the gateway's, such as /etc/evidencestore/rules.json): its rules of this server say who may read, who may change and with what limits"))
	}
	if moved := c.moved(); len(moved) > 0 {
		svc := c.Service
		if svc == "" {
			svc = "pg-shop"
		}
		errs = append(errs, fmt.Errorf(`%s: the limits are in the rules file now (policy): move them to the rules of the service %s, such as {"service": %q, "who": "devs", "access": "write", "row_limit": 100, "window_rows": 1000, "window": "1h", "actions_per_minute": 10} for a group devs of the file and {"service": %q, "who": "*", "access": "read", "max_rows": 200} for everyone else (action_row_limit is row_limit there), and take them out of %s`,
			strings.Join(moved, ", "), svc, svc, svc, path))
	}
	if c.Approvals != nil {
		errs = append(errs, c.approvals(dir)...)
	}
	if c.Listen == "" {
		if c.Owner != "" && (!users.ValidName(c.Owner) || c.Owner == c.Agent) {
			errs = append(errs, fmt.Errorf("owner %q: the name of the person who answers for the agent, as on the users list", c.Owner))
		}
		if c.Agent == "" {
			errs = append(errs, errors.New("agent: name the agent (it goes into every receipt, and the rules know it by this name)"))
		}
		if c.TLSCert != "" || c.TLSKey != "" || len(c.Agents) > 0 || c.UsersFile != "" || len(c.AllowedOrigins) > 0 || c.IdleClose != nil || c.MaxConnections != nil || c.MetricsListen != "" {
			errs = append(errs, errors.New("tls_cert, tls_key, metrics_listen, agents, users_file, allowed_origins, idle_close and max_connections are for the network mode: set listen, or leave them out"))
		}
	} else {
		errs = append(errs, c.network()...)
	}
	if c.Receipts == "" {
		errs = append(errs, errors.New("receipts: name the receipts file"))
	} else if !filepath.IsAbs(c.Receipts) {
		c.Receipts = filepath.Join(dir, c.Receipts)
	}
	if c.Key == "" {
		errs = append(errs, errors.New("key: name the gateway key (esreceipt keygen -key FILE writes one): every receipt is signed with it"))
	} else if !filepath.IsAbs(c.Key) {
		c.Key = filepath.Join(dir, c.Key)
	}
	if c.Gateway == "" {
		c.Gateway = "esmcp"
	}
	if c.Head != "" && !filepath.IsAbs(c.Head) {
		c.Head = filepath.Join(dir, c.Head)
	}
	if c.Head == "" && c.Key != "" && c.Receipts != "" {
		c.Head = gateway.DefaultHead(c.Key, c.Receipts, c.Gateway)
	}
	if !gateway.ValidName(c.Gateway) {
		errs = append(errs, fmt.Errorf("gateway %q: 1 to %d letters, digits and . _ : -", c.Gateway, gateway.MaxGatewayName))
	}
	if c.Notify != nil {
		errs = append(errs, c.notify(dir)...)
	}
	if c.PGSource == "" && c.System == "postgres" {
		c.PGSource = "postgres"
	}
	if c.System != "postgres" {
		if err := errors.Join(errs...); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		return &c, nil
	}
	for name, d := range map[string]**config.Duration{"statement_timeout": &c.StatementTimeout, "lock_timeout": &c.LockTimeout} {
		if *d == nil {
			def := config.Duration(time.Minute)
			if name == "lock_timeout" {
				def = config.Duration(10 * time.Second)
			}
			*d = &def
		}
		if (*d).D() < 0 {
			errs = append(errs, fmt.Errorf("%s is negative", name))
		}
	}
	switch {
	case c.PoolerActions == nil:
		def := 8
		c.PoolerActions = &def
	case !c.Pooler:
		errs = append(errs, errors.New("pooler_actions goes with \"pooler\": true"))
	case *c.PoolerActions < 1:
		errs = append(errs, errors.New("pooler_actions is 1 or more"))
	}
	switch {
	case c.MaxConnections == nil:
		def := defaultMaxConnections
		c.MaxConnections = &def
	case c.Pooler:
		errs = append(errs, errors.New("max_connections is for a direct connection to the database: behind a pooler its pool bounds them, and pooler_actions how many actions run at once"))
	case *c.MaxConnections < 2:
		errs = append(errs, errors.New("max_connections is 2 or more: an agent that changes rows takes two"))
	}
	if c.ReplyTimeout == nil {
		def := config.Duration(0)
		if c.StatementTimeout != nil && c.StatementTimeout.D() > 0 {
			def = config.Duration(c.StatementTimeout.D() + replyMargin)
		}
		c.ReplyTimeout = &def
	}
	if c.ReplyTimeout.D() < 0 {
		errs = append(errs, errors.New("reply_timeout is negative"))
	}
	if c.Undo != nil {
		if err := c.Undo.Validate(filepath.Dir(path)); err != nil {
			errs = append(errs, fmt.Errorf("undo: %w", err))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, nil
}

// approvals проверяет раздел approvals. Чей агент, сервер обязан знать: без
// имени человека он не отличит чужое одобрение от данного самому себе.
func (c *Config) approvals(dir string) []error {
	a := c.Approvals
	var errs []error
	switch {
	case a.Receipts == "":
		errs = append(errs, errors.New("approvals.receipts: name the receipts file of esapprove: the decisions are in it"))
	case !filepath.IsAbs(a.Receipts):
		a.Receipts = filepath.Join(dir, a.Receipts)
	}
	entries := a.GatewayKeys
	switch {
	case a.GatewayKey != "" && len(entries) > 0:
		errs = append(errs, errors.New("approvals: gateway_key and gateway_keys: one or the other"))
	case a.GatewayKey != "":
		entries = []gateway.KeyEntry{{Key: a.GatewayKey}}
	case len(entries) == 0:
		errs = append(errs, errors.New("approvals.gateway_key: the public key of esapprove (esapprove -pubkey), to check its decisions"))
	}
	if len(entries) > 0 {
		keys, err := gateway.ParseKeySet(entries)
		if err != nil {
			errs = append(errs, fmt.Errorf("approvals: %w", err))
		}
		a.keys = keys
	}
	if a.Gateway == "" {
		a.Gateway = approval.DefaultGateway
	}
	if !gateway.ValidName(a.Gateway) {
		errs = append(errs, fmt.Errorf("approvals.gateway %q: 1 to %d letters, digits and . _ : -", a.Gateway, gateway.MaxGatewayName))
	}
	if a.URL != "" {
		if u, err := url.Parse(a.URL); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || strings.Contains(a.URL, "#") || strings.ContainsFunc(a.URL, unicode.IsSpace) {
			errs = append(errs, fmt.Errorf("approvals.url %q: the address of the page of esapprove, without #, such as https://approve.example.com/", a.URL))
		}
	}
	if a.Wait == nil {
		d := config.Duration(defaultWait)
		a.Wait = &d
	}
	if w := a.Wait.D(); w < 0 || w > approval.Wait {
		errs = append(errs, fmt.Errorf("approvals.wait %s: how long a call waits for a person's decision, from 0s (it does not wait) to %s", w, approval.Wait))
	}
	if c.Listen == "" && c.Owner == "" {
		errs = append(errs, errors.New("owner: with approvals, name the person this agent acts for, as on the users list: nobody approves the changes of their own agent"))
	}
	for i, x := range c.Agents {
		if c.Listen != "" && x.Owner == "" {
			errs = append(errs, fmt.Errorf("agents[%d] (%s): owner: with approvals, name the person who answers for the agent, as on the users list: nobody approves the changes of their own agent", i, x.Name))
		}
	}
	return errs
}

// notOurs — ключ страницы одобрений не ключ этого сервера.
func (a *Approvals) notOurs(key ed25519.PrivateKey) error {
	if a.keys == nil {
		return nil
	}
	for _, k := range a.keys.Keys() {
		if k.Pub.Equal(key.Public()) {
			return errors.New("approvals: the key is this server's own: give esapprove a key of its own (esreceipt keygen)")
		}
	}
	return nil
}

// source — чему верить из файла решений: чьей подписи и чьей цепочке.
func (a *Approvals) source() approval.Source {
	return approval.Source{Path: a.Receipts, Keys: a.keys, Gateway: a.Gateway}
}

// stoppedText — строка -check о том, что агентов остановили люди (п. 164); "" — работают.
func (a *Approvals) stoppedText() string {
	src := a.source()
	switch st, err := src.Stops().Now(); {
	case err != nil:
		return fmt.Sprintf("note: whether people have stopped the agents is not checked, and the server does nothing for them until it can read it: %v", err)
	case st != nil:
		return fmt.Sprintf("the agents are stopped: %s has stopped them on the page of approvals at %s, and the server refuses every call until people let them go on", st.By, st.Time.UTC().Format("2006-01-02 15:04 UTC"))
	}
	return ""
}

// decisions — где ядру брать решения людей; nil — раздела approvals нет. key —
// ключ этого сервера: решения, подписанные им, были бы одобрением самому себе.
func (c *Config) decisions(key ed25519.PrivateKey) (*mcpcore.Approvals, error) {
	a := c.Approvals
	if a == nil {
		return nil, nil
	}
	if err := a.notOurs(key); err != nil {
		return nil, err
	}
	src := a.source()
	if _, err := src.Find(gateway.NewActionID(time.Now())); err != nil {
		return nil, fmt.Errorf("approvals: the decisions could not be read: %w", err)
	}
	return &mcpcore.Approvals{Source: src, Stops: src.Stops(), URL: a.URL, Wait: a.Wait.D()}, nil
}

// oneC проверяет настройки 1С (System "1c"): раздел 1c есть, настроек
// PostgreSQL нет.
func (c *Config) oneC(dir string) []error {
	var errs []error
	if c.DSN != "" || c.Pooler || c.PoolerActions != nil || c.MaxConnections != nil || c.PGSource != "" || c.Undo != nil || c.StatementTimeout != nil || c.LockTimeout != nil || c.ReplyTimeout != nil {
		errs = append(errs, errors.New("dsn, pooler, pooler_actions, max_connections, pg_source, undo, statement_timeout, lock_timeout and reply_timeout are for PostgreSQL: with \"system\": \"1c\" the timeouts are in the section 1c"))
	}
	o := c.OneC
	if o == nil {
		return append(errs, errors.New(`"system": "1c" needs the section 1c: url and user of the service of the extension`))
	}
	if u, err := url.Parse(o.URL); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		errs = append(errs, fmt.Errorf("1c.url %q: the address of the service, such as https://host/base/hs/es", o.URL))
	} else if u.Scheme == "http" {
		if h := u.Hostname(); !loopback(h) && h != "localhost" {
			errs = append(errs, fmt.Errorf("1c.url %s: the password of the server and the data of 1C go over it, so it must be https (or a loopback address)", o.URL))
		}
	}
	if o.User == "" {
		errs = append(errs, errors.New("1c.user: the 1C user of the server"))
	}
	if o.Password == "" {
		o.Password = os.Getenv("ESMCP_1C_PASSWORD")
	}
	if o.CA != "" && !filepath.IsAbs(o.CA) {
		o.CA = filepath.Join(dir, o.CA)
	}
	if o.Source == "" {
		o.Source = "1c"
	}
	for name, d := range map[string]*config.Duration{"1c.action_timeout": o.ActionTimeout, "1c.reply_timeout": o.ReplyTimeout} {
		if d != nil && d.D() <= 0 {
			errs = append(errs, fmt.Errorf("%s must be positive", name))
		}
	}
	return errs
}

// client — клиент к веб-серверу 1С: свои сертификаты центров (CA), если
// заданы.
func (o *OneC) client() (*http.Client, error) {
	tr, err := transport("1c.ca", o.CA)
	if err != nil {
		return nil, err
	}
	return &http.Client{Transport: tr}, nil
}

// network проверяет настройки сетевого режима и разбирает токены агентов.
func (c *Config) network() []error {
	var errs []error
	if c.Agent != "" {
		errs = append(errs, errors.New("agent is for stdio: in the network mode each entry of agents names its agent"))
	}
	if c.Owner != "" {
		errs = append(errs, errors.New("owner is for stdio: in the network mode the owner of an agent is in its entry of agents or on the users list"))
	}
	host, _, err := net.SplitHostPort(c.Listen)
	switch {
	case err != nil:
		errs = append(errs, fmt.Errorf("listen %q: %v", c.Listen, err))
	case (c.TLSCert == "") != (c.TLSKey == ""):
		errs = append(errs, errors.New("tls_cert and tls_key go together"))
	case c.TLSCert == "" && !loopback(host):
		errs = append(errs, fmt.Errorf("listen %s is not a loopback address: the agents' tokens, their SQL and the rows of the database go over it, so it needs tls_cert and tls_key", c.Listen))
	}
	if c.MetricsListen != "" {
		if err := metrics.CheckAddr(c.MetricsListen); err != nil {
			errs = append(errs, fmt.Errorf("metrics_listen %q: %w", c.MetricsListen, err))
		}
		c.stats = mcpcore.NewStats()
	}
	if len(c.Agents) == 0 && c.UsersFile == "" {
		errs = append(errs, errors.New("agents: name at least one agent and the SHA-256 of its token (esmcp -new-token prints a token and its hash), or give users_file"))
	}
	seen := map[string]bool{}
	for i, a := range c.Agents {
		if !validAgent(a.Name) {
			errs = append(errs, fmt.Errorf("agents[%d]: name %q: 1 to 128 characters, no control characters", i, a.Name))
		}
		h, err := hex.DecodeString(strings.TrimSpace(a.TokenSHA256))
		if err != nil || len(h) != sha256.Size {
			errs = append(errs, fmt.Errorf("agents[%d] (%s): token_sha256 must be 64 hex characters (esmcp -new-token prints one)", i, a.Name))
			continue
		}
		if a.Owner != "" && (!users.ValidName(a.Owner) || a.Owner == a.Name) {
			errs = append(errs, fmt.Errorf("agents[%d] (%s): owner %q: the name of the person who answers for the agent, as on the users list", i, a.Name, a.Owner))
		}
		if seen[string(h)] {
			errs = append(errs, fmt.Errorf("agents[%d] (%s): the same token as an earlier agent: each agent needs a token of its own", i, a.Name))
		}
		if empty := sha256.Sum256(nil); string(h) == string(empty[:]) {
			errs = append(errs, fmt.Errorf("agents[%d] (%s): token_sha256 is the hash of an empty token", i, a.Name))
		}
		seen[string(h)] = true
		var sum [sha256.Size]byte
		copy(sum[:], h)
		c.agents = append(c.agents, mcpcore.HTTPAgent{Name: a.Name, Token: sum, Owner: a.Owner})
	}
	for _, o := range c.AllowedOrigins {
		if o == "" || o == "*" || strings.ContainsAny(o, " \t") {
			errs = append(errs, fmt.Errorf("allowed_origins %q: an exact origin such as https://tools.example.com", o))
		}
	}
	if c.IdleClose == nil {
		d := config.Duration(defaultIdleClose)
		c.IdleClose = &d
	} else if c.IdleClose.D() < 0 {
		errs = append(errs, errors.New("idle_close is negative"))
	}
	return errs
}

// validAgent — имя агента: оно идёт в квитанции, журнал и тревоги людям.
func validAgent(name string) bool {
	if name == "" || len(name) > 128 || strings.TrimSpace(name) != name {
		return false
	}
	for _, r := range name {
		if unicode.IsControl(r) || r == unicode.ReplacementChar {
			return false
		}
	}
	return true
}

func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func main() {
	path := flag.String("config", "mcp.json", "server config")
	showVersion := flag.Bool("version", false, "print the version and the commit it was built from")
	showPub := flag.Bool("pubkey", false, "print the gateway's public key (64 hex) and exit: it goes to gateway_keys of the collector and gateway_key of the store")
	newToken := flag.Bool("new-token", false, "print a new token for an agent of the network mode and its SHA-256 for agents[].token_sha256, and exit")
	check := flag.Bool("check", false, "check the rules file of the config (policy) as this server reads it, print its rules of this server, warn of agents on whose changes nobody can decide, and exit: 0 - it is good, 1 - not")
	rulesFile := flag.String("rules", "", "with -check: the rules file to check instead of the one in the config, before it replaces the old one")
	tryNotify := flag.Bool("notify-test", false, "send a test message to every target of notify, say which did not take it, and exit")
	setup := flag.Bool("setup-sql", false, "print the SQL that makes the role of dsn in the database, with the rights the server needs on -tables and nothing else, and exit: a superuser of the database runs it")
	tables := flag.String("tables", "", "with -setup-sql: the tables agents work with, schema.table, separated by commas")
	readOnly := flag.Bool("read-only", false, "with -setup-sql: the role may only read them")
	flag.Parse()
	if *showVersion {
		fmt.Println(version.String("esmcp"))
		return
	}
	if *newToken {
		token, sum := users.NewToken()
		fmt.Println("token (give it to the agent's MCP client; it is shown only now):", token)
		fmt.Println("token_sha256 (put it in agents of the config):                 ", sum)
		return
	}
	service, err := isService()
	fail(err)
	asService = service
	cfg, err := loadConfig(*path)
	if err != nil && service {
		// Служба без настроек пишет отказ в журнал по умолчанию: её stderr
		// не видит никто.
		openLog(serviceLog(service, "", *path))
	}
	fail(err)
	if *showPub {
		key, err := gateway.LoadKey(cfg.Key)
		fail(err)
		fmt.Println(hex.EncodeToString(key.Public().(ed25519.PublicKey)))
		return
	}
	if *setup {
		sql, err := setupSQL(cfg, *tables, *readOnly)
		fail(err)
		fmt.Print(sql)
		return
	}
	if *tables != "" || *readOnly {
		fail(errors.New("-tables and -read-only go with -setup-sql"))
	}
	if *check || *rulesFile != "" {
		if !*check {
			fail(errors.New("-rules goes with -check"))
		}
		os.Exit(checkRules(cfg, *rulesFile, os.Stdout, os.Stderr))
	}
	if *tryNotify {
		os.Exit(notifyTest(cfg, os.Stdout, os.Stderr))
	}
	log, err := openLog(serviceLog(service, cfg.Log, *path))
	fail(err)
	// Настройки (в них пароль базы или 1С) и каталог с ними, открытые всем, —
	// отказ (P-430); после журнала — чтобы отказ службы было где прочесть.
	fail(winacl.CheckConfig(*path))
	if service && cfg.Listen == "" {
		fail(errors.New("a service serves the network mode: set listen (by stdio the agent's MCP client starts esmcp itself)"))
	}
	key, err := gateway.LoadKey(cfg.Key)
	fail(err)
	fail(prepareFiles(cfg))
	// Правила (п. 118) и список сотрудников — до того, как сервер начнёт
	// принимать вызовы: без правил он не работает, а отдел человека правила
	// берут из списка. Замену обоих сервер берёт на тех же условиях.
	rules, err := loadRules(cfg.Policy, cfg.Service, cfg.Approvals != nil, log)
	fail(err)
	approvals, err := cfg.decisions(key)
	fail(err)
	if len(rules.Rules().Own()) == 0 {
		log.Warn("no rule of the rules file is for this server: every call is refused until one is added", "file", cfg.Policy, "service", cfg.Service)
	}
	people, err := loadPeople(cfg, log)
	fail(err)
	if approvals != nil && people != nil {
		for _, a := range cfg.agents {
			if !slices.ContainsFunc(people.People(), func(p users.Entry) bool { return p.Name == a.Owner }) {
				log.Warn("the owner of an agent is not on the users list: if the name is misspelt, that person could approve the changes of their own agent", "agent", a.Name, "owner", a.Owner)
			}
		}
	}
	agents := cfg.agents
	if cfg.Listen == "" {
		agents = []mcpcore.HTTPAgent{{Name: cfg.Agent, Owner: cfg.Owner}}
	}
	grant := func(agent string) func() mcpcore.Grant { return grantFor(rules, people, agents, agent) }
	for _, w := range slices.Concat(uselessWords(cfg, rules.Rules()), undecided(cfg, rules.Rules(), people)) {
		log.Warn(w)
	}
	bell, err := openAlerts(cfg, log)
	fail(err)
	switch cfg.System {
	case "1c":
		serve1C(cfg, key, people, grant, approvals, bell, log)
		return
	case "http":
		serveHTTPSystem(cfg, key, people, grant, approvals, bell, log)
		return
	}
	dsn, err := pgwire.ParseDSN(cfg.DSN)
	fail(err)
	dsn.Pooler = cfg.Pooler
	var slots mcpserver.Slots // один предел на всех агентов процесса
	if cfg.Pooler {
		slots = mcpserver.NewSlots(*cfg.PoolerActions)
	}
	// server — сервер одного агента: настройки одни на всех, своё у агента —
	// имя в квитанциях и имя программы в pg_stat_activity.
	server := func(agent string) *mcpserver.Server {
		d := dsn
		if d.AppName == "" {
			d.AppName = "esmcp/" + agent
		}
		mc := mcpserver.Config{
			Agent: agent, Rules: grant(agent), Approvals: approvals, Stats: cfg.stats, StatementTimeout: cfg.StatementTimeout.D(), LockTimeout: cfg.LockTimeout.D(),
			ReplyTimeout: cfg.ReplyTimeout.D(),
			Pooler:       cfg.Pooler, AppName: d.AppName, Slots: slots,
			ReceiptsPath: cfg.Receipts, HeadPath: cfg.Head, Key: key, Gateway: cfg.Gateway, PGSource: cfg.PGSource, Version: version.String("esmcp"),
			Dial: func(params map[string]string) (mcpserver.DB, error) {
				c := d
				c.Params = params
				return pgwire.Dial(context.Background(), c)
			},
		}
		if cfg.Undo != nil {
			mc.Fetch = cfg.Undo.Fetch
			mc.UndoSearchPath = cfg.Undo.SearchPath
		}
		return mcpserver.New(mc, log)
	}
	first := cfg.Agent
	if cfg.Listen != "" {
		// Роль сервера одна на всех агентов: для проверки годится любое имя.
		first = "esmcp"
		if len(cfg.agents) > 0 {
			first = cfg.agents[0].Name
		}
	}
	srv := server(first)
	// Цепочка квитанций — этой системы: сервер 1С на том же файле — отказ
	// при запуске, а не на действии агента (P-675).
	fail(srv.Core().CheckChain())
	// Роль сервера — только его (DECISIONS, п. 39): иначе не начинать. База
	// недоступна — проверка при следующем запуске, а соединяться сервер будет
	// по первому вызову, как всегда.
	// Роль проверяется и на каждом новом соединении: база, недоступная
	// сейчас, не пропускает проверку (R1-4, R2-5, T-2).
	if err := srv.CheckRole(); errors.Is(err, mcpserver.ErrSharedRole) {
		fail(err)
	} else if err != nil {
		log.Warn("the database is unreachable: the role of the server is checked when a connection is made", "err", err)
	}
	// Действия, оборвавшиеся без квитанции исхода (прежний запуск убит или упал
	// посреди действия), — их исходы у базы (P-621): в фоне. База недоступна —
	// спросит, когда поднимется (P-957).
	settleAtStart(startAgents(cfg, first), cutOff(cfg, func() *mcpcore.Core { return server(first).Core() }), func(name string) (*mcpcore.Core, func()) {
		s := server(name)
		return s.Core(), s.Close
	}, log)
	// Остановка ждёт идущие вызовы: SQL агента, ответ базы, откат.
	grace := 2*cfg.StatementTimeout.D() + cfg.ReplyTimeout.D() + 30*time.Second
	if cfg.Listen == "" {
		fail(serveStdio(srv.Core(), os.Stdin, os.Stdout, stopSignals(), grace, os.Exit, log))
		return
	}
	srv.Close()
	serveNetwork(func(ctx context.Context) error {
		return serveHTTP(ctx, cfg, people, func(agent string) *mcpcore.Core { return server(agent).Core() }, grace, log)
	}, grace)
}

// serveNetwork ведёт сетевой режим (run), пока его не остановят: службу —
// диспетчер служб Windows, иначе — сигнал. grace — сколько остановка ждёт
// идущие вызовы: столько же служба просит у диспетчера.
func serveNetwork(run func(context.Context) error, grace time.Duration) {
	if asService {
		fail(runService(run, grace))
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), stopWith()...)
	defer stop()
	fail(run(ctx))
}

// serve1C — сервер для 1С (System "1c"): по stdio или в сетевом режиме;
// people — список сотрудников (nil — нет), grant — что правила дают агенту,
// approvals — где решения людей (nil — одобрений нет), bell — тревоги людям
// (nil — нет).
func serve1C(cfg *Config, key ed25519.PrivateKey, people *users.List, grant func(agent string) func() mcpcore.Grant, approvals *mcpcore.Approvals, bell *alerts, log *slog.Logger) {
	o := cfg.OneC
	hc, err := o.client()
	fail(err)
	mc := mcp1c.Config{URL: o.URL, User: o.User, Password: o.Password, HTTP: hc, Kept: bell.kept(cfg), Stats: cfg.stats,
		ReceiptsPath: cfg.Receipts, HeadPath: cfg.Head, Key: key, Gateway: cfg.Gateway, Source: o.Source, Version: version.String("esmcp")}
	if o.ActionTimeout != nil {
		mc.ActionTimeout = o.ActionTimeout.D()
	}
	if o.ReplyTimeout != nil {
		mc.ReplyTimeout = o.ReplyTimeout.D()
	}
	server := func(agent string) *mcp1c.Server {
		c := mc
		c.Agent, c.Rules, c.Approvals = agent, grant(agent), approvals
		return mcp1c.New(c, log)
	}
	first := cfg.Agent
	if cfg.Listen != "" {
		first = "esmcp"
		if len(cfg.agents) > 0 {
			first = cfg.agents[0].Name
		}
	}
	srv := server(first)
	// Цепочка квитанций — этой системы: сервер PostgreSQL на том же файле —
	// отказ при запуске, а не на действии агента (P-675).
	fail(srv.Core().CheckChain())
	// Пользователь 1С — только сервера: без прав администратора и без входа в
	// клиент (как роль PostgreSQL, п. 39); журнал базы пишет события
	// действий (P-609). 1С недоступна — проверка на первом вызове и потом раз
	// в минуту.
	err = srv.Check(context.Background())
	switch {
	case errors.Is(err, mcp1c.ErrSharedUser) || errors.Is(err, mcp1c.ErrLogLevel):
		fail(err)
	case err != nil:
		log.Warn("1C is unreachable: the 1C user of the server is checked on the first call", "err", err)
	}
	// Действия, оборвавшиеся без квитанции исхода (прежний запуск убит или упал
	// посреди действия), — их исходы у 1С (P-604): в фоне. 1С недоступна —
	// спросит, когда поднимется (P-957).
	settleAtStart(startAgents(cfg, first), cutOff(cfg, func() *mcpcore.Core { return server(first).Core() }), func(name string) (*mcpcore.Core, func()) {
		s := server(name)
		return s.Core(), s.Close
	}, log)
	act, reply := mc.ActionTimeout, mc.ReplyTimeout
	if act == 0 {
		act = 2 * time.Minute
	}
	if reply == 0 {
		reply = time.Minute
	}
	grace := act + 2*reply + 30*time.Second
	if cfg.Listen == "" {
		err := serveStdio(srv.Core(), os.Stdin, os.Stdout, stopSignals(), grace, bell.exit, log)
		bell.Close()
		fail(err)
		return
	}
	srv.Close()
	serveNetwork(func(ctx context.Context) error {
		defer bell.Close()
		return serveHTTP(ctx, cfg, people, func(agent string) *mcpcore.Core { return server(agent).Core() }, grace, log)
	}, grace)
}

// startAgents — агенты этого запуска: по stdio — один (first); в сетевом
// режиме — все из agents (людей из списка сотрудников добавит cutOff).
func startAgents(cfg *Config, first string) []string {
	if cfg.Listen == "" {
		return []string{first}
	}
	var names []string
	for _, a := range cfg.agents {
		names = append(names, a.Name)
	}
	return names
}

// cutOff — в сетевом режиме: имена с оборванными действиями в текущем файле
// квитанций (mcpcore.Core.CutOff), чтобы запуск выяснил и действия людей из
// списка сотрудников, а не только agents конфига: человек, которому велено
// не повторять действие с неизвестным исходом, иначе ждал бы исхода, а
// сервер — его следующего действия (P-644). По stdio агент один — nil.
func cutOff(cfg *Config, core func() *mcpcore.Core) func() ([]string, error) {
	if cfg.Listen == "" {
		return nil
	}
	return func() ([]string, error) { return core().CutOff() }
}

// settleAtStart — в фоне: исходы действий агентов names и тех, кого назовёт
// more (cutOff; может быть nil), оборвавшихся без квитанции исхода
// (mcpcore.Core.Settle; P-604, P-621, P-644). Запуск их не ждёт: клиент MCP
// ждёт ответа на initialize, а чтение файла квитанций и выяснение у системы
// может идти до её срока ответа на каждое действие; замок действий агента и
// так ставит его перед первым действием агента. У каждого агента — свой
// экземпляр сервера (core; done закрывает его соединение): работающий держит
// свою память сеанса, а выяснение идёт рядом с его вызовами. Не вышло
// (система ещё не поднялась) — спрашивает снова, всё реже (settleRetry), пока
// не ответит: иначе до следующего вызова агента, хоть через неделю, людей об
// оборванном не позвал бы никто (P-957). Раньше ответит — первое действие
// агента или его actions.
func settleAtStart(names []string, more func() ([]string, error), core func(agent string) (*mcpcore.Core, func()), log *slog.Logger) {
	go func() {
		if more != nil {
			names = slices.Clone(names)
			extra, err := listCutOff(more, log)
			if err != nil {
				log.Warn("the receipts file could not be read for the actions cut off without their outcome receipt: the agents of the config are settled at start, the others at their first action or actions",
					"err", err)
			}
			for _, n := range extra {
				if !slices.Contains(names, n) {
					names = append(names, n)
				}
			}
		}
		for _, name := range names {
			go func() {
				// Паника здесь не роняет запуск: оборванные выяснит первое
				// действие агента (P-630).
				defer func() {
					if p := recover(); p != nil {
						log.Error("the outcomes of actions cut off without their outcome receipt are not settled at start: a failure inside the server",
							"agent", name, "panic", fmt.Sprint(p), "stack", string(debug.Stack()))
					}
				}()
				once := func() error {
					c, done := core(name)
					defer done()
					_, err := c.Settle(context.Background())
					return err
				}
				for i, pause := 0, settleRetry; ; i, pause = i+1, min(2*pause, settleRetryMax) {
					err := once()
					if err == nil {
						return
					}
					if i == 0 {
						log.Warn("the outcomes of actions cut off without their outcome receipt are not settled at start: the server asks again in the background, and the first action of the agent settles them too",
							"agent", name, "err", err)
					}
					time.Sleep(pause)
				}
			}()
		}
	}()
}

// settleRetry, settleRetryMax — через сколько settleAtStart спрашивает снова в
// первый раз и сколько ждёт самое большее (в тестах — меньше).
var settleRetry, settleRetryMax = 5 * time.Second, 5 * time.Minute

// listCutOff — more(), а паника в нём — ошибка: запуск она не роняет.
func listCutOff(more func() ([]string, error), log *slog.Logger) (names []string, err error) {
	defer func() {
		if p := recover(); p != nil {
			log.Error("a failure inside the server while the receipts file was read for the actions cut off without their outcome receipt",
				"panic", fmt.Sprint(p), "stack", string(debug.Stack()))
			names, err = nil, fmt.Errorf("a failure inside the server: %v", p)
		}
	}()
	return more()
}

// stopWith — сигналы остановки сервера: SIGTERM, Ctrl+C и закрытое окно
// терминала (SIGHUP; запущенному через nohup он не указ).
func stopWith() []os.Signal {
	list := []os.Signal{os.Interrupt, syscall.SIGTERM}
	if !signal.Ignored(syscall.SIGHUP) {
		list = append(list, syscall.SIGHUP)
	}
	return list
}

// stopSignals — сигналы остановки (stopWith) для сервера по stdio. Клиент,
// который запустил его, может и умереть, а трубы закроются: запись в закрытую —
// ошибка записи, а не смерть от SIGPIPE посреди действия, без квитанции исхода
// и без тревоги (P-959).
func stopSignals() <-chan os.Signal {
	signal.Ignore(syscall.SIGPIPE)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, stopWith()...)
	return sig
}

// serveStdio — сервер по stdio (core.Serve), но сигнал остановки не обрывает
// вызов, который идёт. Клиент MCP, закрывая сервер, закрывает его ввод и
// следом шлёт SIGTERM; сервер умирал сразу, посреди действия, а 1С (или
// COMMIT PostgreSQL) доводила его до конца — без квитанции исхода (разбор
// 06.12). Теперь: вызова нет — выход сразу; вызов идёт — он дописывает исход
// и ответ (не дольше grace), и тогда выход. exit — os.Exit (тесты — своё).
func serveStdio(core *mcpcore.Core, in io.Reader, out io.Writer, stop <-chan os.Signal, grace time.Duration, exit func(int), log *slog.Logger) error {
	turn := new(sync.Mutex)
	turn.Lock() // занят, пока вызов идёт; свободен, пока сервер ждёт строку
	go func() {
		s, ok := <-stop
		if !ok {
			return
		}
		free := make(chan struct{})
		go func() {
			turn.Lock()
			close(free)
		}()
		select {
		case <-free:
			exit(0)
		case <-time.After(grace):
			log.Error("stopped while a call was still running: its outcome may be missing from the receipts", "signal", s.String(), "waited", grace)
			exit(1)
		}
	}()
	return core.ServeTurn(in, out, turn)
}

// serveHTTP — сетевой режим: принимает клиентов MCP, пока ctx жив. При
// остановке ждёт вызовы, которые идут (действие должно дописать исход), не
// дольше, чем может идти одно действие, и закрывает соединения с базой.
func serveHTTP(ctx context.Context, cfg *Config, people *users.List, core func(string) *mcpcore.Core, grace time.Duration, log *slog.Logger) error {
	var cert *tlsreload.Cert
	if cfg.TLSCert != "" {
		var err error
		// Ключ TLS, открытый всем, — отказ, как у шлюза: под Windows режимы
		// файла его не закрывают.
		check := func(*tls.Certificate) error { return winacl.Check(cfg.TLSKey, tlsKeyWhy) }
		if cert, err = tlsreload.Load(cfg.TLSCert, cfg.TLSKey, tlsreload.Options{Check: check, Log: log}); err != nil {
			return err
		}
	}
	h := mcpcore.NewHTTP(cfg.door(people, core, log))
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if cert != nil {
		tc.GetCertificate = cert.GetCertificate
	}
	hs := &http.Server{
		Addr: cfg.Listen, Handler: h,
		// Предела на ответ нет: вызов держат пределы самого сервера (таймер
		// запроса агента, ожидание ответа базы, замок действий агента), а
		// отрезанный по времени ответ на действие, которое зафиксировано, хуже
		// долгого.
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: time.Minute, IdleTimeout: 2 * time.Minute,
		TLSConfig: tc,
		ErrorLog:  h.ErrorLog(),
	}
	if cfg.MetricsListen != "" {
		cfg.stats.Expect(core("esmcp")) // инструменты у всех агентов одни: годится любое имя
		stop, addr, err := metrics.Listen(cfg.MetricsListen, func() []metrics.Family { return cfg.stats.Metrics(cfg.Service, cfg.Receipts) })
		if err != nil {
			return fmt.Errorf("metrics_listen: %w", err)
		}
		defer stop()
		log.Info("metrics", "listen", addr)
	}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	errc := make(chan error, 1)
	go func() {
		if cert != nil {
			// Пути пусты: сертификат даёт tc.GetCertificate (P-475).
			errc <- hs.ServeTLS(ln, "", "")
		} else {
			errc <- hs.Serve(ln)
		}
	}()
	log.Info("esmcp is listening", "addr", ln.Addr().String(), "path", mcpcore.MCPPath, "tls", cert != nil, "agents", len(cfg.agents), "version", version.String("esmcp"))
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
wait:
	for {
		select {
		case err := <-errc:
			h.Close()
			return err
		case <-tick.C:
			h.CloseIdle()
		case <-ctx.Done():
			break wait
		}
	}
	log.Info("esmcp is stopping: waiting for the calls in progress")
	// Вызовы из очередей агентов не начинаются: остановка ждёт только идущие
	// (P-528).
	h.Drain()
	sctx, cancel := context.WithTimeout(context.Background(), grace)
	defer cancel()
	err = hs.Shutdown(sctx)
	h.Close()
	return err
}

// loadRules — правила службы service из файла path (п. 118): вид — база
// (policy.DB). Замену файла сервер берёт без перезапуска. Файл, открытый под
// Windows другим пользователям, — отказ, как настройки: кто может его менять,
// тот раздаёт права в базе (под Unix права не проверяются, как у файла
// настроек). approvals — в настройках есть раздел approvals.
func loadRules(path, service string, approvals bool, log *slog.Logger) (*policy.File, error) {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	check := &rulesCheck{path: path, service: service, approvals: approvals, log: log}
	f, err := policy.Load(path, policy.Options{Service: service, Kind: policy.DB, Check: check.run, Log: log})
	check.running = err == nil
	return f, err
}

// rulesCheck — может ли сервер исполнить правила. Правило с approve_over без
// раздела approvals при запуске — ошибка: решать некому. Но работающий сервер
// такую версию берёт: иначе в силе оставались бы прежние правила, и ужесточение
// («каждое изменение — с одобрением») молча не действовало бы, — а изменения
// больше порога отклоняет ядро (mcpcore.Step.Ask), пока раздела нет.
type rulesCheck struct {
	path, service string
	approvals     bool
	log           *slog.Logger
	running       bool   // сервер уже работает: это замена файла
	said          string // версия, о которой в журнале уже сказано
}

func (c *rulesCheck) run(r *policy.Rules) error {
	for _, x := range r.Own() {
		if !x.Grant.Approve || c.approvals {
			continue
		}
		err := fmt.Errorf("rule %d: approve_over needs the section approvals in the config of %s: where the decisions of people are (esapprove)", x.N, c.service)
		if !c.running {
			return err
		}
		if c.said != r.Version() {
			c.said = r.Version()
			c.log.Error("the new rules ask for people's approvals, and this server has nowhere to get them: until its config has the section approvals, it refuses every change over approve_over",
				"file", c.path, "service", c.service, "err", err)
		}
	}
	return winacl.CheckConfig(c.path)
}

// loadPeople — список сотрудников сетевого режима (users_file); nil — его
// нет. Его замену сервер берёт на тех же условиях, что при запуске.
func loadPeople(cfg *Config, log *slog.Logger) (*users.List, error) {
	if cfg.UsersFile == "" {
		return nil, nil
	}
	return users.Load(cfg.UsersFile, users.Options{Service: cfg.Service, Check: cfg.notAnAgent, Log: log})
}

// grantFor — что правила дают агенту name сейчас (mcpcore.Config.Rules):
// человеку из списка сотрудников — по имени и отделу из списка, агенту из
// agents и агенту stdio — по имени (его называет people группы правил).
// Ядро спрашивает на каждом запросе: новая версия правил или списка
// действует с первого запроса после того, как сервер её прочёл. Там же — кто
// отвечает за агента без человека (owner списка или agents): в квитанцию.
//
// Имени нет ни там, ни там — прав нет, хотя бы правило и было «всем» ("*"):
// человека убрали из списка или сняли доступ, пока его вызов шёл от двери сюда,
// и «все» — уже не он. Пределы правила остаются: по ним считается, сколько
// строк записать за действием с неизвестным счётом (mcpcore, count), а ядро с
// именем самого сервера ("esmcp") собирает этот счёт за всех при запуске.
func grantFor(rules *policy.File, people *users.List, agents []mcpcore.HTTPAgent, name string) func() mcpcore.Grant {
	at := slices.IndexFunc(agents, func(a mcpcore.HTTPAgent) bool { return a.Name == name })
	return func() mcpcore.Grant {
		rs := rules.Rules()
		p, owner, known := policy.Person{Name: name}, "", true
		switch {
		case at >= 0:
			owner = agents[at].Owner
		case people != nil:
			known = false
			for _, e := range people.People() {
				if e.Name == name && e.Vouches == "" && e.Allowed && !e.Expired {
					p.Department, owner, known = e.Department, e.Owner, true
					break
				}
			}
		}
		g := rs.Grant(p)
		if !known {
			g.Rule, g.Write, g.Undo = 0, false, false
		}
		return mcpcore.Grant{Version: rs.Version(), Rule: g.Rule, Write: g.Write, Undo: g.Undo, Owner: owner, Limits: mcpcore.Limits{
			MaxRows: g.MaxRows, RowLimit: g.RowLimit, WindowRows: g.WindowRows, Window: g.Window, ActionsPerMinute: g.ActionsPerMinute,
			Approve: g.Approve, ApproveOver: g.ApproveOver,
			LogReads: g.LogReads, ReadRows: g.ReadRows, ReadBytes: int64(g.ReadKB) << 10}}
	}
}

// checkRules — esmcp -check: правила этого сервера из файла (file, а пусто
// — policy настроек) строками, как их прочтёт сервер. Код выхода: 0 — файл
// годится, 1 — нет (что не так — в stderr). Без file — ещё и остальное, что
// сервер прочтёт при запуске (checkStart). Последними — агенты, чьи большие
// изменения некому разрешить (undecided); на код выхода это не влияет.
func checkRules(cfg *Config, file string, stdout, stderr io.Writer) int {
	whole := file == ""
	if whole {
		file = cfg.Policy
	}
	f, err := loadRules(file, cfg.Service, cfg.Approvals != nil, nil)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	for _, line := range f.Rules().Text(file) {
		fmt.Fprintln(stdout, line)
	}
	for _, w := range uselessWords(cfg, f.Rules()) {
		fmt.Fprintln(stdout, "note:", w)
	}
	if len(f.Rules().Own()) == 0 {
		// Годный файл без правил этой службы (P-852): сервер с ним
		// запускается и отказывает на каждый вызов.
		fmt.Fprintf(stdout, "no rule is for %s: the server refuses every call until one is added\n", cfg.Service)
	}
	if a := cfg.Approvals; a != nil {
		waits := "a call does not wait for a decision"
		if w := a.Wait.D(); w > 0 {
			waits = fmt.Sprintf("a call waits for a decision up to %s", w)
		}
		fmt.Fprintf(stdout, "approvals: the decisions of %s are read from %s; %s\n", a.Gateway, a.Receipts, waits)
		if line := a.stoppedText(); line != "" {
			fmt.Fprintln(stdout, line)
		}
	}
	for _, line := range notifyText(cfg) {
		fmt.Fprintln(stdout, line)
	}
	code := 0
	if whole && !checkStart(cfg, stdout, stderr) {
		code = 1
	}
	if cfg.System == "http" {
		code = max(code, checkHTTPSystem(cfg, stdout, stderr))
	}
	if cfg.Approvals != nil {
		people, err := loadPeople(cfg, nil)
		if err != nil && !whole { // без -rules об этом сказал checkStart
			fmt.Fprintf(stdout, "note: whether somebody can decide on the changes is not checked: %v\n", err)
		}
		for _, w := range undecided(cfg, f.Rules(), people) {
			fmt.Fprintln(stdout, "warning:", w)
		}
	}
	return code
}

// checkStart — что сервер кроме правил прочтёт при запуске (P-967): свой ключ,
// чей ключ стоит в approvals, список сотрудников. false — с этим он не
// запустится (что не так — в stderr). Файла нет или он закрыт от того, кто
// проверяет, — строка note: проверяют и до того, как ключ сделан, и не от
// имени службы.
func checkStart(cfg *Config, stdout, stderr io.Writer) bool {
	good := true
	tell := func(what string, err error) {
		switch {
		case err == nil:
		case errors.Is(err, fs.ErrNotExist), errors.Is(err, fs.ErrPermission):
			fmt.Fprintf(stdout, "note: %s is not checked, and the server does not start until it can read it: %v\n", what, err)
		default:
			fmt.Fprintf(stderr, "error: %s: %v\n", what, err)
			good = false
		}
	}
	key, err := gateway.LoadKey(cfg.Key)
	tell("key", err)
	if err == nil && cfg.Approvals != nil {
		tell("gateway_key", cfg.Approvals.notOurs(key))
	}
	people, err := loadPeople(cfg, nil)
	tell("users_file", err)
	if people != nil {
		for _, line := range chatText(people.People()) {
			fmt.Fprintln(stdout, line)
		}
	}
	return good
}

// notAnAgent — проверка списка сотрудников (users.Options.Check): человек,
// которого сервер пускает, не носит имени агента из agents и не держит его
// токена — иначе вызовы двух разных клиентов шли бы одним агентом. Токен
// агента под другим именем — ошибка и у того, кого сервер не пускает: здесь
// его держатель — агент, в шлюзе — человек, и имена в квитанциях служб
// разошлись бы. Бот под своим именем в обоих списках (шлюз — по списку,
// этот сервер — по agents) — можно. И файл закрыт от других пользователей
// Windows, как настройки.
func (c *Config) notAnAgent(people []users.Entry) error {
	var errs []error
	for _, p := range people {
		for _, a := range c.agents {
			switch {
			case p.Allowed && p.Name == a.Name:
				errs = append(errs, fmt.Errorf("users_file: %s is also an agent in agents: give one of them another name", p.Name))
			case p.Token == a.Token && (p.Allowed || p.Name != a.Name):
				errs = append(errs, fmt.Errorf("users_file: %s has the token of the agent %s: each needs a token of their own", p.Name, a.Name))
			}
		}
	}
	errs = append(errs, winacl.CheckConfig(c.UsersFile))
	return errors.Join(errs...)
}

// prepareFiles создаёт каталог квитанций и проверяет, что он закрыт от
// других пользователей машины и что голову цепочки сервер сможет вести. Под
// Windows режимы ничего не закрывают: новый каталог получает свой список
// доступа, а открытый всем — отказ (internal/winacl); под Unix — прежний
// каталог 0700.
func prepareFiles(cfg *Config) error {
	dir := filepath.Dir(cfg.Receipts)
	if err := winacl.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := winacl.Check(dir, "whoever reads it reads every action of the agents, and a file changed there breaks the chain of receipts"); err != nil {
		return err
	}
	if cfg.Head != "" {
		return gateway.CheckHead(cfg.Head, cfg.Receipts)
	}
	return nil
}

// tlsKeyWhy — чем опасен ключ TLS, открытый всем: отказ при запуске и при
// замене сертификата.
const tlsKeyWhy = "whoever reads it can pose as this server to the agents and take their tokens"

// defaultLog — журнал службы Windows без log в настройках: рядом с ними.
const defaultLog = "esmcp.log"

// serviceLog — куда писать журнал: настроенный файл; у службы без него — файл
// по умолчанию рядом с настройками; иначе — stderr ("").
func serviceLog(service bool, configured, configPath string) string {
	if configured != "" || !service {
		return configured
	}
	return filepath.Join(filepath.Dir(configPath), defaultLog)
}

// fileLog — журнал сервера, когда он в файле: туда же — отказ, с которым
// сервер останавливается (fail).
var fileLog *slog.Logger

// logFile — файл этого журнала (тестам — закрыть его).
var logFile *os.File

// asService — esmcp запустил диспетчер служб Windows.
var asService bool

// openLog — журнал сервера: в файл path (дописывается) или, без него, в
// stderr. Под Windows новый каталог журнала — со своим списком доступа, а
// открытый всем — отказ, записанный в тот же журнал.
func openLog(path string) (*slog.Logger, error) {
	if path == "" {
		return slog.New(slog.NewTextHandler(os.Stderr, nil)), nil
	}
	if err := winacl.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o640)
	if err != nil {
		return nil, err
	}
	fileLog, logFile = slog.New(slog.NewTextHandler(f, nil)), f
	if err := winacl.Check(filepath.Dir(path), "whoever reads it sees which agents acted and when"); err != nil {
		return nil, err
	}
	return fileLog, nil
}

// fail — ошибка, с которой сервер работать не может: в stderr и в журнал,
// если он в файле; у службы без журнала — в журнал событий Windows.
func fail(err error) {
	if err == nil {
		return
	}
	if fileLog != nil {
		fileLog.Error("esmcp stops", "err", err)
		// И строкой как есть: в записи выше кавычки и \ экранированы, а
		// команду из отказа (icacls) человек копирует отсюда.
		if logFile != nil {
			fmt.Fprintln(logFile, "error:", err)
		}
	} else if asService {
		eventLogError(err)
	}
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}
