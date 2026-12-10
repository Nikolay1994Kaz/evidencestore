package llmgate

// Личное — к локальной модели (DECISIONS, п. 60): что ищется, что нет, и
// куда шлюз отправляет запрос.

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

// TestPrivateMojibake — P-451: UTF-8, прочитанный как Windows-1251 (так
// отдают текст программы Windows), слова и пометки не прячет. Строки получены
// Python'ом: bytes.decode("cp1251"), 0x98 → U+0098, как у Windows.
func TestPrivateMojibake(t *testing.T) {
	p := Private{Terms: []string{"Ромашка"}}
	cases := []struct{ name, text, want string }{
		// «Договор с ТОО «Ромашка».»
		{"term", "Р”РѕРіРѕРІРѕСЂ СЃ РўРћРћ В«Р РѕРјР°С€РєР°В».", "term"},
		// «КОНФИДЕНЦИАЛЬНО»: «И» — D0 98, а байт 0x98 в Windows-1251 не занят
		{"marker with И", "РљРћРќР¤Р\u0098Р”Р•РќР¦Р\u0098РђР›Р¬РќРћ", "marker"},
		// «Коммерческая тайна» посреди вывода команды
		{"marker in output", "Output:\r\nРљРѕРјРјРµСЂС‡РµСЃРєР°СЏ С‚Р°Р№РЅР°\r\n", "marker"},
		// обычный русский текст: восстанавливать нечего, ложных находок нет
		{"plain russian", "Сводка по продажам за месяц, Сергей Ёлкин", ""},
		// уже испорченное (знаки замены, как у Codex на Windows) — слов в нём нет
		{"replacement chars", "�?���?: ��", ""},
	}
	for _, c := range cases {
		if got := findKinds(t, p, c.text); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
	sc, err := newScanner(p)
	if err != nil {
		t.Fatal(err)
	}
	// В квитанции такой строки нет: она закрыта целиком.
	if got := sc.redact("РўРћРћ В«Р РѕРјР°С€РєР°В»"); got != "[term]" {
		t.Errorf("redact: got %q", got)
	}
	// Тело, где «кракозябры» — вывод инструмента.
	body := []byte(`{"input":[{"type":"function_call_output","output":"РљРѕРјРјРµСЂС‡РµСЃРєР°СЏ С‚Р°Р№РЅР°"}]}`)
	if counts, ok := sc.scanBody(body); !ok || counts[FindMarker] != 1 {
		t.Errorf("scanBody: %v %v", counts, ok)
	}
}

func findKinds(t *testing.T, p Private, s string) string {
	t.Helper()
	sc, err := newScanner(p)
	if err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for _, x := range sc.spans(s) {
		kinds = append(kinds, x.kind)
	}
	return strings.Join(kinds, ",")
}

func TestPrivateFinds(t *testing.T) {
	terms := Private{Terms: []string{"Ромашка"}}
	for _, c := range []struct {
		text, want string
	}{
		// Личное.
		{"ИИН клиента 900101300017.", FindIIN},
		{"ИИН 001231500775", FindIIN}, // родился 31.12.2000
		{"ИИН 850715400129", FindIIN},
		{"карта 4111 1111 1111 1111", FindCard},
		{"карта 4111-1111-1111-1111", FindCard},
		{"IBAN KZ86125KZT5004100100", FindIBAN},
		{"звоните +7 701 234 56 78", FindPhone},
		{"тел. 8 (777) 123-45-67", FindPhone},
		{"паспорт N12345678", FindDoc},
		{"-----BEGIN OPENSSH PRIVATE KEY-----", FindSecret},
		{"-----BEGIN RSA PRIVATE KEY-----", FindSecret},
		{"aws_access_key_id = AKIAIOSFODNN7EXAMPLE", FindSecret},
		{"ghp_" + strings.Repeat("a1", 18), FindSecret},
		{"AIza" + strings.Repeat("Ab3", 11) + "xy", FindSecret},
		{"sk-ant-api03-" + strings.Repeat("Ab3", 10), FindSecret},
		{"sk-proj-" + strings.Repeat("Ab3", 12), FindSecret},
		{"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U", FindSecret},
		{"DATABASE_URL=postgres://app:S3cretPass@db.local:5432/shop", FindSecret},
		{`password = "Xk9pL2mQ7vR4"`, FindSecret},
		// Без кавычек — как в .env и в выводе env (P-477).
		{"DB_PASSWORD=Qw7!x9Lp2mZr", FindSecret},
		{"PGPASSWORD=s3cr3tPass", FindSecret},
		{"export MYSQL_PWD=Zx81!kq9", FindSecret},
		{"AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCY1EXAMPLE", FindSecret},
		{"CLIENT_SECRET=a1b2c3d4e5f6", FindSecret},
		// Токен evidencestore — и сам по себе, и в окружении агента (п. 71).
		{"x-es-token: " + users.TokenPrefix + strings.Repeat("Ab3_-", 8) + "xyz", FindSecret},
		{"ES_TOKEN=" + users.TokenPrefix + strings.Repeat("Ab3_-", 8) + "xyz", FindSecret},
		// И без имени рядом — в тексте, в ссылке (P-712): имя рядом с ним
		// ловят и правила «ИМЯ=значение» и строки YAML, и правило токена за
		// ними не видно.
		{"вот мой токен " + users.TokenPrefix + strings.Repeat("Ab3_-", 8) + "xyz, проверь", FindSecret},
		{"https://gate.local/?t=" + users.TokenPrefix + strings.Repeat("Ab3_-", 8) + "xyz", FindSecret},
		{"Документ строго КОНФИДЕНЦИАЛЬНО", FindMarker},
		{"Коммерческая тайна ТОО", FindMarker},
		{"Гриф: «Конфиденциально».", FindMarker},
		{"CONFIDENTIAL — do not distribute", FindMarker},
		// Пароль строкой YAML без кавычек (P-542): compose, application.yml, письмо.
		{"password: Qw7!x9Lp2mZr", FindSecret},
		{"production:\n  host: db.shop.local\n  password: Qw7!x9Lp2mZr\n  database: shop_prod\n", FindSecret},
		{"environment:\r\n  POSTGRES_PASSWORD: s3cr3tPass\r\n  POSTGRES_DB: shop\r\n", FindSecret},
		{"    - api_key: Xk9pL2mQ7vR4zz  # выдан 01.12", FindSecret},
		{"spring.datasource.password: Zx81!kq9w", FindSecret},
		{"Логин: admin\nПароль: Summer2026!kz\n", FindSecret},
		// Номер карты сразу за другими цифрами (P-646).
		{"заказ 12345 4111 1111 1111 1111", FindCard},
		{"900101300019 4111 1111 1111 1111", FindCard}, // 12 цифр — не ИИН: разряд не сходится
		{"3782 822463 10005", FindCard},                // American Express: 4-6-5
		{"5555 5555 5555 4444", FindCard},              // Mastercard
		{"2200 1234 5678 9019", FindCard},              // «Мир»
		// Не личное.
		{"ИИН 900101300019", ""},          // контрольный разряд не сходится
		{"номер 123456789012", ""},        // месяц 34
		{"карта 4111 1111 1111 1112", ""}, // Луна не сходится
		{"время 1700000000000", ""},       // 13 цифр, первая 1
		// Дата со временем — не карта, хоть по Луну и сходится: журнал 1С,
		// версии модулей Go, имена миграций.
		{"20261208174703", ""},
		{"запись 20261130000042 журнала", ""},
		{"github.com/x/y v0.7.1-0.20261124130000-52654c6b1fb8", ""},
		{"20261208174703123", ""},                    // с миллисекундами
		{"период 2026-12-01 2026-12-08", ""},         // две даты
		{"20261201 20261208", ""},                    //
		{"коды 200 404 500 301 302 200 201 204", ""}, // числа через пробел
		{"4 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1", ""},      // цифры вразбивку — не запись номера
		{"id_4111111111111111", ""},                  // вплотную к слову — не номер, как у \\b выражения
		{"4111111111111111px", ""},
		{"карта4111111111111111.", FindCard}, // кириллица слову \\b не знак
		// Пометка документа — отдельным словом.
		{"Политика конфиденциальности сайта", ""},
		{"CBC provides confidentiality by xoring", ""},
		{"NonConfidentialData", ""},
		{"NONCONFIDENTIAL build", ""},
		{"the private key must be kept confidential", ""}, // слово текста, не гриф
		{"Confidential Information means any data", ""},
		// Число, которое сходится по Луну, но таких номеров системы не выдают.
		{"45117632943295", ""},  // 14 цифр на 4: у Visa 13, 16 или 19
		{"539210105890946", ""}, // 15 цифр на 53: у Mastercard 16
		{"28113086280061", ""},  // начала 28 нет
		// YAML: код, пути, адреса, заглушки и переменные — не пароль.
		{"password: str = Field(min_length=8)", ""},
		{"    token: cfg.Token2,", ""},
		{"secret: /run/secrets/db_password1", ""},
		{"token: https://sso.example.kz/v2/token", ""},
		{"password: ${DB_PASSWORD1}", ""},
		{"password: {{ .Values.db.password1 }}", ""},
		{"password: your_password_here1", ""},
		{"password: changeme", ""},
		{"max_tokens: 4096abcd", ""},                      // ключ не кончается словом пароля
		{"token: abc12", ""},                              // короче 8 знаков
		{"the password: Qw7!x9Lp2mZr is old", ""},         // не строка настроек
		{"IBAN KZ86125KZT5004100101", ""},                 // mod 97
		{"телефон +7 495 123 45 67", ""},                  // не мобильный
		{"postgres://user:password@localhost/db", ""},     // заглушка
		{"postgres://app:${DB_PASSWORD}@db/x", ""},        // переменная
		{`password = "your_password_here1"`, ""},          // заглушка
		{`token = os.getenv("TOKEN")`, ""},                // код
		{`API_KEY = os.environ["API_KEY"]`, ""},           // код: пробелы вокруг «=»
		{"client(api_key=API_KEY1)", ""},                  // код: имя строчными
		{"TOKEN = config.token_v2", ""},                   // код: пробелы вокруг «=»
		{"PWD=/home/kim/shop2", ""},                       // каталог оболочки
		{"OLDPWD=/home/kim/shop1", ""},                    // тоже
		{"MAX_TOKENS=8192", ""},                           // не токен
		{"DB_PASSWORD=${DB_PASSWORD}", ""},                // переменная
		{"TOKEN=changeme", ""},                            // заглушка
		{"SECRET_KEY=your-secret-key-123", ""},            // заглушка
		{"export QUILL_SIGN_PASSWORD=[p12-password]", ""}, // заглушка из README
		{"DB_PASSWORD=Qw7x9L", ""},                        // короче 8 знаков
		{users.TokenPrefix + "short1", ""},                // не токен: короче
		{"Bearer sk-proj-secret", ""},                     // короткая заглушка
		{"пишите на ivanov@example.kz", ""},               // email выключен
		{"версия 1.106.2, коммит 21c88754ee92", ""},       //
		{"ID 550e8400-e29b-41d4-a716-446655440000", ""},   // UUID
	} {
		if got := findKinds(t, Private{}, c.text); got != c.want {
			t.Errorf("%q: found %q, want %q", c.text, got, c.want)
		}
	}
	if got := findKinds(t, terms, "договор с ТОО «РОМАШКА»"); got != FindTerm {
		t.Errorf("term: %q", got)
	}
	// Пометка из настроек ищется без учёта регистра, и встроенная тоже, если
	// её назвали там.
	if got := findKinds(t, Private{Markers: []string{"confidential", "internal use only"}}, "must be kept confidential"); got != FindMarker {
		t.Errorf("a marker from the settings, in lower case: %q", got)
	}
	if got := findKinds(t, Private{Markers: []string{"internal use only"}}, "For Internal Use Only."); got != FindMarker {
		t.Errorf("a marker from the settings: %q", got)
	}
	if got := findKinds(t, Private{Finds: []string{FindEmail}}, "пишите на ivanov@example.kz"); got != FindEmail {
		t.Errorf("email when asked for: %q", got)
	}
	if got := findKinds(t, Private{Finds: []string{FindSecret}}, "ИИН 900101300017"); got != "" {
		t.Errorf("iin when only secrets are asked for: %q", got)
	}
	if _, err := newScanner(Private{Finds: []string{"passport"}}); err == nil {
		t.Error("an unknown find is taken")
	}
	if _, err := newScanner(Private{Terms: []string{"ab"}}); err == nil {
		t.Error("a two-letter term is taken")
	}
}

func TestPrivateRedact(t *testing.T) {
	sc, err := newScanner(Private{Terms: []string{"Ромашка"}})
	if err != nil {
		t.Fatal(err)
	}
	got := sc.redact("ИИН 900101300017, карта 4111 1111 1111 1111, клиент Ромашка.")
	if want := "ИИН [iin], карта [card], клиент [term]."; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if got := sc.redact("ничего личного"); got != "ничего личного" {
		t.Errorf("got %q", got)
	}
	// Пароль из .env в квитанции не остаётся (P-477), токен evidencestore — тоже.
	tok := users.TokenPrefix + strings.Repeat("Ab3_-", 8) + "xyz"
	got = sc.redact("DB_PASSWORD=Qw7!x9Lp2mZr AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\nx-es-token: " + tok)
	if want := "[secret] AWS_ACCESS_KEY_ID=[secret]\nx-es-token: [secret]"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	// Строка подключения и строка YAML: закрыт пароль, а чей он — видно; хост
	// цел (P-494).
	got = sc.redact("DATABASE_URL=postgres://app:S3cretPass@db.local:5432/shop\n  password: Qw7!x9Lp2mZr  # прод\n")
	if want := "DATABASE_URL=postgres://app:[secret]@db.local:5432/shop\n  password: [secret]  # прод\n"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	// Карта за другими цифрами закрыта, цифры перед ней — нет (P-646).
	if got := sc.redact("заказ 12345 4111 1111 1111 1111 оплачен"); got != "заказ 12345 [card] оплачен" {
		t.Errorf("a card after other digits: %q", got)
	}
	// Долгий токен закрыт весь, а не первые сотни знаков.
	long := "AWS_SESSION_TOKEN=IQoJb3JpZ2luX2Vj" + strings.Repeat("Ab3/+z9", 80) + "=="
	if got := sc.redact("export " + long + " ok"); got != "export [secret] ok" {
		t.Errorf("a long token: %q", got)
	}
}

// Тело проверяется по строкам JSON: экранирование (И и <) не
// прячет личное; не JSON — сомнение.
func TestPrivateScanBody(t *testing.T) {
	sc, err := newScanner(Private{})
	if err != nil {
		t.Fatal(err)
	}
	counts, ok := sc.scanBody([]byte(`{"messages":[{"role":"user","content":"ИИН 900101300017 <b>"},` +
		`{"role":"tool","content":"900101300017"}],"image":"data:image/png;base64,900101300017"}`))
	if !ok || counts[FindIIN] != 2 || len(counts) != 1 {
		t.Errorf("counts %v ok %v", counts, ok)
	}
	if _, ok := sc.scanBody([]byte(`{"messages": [`)); ok {
		t.Error("a cut body read as JSON")
	}
}

func TestStickyForgetsAndBounds(t *testing.T) {
	s := &sticky{ttl: time.Hour, seen: map[string]time.Time{}}
	now := time.Unix(1_800_000_000, 0)
	s.mark("a", now)
	if !s.has("a", now.Add(59*time.Minute)) || s.has("a", now.Add(time.Hour)) || s.has("b", now) || s.has("", now) {
		t.Error("sticky time")
	}
	for i := 0; i < maxSticky+10; i++ {
		s.mark(fmt.Sprint(i), now)
	}
	if len(s.seen) > maxSticky {
		t.Errorf("%d sessions kept", len(s.seen))
	}
}

// Сквозной: обычный запрос — в облако; с ИИН — к локальной модели, без
// учётных данных клиента и с ключом локальной модели; следующий запрос того
// же сеанса — туда же; сжатое тело — туда же. В файле квитанций ИИН нет.
func TestPrivateGoesToTheLocalModel(t *testing.T) {
	const iin = "900101300017"
	localAnswer := events(
		`{"type":"message_start","message":{"id":"msg_l","model":"local","usage":{"input_tokens":5,"output_tokens":1}}}`,
		`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
		`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"ИИН `+iin+` принадлежит клиенту"}}`,
		`{"type":"content_block_stop","index":0}`,
		`{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":7}}`,
		`{"type":"message_stop"}`,
	)
	type hit struct {
		path string
		h    http.Header
	}
	var mu sync.Mutex
	var local []hit
	priv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		mu.Lock()
		local = append(local, hit{r.URL.Path, r.Header.Clone()})
		mu.Unlock()
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, localAnswer)
	}))
	t.Cleanup(priv.Close)
	privURL, _ := url.Parse(priv.URL)

	var cloud int
	b := newBench(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if bytes.Contains(body, []byte(iin)) {
			t.Error("the IIN reached the cloud")
		}
		cloud++
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, answerStream)
	}, func(c *Config) {
		c.Routes[0].Private = privURL
		c.Private = &Private{Key: "local-key"}
	})
	hdr := func(session string) map[string]string {
		h := map[string]string{}
		for k, v := range askHeaders {
			h[k] = v
		}
		h["X-Claude-Code-Session-Id"] = session
		h["X-Api-Key"] = "sk-ant-api03-client"
		h["Api-Key"] = "azure-client-key"
		return h
	}
	withIIN := strings.Replace(askBody, "удали заказ 15", "найди клиента с ИИН "+iin, 1)

	b.post(msgPath, askBody, hdr("s-1")) // в облако
	b.post(msgPath, withIIN, hdr("s-2")) // к локальной модели
	b.post(msgPath, askBody, hdr("s-2")) // тот же сеанс — туда же
	b.post(msgPath, askBody, hdr("s-3")) // другой сеанс — в облако
	zh := hdr("s-4")
	zh["Content-Encoding"] = "zstd"
	b.post(msgPath, "\x28\xb5\x2f\xfd-сжато", zh) // сжатое — к локальной модели

	if cloud != 2 || len(local) != 3 {
		t.Fatalf("cloud %d, local %d; want 2 and 3", cloud, len(local))
	}
	// Показатели (шаг 3.3): куда ушли запросы.
	if m := b.g.Metrics(); metricOf(m, "esgate_requests_total", "route", "/anthropic", "to", "cloud") != 2 || metricOf(m, "esgate_requests_total", "route", "/anthropic", "to", "local") != 3 {
		t.Errorf("metrics: cloud %v, local %v", metricOf(m, "esgate_requests_total", "route", "/anthropic", "to", "cloud"), metricOf(m, "esgate_requests_total", "route", "/anthropic", "to", "local"))
	}
	for _, l := range local {
		if l.path != "/v1/messages" || l.h.Get("Authorization") != "Bearer local-key" || l.h.Get("X-Api-Key") != "" || l.h.Get("Api-Key") != "" ||
			l.h.Get("X-Es-User") != "" || l.h.Get("Anthropic-Version") == "" {
			t.Errorf("local request: %s %v", l.path, l.h)
		}
	}
	recs := b.chain()
	if len(recs) != 10 {
		t.Fatalf("%d receipts", len(recs))
	}
	type want struct {
		upstream, reasons string
	}
	cloudHost := b.upHost()
	wants := []want{{cloudHost, ""}, {privURL.Host, "iin"}, {privURL.Host, "sticky"}, {cloudHost, ""}, {privURL.Host, "compressed"}}
	for i, w := range wants {
		q, a := recs[2*i].Request, recs[2*i+1].Response
		if q.Upstream != w.upstream || q.Private.Reasons() != w.reasons {
			t.Errorf("request %d: upstream %s, private %q; want %s, %q", i, q.Upstream, q.Private.Reasons(), w.upstream, w.reasons)
		}
		if a.Status != 200 || !a.Complete {
			t.Errorf("response %d: %+v", i, a)
		}
	}
	if q := recs[2].Request; q.Prompt != "найди клиента с ИИН [iin]" || q.Private.Found[0] != (FindCount{FindIIN, 1}) {
		t.Errorf("private request receipt: %q %+v", q.Prompt, q.Private)
	}
	if a := recs[3].Response; a.Answer != "ИИН [iin] принадлежит клиенту" {
		t.Errorf("private answer receipt: %q", a.Answer)
	}
	file, _ := os.ReadFile(b.receipts)
	if bytes.Contains(file, []byte(iin)) {
		t.Error("the receipts file holds the IIN")
	}
}

// Маршрут без адреса локальной модели личного не проверяет.
func TestNoPrivateRouteForwardsAsBefore(t *testing.T) {
	b := newBench(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, answerStream)
	})
	b.post(msgPath, strings.Replace(askBody, "удали заказ 15", "ИИН 900101300017", 1), askHeaders)
	if q := b.chain()[0].Request; q.Private != nil || q.Upstream != b.upHost() {
		t.Errorf("request receipt: %+v", q)
	}
}
