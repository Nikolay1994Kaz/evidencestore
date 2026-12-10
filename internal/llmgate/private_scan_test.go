package llmgate

// Что фильтр личного читает в теле запроса (P-455…P-460): строки с «data:»,
// числа, текст в base64, вложения; тело ключа и обрезка в квитанции; отсев
// правил ничего не теряет.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"strings"
	"testing"
)

const testIIN = "900101300017"

func scanOf(t *testing.T, p Private, body string) (map[string]int, bool) {
	t.Helper()
	sc, err := newScanner(p)
	if err != nil {
		t.Fatal(err)
	}
	return sc.scanBody([]byte(body))
}

func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// P-455: строка, которая только начинается с «data:», — текст и проверяется.
// Раньше не проверялась никакая строка с таким началом.
func TestPrivateDataPrefixIsText(t *testing.T) {
	p := Private{Terms: []string{"Ромашка"}}
	for _, c := range []struct {
		name, text string
		want       map[string]int
	}{
		{"a message", "data: ИИН клиента " + testIIN + ", ТОО Ромашка, конфиденциально", map[string]int{FindIIN: 1, FindTerm: 1, FindMarker: 1}},
		{"yaml in a tool result", "data:\n  db_url: postgres://app:Sup3rS3cretPw@db.internal:5432/prod\n  iin: " + testIIN + "\n", map[string]int{FindIIN: 1, FindSecret: 1}},
		{"a data URL that is not base64", "data:text/plain,ИИН " + testIIN + " конфиденциально", map[string]int{FindIIN: 1, FindMarker: 1}},
		{"no base64 mark, and the rest looks like base64", "data:text/plain," + testIIN, map[string]int{FindIIN: 1}},
		{"base64 mark far from the start", "data:" + strings.Repeat("x", 300) + ";base64," + testIIN, map[string]int{FindIIN: 1}},
		{"the payload is not base64", "data:text/plain;base64,ИИН " + testIIN, map[string]int{FindIIN: 1}},
		{"what stands before the comma", "data:" + testIIN + ";base64,AAAAAAAAAAAAAAAA", map[string]int{FindIIN: 1}},
		// Настоящая картинка: base64 сам по себе не проверяется.
		{"an image", "data:image/png;base64," + testIIN, map[string]int{}},
		{"an image, upper case mark", "data:image/png;BASE64," + testIIN, map[string]int{}},
	} {
		got, ok := scanOf(t, p, `{"messages":[{"role":"user","content":`+jsonString(c.text)+`}]}`)
		if !ok || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: found %v (ok %v), want %v", c.name, got, ok, c.want)
		}
	}
}

// P-456: ИИН и номер карты числом — в аргументах инструмента.
func TestPrivateNumbers(t *testing.T) {
	for _, c := range []struct {
		body string
		want map[string]int
	}{
		{`{"messages":[{"role":"assistant","content":[{"type":"tool_use","name":"find","input":{"iin":` + testIIN + `}}]}]}`, map[string]int{FindIIN: 1}},
		{`{"input":{"card":4111111111111111,"phone":87011234567}}`, map[string]int{FindCard: 1, FindPhone: 1}},
		{`[` + testIIN + `, ` + testIIN + `]`, map[string]int{FindIIN: 2}},
		// Обычные числа запроса — не находки.
		{`{"max_tokens":4096,"temperature":0.7,"maximum":9007199254740991,"minimum":-9007199254740991,"created":1765000000000,"seed":18446744073709551615,"x":1e400}`, map[string]int{}},
	} {
		got, ok := scanOf(t, Private{}, c.body)
		if !ok || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: found %v (ok %v), want %v", c.body, got, ok, c.want)
		}
	}
}

// pngHead — начало файла PNG: не текст с первого байта.
var pngHead = []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0, 0, 0, 13, 'I', 'H', 'D', 'R'}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// P-457: текст, вложенный в запрос в base64, читается; не текст — нет, и
// сама строка base64 от blobMin по правилам не проверяется.
func TestPrivateBase64Text(t *testing.T) {
	doc := "Договор. Конфиденциально. ИИН " + testIIN + ", ТОО Ромашка, карта 4111 1111 1111 1111"
	long := strings.Repeat("Обычный абзац договора без личного. ", 400) + doc // раскодированное длиннее начала, которое смотрится первым
	p := Private{Terms: []string{"Ромашка"}}
	want := map[string]int{FindIIN: 1, FindCard: 1, FindMarker: 1, FindTerm: 1}
	anthropic := func(mediaType, data string) string {
		return `{"messages":[{"role":"user","content":[{"type":"document","source":{"type":"base64","media_type":"` + mediaType + `","data":"` + data + `"}}]}]}`
	}
	for _, c := range []struct {
		name, body string
		want       map[string]int
	}{
		{"an Anthropic text document", anthropic("text/plain", b64([]byte(doc))), want},
		{"a long one", anthropic("text/plain", b64([]byte(long))), want},
		{"without padding", anthropic("text/plain", strings.TrimRight(b64([]byte(doc+"!")), "=")), want},
		{"an OpenAI file", `{"input":[{"type":"input_file","file_data":"data:text/plain;base64,` + b64([]byte(doc)) + `"}]}`, want},
		// Не текст: картинка, и «картинка», в чьём base64 случайно стоит слово.
		{"a picture", anthropic("image/png", b64(append(bytes.Clone(pngHead), bytes.Repeat([]byte{0xfe, 0x01}, 4000)...))), map[string]int{}},
		// Байты архива — «текст» с нулевым байтом: не читается.
		{"a zip", anthropic("application/zip", b64(append([]byte("PK\x03\x04\x14\x00"), bytes.Repeat([]byte("Ромашка "), 600)...))), map[string]int{}},
		// Начало, которое смотрится первым (3072 байта), режет букву пополам.
		{"text cut in the middle of a letter at the sniffed start", anthropic("text/plain", b64([]byte("x"+strings.Repeat("я", 5000)+" ИИН "+testIIN))), map[string]int{FindIIN: 1}},
	} {
		got, ok := scanOf(t, p, c.body)
		if !ok || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: found %v (ok %v), want %v", c.name, got, ok, c.want)
		}
	}
	// Слово компании из трёх латинских букв в мегабайте base64 встречается
	// случайно: строка-вложение сама по правилам не проверяется.
	blob := b64(bytes.Repeat(pngHead, 4096))
	if len(blob) < blobMin || !strings.Contains(blob, "iVBORw") { // так кодируется начало PNG
		t.Fatal("the blob is not what the test needs")
	}
	if got, ok := scanOf(t, Private{Terms: []string{"iVBORw"}}, anthropic("image/png", blob)); !ok || len(got) != 0 {
		t.Errorf("a term found in the base64 of a picture: %v (ok %v)", got, ok)
	}
	// Та же строка короче blobMin проверяется и сама.
	if got, _ := scanOf(t, Private{Terms: []string{"iVBORw"}}, anthropic("image/png", b64(pngHead))); got[FindTerm] != 1 {
		t.Errorf("a short base64 string is not checked as it is: %v", got)
	}
	// Короткая строка из знаков base64 — может быть и просто словом или
	// числом: проверяется и она сама, и то, что она кодирует.
	if got, _ := scanOf(t, Private{}, `{"a":"`+testIIN+`0000"}`); len(got) != 0 {
		t.Errorf("16 digits, not an IIN: %v", got)
	}
	if got, _ := scanOf(t, Private{}, `{"a":"4111111111111111"}`); got[FindCard] != 1 {
		t.Errorf("a card number that is also valid base64: %v", got)
	}
	if got, _ := scanOf(t, Private{}, `{"a":"`+b64([]byte("ИИН "+testIIN))+`"}`); got[FindIIN] != 1 {
		t.Errorf("a short base64 text: %v", got)
	}
}

// P-457: вид attachment — запрос с вложением base64 идёт к локальной модели;
// по умолчанию выключен. Подпись размышлений и зашифрованное поле — не
// вложения.
func TestPrivateAttachmentKind(t *testing.T) {
	pic := b64(append(bytes.Clone(pngHead), bytes.Repeat([]byte{0xfe, 0x01}, 100)...))
	on := Private{Finds: append([]string{FindAttachment}, DefaultFinds...)}
	for _, c := range []struct {
		name, body string
		want       int
	}{
		{"an Anthropic image", `{"content":[{"type":"image","source":{"type":"base64","media_type":"image/png","data":"` + pic + `"}}]}`, 1},
		{"keys in another order", `{"content":[{"type":"image","source":{"data":"` + pic + `","media_type":"image/png","type":"base64"}}]}`, 1},
		{"two of them", `{"content":[{"source":{"type":"base64","data":"` + pic + `"}},{"source":{"type":"base64","data":"` + pic + `"}}]}`, 2},
		{"an OpenAI image", `{"content":[{"type":"image_url","image_url":{"url":"data:image/png;base64,` + pic + `"}}]}`, 1},
		{"an image by URL", `{"content":[{"type":"image","source":{"type":"url","url":"https://example.kz/a.png"}}]}`, 0},
		{"a thinking signature", `{"content":[{"type":"thinking","thinking":"…","signature":"` + pic + `"}]}`, 0},
		{"redacted thinking", `{"content":[{"type":"redacted_thinking","data":"` + pic + `"}]}`, 0},
		{"encrypted reasoning", `{"input":[{"type":"reasoning","encrypted_content":"` + pic + `"}]}`, 0},
		{"type base64 of the parent, data of a child", `{"type":"base64","child":{"data":"` + pic + `"}}`, 0},
		{"data that is not base64", `{"type":"base64","data":"not base64 at all"}`, 0},
		{"plain text", `{"messages":[{"role":"user","content":"привет"}]}`, 0},
	} {
		got, ok := scanOf(t, on, c.body)
		if !ok || got[FindAttachment] != c.want || len(got) > 1 {
			t.Errorf("%s: found %v (ok %v), want %d", c.name, got, ok, c.want)
		}
		if got, _ := scanOf(t, Private{}, c.body); len(got) != 0 {
			t.Errorf("%s: with the default finds: %v", c.name, got)
		}
	}
}

// Тело, вложенное слишком глубоко, — сомнение, а не разбор без предела: стек
// открытых объектов растёт с глубиной, и тело из одних скобок заняло бы
// память. Предел — свой (maxNesting): у encoding/json он есть не в каждой
// версии Go (в 1.27 есть, в 1.26 нет), и на 1.27 мутант без своего предела
// выживает, а на 1.26 — пойман.
func TestPrivateScanBodyNesting(t *testing.T) {
	deep := func(n int) string { return strings.Repeat("[", n) + strings.Repeat("]", n) }
	if _, ok := scanOf(t, Private{}, deep(maxNesting)); !ok {
		t.Error("a body nested to the limit is not read")
	}
	if _, ok := scanOf(t, Private{}, deep(maxNesting+1)); ok {
		t.Error("a body nested past the limit is read")
	}
	// Объекты считаются так же, как массивы.
	objects := func(n int) string { return strings.Repeat(`{"a":`, n) + "1" + strings.Repeat("}", n) }
	if _, ok := scanOf(t, Private{}, objects(maxNesting)); !ok {
		t.Error("objects nested to the limit are not read")
	}
	if _, ok := scanOf(t, Private{}, objects(maxNesting+1)); ok {
		t.Error("objects nested past the limit are read")
	}
	for _, body := range []string{`{"a":1}}`, `]`, `{"a":[1,2}`, `{"a"}`, ``, ` `, `{"a":1} {"b":`} {
		if _, ok := scanOf(t, Private{}, body); ok {
			t.Errorf("%q read as JSON", body)
		}
	}
	if got, ok := scanOf(t, Private{}, `{"a":"`+testIIN+`"} ["`+testIIN+`"]`); !ok || got[FindIIN] != 2 {
		t.Errorf("two values in a row: %v %v", got, ok)
	}
}

// refScan — то же, что scanBody, но по дереву json.Unmarshal: сверка разбора
// по токенам (чей ключ, где кончилось значение).
func refScan(sc *scanner, v any, counts map[string]int) {
	switch v := v.(type) {
	case map[string]any:
		typed, data := false, false
		for k, x := range v {
			sc.count(counts, k, nil)
			if str, ok := x.(string); ok {
				b := sc.text(counts, str, nil)
				typed = typed || k == "type" && str == "base64"
				data = data || k == "data" && b
				continue
			}
			refScan(sc, x, counts)
		}
		if typed && data {
			sc.note(counts, FindAttachment)
		}
	case []any:
		for _, x := range v {
			refScan(sc, x, counts)
		}
	case string:
		sc.text(counts, v, nil)
	case json.Number:
		sc.count(counts, v.String(), nil)
	}
}

func TestPrivateScanBodyMatchesTree(t *testing.T) {
	t.Parallel()
	sc, err := newScanner(Private{Finds: append([]string{FindAttachment, FindEmail}, DefaultFinds...), Terms: []string{"Ромашка"}})
	if err != nil {
		t.Fatal(err)
	}
	rnd := rand.New(rand.NewSource(7))
	pic := b64(append(bytes.Clone(pngHead), 1, 2, 3, 4, 5))
	scalars := []string{`"привет"`, `"ИИН ` + testIIN + `"`, testIIN, `4111111111111111`, `"base64"`, `"` + pic + `"`, `"data:image/png;base64,` + pic + `"`,
		`true`, `null`, `1.5`, `"Ромашка"`, `"data: ` + testIIN + `"`, `""`, `"a@b.kz"`, `"` + b64([]byte("конфиденциально, ИИН "+testIIN)) + `"`}
	keys := []string{"type", "data", "text", "source", "ИИН " + testIIN, "content", "Ромашка"}
	var gen func(depth int) string
	gen = func(depth int) string {
		switch n := rnd.Intn(10); {
		case depth > 4 || n < 5:
			return scalars[rnd.Intn(len(scalars))]
		case n < 8:
			var parts []string
			for _, i := range rnd.Perm(len(keys))[:rnd.Intn(len(keys)+1)] { // ключи объекта не повторяются
				parts = append(parts, jsonString(keys[i])+":"+gen(depth+1))
			}
			return "{" + strings.Join(parts, ",") + "}"
		default:
			var parts []string
			for i := rnd.Intn(4); i > 0; i-- {
				parts = append(parts, gen(depth+1))
			}
			return "[" + strings.Join(parts, ", ") + "]"
		}
	}
	seen := map[string]int{}
	for i := 0; i < 20000; i++ {
		body := gen(0)
		got, ok := sc.scanBody([]byte(body))
		if !ok {
			t.Fatalf("not read: %s", body)
		}
		dec := json.NewDecoder(strings.NewReader(body))
		dec.UseNumber()
		var tree any
		if err := dec.Decode(&tree); err != nil {
			t.Fatalf("%v: %s", err, body)
		}
		want := map[string]int{}
		refScan(sc, tree, want)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("scanBody %v, by the tree %v: %s", got, want, body)
		}
		for k, n := range got {
			seen[k] += n
		}
	}
	for _, k := range []string{FindIIN, FindCard, FindTerm, FindMarker, FindEmail, FindAttachment} {
		if seen[k] < 100 {
			t.Errorf("the bodies hold too few %s (%d): the comparison proves little", k, seen[k])
		}
	}
}

// corpus — строки вокруг того, что ищут правила: настоящие находки, их
// обломки и случайные склейки из их кусков.
func corpus(rnd *rand.Rand, n int) []string {
	seeds := []string{
		"ИИН клиента " + testIIN + ".", "карта 4111 1111 1111 1111", "карта 4111-1111-1111-1111", "IBAN KZ86125KZT5004100100",
		"звоните +7 701 234 56 78", "тел. 8 (777) 123-45-67", "8(777)1234567", "+7-(701)-234-56-78", "паспорт N12345678",
		"-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXk=\n-----END OPENSSH PRIVATE KEY-----", "-----BEGIN PRIVATE KEY-----",
		"aws_access_key_id = AKIAIOSFODNN7EXAMPLE", "ASIAIOSFODNN7EXAMPLE", "ghp_" + strings.Repeat("a1", 18), "ghs_" + strings.Repeat("Zz", 18),
		"github_pat_" + strings.Repeat("a_1", 20), "glpat-" + strings.Repeat("a-1", 8), "AIza" + strings.Repeat("Ab3", 11) + "xy",
		"sk-ant-api03-" + strings.Repeat("Ab3", 10), "sk-proj-" + strings.Repeat("Ab3", 12), "sk-" + strings.Repeat("Ab3", 12),
		"xoxb-1234567890-abcdef", "sk_live_" + strings.Repeat("a1", 12), "rk_live_" + strings.Repeat("a1", 12),
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
		"DATABASE_URL=postgres://app:S3cretPass@db.local:5432/shop", "amqp://u:p4ssw0rd@[::1]/", `password = "Xk9pL2mQ7vR4"`,
		`PASSWORD: 'Xk9pL2mQ7vR4'`, `"api_key":"Xk9pL2mQ7vR4zz"`, `Api-Key = "Xk9pL2mQ7vR4zz"`, `passwd="Xk9pL2mQ7vR4"`, `SECRET="Xk9pL2mQ7vR4"`,
		`access_token = "Xk9pL2mQ7vR4"`, `AUTH-TOKEN = "Xk9pL2mQ7vR4"`, `ſecret = "Xk9pL2mQ7vR4"`, `paſſword = "Xk9pL2mQ7vR4"`, `api_Key = "Xk9pL2mQ7vR4"`,
		`acceſſ_toKen = "Xk9pL2mQ7vR4"`, "пишите на ivanov@example.kz", "номер 123456789012", "время 1700000000000",
		// Секрет из .env и окружения без кавычек (P-477) и токен evidencestore (п. 71).
		"DB_PASSWORD=Qw7!x9Lp2mZr", "export AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG", "MYSQL_PWD=Zx81kq9z", "GITHUB_TOKEN=a1b2c3d4e5f6",
		"ES_TOKEN=estk_" + strings.Repeat("Ab3_-", 8) + "xyz", "x-es-token: estk_" + strings.Repeat("aB9-_", 8) + "Q1w",
		// Пароль строкой YAML без кавычек (P-542).
		"password: Qw7!x9Lp2mZr", "  POSTGRES_PASSWORD: s3cr3tPass\r\n", "- api_key: Xk9pL2mQ7vR4zz # ключ", "Пароль: Summer2026!kz",
		"db.passwd: Zx81kq9z1", "auth-token: a1b2c3d4e5f6", "client_ſecret: Xk9pL2mQ7vR4", "toKen: Xk9pL2mQ7vR4",
	}
	pieces := []string{"0", "1", "7", "8", "9", "12", "777", "4111", " ", " ", "-", "(", ")", "+7", "+", "N", "KZ", "KZ86", "A", "Z", "a", "b", "k", "s",
		"sk-", "sk-ant-", "ghp_", "gho_", "AKIA", "ASIA", "AIza", "eyJ", ".", "xoxb-", "k_live_", "github_pat_", "glpat-", "://", "@", ":", "=", `"`, `'`,
		"password", "PASSWD", "Secret", "api", "_", "key", "token", "access", "auth", "ſ", "K", "-----BEGIN ", "PRIVATE KEY-----", "RSA ", "\n", "\t",
		"я", "И", "x.kz", "Ab3Ab3Ab3Ab3", "0123456789", "a1a1a1a1a1a1a1a1a1", "estk_", "PWD", "_PWD", "TOKEN", "PASSWORD", "_KEY", "APIKEY"}
	out := append([]string(nil), seeds...)
	for len(out) < n {
		switch rnd.Intn(3) {
		case 0: // обломок находки: без знака, с лишним или с другим
			s := []byte(seeds[rnd.Intn(len(seeds))])
			i := rnd.Intn(len(s))
			switch p := pieces[rnd.Intn(len(pieces))]; rnd.Intn(3) {
			case 0:
				s = append(s[:i], s[i+1:]...)
			case 1:
				s = append(s[:i], append([]byte(p), s[i:]...)...)
			default:
				s = append(s[:i], append([]byte(p), s[i+1:]...)...)
			}
			out = append(out, string(s))
		case 1: // находка среди кусков
			out = append(out, pieces[rnd.Intn(len(pieces))]+seeds[rnd.Intn(len(seeds))]+pieces[rnd.Intn(len(pieces))])
		default:
			var b strings.Builder
			for i := rnd.Intn(24) + 1; i > 0; i-- {
				b.WriteString(pieces[rnd.Intn(len(pieces))])
			}
			out = append(out, b.String())
		}
	}
	return out
}

// P-459: отсев перед выражением — необходимое условие выражения. Где
// выражение сходится, отсев обязан сказать «да»: иначе правило молчало бы
// там, где раньше находило.
func TestPrivatePrefiltersLoseNothing(t *testing.T) {
	t.Parallel()
	strs := corpus(rand.New(rand.NewSource(1)), 300_000)
	// Строки — кусками на всех процессорах (P-713); первая потеря — как и
	// раньше, первая по порядку строк.
	type tally struct {
		matched, skipped []int
		lost             string
	}
	const chunk = 1000
	parts := make([]tally, (len(strs)+chunk-1)/chunk)
	inParallel(len(parts), func(p int) {
		tl := tally{matched: make([]int, len(detectors)), skipped: make([]int, len(detectors))}
		for _, str := range strs[p*chunk : min((p+1)*chunk, len(strs))] {
			for i, d := range detectors {
				pre := d.pre(&hints{s: str})
				if !pre {
					tl.skipped[i]++
				}
				if d.re.MatchString(str) {
					tl.matched[i]++
					if !pre && tl.lost == "" {
						tl.lost = fmt.Sprintf("detector %d (%s): the prefilter says no, the expression matches %q", i, d.re, str)
					}
				}
			}
		}
		parts[p] = tl
	})
	matched := make([]int, len(detectors))
	skipped := make([]int, len(detectors))
	for _, tl := range parts {
		if tl.lost != "" {
			t.Fatal(tl.lost)
		}
		for i := range detectors {
			matched[i] += tl.matched[i]
			skipped[i] += tl.skipped[i]
		}
	}
	for i, d := range detectors {
		if matched[i] < 200 || skipped[i] < 200 {
			t.Errorf("detector %d (%s): %d matches, %d strings sifted out: the corpus proves little", i, d.re, matched[i], skipped[i])
		}
	}
}

func FuzzPrivatePrefilters(f *testing.F) {
	for _, s := range corpus(rand.New(rand.NewSource(2)), 400) {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, str string) {
		for i, d := range detectors {
			if d.re.MatchString(str) && !d.pre(&hints{s: str}) {
				t.Fatalf("detector %d (%s): the prefilter says no, the expression matches %q", i, d.re, str)
			}
		}
	})
}

const testKey = "-----BEGIN RSA PRIVATE KEY-----\n" +
	"MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7MaC0s2tQ3dDZ0mfG\n" +
	"t5i7ZKqk+Xb1rPz2hC3eQ8y0mJ9w4nVn6R8pZ0qS7uT1vW2xY3zA4bC5dE6fG7hI\n" +
	"8jK9lM0nO1pQ2rS3tU4vW5xY6zA7bC8d\n" +
	"-----END RSA PRIVATE KEY-----"

// P-458: находка — ключ целиком, а не одна строка BEGIN: в квитанции от него
// не остаётся ничего.
func TestPrivateKeyBodyIsRedacted(t *testing.T) {
	sc, err := newScanner(Private{})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ name, text, want string }{
		{"a whole key", "ключ:\n" + testKey + "\nконец", "ключ:\n[secret]\nконец"},
		{"escaped line ends", `{"key": "` + strings.ReplaceAll(testKey, "\n", `\n`) + `"}`, `{"key": "[secret]"}`},
		{"cut before END", "ключ:\n" + testKey[:150], "ключ:\n[secret]"},
		{"cut before END, escaped", strings.ReplaceAll(testKey[:150], "\n", `\r\n`), "[secret]"},
		{"an encrypted key", "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,0123\n\nMIIEow==\n-----END RSA PRIVATE KEY-----.", "[secret]."},
		{"two keys", testKey + " и " + testKey, "[secret] и [secret]"},
		{"only the header", "строка -----BEGIN PRIVATE KEY-----", "строка [secret]"},
	} {
		got := sc.redact(c.text)
		if got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
		if strings.Contains(got, "MIIE") || strings.Contains(got, "8jK9") {
			t.Errorf("%s: the receipt text keeps the key: %q", c.name, got)
		}
	}
	if n := len(sc.spans(testKey + "\n" + testKey)); n != 2 {
		t.Errorf("two keys counted as %d", n)
	}
}

// P-460: найденное заменяется раньше, чем текст обрезается, — и в вопросе, и
// в ответе локальной модели. Раньше значение на границе обрезки оставалось в
// квитанции своим началом.
func TestPrivateRedactsBeforeTheCut(t *testing.T) {
	const maxText = 256
	// at — сколько цифр ИИН остаётся до места обрезки: все, часть, одна, ни одной.
	for _, at := range []int{12, 11, 6, 1, 0} {
		lead := maxText - at - len(" ИИН ")
		question := strings.Repeat("в", lead/2) + strings.Repeat("x", lead%2) + " ИИН " + testIIN + " и дальше " + strings.Repeat("текст ", 200)
		answer := strings.Repeat("о", lead/2) + strings.Repeat("y", lead%2) + " это " + testIIN + " " + strings.Repeat("ответ ", 200)
		localAnswer := events(
			`{"type":"message_start","message":{"id":"msg_l","model":"local","usage":{"input_tokens":5,"output_tokens":1}}}`,
			`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
			`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":`+jsonString(answer)+`}}`,
			`{"type":"content_block_stop","index":0}`,
			`{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":7}}`,
			`{"type":"message_stop"}`,
		)
		priv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.Copy(io.Discard, r.Body)
			w.Header().Set("Content-Type", "text/event-stream")
			io.WriteString(w, localAnswer)
		}))
		privURL, _ := url.Parse(priv.URL)
		b := newBench(t, func(w http.ResponseWriter, r *http.Request) { t.Error("the request reached the cloud") }, func(c *Config) {
			c.Routes[0].Private = privURL
			c.MaxText = maxText
		})
		b.post(msgPath, strings.Replace(askBody, "удали заказ 15", question, 1), askHeaders)
		priv.Close()
		recs := b.chain()
		if len(recs) != 2 {
			t.Fatalf("%d receipts", len(recs))
		}
		q, a := recs[0].Request, recs[1].Response
		for name, text := range map[string]string{"question": q.Prompt, "answer": a.Answer} {
			if len(text) > maxText {
				t.Errorf("%d digits of the IIN before the cut: the %s is %d bytes, the limit is %d", at, name, len(text), maxText)
			}
			if i := strings.IndexAny(text, "0123456789"); i >= 0 {
				t.Errorf("%d digits of the IIN before the cut: the %s keeps digits of the IIN: …%q", at, name, text[max(0, i-8):])
			}
		}
		if !q.PromptCut || !a.AnswerCut {
			t.Errorf("%d digits of the IIN before the cut: cut flags %v %v", at, q.PromptCut, a.AnswerCut)
		}
		file, _ := os.ReadFile(b.receipts)
		for n := 4; n <= len(testIIN); n++ {
			if alone(file, testIIN[:n]) {
				t.Errorf("%d digits of the IIN before the cut: the receipts file holds %q", at, testIIN[:n])
				break
			}
		}
	}
}

// alone говорит, есть ли в b строка s, у которой ни до, ни после не стоит
// цифра или латинская буква (край файла — тоже граница). Так в файле
// квитанций ищутся цифры ИИН: обрезанный текст кончается ими перед кавычкой
// (`ИИН 9001"`), полный ИИН стоит между пробелами. Без границы те же цифры
// находятся в доле секунды отметки времени (`…41.690017446Z`), в
// шестнадцатеричных `prev` и `req`, в порту `upstream` (P-495).
func alone(b []byte, s string) bool {
	word := func(c byte) bool {
		return '0' <= c && c <= '9' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z'
	}
	for i := 0; ; {
		j := bytes.Index(b[i:], []byte(s))
		if j < 0 {
			return false
		}
		j += i
		end := j + len(s)
		if (j == 0 || !word(b[j-1])) && (end == len(b) || !word(b[end])) {
			return true
		}
		i = j + 1
	}
}

// Замена бывает длиннее найденного: текст квитанции всё равно не длиннее
// предела. Текст, который после замены в предел уложился, обрезанным не
// считается.
func TestRedactClip(t *testing.T) {
	sc, err := newScanner(Private{Terms: []string{"abc"}})
	if err != nil {
		t.Fatal(err)
	}
	if got, cut := sc.redactClip(strings.Repeat("abc ", 16), false, 64, nil); len(got) > 64 || !cut || !strings.HasPrefix(got, "[term] [term] ") {
		t.Errorf("a text that grew: %q %v", got, cut)
	}
	if got, cut := sc.redactClip("ИИН "+testIIN+" "+strings.Repeat("я", 20), false, 64, nil); got != "ИИН [iin] "+strings.Repeat("я", 20) || cut {
		t.Errorf("a text that fits after the replacement: %q %v", got, cut)
	}
	if got, cut := sc.redactClip("привет", true, 64, nil); got != "привет" || !cut {
		t.Errorf("a text cut before: %q %v", got, cut)
	}
	if got, _ := sc.redactClip(strings.Repeat("я", 40), false, 63, nil); len(got) != 62 {
		t.Errorf("cut in the middle of a letter: %d bytes", len(got))
	}
}

// Цена проверки: текст и картинка в запросе (go test -bench PrivateScan).
func BenchmarkPrivateScanBody(b *testing.B) {
	sc, err := newScanner(Private{Terms: []string{"Ромашка", "Проект Гроза", "Альфа-Клиент"}})
	if err != nil {
		b.Fatal(err)
	}
	chunk := "func (s *Store) Append(ctx context.Context, rec Record) (uint64, error) {\n\tif err := s.check(rec); err != nil {\n\t\treturn 0, fmt.Errorf(\"append: %w\", err)\n\t}\n" +
		"Хранилище принимает запись, проверяет её и кладёт в журнал; номер 12345 и версия 1.25.4 от 2026-12-05.\n"
	text, _ := json.Marshal(map[string]any{"messages": []any{map[string]any{"role": "user", "content": strings.Repeat(chunk, 1<<20/len(chunk))}}})
	raw := make([]byte, 3<<20)
	rand.New(rand.NewSource(3)).Read(raw)
	image := []byte(fmt.Sprintf(`{"messages":[{"role":"user","content":[{"type":"image","source":{"type":"base64","media_type":"image/png","data":"%s"}}]}]}`, b64(raw)))
	for _, c := range []struct {
		name string
		body []byte
	}{{"text-1MiB", text}, {"image-4MiB", image}} {
		b.Run(c.name, func(b *testing.B) {
			b.SetBytes(int64(len(c.body)))
			for i := 0; i < b.N; i++ {
				if _, ok := sc.scanBody(c.body); !ok {
					b.Fatal("not read")
				}
			}
		})
	}
}
