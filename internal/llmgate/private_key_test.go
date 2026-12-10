package llmgate

// Закрытый ключ ищет код, а не выражение с ленивым телом (P-481): находки те
// же, а цена — линейная.

import (
	"math/rand"
	"reflect"
	"regexp"
	"regexp/syntax"
	"strings"
	"testing"
)

// keyRule — правило ключа одним выражением, как до P-481 (с блоком GPG,
// P-493): эталон находок keySpans. На длинном тексте со строками BEGIN без
// END оно квадратично, на коротких строках сверки это неважно.
var keyRule = regexp.MustCompile(`-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----` +
	`(?:(?s:.*?)-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----|(?:[A-Za-z0-9+/=\s]|\\[nrt])*)`)

// keyPieces — куски, из которых складываются строки сверки: строки BEGIN и
// END, их обломки, тело в base64 и знаки, на которых тело кончается.
var keyPieces = []string{
	"-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----", "-----BEGIN RSA PRIVATE KEY-----", "-----END RSA PRIVATE KEY-----",
	"-----BEGIN OPENSSH PRIVATE KEY-----", "-----END EC PRIVATE KEY-----", "-----BEGIN ", "-----END ", "PRIVATE KEY-----", "RSA ",
	"-----", "--", "BEGIN", "END", "MIIEow", "b3Bl", "==", "=", "\n", "\r\n", `\n`, `\r`, `\t`, `\x`, `\`, " ", "\t", "\f", "\v",
	"!", "я", "-", "A", "a1/+", "KEY", "PRIVATE ", "x", "SM2 ", "1 ",
	"-----BEGIN PGP PRIVATE KEY BLOCK-----", "-----END PGP PRIVATE KEY BLOCK-----", "PRIVATE KEY BLOCK-----", " BLOCK", "PGP ",
}

func checkKeySpans(t testing.TB, s string) {
	got := keySpans(s)
	want := keyRule.FindAllStringIndex(s, -1)
	if len(got) == 0 && len(want) == 0 {
		return
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("keySpans %v, the expression %v: %q", got, want, s)
	}
}

// Находки keySpans — те же, что у выражения до P-481: на случайных склейках
// кусков и на строках, где BEGIN и END делят одни и те же дефисы.
func TestPrivateKeySpansMatchTheExpression(t *testing.T) {
	t.Parallel()
	for _, s := range []string{
		"", "-----BEGIN PRIVATE KEY-----", testKey, testKey + " и " + testKey, testKey[:150],
		strings.ReplaceAll(testKey, "\n", `\n`), strings.ReplaceAll(testKey[:150], "\n", `\r\n`),
		"-----BEGIN PRIVATE KEY-----END PRIVATE KEY-----",
		"-----BEGIN PRIVATE KEY-----END PRIVATE KEY-----END PRIVATE KEY-----",
		"x-----END PRIVATE KEY-----BEGIN PRIVATE KEY-----BEGIN PRIVATE KEY-----y",
		"-----BEGIN PRIVATE KEY-----BEGIN PRIVATE KEY-----",
		"-----BEGIN PRIVATE KEY-----\nMIIE\n-----BEGIN PRIVATE KEY-----\nb3Bl\n-----END PRIVATE KEY-----",
		"-----BEGIN PRIVATE KEY-----\nMIIE!-----END PRIVATE KEY----- хвост -----BEGIN PRIVATE KEY-----\nb3Bl",
	} {
		checkKeySpans(t, s)
	}
	rnd := rand.New(rand.NewSource(11))
	found := 0
	for i := 0; i < 200_000; i++ {
		var b strings.Builder
		for n := rnd.Intn(16) + 1; n > 0; n-- {
			b.WriteString(keyPieces[rnd.Intn(len(keyPieces))])
		}
		s := b.String()
		checkKeySpans(t, s)
		found += len(keySpans(s))
	}
	if found < 50_000 {
		t.Errorf("only %d keys in the strings: the comparison proves little", found)
	}
}

func FuzzPrivateKeySpans(f *testing.F) {
	rnd := rand.New(rand.NewSource(12))
	for i := 0; i < 200; i++ {
		var b strings.Builder
		for n := rnd.Intn(12) + 1; n > 0; n-- {
			b.WriteString(keyPieces[rnd.Intn(len(keyPieces))])
		}
		f.Add(b.String())
	}
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 4096 { // эталон квадратичен
			return
		}
		checkKeySpans(t, s)
	})
}

// Строки BEGIN без END — каждый байт просматривается не больше двух раз.
// Считается просмотренное, а не время (P-464): выражение ищет до первой
// находки, так что просмотрено — до её конца, без находки — всё переданное.
// С ленивым телом в выражении (до P-481) мегабайт таких строк проверялся 11
// минут, а поиск END от каждой строки BEGIN заново просматривал бы весь
// остаток текста.
func TestPrivateKeySpansAreLinear(t *testing.T) {
	looked := 0
	count := func(find func(string) []int) func(string) []int {
		return func(s string) []int {
			loc := find(s)
			if loc == nil {
				looked += len(s)
			} else {
				looked += loc[1]
			}
			return loc
		}
	}
	begin, end := findKeyBegin, findKeyEnd
	findKeyBegin, findKeyEnd = count(begin), count(end)
	defer func() { findKeyBegin, findKeyEnd = begin, end }()
	// В каждом куске — один ключ.
	for _, c := range []struct{ name, unit string }{
		{"headers without END", "-----BEGIN PRIVATE KEY-----!"},
		{"headers, a body, no END", "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0Z3V\n!"},
		{"escaped line ends", `-----BEGIN PRIVATE KEY-----\nMIIEow\n"`},
		{"keys with END", testKey + "\n"},
	} {
		text := strings.Repeat(c.unit, 1<<20/len(c.unit))
		looked = 0
		n := len(keySpans(text))
		if want := len(text) / len(c.unit); n != want {
			t.Errorf("%s: %d keys, want %d", c.name, n, want)
		}
		if looked > 2*len(text) {
			t.Errorf("%s: %d bytes looked through for a text of %d", c.name, looked, len(text))
		}
	}
}

// Выражение правила не повторяет без предела «любой знак» (.*, (?s:.*?),
// [\s\S]*): тело «что угодно до …» в FindAll просматривает текст от каждой
// находки до конца, и цена — квадрат длины, как у ключа до P-481. Цену
// keySpans стережёт TestPrivateKeySpansAreLinear, а это — чтобы такое тело не
// вернулось в другое правило или в правило ключа мимо keySpans (P-490).
func TestPrivateRulesRepeatNoAnyChar(t *testing.T) {
	// anyChar — знак, под который подходит почти всё.
	anyChar := func(re *syntax.Regexp) bool {
		switch re.Op {
		case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
			return true
		case syntax.OpCharClass:
			n := 0
			for i := 0; i+1 < len(re.Rune); i += 2 {
				n += int(re.Rune[i+1]-re.Rune[i]) + 1
			}
			return n > 0x10FFFF/2
		}
		return false
	}
	var unbounded func(re *syntax.Regexp) bool
	unbounded = func(re *syntax.Regexp) bool {
		switch {
		case (re.Op == syntax.OpStar || re.Op == syntax.OpPlus) && anyChar(re.Sub[0]),
			re.Op == syntax.OpRepeat && re.Max < 0 && anyChar(re.Sub[0]):
			return true
		}
		for _, sub := range re.Sub {
			if unbounded(sub) {
				return true
			}
		}
		return false
	}
	for i, d := range detectors {
		re, err := syntax.Parse(d.re.String(), syntax.Perl)
		if err != nil {
			t.Fatal(err)
		}
		if unbounded(re) {
			t.Errorf("detector %d (%s) repeats any character without a limit", i, d.re)
		}
	}
	// Сам тест узнаёт прежнее правило ключа.
	if re, _ := syntax.Parse(keyRule.String(), syntax.Perl); !unbounded(re) {
		t.Error("the test does not see the lazy body of the old key rule")
	}
}

// P-492: находки, найденные двумя правилами внахлёст, — одна, и кончается
// там, где последняя: хвост более длинной в квитанции не остаётся. P-493:
// выгрузка закрытого ключа GPG — тоже ключ.
func TestPrivateKeyOverlapsAndPGP(t *testing.T) {
	sc, err := newScanner(Private{})
	if err != nil {
		t.Fatal(err)
	}
	pgp := "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nlQOYBGVxY2IBCAC5n3Vh\n=Ab3x\n-----END PGP PRIVATE KEY BLOCK-----"
	for _, c := range []struct{ name, text, want string }{
		{"a key right after a GitLab token", "glpat-" + strings.Repeat("Ab1", 7) + testKey + " конец", "[secret] конец"},
		{"a card right after a cut key", "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBg\n4111-1111-1111-1111 конец", "[secret] конец"},
		{"a GPG key", "ключ:\n" + pgp + "\nконец", "ключ:\n[secret]\nконец"},
		{"a GPG key cut before END", "ключ:\n" + pgp[:60], "ключ:\n[secret]"},
	} {
		if got := sc.redact(c.text); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
	if got, ok := scanOf(t, Private{}, `{"messages":[{"role":"user","content":`+jsonString("ключ:\n"+pgp)+`}]}`); !ok || got[FindSecret] != 1 || len(got) != 1 {
		t.Errorf("a GPG key in a request: %v (ok %v)", got, ok)
	}
}
