package fingerprint

import (
	"encoding/json"
	"strings"
	"testing"
)

func build(t *testing.T, values []string, docs map[string]string) *Set {
	t.Helper()
	b, err := NewBuilder()
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range values {
		if why := b.AddValue(v); why != "" {
			t.Fatalf("%q: %s", v, why)
		}
	}
	for name, text := range docs {
		if _, _, err := b.AddDocument(name, text); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := b.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	// Соль случайна: её шестнадцатеричные цифры складываются иногда и в «2024».
	var salt struct{ Salt string }
	if err := json.Unmarshal(raw, &salt); err != nil || salt.Salt == "" {
		t.Fatalf("no salt in the file: %v", err)
	}
	plain := strings.ToLower(strings.Replace(string(raw), salt.Salt, "", 1))
	for _, v := range values {
		for _, w := range Words(v) {
			if len(w.Text) >= 4 && strings.Contains(plain, w.Text) {
				t.Fatalf("the file holds %q in plain text:\n%s", w.Text, raw)
			}
		}
	}
	s, err := Read(raw)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func found(s *Set, text string) []string {
	var out []string
	for _, m := range s.Find(text, true, true) {
		out = append(out, m.Kind+":"+text[m.Start:m.End])
	}
	return out
}

// ⭐ Значение из списка клиентов — в запросе как оно есть, в кавычках и без,
// без формы собственности, в другом падеже; номер договора; чужое — нет.
func TestValues(t *testing.T) {
	s := build(t, []string{"ТОО «Ромашка»", "Договор № 45/2024-К", "Иванов Пётр Сергеевич", "040340005678"}, nil)
	for text, want := range map[string]string{
		"ТКП для ТОО Ромашка на 12 млн":       "listed:ТОО Ромашка",
		"ткп для тоо \"РОМАШКА\" на 12 млн":   "listed:тоо \"РОМАШКА",
		"отправь письмо Ромашке":              "listed:Ромашке",
		"сверка с Ромашкой за квартал":        "listed:Ромашкой",
		"по договору №45/2024-к долг":         "listed:договору №45/2024-к",
		"клиент Иванов Петр Сергеевич просит": "listed:Иванов Петр Сергеевич",
		"БИН 040340005678, счёт":              "listed:040340005678",
		"напиши стихи о ромашках в поле":      "",
		"договор 45 от 2024":                  "",
		"Иванов Сергей":                       "",
	} {
		got := strings.Join(found(s, text), ",")
		if got != want {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}
}

// Творительный падеж фамилий на -ов, -ин и прилагательных, казахские формы
// собственности; «Максим» и «Ибрагим» — во всех падежах как раньше.
func TestValuesEndingsAndForms(t *testing.T) {
	s := build(t, []string{"Иванов Пётр", "ТОО «Северный»", "АО «Карагандинский литейный завод»", "ЖШС «Алтын Дала»", "АҚ «Қазақтелеком»", "ЖК Ильин", "Максим Ибрагим"}, nil)
	for text, want := range map[string]string{
		"созвон с Ивановым Петром":                     "listed:Ивановым Петром",
		"договор с Северным подписан":                  "listed:Северным",
		"акт сверки с Карагандинским литейным заводом": "listed:Карагандинским литейным заводом",
		"письмо для Алтын Дала":                        "listed:Алтын Дала",
		"счёт от Қазақтелеком":                         "listed:Қазақтелеком",
		"встреча с Ильиным":                            "listed:Ильиным",
		"передай Максиму Ибрагиму":                     "listed:Максиму Ибрагиму",
		"отчёт от Максима Ибрагима":                    "listed:Максима Ибрагима",
		"Максимом Ибрагимом подписано":                 "listed:Максимом Ибрагимом",
	} {
		if got := strings.Join(found(s, text), ","); got != want {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}
}

// Имя с й и ё, разложенными на букву и знак (имена файлов и PDF с macOS), с
// мягким переносом или знаком нулевой ширины внутри слова, латиница во всю
// ширину — то же значение.
func TestValuesUnicode(t *testing.T) {
	s := build(t, []string{"Сергей Королёв", "Romashka LLP"}, nil)
	for text, want := range map[string]string{
		"письмо Серге\u0438\u0306 Короле\u0308в": "listed:Серге\u0438\u0306 Короле\u0308в",
		"письмо Сер\u00adгей Королёв":            "listed:Сер\u00adгей Королёв",
		"письмо Сер\u200bгей Королёв":            "listed:Сер\u200bгей Королёв",
		"for Ｒｏｍａｓｈｋａ LLP":                       "listed:Ｒｏｍａｓｈｋａ LLP",
		"письмо Сергею Королеву":                 "listed:Сергею Королеву",
		"письмо Сергею\u200b Королеву":           "listed:Сергею\u200b Королеву",
	} {
		if got := strings.Join(found(s, text), ","); got != want {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}
}

// Значения, которые узнавались бы в любом тексте, не берутся.
func TestValuesRefused(t *testing.T) {
	b, _ := NewBuilder()
	for v, why := range map[string]string{
		"12":                        "a number shorter than 6 digits",
		"ТОО":                       "shorter than 4 letters and digits",
		"«—»":                       "no letters or digits",
		"а б в г д е ж з и к л м н": "more than 12 words",
	} {
		if got := b.AddValue(v); got != why {
			t.Errorf("%q: %q, want %q", v, got, why)
		}
	}
	if _, err := b.Marshal(); err == nil {
		t.Fatal("an empty file is made")
	}
}

// ⭐ Шаблон ТКП: заполненный и вставленный целиком — находка; одна общая
// фраза — нет.
func TestDocuments(t *testing.T) {
	tkp := `Коммерческое предложение. Настоящим предлагаем поставку оборудования на следующих условиях:
	цена включает доставку до склада покупателя, монтаж и пусконаладочные работы; срок поставки — тридцать
	календарных дней с момента оплаты; гарантия на оборудование составляет двадцать четыре месяца; оплата
	производится в тенге по курсу Национального банка на день платежа; предложение действительно в течение
	четырнадцати дней.`
	s := build(t, nil, map[string]string{"ТКП": tkp})
	filled := "Подготовь письмо клиенту:\n" + strings.Replace(tkp, "оборудования", "насосов", 1) + "\nСумма 12 млн."
	got := found(s, filled)
	if len(got) == 0 || !strings.HasPrefix(got[0], "template:") {
		t.Fatalf("the filled template: %v", got)
	}
	if got := found(s, "гарантия на оборудование составляет двадцать четыре месяца, это нормально?"); len(got) != 0 {
		t.Fatalf("one phrase: %v", got)
	}
	// Два предложения шаблона в письме — не находка (P-931): прежний порог,
	// от 3 отрезков, узнавал шаблон по одной фразе в десять слов.
	two := "Клиент спрашивает: цена включает доставку до склада покупателя, монтаж и пусконаладочные работы? И ещё: оплата производится в тенге по курсу Национального банка на день платежа?"
	if got := found(s, two); len(got) != 0 {
		t.Fatalf("two sentences: %v", got)
	}
	// Фраза, повторённая много раз, — одни и те же отрезки, не больше.
	if got := found(s, strings.Repeat("гарантия на оборудование составляет двадцать четыре месяца; оплата производится в тенге. ", 20)); len(got) != 0 {
		t.Fatalf("one phrase twenty times: %v", got)
	}
	if _, _, err := (&Builder{salt: make([]byte, 16), values: map[key]struct{}{}, names: map[key]struct{}{}, lens: map[int]bool{}}).AddDocument("short", "три слова тут"); err == nil {
		t.Fatal("a document of three words is taken")
	}
}

// Порог шаблона: десятая часть отрезков, от MinNeed до MaxNeed, короткий —
// целиком; файл с прежним, меньшим порогом читается с нынешним.
func TestNeed(t *testing.T) {
	for n, want := range map[int]int{10: 10, 30: 30, 100: 30, 450: 45, 2000: 60} {
		if got := NeedOf(n); got != want {
			t.Errorf("NeedOf(%d) = %d, want %d", n, got, want)
		}
	}
	tkp := strings.Repeat("слово ", 7) + "Коммерческое предложение. Настоящим предлагаем поставку оборудования на следующих условиях: цена включает доставку до склада покупателя, монтаж и пусконаладочные работы; срок поставки тридцать календарных дней с момента оплаты; гарантия на оборудование составляет двадцать четыре месяца; оплата производится в тенге по курсу Национального банка на день платежа."
	b, _ := NewBuilder()
	if _, _, err := b.AddDocument("ТКП", tkp); err != nil {
		t.Fatal(err)
	}
	b.docs[0].need = 3 // как собрала бы файл прежняя версия
	raw, err := b.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	s, err := Read(raw)
	if err != nil {
		t.Fatal(err)
	}
	if s.docs[0].need != NeedOf(len(s.docs[0].shingles)) {
		t.Fatalf("an old file: need %d of %d", s.docs[0].need, len(s.docs[0].shingles))
	}
	if got := found(s, "цена включает доставку до склада покупателя, монтаж и пусконаладочные работы"); len(got) != 0 {
		t.Fatalf("one sentence with an old file: %v", got)
	}
}

// Файл, который не наш или испорчен, — отказ с причиной.
func TestRead(t *testing.T) {
	for raw, want := range map[string]string{
		`[]`:              "not a file of fingerprints",
		`{"format": "x"}`: "format",
		`{"format": "` + Format + `", "salt": "00"}`:                                                                         "salt",
		`{"format": "` + Format + `", "salt": "00000000000000000000000000000000"}`:                                           "no values",
		`{"format": "` + Format + `", "salt": "00000000000000000000000000000000", "values": {"lens": [1], "hashes": "AAA"}}`: "hashes",
		`{"format": "` + Format + `", "salt": "00000000000000000000000000000000", "values": {"lens": [13], "hashes": ""}}`:   "length",
	} {
		if _, err := Read([]byte(raw)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", raw, err, want)
		}
	}
}

func BenchmarkFind(b *testing.B) {
	bl, _ := NewBuilder()
	for i := range 5000 {
		bl.AddValue("ТОО Клиент номер " + strings.Repeat("я", i%7+1) + string(rune('А'+i%32)))
	}
	raw, _ := bl.Marshal()
	s, _ := Read(raw)
	text := strings.Repeat("Подготовь коммерческое предложение для клиента на поставку насосов, сумма 12 млн тенге. ", 100)
	b.SetBytes(int64(len(text)))
	for b.Loop() {
		s.Find(text, true, true)
	}
}
