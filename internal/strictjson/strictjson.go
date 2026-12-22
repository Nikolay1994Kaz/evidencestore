// Package strictjson — чтение файла настроек, который правят руками, без
// молчаливых потерь: encoding/json берёт из повторённого ключа последний, а
// незнакомое слово пропускает, — и правка, которую администратор видит в
// файле, не действует, а он об этом не узнаёт. Общее у файла правил
// (internal/policy) и файла описания системы (internal/mcphttp).
package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"
)

// Decode читает text — один JSON — в v: повтор ключа, лишнее слово и текст
// после значения — ошибки. Числа, попавшие в any, остаются как записаны
// (json.Number).
func Decode(text []byte, v any) error {
	if err := NoRepeatedKeys(text); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(text))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	if err := dec.Decode(v); err != nil {
		return err
	}
	// Не dec.More(): лишние «}» или «]» после значения он не видит.
	if rest := bytes.Trim(text[dec.InputOffset():], " \t\r\n"); len(rest) > 0 {
		return errors.New("text after the end of the JSON")
	}
	return nil
}

// NoRepeatedKeys — ни в одном объекте файла ключ не повторён: Go берёт
// последний, и повтор «who» молча расширил бы правило. Ключи, которые
// разнятся только регистром («who» и «WHO», «service» и «ſervice»), — тоже
// повтор (P-858): encoding/json сопоставляет поля без учёта регистра.
func NoRepeatedKeys(text []byte) error {
	dec := json.NewDecoder(bytes.NewReader(text))
	dec.UseNumber()
	var walk func() error
	walk = func() error {
		t, err := dec.Token()
		if err != nil {
			return err
		}
		switch t {
		case json.Delim('{'):
			seen := map[string]string{} // ключ без регистра → как он записан
			for dec.More() {
				k, err := dec.Token()
				if err != nil {
					return err
				}
				key, _ := k.(string)
				switch first, ok := seen[foldKey(key)]; {
				case ok && first == key:
					return fmt.Errorf("the key %q is repeated in one object", key)
				case ok:
					return fmt.Errorf("the keys %q and %q differ only in case, and a reader takes them for one key: keep one of them", first, key)
				}
				seen[foldKey(key)] = key
				if err := walk(); err != nil {
					return err
				}
			}
			_, err = dec.Token() // }
			return err
		case json.Delim('['):
			for dec.More() {
				if err := walk(); err != nil {
					return err
				}
			}
			_, err = dec.Token() // ]
			return err
		}
		return nil
	}
	switch err := walk(); {
	case err == nil:
		return nil
	case len(bytes.TrimSpace(text)) == 0:
		return errors.New("the file is empty")
	case cutShort(err):
		return errors.New("the JSON is cut short: a bracket, a quote or a value is missing at its end")
	default:
		return err
	}
}

// cutShort — текст кончился раньше, чем JSON. Каким словом encoding/json это
// называет, зависит от места обрыва и от версии Go.
func cutShort(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || strings.Contains(err.Error(), "unexpected end of JSON input") || strings.Contains(err.Error(), "unexpected EOF")
}

// foldKey — ключ без регистра, как поля сопоставляет encoding/json
// (strings.EqualFold, простое сворачивание Unicode): каждый знак — наименьший
// в своей орбите unicode.SimpleFold. «Who», «WHO» и «who» — одно, «ſ» — то же,
// что «s».
func foldKey(s string) string {
	var b strings.Builder
	for _, r := range s {
		m := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			m = min(m, f)
		}
		b.WriteRune(m)
	}
	return b.String()
}
