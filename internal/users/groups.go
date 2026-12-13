package users

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Группы доверенной службы (DECISIONS п. 107). Open WebUI раскрывает в
// заголовках подключения {{USER_GROUPS}} — названия групп человека через
// запятую — и {{USER_GROUP_IDS}} — их номера в том же порядке, с
// унаследованными группами (0.14.0, utils/headers.py; на стенде — FINDINGS
// P-787). Значение кодируется quote(value, safe=punctuation+' \t'):
// процентами идут только байты не из ASCII и управляющие знаки, а «,» и «%»
// в названии приходят как есть.

// MaxGroups — сколько групп одного человека служба может назвать: больше —
// заголовок не принят.
const MaxGroups = 64

// maxGroupsHeader — предел заголовка с названиями и с номерами: группы идут
// в каждую квитанцию человека.
const maxGroupsHeader = 4096

// ValidGroupName — название группы службы в файле правил: 1–128 знаков, без
// управляющих, без пробела по краям, без «,» и «%». Запятую не отличить от
// разделителя, «%» — от кодирования: группа с ними целой не придёт
// (NamedGroups не примет заголовок).
func ValidGroupName(s string) bool {
	if s == "" || utf8.RuneCountInString(s) > 128 || strings.TrimSpace(s) != s || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || r == ',' || r == '%' {
			return false
		}
	}
	return true
}

// validGroupID — номер группы службы: 1–64 знака из латиницы, цифр, - и _
// (у Open WebUI — UUID).
func validGroupID(s string) bool { return ValidHeader(s) }

// NamedGroups — группы, которыми доверенная служба назвала человека: names —
// её заголовок с названиями (Entry.Groups), ids — с номерами
// (Entry.GroupIDs). Оба пусты — групп нет.
//
// Названия раскодируются: %XX — только байт не из ASCII (XX от 80 до FF);
// любой другой «%» — «%» в самом названии, его не отличить от кодирования.
// Названий должно быть столько же, сколько номеров: в номерах запятых нет, и
// лишнее название — запятая внутри названия («Продажи, опт» пришло бы двумя
// группами, и вторая могла бы совпасть с другой группой правил).
//
// Не принято — ошибка с причиной: служба поступает с человеком как с
// безгруппным, причина — в журнал.
func NamedGroups(names, ids string) (groups, groupIDs []string, err error) {
	if names == "" && ids == "" {
		return nil, nil, nil
	}
	if len(names) > maxGroupsHeader || len(ids) > maxGroupsHeader {
		return nil, nil, fmt.Errorf("the names or the numbers of the groups are longer than %d bytes", maxGroupsHeader)
	}
	text, err := unquote(names)
	if err != nil {
		return nil, nil, err
	}
	if text != "" {
		groups = strings.Split(text, ",")
	}
	if ids != "" {
		groupIDs = strings.Split(ids, ",")
	}
	if len(groups) != len(groupIDs) {
		return nil, nil, fmt.Errorf("%d names of groups for %d numbers: the name of a group has a comma in it, or the service sends only one of the two headers", len(groups), len(groupIDs))
	}
	if len(groups) > MaxGroups {
		return nil, nil, fmt.Errorf("%d groups, more than %d", len(groups), MaxGroups)
	}
	for i, g := range groups {
		switch {
		case g == "":
			return nil, nil, errors.New("an empty name of a group")
		case strings.ContainsFunc(g, unicode.IsControl):
			return nil, nil, fmt.Errorf("the name of a group %q has a control character in it", g)
		case !validGroupID(groupIDs[i]):
			return nil, nil, fmt.Errorf("the number of a group %q: 1 to 64 Latin letters, digits, - and _", clip(groupIDs[i], 64))
		}
	}
	return groups, groupIDs, nil
}

// unquote раскрывает %XX байтов не из ASCII; другой «%» — ошибка. Итог —
// UTF-8.
func unquote(s string) (string, error) {
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			b = append(b, s[i])
			continue
		}
		var hi, lo byte
		ok := i+2 < len(s)
		if ok {
			hi, ok = unhex(s[i+1])
		}
		if ok {
			lo, ok = unhex(s[i+2])
		}
		if !ok || hi < 8 {
			return "", errors.New(`a "%" that is not the encoding of a letter: the name of a group has "%" in it`)
		}
		b = append(b, hi<<4|lo)
		i += 2
	}
	if !utf8.Valid(b) {
		return "", errors.New("the names of the groups are not UTF-8 once decoded")
	}
	return string(b), nil
}

func unhex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}
