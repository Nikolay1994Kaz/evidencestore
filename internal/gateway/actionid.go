package gateway

import (
	"crypto/rand"
	"encoding/hex"
	"time"
)

// Номер действия агента: время UTC и шесть случайных байт —
// 20261222T101530Z-ab12cd34ef56. Его пишет сервер MCP в свои квитанции и
// отдаёт агенту; шлюз перед моделью узнаёт его по этому виду в результате
// инструмента и пишет в квитанцию запроса, а страница руководителя связывает
// по нему одно с другим (DECISIONS, п. 126). Вид один на всех троих.
const (
	actionTime = "20060102T150405Z"
	// ActionIDLen — длина номера в байтах; ActionIDZ — где в нём «Z-».
	ActionIDLen = len(actionTime) + 1 + 12
	ActionIDZ   = len(actionTime) - 1
)

// NewActionID — новый номер действия, начатого в at.
func NewActionID(at time.Time) string {
	var b [6]byte
	rand.Read(b[:])
	return at.UTC().Format(actionTime) + "-" + hex.EncodeToString(b[:])
}

// IsActionID — s имеет вид номера действия.
func IsActionID(s string) bool {
	if len(s) != ActionIDLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		digit := c >= '0' && c <= '9'
		switch {
		case i == 8 && c == 'T', i == ActionIDZ && c == 'Z', i == ActionIDZ+1 && c == '-':
		case i < ActionIDZ && i != 8 && digit, i > ActionIDZ+1 && (digit || c >= 'a' && c <= 'f'):
		default:
			return false
		}
	}
	return true
}
