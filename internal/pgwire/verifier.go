package pgwire

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// Verifier — то, что PostgreSQL хранит вместо пароля роли (SCRAM-SHA-256,
// RFC 5803); ALTER ROLE … PASSWORD берёт его как есть. SQL настройки базы
// (pgrole.SetupSQL) уходит в файл или администратору базы, и самого пароля в
// нём так нет. Пароль — только печатные знаки ASCII: SASLprep клиент не делает
// (scramClient), и прочий мог бы не подойти.
func Verifier(password string) (string, error) {
	if password == "" || strings.ContainsFunc(password, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return "", errors.New("pgwire: the password of the role: printable ASCII characters without spaces")
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	return verifier(password, salt, 4096)
}

func verifier(password string, salt []byte, iter int) (string, error) {
	salted, err := pbkdf2.Key(sha256.New, password, salt, iter, sha256.Size)
	if err != nil {
		return "", err
	}
	stored := sha256.Sum256(mac(salted, "Client Key"))
	b64 := base64.StdEncoding.EncodeToString
	return fmt.Sprintf("SCRAM-SHA-256$%d:%s$%s:%s", iter, b64(salt), b64(stored[:]), b64(mac(salted, "Server Key"))), nil
}
