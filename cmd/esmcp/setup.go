package main

import (
	"errors"
	"strings"

	"github.com/Nikolay1994Kaz/evidencestore/internal/pgrole"
	"github.com/Nikolay1994Kaz/evidencestore/internal/pgwire"
)

// setupSQL — роль из dsn этих настроек, какой она должна быть в базе
// (esmcp -setup-sql): имя и пароль берутся из настроек, чтобы в двух местах
// они не разошлись. Установщики запускают этот SQL сами (--setup-db) или
// оставляют его файлом для администратора базы.
func setupSQL(cfg *Config, tables string, readOnly bool) (string, error) {
	if cfg.System != "postgres" {
		return "", errors.New("-setup-sql is for a PostgreSQL database: the config is of another system")
	}
	c, err := pgwire.ParseDSN(cfg.DSN)
	if err != nil {
		return "", err
	}
	// Только из dsn: PGPASSWORD у того, кто запускает, — обычно пароль
	// администратора базы, и роль получила бы его (P-1048).
	if c.Password = pgwire.DSNPassword(cfg.DSN); c.Password == "" {
		return "", errors.New("dsn: give the role a password there: -setup-sql sets the same one in the database")
	}
	var names []string
	for t := range strings.SplitSeq(tables, ",") {
		if t = strings.TrimSpace(t); t != "" {
			names = append(names, t)
		}
	}
	return pgrole.SetupSQL(pgrole.Setup{Role: c.User, Password: c.Password, Tables: names, ReadOnly: readOnly})
}
