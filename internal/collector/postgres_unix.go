//go:build unix

package collector

// Вход «postgres» (internal/pginput) есть только на Unix: он читает журнал
// квитанций шлюза (internal/gateway), а тот держится на flock и O_NOFOLLOW.
// Остальной сборщик про pginput не знает: всё, что ему нужно от этого входа, —
// здесь, а в postgres_other.go — то же для систем, где входа нет.

import (
	"log/slog"

	"github.com/Nikolay1994Kaz/evidencestore/internal/input"
	"github.com/Nikolay1994Kaz/evidencestore/internal/pginput"
)

// PostgresConfig — настройки входа «postgres».
type PostgresConfig = pginput.Config

// postgresPaths — пути в настройках входа: относительные считаются от файла
// настроек, как остальные пути сборщика.
func (c *Config) postgresPaths() []*string {
	if c.Postgres == nil {
		return nil
	}
	paths := []*string{&c.Postgres.Dir}
	if r := c.Postgres.Receipts; r != nil {
		for i := range r.Files {
			paths = append(paths, &r.Files[i])
		}
	}
	return paths
}

// postgresValidate проверяет настройки входа; зовётся, когда вход задан.
func (c *Config) postgresValidate() error {
	if c.Postgres.Dir == "" {
		c.Postgres.Dir = c.SpoolDir // справочник — рядом с буфером
	}
	return c.Postgres.Validate()
}

func newPostgres(cfg *Config, log *slog.Logger) (input.Input, error) {
	return pginput.New(*cfg.Postgres, log)
}

// PostgresSetupSQL — что выполнить в базе до первого запуска (escollect
// -setup-sql).
func PostgresSetupSQL(cfg *PostgresConfig) (string, error) { return pginput.SetupSQL(cfg) }
