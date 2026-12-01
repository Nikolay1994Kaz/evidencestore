//go:build !unix

package collector

// На этой системе входа «postgres» нет (см. postgres_unix.go). Настройки с
// ним читаются — чтобы отказ был внятным, а не «неизвестное поле», — но
// проверку не проходят.

import (
	"errors"
	"log/slog"
	"runtime"

	"github.com/Nikolay1994Kaz/evidencestore/internal/input"
)

// PostgresConfig — настройки входа «postgres»; здесь — только признак, что
// он задан.
type PostgresConfig struct{}

// UnmarshalJSON принимает любое содержимое: разбирать его здесь нечем.
func (*PostgresConfig) UnmarshalJSON([]byte) error { return nil }

var errNoPostgres = errors.New(`the "postgres" input is not available on ` + runtime.GOOS + `: run this source's collector on Linux`)

func (c *Config) postgresPaths() []*string { return nil }

func (c *Config) postgresValidate() error { return errNoPostgres }

func newPostgres(*Config, *slog.Logger) (input.Input, error) { return nil, errNoPostgres }

// PostgresSetupSQL — что выполнить в базе до первого запуска (escollect
// -setup-sql).
func PostgresSetupSQL(*PostgresConfig) (string, error) { return "", errNoPostgres }
