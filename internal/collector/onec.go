package collector

// Вход «onec» (internal/onecinput): журнал регистрации 1С. В отличие от
// «postgres», он есть на всех системах: сервер 1С и его журнал бывают и на
// Windows.

import (
	"log/slog"

	"github.com/Nikolay1994Kaz/evidencestore/internal/input"
	"github.com/Nikolay1994Kaz/evidencestore/internal/onecinput"
)

// OnecConfig — настройки входа «onec».
type OnecConfig = onecinput.Config

// onecPaths — пути в настройках входа: относительные — от файла настроек.
func (c *Config) onecPaths() []*string {
	if c.Onec == nil {
		return nil
	}
	return []*string{&c.Onec.Dir, &c.Onec.StateDir}
}

// onecValidate проверяет настройки входа; зовётся, когда вход задан.
func (c *Config) onecValidate() error {
	if c.Onec.StateDir == "" {
		c.Onec.StateDir = c.SpoolDir // onec.json — рядом с буфером
	}
	return c.Onec.Validate()
}

func newOnec(cfg *Config, log *slog.Logger) (input.Input, error) {
	oc := *cfg.Onec
	oc.WriteJSON, oc.Open = writeJSON, openLog
	return onecinput.New(oc, log)
}
