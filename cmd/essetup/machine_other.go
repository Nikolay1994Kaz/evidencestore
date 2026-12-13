//go:build !windows

package main

import "errors"

// На Linux и macOS машину сотрудника настраивают по справке: общего места
// для доверенных корней и для управляемых настроек там нет.
func newMachine() (machine, error) {
	return nil, errors.New("this program sets up a Windows machine; on Linux and macOS, see docs/llm-gateway.md, On the developers' machines")
}
