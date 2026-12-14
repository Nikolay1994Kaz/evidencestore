//go:build !windows && !linux

package main

import (
	"errors"
	"os"
)

const usage = `essetup sets up an employee's Windows or Linux machine for the evidencestore
gateway. On this system the machine is set up by hand: see
docs/llm-gateway.md, On the developers' machines.

`

// На macOS машину сотрудника настраивают по справке: программа собрана
// только затем, чтобы пакет собирался под все системы.
func newMachine() (machine, error) {
	return nil, errors.New("this program sets up a Windows or a Linux machine; on macOS, see docs/llm-gateway.md, On the developers' machines")
}

func userHome() string {
	home, _ := os.UserHomeDir()
	return home
}
