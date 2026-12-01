//go:build !windows

package main

import (
	"context"
	"errors"
)

// Служба — только у Windows; на Unix шлюз ведёт systemd, и остановка — по
// сигналу.
func isService() (bool, error) { return false, nil }

func runService(func(context.Context) error) error {
	return errors.New("esgate runs as a service on Windows only")
}

// eventLogError — только у службы Windows.
func eventLogError(error) {}
