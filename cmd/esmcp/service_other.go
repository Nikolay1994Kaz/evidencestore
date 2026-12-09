//go:build !windows

package main

import (
	"context"
	"errors"
	"time"
)

// Служба — только у Windows; на Unix сервер ведёт systemd, и остановка — по
// сигналу.
func isService() (bool, error) { return false, nil }

func runService(func(context.Context) error, time.Duration) error {
	return errors.New("esmcp runs as a service on Windows only")
}

// eventLogError — только у службы Windows.
func eventLogError(error) {}
