//go:build windows

package main

// esmcp как служба Windows — только сетевой режим: по stdio сервер запускает
// клиент MCP агента. Службу запускает и останавливает диспетчер служб, а не
// сигнал: svc.Run говорит ему, что служба работает, и передаёт его команды.
// Остановка — та же, что по сигналу (serveHTTP): вызовы из очередей агентов не
// начинаются, идущим дают закончиться.

import (
	"context"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
)

// isService — esmcp запустил диспетчер служб.
func isService() (bool, error) { return svc.IsWindowsService() }

// runService работает службой, пока диспетчер её не остановит или run не
// кончится сам (порт занят, сертификат не читается). grace — сколько
// остановка ждёт идущие вызовы: на столько служба просит диспетчер подождать.
func runService(run func(context.Context) error, grace time.Duration) error {
	s := &service{run: run, wait: uint32((grace + 10*time.Second) / time.Millisecond)}
	if err := svc.Run("esmcp", s); err != nil {
		return err
	}
	return s.err
}

type service struct {
	run  func(context.Context) error
	wait uint32 // мс: WaitHint остановки
	err  error
}

func (s *service) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.run(ctx) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case err := <-done:
			s.err = err
			status <- svc.Status{State: svc.StopPending}
			if err != nil {
				return true, 1 // код службы: диспетчер покажет, что она упала
			}
			return false, 0
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending, WaitHint: s.wait}
				cancel()
				s.err = <-done
				return false, 0
			}
		}
	}
}

// eventLogError пишет отказ службы в журнал событий Windows (Application):
// когда свой журнал открыть не удалось — нет настроек, каталог закрыт и от
// неё, — больше его не увидит никто.
func eventLogError(err error) {
	l, e := eventlog.Open("esmcp")
	if e != nil {
		return
	}
	defer l.Close()
	l.Error(1, "esmcp stops: "+err.Error())
}
