//go:build windows

package main

// escollect как служба Windows (шаг 3.1 плана для офиса). Службу запускает
// и останавливает диспетчер служб, а не сигнал: svc.Run говорит ему, что
// служба работает, и передаёт его команды. Остановка — та же, что по
// сигналу: сборщики кончают проход, буфер и голова цепи ложатся на диск.

import (
	"context"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
)

// isService — escollect запустил диспетчер служб.
func isService() (bool, error) { return svc.IsWindowsService() }

// runService работает службой, пока диспетчер её не остановит или run не
// кончится сам (хранилище отказало установке, буфер сломан). Имя службы
// svc.Run не проверяет: у каждого файла настроек своя служба
// (escollect-<источник>).
func runService(run func(context.Context) error) error {
	s := &service{run: run}
	if err := svc.Run("escollect", s); err != nil {
		return err
	}
	return s.err
}

type service struct {
	run func(context.Context) error
	err error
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
				status <- svc.Status{State: svc.StopPending, WaitHint: 30_000}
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
	l, e := eventlog.Open("escollect")
	if e != nil {
		return
	}
	defer l.Close()
	l.Error(1, "escollect stops: "+err.Error())
}
