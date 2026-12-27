// Command escollect — сборщик: читает источник и доставляет записи в хранилище
// улик по HTTPS с клиентским сертификатом. Источник — файл журнала, файлы по
// маске или журнал PostgreSQL (раздел "postgres" настроек); в одном файле
// настроек источников может быть несколько ("sources"), и один процесс ведёт
// их все.
//
//	escollect -config collector.json
//	escollect -config collector.json -once      дочитать, отправить и выйти
//	escollect -config collector.json -promises  вывести номера с обещаниями хранилища
//	escollect -config collector.json -setup-sql SQL настройки базы для источника "postgres"
//	escollect -config collector.json -restored -copied TIME  сервер поднят из копии: раз, на остановленном сборщике
//	escollect -version                          версия и коммит сборки
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/collector"
	"github.com/Nikolay1994Kaz/evidencestore/internal/version"
	"github.com/Nikolay1994Kaz/evidencestore/internal/winacl"
)

func main() {
	path := flag.String("config", "collector.json", "collector config")
	once := flag.Bool("once", false, "read and send what is there, then exit")
	promises := flag.Bool("promises", false, "list record numbers holding a signed store promise")
	setup := flag.Bool("setup-sql", false, "print the SQL that prepares the database for a \"postgres\" source (roles and their rights, replica identity, publication) and exit")
	restored := flag.Bool("restored", false, "this server was restored from a copy: prepare the spool of every source to go on from it, print what the store's operator has to run, and exit. Once, with the collector stopped, best before anything writes to the logs (docs/configuration.md)")
	copied := flag.String("copied", "", "with -restored: when the copy was made, like 2026-12-27T03:00:00Z; what the files got later was written here, and goes under new numbers")
	withStore := flag.Bool("with-store", false, "with -restored: the evidence store was restored from the same copy and knows these collectors, nothing to run there")
	logsLost := flag.Bool("logs-lost", false, "with -restored: the log files a source was reading are lost for good, go on without them")
	showVersion := flag.Bool("version", false, "print the version and the commit it was built from")
	flag.Parse()
	if *showVersion {
		fmt.Println(version.String("escollect"))
		return
	}
	service, err := isService()
	fail(err)
	asService = service
	cfgs, err := collector.LoadConfigs(*path)
	if err != nil && service {
		// Служба без настроек пишет отказ в журнал по умолчанию: её stderr
		// не видит никто.
		openLog(serviceLog(service, "", *path))
	}
	fail(err)
	many := len(cfgs) > 1
	if *setup {
		found := false
		for _, cfg := range cfgs {
			if cfg.Postgres != nil {
				sql, err := collector.PostgresSetupSQL(cfg.Postgres)
				fail(err)
				fmt.Print(sql)
				found = true
			}
		}
		if !found {
			fail(errors.New("-setup-sql: the config has no \"postgres\" source"))
		}
		return
	}
	if *promises {
		for _, cfg := range cfgs {
			m, bad, err := collector.Promises(cfg.SpoolDir)
			fail(err)
			if bad > 0 {
				fmt.Fprintf(os.Stderr, "warning: %d unreadable lines in promises.jsonl skipped\n", bad)
			}
			if many {
				fmt.Printf("%s: ", filepath.Base(cfg.SpoolDir))
			}
			fmt.Println(strings.Join(collector.SortedSeqs(m), " "))
		}
		return
	}
	if *restored {
		at, err := time.Parse(time.RFC3339, *copied)
		if err != nil {
			fail(fmt.Errorf("-restored needs -copied, the time of the copy: %w", err))
		}
		fail(goOn(cfgs, collector.Restore{Copied: at, WithStore: *withStore, LogsLost: *logsLost}, os.Stdout))
		return
	}
	if *copied != "" || *withStore || *logsLost {
		fail(errors.New("-copied, -with-store and -logs-lost go with -restored"))
	}
	logPath, err := oneLog(cfgs)
	if err != nil && service {
		openLog(serviceLog(service, "", *path))
	}
	fail(err)
	log, err := openLog(serviceLog(service, logPath, *path))
	fail(err)
	// Под Windows настройки и каталог с ними, открытые всем, — отказ (P-430);
	// после журнала — чтобы отказ службы было где прочесть.
	fail(winacl.CheckConfig(*path))
	if service && *once {
		fail(errors.New("-once is for a run by hand, not for a service"))
	}
	var cs []*collector.Collector
	closeAll := func() {
		for _, c := range cs {
			c.Close()
		}
	}
	for _, cfg := range cfgs {
		c, err := collector.New(cfg, log)
		if err != nil {
			closeAll()
			fail(err)
		}
		cs = append(cs, c)
		if many {
			// Свой сертификат — своё имя источника: по нему строки журнала
			// сборщика различаются.
			c.SetLogger(log.With("source", c.Source()))
		}
	}
	// fail выходит мимо defer: Close — и на выходе по ошибке (хранилище
	// может вызвать её само, 409), иначе принятая, но ещё не записанная
	// голова цепи пропала бы.
	failClosing := func(err error) {
		if err != nil {
			closeAll()
			fail(err)
		}
	}
	if *once {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		for _, c := range cs {
			failClosing(c.Bootstrap(ctx))
			n, err := c.ReadAll(ctx)
			failClosing(err)
			failClosing(c.SendOnce(ctx))
			if many {
				fmt.Printf("%s: ", c.Source())
			}
			fmt.Printf("read %d new records, delivered up to seq %d, pending %d\n", n, c.Acked(), c.Pending())
		}
		closeAll()
		return
	}
	run := func(ctx context.Context) error {
		err := runAll(ctx, cfgs, cs, log)
		closeAll()
		return err
	}
	if service {
		log.Info("escollect runs as a Windows service", "config", *path, "sources", len(cs), "version", version.String("escollect"))
		fail(runService(run))
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fail(run(ctx))
}

// goOn — escollect -restored: spool_dir каждого источника поднят из копии
// (collector.Restored). Источник, у которого не вышло, остальных не держит. В out —
// что вышло с каждым и команда оператору хранилища для того, кого оно без его слова
// не примет: по этим строкам подъём сервера составляет список для человека
// (deploy/linux/esbackup.py).
func goOn(cfgs []*collector.Config, how collector.Restore, out io.Writer) error {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	// Время с чужим поясом — самая вероятная ошибка в команде: называется по-здешнему.
	fmt.Fprintf(out, "the copy: %s by the clock of this machine\n", how.Copied.Local().Format("2006-01-02 15:04:05 -07:00"))
	failed := 0
	for _, cfg := range cfgs {
		s, err := collector.Restored(cfg, how, log)
		if err != nil {
			failed++
			fmt.Fprintf(out, "%s: cannot go on: %s\n", filepath.Base(cfg.SpoolDir), strings.ReplaceAll(err.Error(), "\n", "; "))
			continue
		}
		if s.Done {
			fmt.Fprintf(out, "%s: went on from this copy already, nothing to do\n", s.Source)
			continue
		}
		fmt.Fprintf(out, "%s: goes on from the copy, which knows %d of its records", s.Source, s.Issued)
		if s.Read > 0 {
			fmt.Fprintf(out, " (%d lines read from the files just now)", s.Read)
		}
		fmt.Fprintln(out)
		if s.New > 0 {
			fmt.Fprintf(out, "  %d lines were written here after the copy, or may have been: they get new numbers\n", s.New)
		}
		if !how.WithStore {
			fmt.Fprintf(out, "  on the store's machine: evidencestore sources bind -source %s -epoch %s\n", s.Source, s.Epoch)
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d sources cannot go on yet; the others can", failed, len(cfgs))
	}
	return nil
}

// runAll ведёт сборщики cs, пока ctx не отменят: страница показателей (одна
// на процесс) и по сборщику на источник. Источники независимы: один
// остановился (хранилище отказало его установке, его буфер сломался) —
// остальные работают, а о молчащем скажет и хранилище (expect_contact).
// Ошибка — если остановился хоть один.
func runAll(ctx context.Context, cfgs []*collector.Config, cs []*collector.Collector, log *slog.Logger) error {
	listen := cfgs[0].MetricsListen
	for _, cfg := range cfgs {
		if cfg.MetricsListen != listen {
			return errors.New("metrics_listen differs between sources: one process serves one page, set it once at the top of the config")
		}
	}
	if listen != "" {
		ln, err := net.Listen("tcp", listen)
		if err != nil {
			return err
		}
		srv := &http.Server{Handler: collector.MetricsHandler(cs...), ReadHeaderTimeout: 10 * time.Second}
		go srv.Serve(ln)
		defer srv.Close()
		log.Info("metrics", "listen", ln.Addr().String())
	}
	if len(cs) == 1 {
		return cs[0].Run(ctx)
	}
	var wg sync.WaitGroup
	errs := make([]error, len(cs))
	for i, c := range cs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if errs[i] = c.Run(ctx); errs[i] != nil {
				log.Error("source stopped; the other sources keep running", "source", c.Source(), "err", errs[i])
			}
		}()
	}
	wg.Wait()
	return errors.Join(errs...)
}

// oneLog — журнал процесса: у всех источников один (задают наверху).
func oneLog(cfgs []*collector.Config) (string, error) {
	for _, cfg := range cfgs {
		if cfg.Log != cfgs[0].Log {
			return "", errors.New("log differs between sources: one process writes one log, set it once at the top of the config")
		}
	}
	return cfgs[0].Log, nil
}

// defaultLog — журнал службы без настройки log: рядом с файлом настроек.
const defaultLog = "escollect.log"

// serviceLog — куда писать журнал: настройка log, а у службы без неё —
// escollect.log рядом с файлом настроек.
func serviceLog(service bool, configured, configPath string) string {
	if configured != "" || !service {
		return configured
	}
	return filepath.Join(filepath.Dir(configPath), defaultLog)
}

// fileLog — журнал сборщика, когда он в файле: туда же — отказ, с которым
// сборщик останавливается (fail).
var fileLog *slog.Logger

// logFile — файл этого журнала (тестам — закрыть его).
var logFile *os.File

// asService — escollect запустил диспетчер служб Windows.
var asService bool

// openLog — журнал сборщика: в файл path (дописывается) или, без него, в
// stderr.
func openLog(path string) (*slog.Logger, error) {
	if path == "" {
		return slog.New(slog.NewTextHandler(os.Stderr, nil)), nil
	}
	if err := winacl.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o640)
	if err != nil {
		return nil, err
	}
	fileLog, logFile = slog.New(slog.NewTextHandler(f, nil)), f
	// Каталог журнала, открытый всем, — отказ; запись о нём идёт в тот же
	// журнал: у службы stderr не видит никто. Кто может класть файлы в
	// этот каталог, тот подложит на место журнала ссылку, и служба
	// допишет строки туда, куда он укажет.
	if err := winacl.Check(filepath.Dir(path), "whoever can add files there can put a link in place of the log, and the service then writes where the link points"); err != nil {
		return nil, err
	}
	return fileLog, nil
}

// fail — ошибка, с которой сборщик работать не может: в журнал, если он в
// файле, а у службы без журнала — в журнал событий Windows; в stderr — и
// выход.
func fail(err error) {
	if err == nil {
		return
	}
	if fileLog != nil {
		fileLog.Error("escollect stops", "err", err)
		// И строкой как есть: в записи выше кавычки и \ экранированы, а
		// команду из отказа (icacls) человек копирует отсюда.
		if logFile != nil {
			fmt.Fprintln(logFile, "error:", err)
		}
	} else if asService {
		eventLogError(err)
	}
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}
