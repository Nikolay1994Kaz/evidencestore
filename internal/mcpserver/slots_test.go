package mcpserver

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/alert"
	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpcore"
	"github.com/Nikolay1994Kaz/evidencestore/internal/pgundo"
	"github.com/Nikolay1994Kaz/evidencestore/internal/pgwire"
)

// pooledDB — соединение через пулер по транзакциям: транзакция держит место
// пула от BEGIN до конца, забор берёт своё; мест нет — ждёт, пока соединение
// не закроют.
type pooledDB struct {
	fakeDB
	pool   chan struct{}
	holds  bool
	once   sync.Once
	closed chan struct{}
}

func (d *pooledDB) Close() error { d.once.Do(func() { close(d.closed) }); return nil }

func (d *pooledDB) Query(sql string) ([]pgwire.Result, error) {
	switch {
	case strings.Contains(sql, pgundo.FenceMark):
		select {
		case d.pool <- struct{}{}:
			time.Sleep(time.Millisecond)
			<-d.pool
		case <-d.closed:
			return nil, errNoReply
		}
	case sql == "BEGIN":
		d.pool <- struct{}{}
		d.holds = true
		// Пусть остальные успеют открыть свои: без предела пул занят весь.
		time.Sleep(20 * time.Millisecond)
	case d.holds && (sql == "COMMIT" || sql == "ROLLBACK"):
		d.holds = false
		<-d.pool
	}
	return d.fakeDB.Query(sql)
}

// P-1016: действия разных агентов разом занимали весь пул соединений, каждое
// ждало второго — забору номера, — и сервер стоял до предела ожидания. С
// пределом открытых действий меньше пула проходят все.
func TestSlotsLeaveThePoolAConnectionForTheFence(t *testing.T) {
	defer func(d time.Duration) { fenceWait = d }(fenceWait)
	fenceWait = 2 * time.Second
	pool, slots := make(chan struct{}, 3), NewSlots(2)
	var wg sync.WaitGroup
	start := time.Now()
	for i := range 8 {
		path := filepath.Join(t.TempDir(), "receipts.jsonl")
		s := serverOn(t, nil, path, func(c *Config) {
			c.Pooler, c.Slots, c.ReplyTimeout = true, slots, time.Minute
			c.Dial = func(map[string]string) (DB, error) { return &pooledDB{pool: pool, closed: make(chan struct{})}, nil }
		})
		wg.Go(func() {
			if text, isErr := callText(t, s, "execute", `{"sql":"UPDATE accounts SET note = 'x' WHERE id = 1"}`); isErr {
				t.Errorf("действие %d: %s", i, text)
			}
		})
	}
	wg.Wait()
	if took := time.Since(start); took > fenceWait {
		t.Errorf("восемь действий шли %v: пул вставал", took)
	}
	if len(slots) != 0 || len(pool) != 0 {
		t.Errorf("не освобождено: мест %d, соединений %d", len(slots), len(pool))
	}
}

// Пул не больше предела действий: забор не ждёт весь ReplyTimeout, действие
// откатывается, и в отказе сказано, что настроить.
func TestFenceThroughAFullPoolSaysWhatToSet(t *testing.T) {
	defer func(d time.Duration) { fenceWait = d }(fenceWait)
	fenceWait = 50 * time.Millisecond
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	pool, slots := make(chan struct{}, 1), NewSlots(4)
	s := serverOn(t, nil, path, func(c *Config) {
		c.Pooler, c.Slots, c.ReplyTimeout = true, slots, time.Minute
		c.Dial = func(map[string]string) (DB, error) { return &pooledDB{pool: pool, closed: make(chan struct{})}, nil }
	})
	start := time.Now()
	text, isErr := callText(t, s, "execute", `{"sql":"UPDATE accounts SET note = 'x' WHERE id = 1"}`)
	if !isErr || !strings.Contains(text, "failed and was rolled back") || !strings.Contains(text, "default_pool_size") || !strings.Contains(text, "pooler_actions of esmcp, 4 now") {
		t.Errorf("%v %s", isErr, text)
	}
	if took := time.Since(start); took > notHung {
		t.Errorf("забор ждал %v", took)
	}
	if len(slots) != 0 || len(pool) != 0 {
		t.Errorf("не освобождено: мест %d, соединений %d", len(slots), len(pool))
	}
}

// Место не освободилось: действие не началось, квитанций нет, базы не коснулись.
func TestNoSlotTheActionDoesNotRun(t *testing.T) {
	defer func(d time.Duration) { slotWait = d }(slotWait)
	slotWait = 40 * time.Millisecond
	db := &fakeDB{answers: undoAnswers}
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	slots := NewSlots(1)
	slots <- struct{}{}
	s := serverOn(t, db, path, func(c *Config) { c.Slots = slots })
	text, isErr := callText(t, s, "execute", `{"sql":"UPDATE accounts SET note = 'x' WHERE id = 1"}`)
	if !isErr || !strings.Contains(text, "did not run: 1 other actions") || !strings.Contains(text, "nothing was changed") {
		t.Errorf("%v %s", isErr, text)
	}
	if got := steps(t, path); slices.Contains(got, alert.StepIntent) || slices.Contains(db.log, "BEGIN") {
		t.Errorf("квитанции %v, запросы %q", got, db.log)
	}
	<-slots
	if text, isErr := callText(t, s, "execute", `{"sql":"UPDATE accounts SET note = 'x' WHERE id = 1"}`); isErr || len(slots) != 0 {
		t.Errorf("место свободно: %s; занято %d", text, len(slots))
	}
}

// Очередь за местом честная: кто пришёл раньше, раньше и пойдёт; ушедший
// клиент места не ждёт и не занимает.
func TestSlotQueueIsFair(t *testing.T) {
	slots := NewSlots(1)
	slots <- struct{}{}
	s := &Server{cfg: Config{Slots: slots}}
	got := make(chan int, 5)
	for i := range 5 {
		go func() {
			free, err := s.slot(context.Background())
			if err != nil {
				t.Error(err)
				return
			}
			got <- i
			free()
		}()
		time.Sleep(50 * time.Millisecond) // дольше любого разумного шага опроса
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.slot(ctx); !errors.Is(err, mcpcore.ErrCancelled) {
		t.Errorf("клиент ушёл: %v", err)
	}
	<-slots
	for want := range 5 {
		if i := <-got; i != want {
			t.Errorf("пошёл %d, ждали %d", i, want)
		}
	}
}
