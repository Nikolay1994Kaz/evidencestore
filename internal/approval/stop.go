package approval

// ОСТАНОВКА АГЕНТОВ (DECISIONS, п. 164): человек на странице одобрений останавливает всех
// агентов разом, и ни один сервер MCP, который берёт решения этой службы, не делает больше
// ничего — ни чтения, ни изменения, — пока их не пустят снова.
//
// Остановка — запись в той же цепочке, что решения: подписанная, с именем и причиной. Серверы
// её и читают: другого места, где они верят людям, у них нет, и второй файл мог бы сказать не
// то, что журнал. Файл читается раз целиком, потом — только дописанное: сверка стоит перед
// каждым вызовом агента.

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"sync"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
)

// StepStop, StepResume — шаги квитанций остановки и её конца. Их действие — свой номер: они ни
// о каком действии агента.
const (
	StepStop   = "stop"
	StepResume = "resume"
)

// Stop — агентов остановили или пустили снова (On): тело квитанции и то, что говорит о ней её
// конверт.
type Stop struct {
	// By — кто (имя из списка сотрудников); TokenID — чьим токеном; Comment — почему.
	By      string `json:"by"`
	TokenID string `json:"token_id,omitempty"`
	Comment string `json:"comment,omitempty"`

	On   bool      `json:"-"`
	Time time.Time `json:"-"`
}

// Draft — квитанция этой записи в миг at.
func (s Stop) Draft(at time.Time) gateway.Draft {
	body, _ := json.Marshal(s) // строки: ошибки не бывает
	step := StepResume
	if s.On {
		step = StepStop
	}
	return gateway.Draft{Time: at, Action: gateway.NewActionID(at), Step: step, Body: body}
}

// ParseStop — остановка или её конец из строки line, подписанной ключом этой службы; ok
// false — не она.
func (s *Source) ParseStop(line []byte) (st Stop, ok bool) {
	r, err := gateway.ParseReceipt(line)
	if err != nil || r.Gateway != s.Gateway || (r.Step != StepStop && r.Step != StepResume) || s.Keys.Verify(r, r.Time) != nil {
		return Stop{}, false
	}
	if json.Unmarshal(r.Body, &st) != nil {
		return Stop{}, false
	}
	st.On, st.Time = r.Step == StepStop, r.Time
	return st, true
}

// Stops — остановлены ли агенты сейчас: последняя такая запись файла решений.
type Stops struct {
	src Source

	mu   sync.Mutex
	file os.FileInfo // файл, прочитанный до at; nil — ни разу
	at   int64
	last Stop
}

// Stops — слежение за остановкой по файлу этой службы.
func (s *Source) Stops() *Stops { return &Stops{src: *s} }

// Now — остановка, которая идёт; nil — агенты работают. Файла решений ещё нет — тоже: эта
// служба никого не останавливала. Файл, который уже читали, пропал — верно прежнее: стереть
// его — не способ пустить агентов. Не прочесть — ошибка, и решает тот, кто спросил.
func (w *Stops) Now() (*Stop, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.read(); err != nil {
		return nil, err
	}
	if !w.last.On {
		return nil, nil
	}
	last := w.last
	return &last, nil
}

func (w *Stops) read() error {
	fi, err := os.Stat(w.src.Path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if w.file != nil && os.SameFile(fi, w.file) && fi.Size() == w.at {
		return nil
	}
	f, err := gateway.OpenReceipts(w.src.Path, os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	if fi, err = f.Stat(); err != nil {
		return err
	}
	from, last := w.at, w.last
	if w.file == nil || !os.SameFile(fi, w.file) || fi.Size() < w.at { // другой файл: подняли из копии
		from, last = 0, Stop{}
	}
	done, err := gateway.ReadLines(f, from, fi.Size(), func(line []byte, _ int64, long bool) {
		if long || !bytes.Contains(line, []byte(StepStop)) && !bytes.Contains(line, []byte(StepResume)) {
			return
		}
		if st, ok := w.src.ParseStop(line); ok {
			last = st
		}
	})
	if err != nil {
		return err
	}
	w.file, w.at, w.last = fi, done, last
	return nil
}
