package users

// ПРАВКА — ПО ОЧЕРЕДИ (P-1134). Команда читает список, меняет его и пишет
// целиком. Две разом прочли бы один и тот же: та, что записала второй, стёрла бы
// людей первой, а их токены уже напечатаны. Поэтому команда берёт список под замок
// до чтения и отпускает после записи, а вторая ждёт.

import (
	"fmt"
	"os"
	"time"
)

// Lock берёт правку файла path и ждёт её не дольше wait; отпускает unlock или
// конец процесса. Замок — на файле рядом (<файл>.lock), а не на самом списке: его
// ещё может не быть, а редактор ставит на его место новый файл. Службам, которые
// список читают, замок не мешает; правку руками он не остановит — её увидит Save.
func Lock(path string, wait time.Duration) (unlock func(), err error) {
	f, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("%s cannot be changed: %w", path, err)
	}
	for until := time.Now().Add(wait); ; time.Sleep(10 * time.Millisecond) {
		ok, err := tryLock(f)
		if ok {
			return func() { f.Close() }, nil
		}
		if err == nil && time.Now().Before(until) {
			continue
		}
		f.Close()
		if err != nil {
			return nil, fmt.Errorf("%s cannot be changed: the lock %s.lock: %w", path, path, err)
		}
		return nil, fmt.Errorf("another command has been changing %s for more than %s, so nothing is changed: run this one again when that one is done", path, wait)
	}
}
