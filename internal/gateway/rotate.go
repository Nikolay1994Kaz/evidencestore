//go:build unix || windows || js

package gateway

// Поворот файла квитанций самим шлюзом (шаг 2.4 плана для офиса, DECISIONS,
// п. 82): esgate поворачивает свой файл, когда тот дорос до предела.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// RotateReceipts переименовывает файл квитанций path в to под замком
// цепочки (head — её голова, lockChain; пусто — без него) и замком
// писателей файла, как пишет Append: квитанция, которую дописывают в этот
// миг, ляжет целиком в тот или другой файл, а писатель, ждавший замка,
// откроет уже новый (P-672). Следующую квитанцию Append положит в новый
// файл на месте path, и цепочка пойдёт от головы (Head): без головы новый
// файл начал бы новую цепочку. to уже есть — отказ, а не замена; на месте
// path ссылка или не обычный файл — отказ (OpenReceipts). На Unix
// переименование ложится на диск (fsync каталога) до того, как
// RotateReceipts вернётся.
func RotateReceipts(path, head, to string) error {
	if head != "" {
		unlock, err := lockChain(head)
		if err != nil {
			return err
		}
		defer unlock()
	}
	f, err := OpenReceipts(path, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	if beforeRotateLock != nil {
		beforeRotateLock(path)
	}
	if err := lockFile(f); err != nil {
		return fmt.Errorf("gateway: lock %s: %w", path, err)
	}
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	// Пока замок ждали, файл мог повернуть другой писатель: на пути — уже
	// не он, и поворачивать нечего.
	if pi, err := os.Lstat(path); err != nil || !os.SameFile(fi, pi) {
		return fmt.Errorf("gateway: %s was replaced while its lock was awaited", path)
	}
	if _, err := os.Lstat(to); err == nil {
		return fmt.Errorf("gateway: %s is already there", to)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Rename(path, to); err != nil {
		return err
	}
	if err := syncDir(filepath.Dir(path)); err != nil {
		return fmt.Errorf("gateway: %s is rotated to %s, but %w: %v", path, to, ErrNotFlushed, err)
	}
	return nil
}

// beforeRotateLock — для тестов: зовётся, когда файл открыт, до замка: там
// другой писатель успевает повернуть его раньше.
var beforeRotateLock func(path string)

// ErrNotFlushed — файл повёрнут, а каталог на диск не лёг: после отключения
// питания файл может оказаться под прежним именем.
var ErrNotFlushed = errors.New("the folder could not be flushed to disk")
