// Package progress отвечает тому, кто чистит файлы за сборщиком (escollect),
// отправил ли сборщик файл целиком. Ответ берётся из состояния, которое
// сборщик держит в своём spool_dir: пакет его только читает и сборщику не
// мешает. Так шлюз esgate удаляет повёрнутый файл квитанций, только когда
// хранилище подтвердило всё, что в нём было (DECISIONS, п. 82).
//
// Что читается (пишет это internal/collector):
//
//   - state.json: acked — последний номер записи, который хранилище
//     подтвердило;
//   - files.json: снимок реестра файлов — номер файла в системе (inode,
//     индекс файла NTFS), начало первой строки (до 64 байт), докуда файл
//     прочитан и последний выданный номер на миг снимка (seq);
//   - start-files.json: снимок первого запуска. Без from_start сборщик
//     начинает файлы, которые уже лежали, с их конца: того, что было в них
//     до запуска, в хранилище нет.
//
// Файл отправлен целиком, если по снимку он прочитан до своего нынешнего
// конца, всё выданное к мигу снимка хранилище подтвердило (seq ≤ acked) и
// при первом запуске его начало не пропущено. Записи буфера поверх снимка
// не читаются: они только двигают места дальше, и снимок, отставший от них,
// отвечает «ещё нет», а не «да». Снимок files.json сборщик пишет, когда
// дочитанный файл под маской (glob) замолкает на минуту при более новом:
// повёрнутый файл узнаётся отправленным через минуту-две после поворота.
// Сборщик одного файла (file) свой повёрнутый файл, дочитав, забывает, и
// снимка с ним может не быть: такой файл остаётся «не отправленным».
package progress

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// headLen — сколько байт первой строки сборщик помнит как начало файла
// (collector.headOf).
const headLen = 64

// fileState — файл в снимке реестра сборщика (поля collector.fileState,
// которые нужны здесь).
type fileState struct {
	Inode  uint64 `json:"inode"`
	Offset int64  `json:"offset"`
	Head   string `json:"head"`
	Seq    uint64 `json:"seq"`
}

// Spool — что spool_dir сборщика говорит об отправленном на миг чтения.
type Spool struct {
	acked   uint64
	files   []fileState // files.json; nil — снимка ещё нет
	skipped []fileState // из start-files.json: начаты не с начала
}

// ErrNoSpool — в каталоге нет состояния сборщика, читающего файлы.
var ErrNoSpool = errors.New("no state of a collector reading files here: neither state.json nor files.json nor start-files.json")

// Read читает состояние сборщика из его spool_dir dir.
func Read(dir string) (*Spool, error) {
	var st struct {
		Acked uint64 `json:"acked"`
	}
	stateOK, err := readJSON(filepath.Join(dir, "state.json"), &st)
	if err != nil {
		return nil, err
	}
	s := &Spool{acked: st.Acked}
	filesOK, err := readJSON(filepath.Join(dir, "files.json"), &s.files)
	if err != nil {
		return nil, err
	}
	var start []fileState
	startOK, err := readJSON(filepath.Join(dir, "start-files.json"), &start)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(filepath.Join(dir, "input.json")); err == nil {
		return nil, fmt.Errorf("%s: the spool of a collector reading a database (input.json), not files", dir)
	}
	if !stateOK && !filesOK && !startOK {
		return nil, fmt.Errorf("%s: %w", dir, ErrNoSpool)
	}
	for _, f := range start {
		if f.Offset > 0 {
			s.skipped = append(s.skipped, f)
		}
	}
	return s, nil
}

// Sent — файл f, каким он лежит сейчас, хранилище получило целиком. f
// открыт тем, кто спрашивает: номер, начало и размер — одного файла.
func (s *Spool) Sent(f *os.File) (bool, error) {
	fi, err := f.Stat()
	if err != nil {
		return false, err
	}
	if fi.Size() == 0 {
		return true, nil // посылать нечего
	}
	id, head, err := Identify(f)
	if err != nil {
		return false, err
	}
	for _, k := range s.skipped {
		if k.Inode == id && k.Head == head {
			return false, nil
		}
	}
	for _, e := range s.files {
		if e.Inode == id && e.Head == head {
			// seq 0 — снимок без номера (прежние версии сборщика) или
			// ничего не выдано: что файл отправлен, из него не следует.
			return e.Offset == fi.Size() && e.Seq > 0 && e.Seq <= s.acked, nil
		}
	}
	return false, nil
}

// Identify — номер файла f в системе и начало его первой строки, как их
// помнит сборщик в своём реестре.
func Identify(f *os.File) (id uint64, head string, err error) {
	fi, err := f.Stat()
	if err != nil {
		return 0, "", err
	}
	if id, err = fileID(f, fi); err != nil {
		return 0, "", err
	}
	head, err = headOf(f)
	return id, head, err
}

// headOf — начало первой строки файла, как его помнит сборщик: до перевода
// строки, не длиннее headLen байт; "" — строка короче и ещё без перевода
// строки. В files.json начало лежит строкой JSON, где байты не из UTF-8
// заменены на U+FFFD: здесь — так же.
func headOf(f *os.File) (string, error) {
	buf := make([]byte, headLen)
	n, err := f.ReadAt(buf, 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	head, _, found := bytes.Cut(buf[:n], []byte("\n"))
	if !found && n < len(buf) {
		return "", nil
	}
	raw, err := json.Marshal(string(head))
	if err != nil {
		return "", err
	}
	var out string
	err = json.Unmarshal(raw, &out)
	return out, err
}

// readJSON читает файл состояния; false — его нет.
func readJSON(path string, v any) (bool, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := json.Unmarshal(data, v); err != nil {
		return false, fmt.Errorf("%s: %w", path, err)
	}
	return true, nil
}
