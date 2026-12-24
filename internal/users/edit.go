package users

// Правка файла сотрудников командами esgate users (шаг 3.4 плана для офиса,
// DECISIONS, п. 86): добавить человека, выпустить ему новый токен, убрать
// его, выпустить токены списком. Команда пишет файл, службы берут его без
// перезапуска (List.sweep), как после правки руками.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
)

// File — файл сотрудников для правки: строки как в файле, по порядку.
type File struct {
	Path   string
	People []Person
	exists bool
}

// Open читает файл для правки. Файла нет — пустой список: первый человек
// его заведёт. Файл с ошибкой не правится: что в нём не так, служба
// сказала бы и при загрузке.
func Open(path string) (*File, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return &File{Path: path}, nil
	}
	if err != nil {
		return nil, err
	}
	if len(raw) > maxFile {
		return nil, fmt.Errorf("%s: larger than %d bytes", path, maxFile)
	}
	if _, err := parse(raw, "edit"); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	var f struct {
		Users []Person `json:"users"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &File{Path: path, People: f.Users, exists: true}, nil
}

// Written — файл есть на диске: был до правки или уже записан ею.
func (f *File) Written() bool { return f.exists }

// Find — номер человека name в списке; -1 — его нет.
func (f *File) Find(name string) int {
	for i, p := range f.People {
		if p.Name == name {
			return i
		}
	}
	return -1
}

// Save проверяет список, как служба при загрузке, и пишет его. Прежний файл
// остаётся копией рядом (<файл>.bak). Новый пишется в тот же файл, а не
// заменой: права файла (под Windows — его список доступа, с правом службы
// читать его) остаются. Служба, прочитавшая файл посреди записи, видит
// ошибку и остаётся с прежним списком до следующей сверки.
func (f *File) Save() error {
	raw, err := f.encode()
	if err != nil {
		return err
	}
	if _, err := parse(raw, "edit"); err != nil {
		return fmt.Errorf("the list would be wrong, so %s is not written: %w", f.Path, err)
	}
	if f.exists {
		old, err := os.ReadFile(f.Path)
		if err != nil {
			return err
		}
		if err := writeSynced(f.Path+".bak", old, os.O_WRONLY|os.O_CREATE|os.O_TRUNC); err != nil {
			return fmt.Errorf("the copy of the previous list could not be written, so %s is not written: %w", f.Path, err)
		}
	}
	if err := writeSynced(f.Path, raw, os.O_WRONLY|os.O_CREATE|os.O_TRUNC); err != nil {
		if f.exists {
			return fmt.Errorf("%s could not be written, and may be cut short: the previous list is in %s.bak: %w", f.Path, f.Path, err)
		}
		return err
	}
	f.exists = true
	return nil
}

// encode — список строкой на человека: файл читают и люди.
func (f *File) encode() ([]byte, error) {
	var b bytes.Buffer
	b.WriteString("{\"users\": [\n")
	for i, p := range f.People {
		var line bytes.Buffer
		enc := json.NewEncoder(&line)
		enc.SetEscapeHTML(false)
		if p.Access == nil {
			p.Access = []string{}
		}
		if err := enc.Encode(p); err != nil {
			return nil, err
		}
		b.WriteString("  ")
		b.Write(bytes.TrimRight(line.Bytes(), "\n"))
		if i < len(f.People)-1 {
			b.WriteByte(',')
		}
		b.WriteByte('\n')
	}
	b.WriteString("]}\n")
	return b.Bytes(), nil
}

// writeSynced пишет data в path и сбрасывает на диск.
func writeSynced(path string, data []byte, flag int) error {
	file, err := os.OpenFile(path, flag, 0o600)
	if err != nil {
		return err
	}
	_, err = file.Write(data)
	return errors.Join(err, file.Sync(), file.Close())
}
