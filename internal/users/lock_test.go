package users

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// P-1134: правка — по очереди. Пока список держит одна команда, вторая ждёт, но не
// дольше, чем ей сказано; отпустила первая — берёт вторая. Самого списка замок не
// заводит.
func TestEditsTakeTurns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	unlock, err := Lock(path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Lock(path, 30*time.Millisecond); err == nil || !strings.Contains(err.Error(), "another command has been changing "+path+" for more than 30ms, so nothing is changed") {
		t.Fatalf("the second edit while the first one runs: %v", err)
	}
	next := make(chan error, 1)
	go func() {
		unlock, err := Lock(path, time.Minute)
		if err == nil {
			unlock()
		}
		next <- err
	}()
	select {
	case err := <-next:
		t.Fatalf("the second edit did not wait for the first one: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	unlock()
	if err := <-next; err != nil {
		t.Fatalf("the second edit after the first one: %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the lock made a list: %v", err)
	}
	if _, err := Lock(filepath.Join(t.TempDir(), "no", "users.json"), time.Second); !errors.Is(err, os.ErrNotExist) || !strings.Contains(err.Error(), "users.json cannot be changed") {
		t.Errorf("a list in a folder that is not there: %v", err)
	}
}

// Замок не остановит того, кто правит файл руками. Что он сохранил, пока команда
// работала, она не затирает — и список, которого не было, а теперь есть, тоже. Своя
// прежняя запись при этом не чужая правка.
func TestAListChangedMeanwhileIsKept(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	add := func(f *File, name string) error {
		_, sum := NewToken()
		f.People = append(f.People, Person{Name: name, Token: sum, Access: []string{"llm"}})
		return f.Save()
	}
	early, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	f, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ivanov", "kim", "han"} {
		if err := add(f, name); err != nil {
			t.Fatalf("%s, one after another: %v", name, err)
		}
	}
	if err := add(early, "lee"); !errors.Is(err, os.ErrExist) {
		t.Errorf("a list that has appeared: %v", err)
	}
	if f, err = Open(path); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	byHand := strings.Replace(string(raw), `"kim"`, `"a.kim"`, 1)
	if err := os.WriteFile(path, []byte(byHand), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := add(f, "lee"); err == nil || !strings.Contains(err.Error(), "was changed while this command ran, so it is not written") {
		t.Errorf("a list changed by hand: %v", err)
	}
	if now, _ := os.ReadFile(path); string(now) != byHand {
		t.Errorf("the list changed by hand is written over:\n%s", now)
	}
}
