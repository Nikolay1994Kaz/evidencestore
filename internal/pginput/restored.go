package pginput

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/pgwire"
)

// Restored — каталог входа поднят из копии, снятой в copied (DECISIONS, п. 149);
// зовётся раз, до первого Open.
//
// Прежний сборщик после копии читал дальше и подтвердил базе всё, что прочёл:
// слот стоит за местом из копии, и без отметки в slot.json вход обвинил бы в этом
// роль с REPLICATION (ensureSlot). Пропуск он назовёт в любом случае: изменений
// между копией и поломкой в этом справочнике нет, и откатить их отсюда нельзя.
//
// Файлы квитанций после подъёма — те же, а номера (inode) у них другие: иначе вход
// принял бы их за новые и поднял бы тревоги о прежних строках второй раз.
func (s *Source) Restored(copied time.Time) error {
	path := filepath.Join(s.cfg.Dir, SlotFile)
	var known slotState
	found, err := readState(path, &known)
	if err != nil {
		return err
	}
	if found {
		known.Restored = copied.UTC().Format(time.RFC3339)
		if err := writeFile(path, known); err != nil {
			return err
		}
	}
	path = filepath.Join(s.cfg.Dir, ReceiptsState)
	var st receiptsState
	if found, err = readState(path, &st); err != nil || !found {
		return err
	}
	for i, f := range st.Files {
		if ino, ok := pathInode(f.File); ok {
			st.Files[i].Inode = ino
		}
	}
	return writeFile(path, st)
}

// readState читает файл состояния; false — его нет.
func readState(path string, v any) (bool, error) {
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

// movedOn — почему слот стоит дальше, чем сборщик ему подтвердил.
func (k slotState) movedOn(slot string, confirmed, at pgwire.LSN) string {
	if k.Restored != "" {
		return fmt.Sprintf("this collector was restored from a copy of %s, and the one that was lost had read replication slot %s on, from %s to %s: "+
			"the changes made in between are with the store as far as they were sent, and are not known here, so the agents' actions among them cannot be undone here", k.Restored, slot, confirmed, at)
	}
	return fmt.Sprintf("replication slot %s was moved past where the collector had confirmed it (from %s to %s) while the collector was not connected: "+
		"a role with REPLICATION advanced or re-created it, and the changes made in between are lost", slot, confirmed, at)
}
