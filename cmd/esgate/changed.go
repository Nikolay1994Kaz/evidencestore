package main

// ЗАПИСКА О ТОМ, КТО ПОМЕНЯЛ ФАЙЛ (setlog, п. 165). Список сотрудников правят команды esgate
// users, и записку шлюзу они оставляют сами. Правила пишут установщики — своим кодом, — и
// после записи зовут
//
//	esgate changed -file /etc/evidencestore/rules.json -was КОПИЯ -with "install-mcp.sh --name pg-shop"
//
// Шлюз назовёт в квитанции о смене того, кто это запустил. Правку руками команда не заменяет:
// она говорит о файле, каким он лежит сейчас, а -was — каким скрипт его застал: по нему видно,
// что до скрипта файл правил кто-то ещё.

import (
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/Nikolay1994Kaz/evidencestore/internal/setlog"
	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

func changedCmd(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("esgate changed", flag.ContinueOnError)
	fs.SetOutput(stderr)
	file := fs.String("file", "", "the rules file or the users file a script has just written")
	before := fs.String("was", "", "a copy of the file as it was before the script wrote it: with it, a change somebody made by hand before the script is not taken for the script's")
	with := fs.String("with", "", "what the change was made with, or why: a script with its parameters, or a few words; they go into the receipt of the change")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 || *file == "" || *with == "" {
		fmt.Fprintln(stderr, "esgate changed -file FILE [-was COPY] -with \"WORDS\": after a change of the rules file or of the users file by hand or by a script of your own: the gateway names who ran this, and the words, in the receipt of the change")
		return 2
	}
	unlock, err := users.Lock(*file, editWait)
	if err == nil {
		defer unlock()
		var was, now []byte
		if *before != "" {
			was, err = os.ReadFile(*before)
		}
		if err == nil {
			now, err = os.ReadFile(*file)
		}
		if err == nil {
			err = setlog.Note(*file, was, now, *with)
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	return 0
}

// leaveNote — записка команды with, которая поменяла файл path. Не легла — файл уже записан, и
// это не отказ: в квитанции не будет только того, кто это сделал.
func leaveNote(path string, was, now []byte, with string, stderr io.Writer) {
	if err := setlog.Note(path, was, now, with); err != nil {
		fmt.Fprintf(stderr, "note: who made this change could not be written down for the gateway's receipt: %v\n", err)
	}
}
