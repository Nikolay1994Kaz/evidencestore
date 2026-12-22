package prompttext

import "testing"

func TestPerson(t *testing.T) {
	for in, want := range map[string]string{
		"<system-reminder>\nx\n</system-reminder>\n\nвопрос":                                               "вопрос",
		"<environment_context>cwd</environment_context>\n<user_instructions>u</user_instructions>\nсделай": "сделай",
		"просто вопрос": "просто вопрос",
		// Команда, выполненная в самом Claude Code, едет со следующим вопросом (P-759).
		"<local-command-caveat>The command below was run directly in Claude Code.</local-command-caveat>\n\n<command-name>/model</command-name>\n            <command-message>model</command-message>\n            <command-args></command-args>\n\n<local-command-stdout>Set model to `Opus 5.5`</local-command-stdout>\n\nСколько заказов?": "Сколько заказов?",
		"<local-command-caveat>c</local-command-caveat>\n<command-name>/a</command-name>\n<local-command-caveat>c</local-command-caveat>\n<command-name>/b</command-name>\n<command-args>x</command-args>\n<local-command-stderr>нет такой</local-command-stderr>\nвопрос":                                                                    "вопрос",
		"<local-command-caveat>c</local-command-caveat>\n<bash-input>git status</bash-input>\n<bash-stdout>чисто</bash-stdout><bash-stderr></bash-stderr>\nвопрос":                                                                                                                                                                            "вопрос",
		// Редактор кладёт рядом с вопросом открытый файл, выделенное и терминал.
		"<ide_opened_file>The user opened the file /src/PAY-7/x.go in the IDE.</ide_opened_file>\n<ide_selection>The user selected the lines 1 to 2</ide_selection>\n<terminal name=\"zsh\">PAY-8</terminal>\nчто здесь?": "что здесь?",
		// Фоновая работа кончилась: это пишет клиент, а не человек.
		"<task-notification>\n<task-id>b1</task-id>\n<summary>готово: PAY-9</summary>\n</task-notification>": "",
		// Правила проекта у Codex — с заголовком, где каталог; текст навыка.
		"# AGENTS.md instructions for /src/PAY-7\n\n<INSTRUCTIONS>\nпиши тесты\n</INSTRUCTIONS>\n<environment_context>\n  <cwd>/src</cwd>\n</environment_context>\nпочини": "почини",
		"# AGENTS.md instructions\n\n<INSTRUCTIONS>\nx\n</INSTRUCTIONS>\nпочини":                                                                                           "почини",
		"$fix почини\n<skill>\n<name>fix</name>\n<path>/s/SKILL.md</path>\nпример: PAY-1\n</skill>":                                                                        "$fix почини",
		"<codex_internal_context source=\"goal\">\nцель\n</codex_internal_context>\n<turn_aborted>\nпрервано\n</turn_aborted>\nдальше":                                     "дальше",
		// То же слово в речи человека — его текст.
		"что делает <skill> в SKILL.md и </skill>?":     "что делает <skill> в SKILL.md и </skill>?",
		"# AGENTS.md instructions — о чём этот раздел?": "# AGENTS.md instructions — о чём этот раздел?",
		// Навык человек набрал сам: видно, какой и с чем.
		"<command-message>review</command-message>\n<command-name>/review</command-name>\n<command-args>12</command-args>\n\nПосмотри запрос на слияние": "/review\n12\n\nПосмотри запрос на слияние",
	} {
		if got := Person(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// Пересказ прежнего разговора после сжатия пишет модель, а клиент кладёт его
// сообщением человека: за слова человека он не идёт.
func TestRetold(t *testing.T) {
	for block, want := range map[string]bool{
		"This session is being continued from a previous conversation that ran out of context. The summary below covers the earlier portion of the conversation.\n\nСделано: PAY-120": true,
		"\n  Another language model started to solve this problem and produced a summary of its thinking process. You also have access to the state of the tools":                     true,
		"Продолжи: This session is being continued from a previous conversation that ran out of context":                                                                              false,
		"Сделай PAY-142": false,
		"":               false,
	} {
		if got := Retold(block); got != want {
			t.Errorf("%q: %v, want %v", block, got, want)
		}
	}
}
