// Package prompttext — что в новом тексте запроса к модели сказал человек, а
// что положил рядом его клиент (Claude Code, Codex). В квитанции шлюза текст
// лежит как пришёл; странице руководителя (internal/view) нужен вопрос, а
// шлюзу (internal/llmgate) — номер задачи, который назвал человек: в
// напоминаниях клиента стоят чужие — из CLAUDE.md, из прочитанных файлов.
package prompttext

import (
	"regexp"
	"strings"
)

// serviceBlock — блоки, которые клиенты кладут рядом с текстом человека:
// напоминания Claude Code, открытый в редакторе файл и выделенное в нём,
// вывод команд и конец фоновой работы; окружение, правила проекта (AGENTS.md —
// с заголовком, где его каталог), тексты навыков и пометки Codex. В квитанции
// они остаются (docs/llm-gateway.md, Limits), а руководителю нужен вопрос.
var serviceBlock = regexp.MustCompile(`(?s)(?:` + strings.Join([]string{
	`# AGENTS\.md instructions[^\n]*\s+<INSTRUCTIONS>.*?</INSTRUCTIONS>`,
	`<(?:` + serviceTags + `)>.*?</(?:` + serviceTags + `)>`,
	// Метка, которую мог бы написать и человек, — только в том виде, в каком
	// её кладёт клиент.
	`<skill>\s*<name>.*?</skill>`,
	`<terminal name=".*?</terminal>`,
	`<browser tabGroupId=".*?</browser>`,
	`<codex_internal_context source=".*?</codex_internal_context>`,
}, `|`) + `)`)

const serviceTags = `system-reminder|environment_context|user_instructions|permissions instructions|INSTRUCTIONS|local-command-stdout|local-command-stderr|bash-input|bash-stdout|bash-stderr|bash-exit-code|command-message|ide_selection|ide_opened_file|browser_instruction|task-notification|turn_aborted|subagent_notification|user_shell_command|goal_context`

// localCommand — команда, которую Claude Code выполнил сам (/model, /clear):
// к модели она едет вместе со следующим вопросом, с предупреждением впереди,
// и вопросом не является (P-759). Команда без предупреждения — навык или
// заготовка (/review): её человек и набрал, от неё убираются только метки.
var (
	localCommand = regexp.MustCompile(`(?s)<local-command-caveat>.*?</local-command-caveat>(\s*<command-(name|message|args)>.*?</command-(name|message|args)>)*`)
	commandTag   = regexp.MustCompile(`</?command-(name|args)>`)
)

// Person — текст человека: запрос без служебных блоков клиента.
func Person(prompt string) string {
	prompt = localCommand.ReplaceAllString(prompt, "")
	prompt = serviceBlock.ReplaceAllString(prompt, "")
	return strings.TrimSpace(commandTag.ReplaceAllString(prompt, ""))
}

// retold — чем начинается пересказ прежнего разговора: его после сжатия
// истории клиент кладёт сообщением человека, а писала модель (Claude Code
// 2.1.355; Codex, prompts/templates/compact/summary_prefix.md).
var retold = []string{
	"This session is being continued from a previous conversation that ran out of context",
	"Another language model started to solve this problem and produced a summary of its thinking process",
}

// Retold — кусок текста — пересказ прежнего разговора, а не слова человека.
func Retold(block string) bool {
	block = strings.TrimSpace(block)
	for _, s := range retold {
		if strings.HasPrefix(block, s) {
			return true
		}
	}
	return false
}
