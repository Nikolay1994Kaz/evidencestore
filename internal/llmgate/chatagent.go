package llmgate

// ПОМОЩНИК ЧАТА, КОТОРЫЙ ХОДИТ В БАЗЫ (DECISIONS, п. 157). Цикл агента крутит сам
// чат (Open WebUI, режим Native): модель просит инструмент, чат его зовёт и
// возвращает ей результат — новым запросом с тем же вопросом. Шлюз видит каждый
// такой круг, и два дела можно сделать только здесь.
//
// ПРЕДЕЛ СЧИТАЕТ ВОПРОСЫ, А НЕ ШАГИ. «50 вопросов в сутки» значили у чата вопрос на
// запрос, пока он не стал агентом: задание из девяти шагов съедало десять из
// пятидесяти (P-1159). Запрос, которым чат возвращает модели результаты
// инструментов, — шаг того же вопроса и в счёт не идёт (PolicyNote.Uncounted).
// Верят этому только у доверенной службы с её адреса: у клиента с личным токеном
// шаг от вопроса не отличить — сообщение с результатом он напишет какое угодно.
//
// Бесплатно без предела это не бывает: зациклившаяся модель шла бы в облако, пока её
// не остановит чат (до 1024 кругов), а человек, который ходит в чат его же API,
// прислал бы «результат инструмента» и без всякого инструмента. Поэтому шагов не в
// счёт — не больше ChatSteps на каждый сосчитанный вопрос человека за эти сутки;
// дальше шаг идёт в счёт, как вопрос.
//
// ПОМОЩНИК БЕЗ БАЗ НЕ ОТВЕЧАЕТ. У человека нет доступа к базе или сервер её не
// отвечает — чат пишет на экране «Failed to connect to MCP server» и всё равно
// спрашивает модель, уже без инструментов. Модель о базах знает из вопроса и может
// ответить так, будто в них смотрела. Какие инструменты чат дал модели, видно в
// запросе, а что это помощник, чат говорит заголовком с {{MODEL_ID}} (в теле стоит
// модель, на которой он работает). Нет инструментов ни одной его базы — вопрос модели
// не уходит, человеку — почему. Нет некоторых — ответ идёт, а в конце его сказано,
// откуда в нём ничего нет.

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// headerWebUIModel — какую модель выбрал человек: свой заголовок подключения Open
// WebUI с {{MODEL_ID}}.
const headerWebUIModel = "X-OpenWebUI-Model-Id"

// ChatAgent — помощник чата, который ходит в базы.
type ChatAgent struct {
	// Model — его номер (id) в чате.
	Model string `json:"model"`
	// Servers — подключения, инструменты которых чат ему даёт: имена серверов
	// esmcp, они же — номера подключений (info.id) в чате.
	Servers []string `json:"servers"`
}

// DefaultChatSteps — сколько шагов на вопрос не идут в счёт предела, пока в
// настройках не сказано иначе: столько же кругов ставит чату установщик.
const DefaultChatSteps = 30

// maxChatSteps — больше не бывает и у чата без предела (1024).
const maxChatSteps = 1024

// CheckChatAgents — помощники чата и шаги на вопрос: ошибки — для файла настроек.
func CheckChatAgents(agents []ChatAgent, steps int) error {
	var errs []error
	seen := map[string]bool{}
	for i, a := range agents {
		at := fmt.Sprintf("chat_agents[%d]", i)
		switch {
		case !visible(a.Model, 256):
			errs = append(errs, fmt.Errorf("%s: model %q: the id of the assistant in the chat, without spaces", at, a.Model))
		case seen[a.Model]:
			errs = append(errs, fmt.Errorf("%s: model %q is named twice", at, a.Model))
		}
		seen[a.Model] = true
		if len(a.Servers) == 0 {
			errs = append(errs, fmt.Errorf("%s: servers: name the connections of the assistant: the names of the MCP servers, such as pg-shop", at))
		}
		for j, s := range a.Servers {
			if !visible(s, 64) {
				errs = append(errs, fmt.Errorf("%s: servers: %q: the name of an MCP server, such as pg-shop", at, s))
			} else if slices.Contains(a.Servers[:j], s) {
				errs = append(errs, fmt.Errorf("%s: servers: %q is named twice", at, s))
			}
		}
	}
	if steps < 0 || steps > maxChatSteps {
		errs = append(errs, fmt.Errorf("chat_steps %d: 0 to %d: how many requests with the results of tools, for each question of a person in the chat, do not count toward the limit of a day; 0 — each of them counts", steps, maxChatSteps))
	}
	return errors.Join(errs...)
}

// visible — от 1 до n видимых знаков ASCII, без пробелов: такое чат пришлёт в
// заголовке, как есть.
func visible(s string, n int) bool {
	return s != "" && len(s) <= n && !strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r > '~' })
}

// agentOf — помощник, которого человек выбрал в чате; nil — это не он. Называет его
// только доверенная служба.
func (g *Gateway) agentOf(model string, via string) *ChatAgent {
	if via == "" || model == "" {
		return nil
	}
	for i := range g.cfg.ChatAgents {
		if g.cfg.ChatAgents[i].Model == model {
			return &g.cfg.ChatAgents[i]
		}
	}
	return nil
}

// without — подключения помощника, ни одного инструмента которых в запросе body нет.
func (a *ChatAgent) without(body []byte) (lost []string) {
	here := map[string]bool{}
	for _, name := range toolNames(body) {
		here[a.serverOf(name)] = true
	}
	for _, s := range a.Servers {
		if !here[s] {
			lost = append(lost, s)
		}
	}
	return lost
}

// serverOf — чей инструмент tool: подключение, чьё начало имён в нём самое длинное; ""
// — ничей. Инструменты shop_archive начинаются и с «shop_»: молчал shop, а помощник об
// этом не говорил (P-1187).
func (a *ChatAgent) serverOf(tool string) (server string) {
	for _, s := range a.Servers {
		if len(s) > len(server) && strings.HasPrefix(tool, toolPrefix(s)) {
			server = s
		}
	}
	return server
}

// toolPrefix — начало имён инструментов подключения id у Open WebUI: он пишет их
// «id_инструмент», а знаки не из A-Z a-z 0-9 _ - заменяет на «_»
// (utils/middleware.py).
func toolPrefix(id string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '-':
			return r
		}
		return '_'
	}, id) + "_"
}

// toolNames — имена инструментов, которые запрос Chat Completions предлагает модели.
func toolNames(body []byte) (names []string) {
	var top struct {
		Tools json.RawMessage `json:"tools"`
	}
	if json.Unmarshal(body, &top) != nil {
		return nil
	}
	var wk walker
	_, _ = wk.items(top.Tools, func(el json.RawMessage) {
		var t struct {
			Function struct {
				Name rawText `json:"name"`
			} `json:"function"`
		}
		if json.Unmarshal(el, &t) == nil {
			if n, ok := textOf(t.Function.Name, 256); ok && n != "" {
				names = append(names, n)
			}
		}
	})
	return names
}

// Слова, которые чат сам дописывает после результатов инструментов, сообщением от
// имени человека: предел кругов вышел — ответь тем, что есть; и картинки из
// результатов (Open WebUI 0.14: FINAL_ANSWER_PROMPT, convert_output_to_messages).
// Изменятся в другой версии — такой запрос пойдёт в счёт, как вопрос.
var chatOwnWords = []string{
	"Tool use has stopped for this response.",
	"Here are the images from the tool results above.",
}

// step — запрос возвращает модели результаты инструментов, которые она просила, и
// нового вопроса в нём нет: шаг задания. У тела, которого шлюз не разобрал, результатов
// нет.
func (p *parsedRequest) step() bool {
	if p.ToolResults == 0 || p.TextCut {
		return false
	}
	for line := range strings.Lines(p.Text) {
		if line = strings.TrimSpace(line); line != "" && !slices.ContainsFunc(chatOwnWords, func(w string) bool { return strings.HasPrefix(line, w) }) {
			return false
		}
	}
	return true
}

// openTo — какие из подключений servers человеку открыты: слово в access его записи.
func (who person) openTo(servers []string) (open, shut []string) {
	for _, s := range servers {
		if slices.Contains(who.access, s) {
			open = append(open, s)
		} else {
			shut = append(shut, s)
		}
	}
	return open, shut
}

// agentRefusal — слова человеку, чей вопрос помощник без единой базы модели не
// отдал: базы ему не открыты или до открытых чат не дошёл.
func (g *Gateway) agentRefusal(who person, lost []string) string {
	w := g.agentWords
	if open, _ := who.openTo(lost); len(open) > 0 {
		return fmt.Sprintf(w.agentDown, strings.Join(open, ", "), g.contactOf())
	}
	return fmt.Sprintf(w.agentShut, strings.Join(lost, ", "), g.contactOf())
}

// agentNote — строка в конце ответа помощника, у которого нет инструментов баз lost:
// данных оттуда в ответе нет, что бы модель ни написала.
func (g *Gateway) agentNote(who person, lost []string) string {
	var out strings.Builder
	open, shut := who.openTo(lost)
	if len(shut) > 0 {
		out.WriteString("\n\n*" + fmt.Sprintf(g.agentWords.noteShut, strings.Join(shut, ", ")) + "*")
	}
	if len(open) > 0 {
		out.WriteString("\n\n*" + fmt.Sprintf(g.agentWords.noteGone, strings.Join(open, ", ")) + "*")
	}
	return out.String()
}
