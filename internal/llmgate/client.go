package llmgate

// Программа отправителя (DECISIONS, п. 124): имя и версия из User-Agent
// запроса — claude-cli 2.1.340, codex_cli_rs 0.172.0. Токен говорит, чей
// запрос, а программа — чем он сделан: сам человек в Claude Code, Codex в
// редакторе, скрипт на Python.
//
// ЭТО СЛОВА КЛИЕНТА, а не доказательство: заголовок ставит сама программа, и
// назваться любым именем может любая. Правила по нему ничего не решают, а
// страница руководителя так и пишет: со слов клиента. У запроса мимо шлюза
// программа — в seen (telemetry.go), тоже с её слов.

import "strings"

// ClientNote — программа отправителя в квитанции запроса; поля — те же, что
// у клиента MCP в квитанции действия (gateway.Action.Client).
type ClientNote struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

const (
	// maxAgentHeader — начало User-Agent, которое шлюз разбирает: у программ
	// он короче сотни байт, у браузеров — до трёхсот.
	maxAgentHeader = 1024
	// maxClientName, maxClientVersion — пределы имени и версии в квитанции.
	maxClientName    = 64
	maxClientVersion = 64
	// maxClientWords — из скольких слов бывает имя: «Codex Desktop».
	maxClientWords = 4
)

// engines — части User-Agent, общие у всех программ на движке браузера
// (Electron): «Mozilla/5.0 (…) AppleWebKit/537.36 (…) Cursor/1.2.3
// Chrome/140.0 Electron/37.1 Safari/537.36». Имя программы — то, чего здесь
// нет.
var engines = map[string]bool{"mozilla": true, "applewebkit": true, "chrome": true, "safari": true, "electron": true, "gecko": true, "version": true, "mobile": true}

// clientOfAgent — программа и версия из User-Agent (RFC 9110, 10.1.5: имя/версия,
// дальше — пояснения в скобках и другие части); nil — заголовка нет или имени
// в нём не разобрать. Сборки SDK OpenAI и Anthropic называют себя
// «OpenAI/Python 1.55.0» — язык на месте версии, версия — следом.
func clientOfAgent(ua string) *ClientNote {
	if len(ua) > maxAgentHeader {
		ua = ua[:maxAgentHeader]
	}
	parts := agentParts(ua)
	browser := len(parts) > 0 && strings.EqualFold(strings.SplitN(parts[0], "/", 2)[0], "mozilla")
	var words []string
	for i, part := range parts {
		name, version, ok := strings.Cut(part, "/")
		if !httpToken(name) || ok && !httpToken(strings.ReplaceAll(version, "/", "")) {
			return nil
		}
		if browser && engines[strings.ToLower(name)] {
			words = nil
			continue
		}
		words = append(words, name)
		switch {
		case ok && !hasDigit(version):
			// «OpenAI/Python 1.55.0»: версия — следующее слово, если это она.
			words[len(words)-1] = part
			if i+1 < len(parts) && startsLikeVersion(parts[i+1]) {
				version = parts[i+1]
			} else {
				version = ""
			}
			return clientNote(words, version)
		case ok:
			return clientNote(words, version)
		case len(words) == maxClientWords:
			return clientNote(words[:1], "")
		}
	}
	switch {
	case browser:
		return clientNote([]string{"Mozilla"}, "")
	case len(words) > 0:
		return clientNote(words[:1], "")
	}
	return nil
}

func clientNote(words []string, version string) *ClientNote {
	return &ClientNote{Name: clip(strings.Join(words, " "), maxClientName), Version: clip(version, maxClientVersion)}
}

// agentParts — слова User-Agent без пояснений в скобках (они бывают вложены).
func agentParts(ua string) []string {
	var b strings.Builder
	depth := 0
	for _, r := range ua {
		switch {
		case r == '(':
			depth++
			b.WriteByte(' ')
		case r == ')' && depth > 0:
			depth--
		case depth == 0:
			b.WriteRune(r)
		}
	}
	return strings.Fields(b.String())
}

// httpToken — слово из знаков, какие RFC 9110 допускает в имени программы:
// латиница, цифры и !#$%&'*+-.^_`|~.
func httpToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0) {
			return false
		}
	}
	return true
}

func hasDigit(s string) bool { return strings.ContainsAny(s, "0123456789") }

// startsLikeVersion — слово начинается как версия: цифрой или «v» с цифрой.
func startsLikeVersion(s string) bool {
	s = strings.TrimPrefix(s, "v")
	return httpToken(s) && s[0] >= '0' && s[0] <= '9'
}
