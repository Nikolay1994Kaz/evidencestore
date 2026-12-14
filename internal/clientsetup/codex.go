package clientsetup

import (
	"regexp"
	"strings"
)

// Правка config.toml у Codex — построчно, без разбора TOML: всё, что написал
// человек (комментарии, порядок, его собственные таблицы), остаётся как было.
// Меняется только своё: ключ model_provider верхнего уровня, таблица
// [model_providers.esgate] и таблицы [mcp_servers.<имя>], которые берут токен
// из ES_TOKEN или несут личный токен шлюза (estk_…) прямо в заголовке.
//
// Токен Codex берёт одним из двух способов. На Windows — из переменной среды
// машины ES_TOKEN: её читает всякая программа, запущенная после настройки. На
// Linux общей среды, которую видели бы и терминал, и редактор, запущенный с
// рабочего стола, нет, а новая переменная требует нового входа: там токен
// пишется в сам config.toml (inline), который читает только его владелец —
// как auth.json самого Codex рядом (DECISIONS, п. 115).

var (
	tableRe       = regexp.MustCompile(`^\s*\[\[?\s*([^\[\]]+?)\s*\]\]?\s*(#.*)?$`)
	anyProviderRe = regexp.MustCompile(`^\s*model_provider\s*=`)
	ourProviderRe = regexp.MustCompile(`^\s*model_provider\s*=\s*["']` + Provider + `["']\s*(#.*)?$`)
	mcpTableRe    = regexp.MustCompile(`^mcp_servers\.[^.]+$`)
	ourTokenRe    = regexp.MustCompile(`^\s*bearer_token_env_var\s*=\s*["']` + TokenEnv + `["']\s*(#.*)?$`)
	ourInlineRe   = regexp.MustCompile(`^\s*http_headers\s*=\s*\{\s*["']?Authorization["']?\s*=\s*["']Bearer ` + tokenPrefix + `[A-Za-z0-9_-]+["']\s*\}\s*(#.*)?$`)
	lineEndRe     = regexp.MustCompile(`\r\n|\n|\r`)
)

// tableName — имя таблицы из её заголовка, без пробелов и кавычек.
func tableName(line string) (string, bool) {
	g := tableRe.FindStringSubmatch(line)
	if g == nil {
		return "", false
	}
	return strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '"' || r == '\'' {
			return -1
		}
		return r
	}, g[1]), true
}

// split — строки текста: любой перевод строки, без пустой строки после
// последнего и без метки порядка байтов.
func split(text string) []string {
	text = strings.TrimPrefix(text, "\xef\xbb\xbf")
	if text == "" {
		return nil
	}
	lines := lineEndRe.Split(text, -1)
	if lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}

// join — текст из строк: без пустых строк в конце, с переводом строки.
func join(lines []string) string {
	n := len(lines)
	for n > 0 && strings.TrimSpace(lines[n-1]) == "" {
		n--
	}
	if n == 0 {
		return ""
	}
	return strings.Join(lines[:n], "\n") + "\n"
}

// withoutProvider — строки без таблицы [model_providers.esgate] (с её
// подтаблицами) и без model_provider верхнего уровня (до первой таблицы):
// любого — any, или только "esgate".
func withoutProvider(lines []string, any bool) []string {
	top := ourProviderRe
	if any {
		top = anyProviderRe
	}
	var out []string
	inTables, skip := false, false
	for _, l := range lines {
		if name, ok := tableName(l); ok {
			inTables = true
			skip = name == "model_providers."+Provider || strings.HasPrefix(name, "model_providers."+Provider+".")
			if skip {
				continue
			}
		} else if skip {
			continue
		} else if !inTables && top.MatchString(l) {
			continue
		}
		out = append(out, l)
	}
	return out
}

// oursServer — строка таблицы сервера MCP, по которой он свой: токен из
// ES_TOKEN или личный токен шлюза в заголовке.
func oursServer(line string) bool {
	return ourTokenRe.MatchString(line) || ourInlineRe.MatchString(line)
}

// withoutServers — строки без таблиц [mcp_servers.<имя>], которые берут токен
// из ES_TOKEN или несут личный токен шлюза: их пишет эта настройка (и так же
// советует писать справка). Серверы человека с другим входом остаются.
func withoutServers(lines []string) []string {
	var out, block []string
	inMcp, ours := false, false
	flush := func() {
		if !(inMcp && ours) {
			out = append(out, block...)
		}
		block = block[:0]
	}
	for _, l := range lines {
		if name, ok := tableName(l); ok {
			flush()
			inMcp, ours = mcpTableRe.MatchString(name), false
		} else if inMcp && oursServer(l) {
			ours = true
		}
		block = append(block, l)
	}
	flush()
	return out
}

// CodexConfig — config.toml с поставщиком esgate: прежний текст old, в
// котором заменено только своё. Серверы MCP с токеном из ES_TOKEN заменяются
// названными в s; без серверов в s прежние остаются. Повторный вызов на своём
// выводе даёт тот же текст.
//
// inline — токен пишется в сам файл (Linux), а не берётся из ES_TOKEN. Тогда
// свои серверы убираются и без серверов в s: в их таблицах прежний токен, и
// после выпуска нового они бы с ним не соединились.
func CodexConfig(old string, s *Setup, inline bool) string {
	left := withoutProvider(split(old), true)
	servers := s.Servers()
	tables := ""
	if len(servers) > 0 || inline {
		left = withoutServers(left)
		for _, m := range servers {
			auth := `bearer_token_env_var = "` + TokenEnv + `"`
			if inline {
				auth = `http_headers = { "Authorization" = "Bearer ` + s.Token + `" }`
			}
			tables += "\n" + join([]string{
				"[mcp_servers." + m.Name + "]",
				`url = "` + m.URL + `"`,
				auth,
			})
		}
	}
	header := `env_http_headers = { "x-es-token" = "` + TokenEnv + `" }`
	if inline {
		header = `http_headers = { "x-es-token" = "` + s.Token + `" }`
	}
	table := join([]string{
		"[model_providers." + Provider + "]",
		`name = "` + Provider + `"`,
		`base_url = "` + s.Base() + "/" + s.Route() + `"`,
		`wire_api = "responses"`,
		`requires_openai_auth = true`,
		header,
	})
	// model_provider — ключ верхнего уровня: до первой таблицы. Таблицы
	// серверов — перед таблицей поставщика: вызов без серверов, который их не
	// трогает, пишет тогда тот же файл.
	return `model_provider = "` + Provider + `"` + "\n" + join(left) + tables + "\n" + table
}

// CodexWithout — config.toml без своего: поставщика esgate и серверов MCP с
// токеном из ES_TOKEN (без переменной они не соединятся) или с личным токеном
// шлюза в заголовке. changed — было ли
// что убирать.
func CodexWithout(old string) (text string, changed bool) {
	lines := split(old)
	left := withoutServers(withoutProvider(lines, false))
	if len(left) == len(lines) {
		return old, false
	}
	return join(left), true
}
