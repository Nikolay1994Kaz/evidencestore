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
	ourInlineRe   = regexp.MustCompile(`^\s*http_headers\s*=\s*\{\s*["']?Authorization["']?\s*=\s*["']Bearer ` + tokenPrefix + `[A-Za-z0-9_-]+["']\s*(,\s*["']?` + waitHeader + `["']?\s*=\s*["']\d+["']\s*)?\}\s*(#.*)?$`)
	lineEndRe     = regexp.MustCompile(`\r\n|\n|\r`)
	ourOtelRe     = regexp.MustCompile(`["']?x-es-token["']?\s*=`)
)

// Codex ждёт ответа инструмента минуту, если ему не сказать иного, а вызов
// сервера MCP может ждать решения человека (DECISIONS, п. 128). Поэтому пишутся
// оба: предел вызова у самого Codex (tool_timeout_sec) и заголовок, по которому
// сервер знает, сколько ждать (mcpcore.WaitHeader). Предел больше: решили — ещё
// идёт само изменение. Дольше десяти минут не ждать: Codex, в отличие от Claude
// Code, в фон такой вызов не уводит, и сеанс стоит.
const (
	waitHeader  = "x-es-wait"
	waitSeconds = "600"
	toolTimeout = "900"
)

// codexServer — таблица сервера MCP: токен — в самом файле (inline) или из
// ES_TOKEN.
func codexServer(m Server, token string, inline bool) string {
	wait := `"` + waitHeader + `" = "` + waitSeconds + `"`
	lines := []string{"[mcp_servers." + m.Name + "]", `url = "` + m.URL + `"`}
	if inline {
		lines = append(lines, `http_headers = { "Authorization" = "Bearer `+token+`", `+wait+` }`)
	} else {
		lines = append(lines, `bearer_token_env_var = "`+TokenEnv+`"`, `http_headers = { `+wait+` }`)
	}
	return join(append(lines, "tool_timeout_sec = "+toolTimeout))
}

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

// splitOtel — строки без таблицы [otel] (с подтаблицами [otel.*]) и сами её
// строки. ours — таблица своя: в ней заголовок x-es-token (её пишет режим
// наблюдения); чужая таблица [otel] — настройка телеметрии самого человека.
func splitOtel(lines []string) (rest, otel []string, ours bool) {
	in := false
	for _, l := range lines {
		if name, ok := tableName(l); ok {
			in = name == "otel" || strings.HasPrefix(name, "otel.")
		}
		if in {
			otel = append(otel, l)
			if ourOtelRe.MatchString(l) {
				ours = true
			}
			continue
		}
		rest = append(rest, l)
	}
	return rest, otel, ours
}

// CodexForeignOtel — в config.toml есть своя таблица [otel] человека: режим
// наблюдения её не заменяет (Codex берёт одну), настройка отказывает.
func CodexForeignOtel(old string) bool {
	_, otel, ours := splitOtel(split(old))
	return len(otel) > 0 && !ours
}

// otelTable — таблица [otel] режима наблюдения: журнал Codex (вопросы,
// запросы к модели, вызовы инструментов) уходит шлюзу по OTLP/HTTP в JSON с
// личным токеном в заголовке. Проверено на Codex 0.172.0 (21.12).
func otelTable(s *Setup) string {
	return join([]string{
		"[otel]",
		"log_user_prompt = true",
		"log_agent_responses = true",
		`exporter = { otlp-http = { endpoint = "` + s.Telemetry() + `", protocol = "json", headers = { "x-es-token" = "` + s.Token + `" } } }`,
	})
}

// CodexConfig — config.toml с поставщиком esgate: прежний текст old, в
// котором заменено только своё. Серверы MCP с токеном из ES_TOKEN заменяются
// названными в s; без серверов в s прежние остаются. Повторный вызов на своём
// выводе даёт тот же текст.
//
// inline — токен пишется в сам файл (Linux), а не берётся из ES_TOKEN. Тогда
// свои серверы убираются и без серверов в s: в их таблицах прежний токен, и
// после выпуска нового они бы с ним не соединились.
//
// В режиме наблюдения (s.Observe) поставщик не меняется: Codex ходит к модели
// сам. Свой поставщик esgate прежней настройки убирается, а вместо него —
// таблица [otel] со своим заголовком (otelTable); токен — в самом файле, и у
// серверов MCP тоже (inline): переменная среды ES_TOKEN не нужна. Чужая
// таблица [otel] остаётся — настройка до вызова проверяет CodexForeignOtel.
func CodexConfig(old string, s *Setup, inline bool) string {
	if s.Observe() {
		return codexObserve(old, s)
	}
	// Своя таблица [otel] прежнего режима наблюдения уходит, чужая остаётся.
	left := split(old)
	if rest, _, ours := splitOtel(left); ours {
		left = rest
	}
	left = withoutProvider(left, true)
	servers := s.Servers()
	tables := ""
	if len(servers) > 0 || inline {
		left = withoutServers(left)
		for _, m := range servers {
			tables += "\n" + codexServer(m, s.Token, inline)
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

// codexObserve — CodexConfig режима наблюдения.
func codexObserve(old string, s *Setup) string {
	left, otel, ours := splitOtel(split(old))
	left = withoutProvider(left, false)
	if !ours {
		left = append(left, otel...)
	}
	// Свои серверы MCP — заново и с токеном в файле: в прежних мог быть
	// прежний токен или ES_TOKEN режима через шлюз. Части — через пустую
	// строку.
	left = withoutServers(left)
	var parts []string
	if text := join(left); text != "" {
		parts = append(parts, text)
	}
	for _, m := range s.Servers() {
		parts = append(parts, codexServer(m, s.Token, true))
	}
	return strings.Join(append(parts, otelTable(s)), "\n")
}

// CodexWithout — config.toml без своего: поставщика esgate, таблицы [otel]
// режима наблюдения и серверов MCP с
// токеном из ES_TOKEN (без переменной они не соединятся) или с личным токеном
// шлюза в заголовке. changed — было ли
// что убирать.
func CodexWithout(old string) (text string, changed bool) {
	lines := split(old)
	left := withoutServers(withoutProvider(lines, false))
	if rest, _, ours := splitOtel(left); ours {
		left = rest
	}
	if len(left) == len(lines) {
		return old, false
	}
	return join(left), true
}
