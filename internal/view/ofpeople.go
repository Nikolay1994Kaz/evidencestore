package view

// ДЕЙСТВОВАЛ АГЕНТ ЧЕЛОВЕКА (DECISIONS, п. 146). Через сервер MCP действует
// всегда агент, а в квитанции — имя, с чьим токеном он пришёл. У личного токена
// и у вызова из чата (Via) это имя человека, и строка «petrova удалила 40 строк» читалась бы так, будто
// это сделала она сама. По списку сотрудников видно, что имя — человека, и
// страница подписывает: действовал его агент. В квитанциях ничего не меняется:
// пометку ставит сервер, когда отдаёт действия странице.
//
// Имени нет в списке (агент из настроек сервера, ушедший сотрудник) — чьё оно,
// сервер не знает, и пометки нет: страница говорит только, что действовал агент.

// undoTool — инструмент в квитанциях esundo: её запускает сам человек.
const undoTool = "esundo"

// personNames — имена людей из списка сотрудников; в журнале одного человека
// (personal) помечать нечего: агенты там все его.
func (s *Server) personNames() map[string]bool {
	names := map[string]bool{}
	if s.personal {
		return names
	}
	for _, p := range s.people() {
		if p.Owner == "" && p.Vouches == "" {
			names[p.Name] = true
		}
	}
	return names
}

// markPeople ставит OfPerson у действий acts и у их откатов.
func (s *Server) markPeople(acts []Action) []Action {
	names := s.personNames()
	for i := range acts {
		a := &acts[i]
		a.OfPerson = a.Owner == "" && a.Tool != undoTool && names[a.Agent]
		if u := a.Undo; u != nil {
			u.OfPerson = u.Tool != undoTool && names[u.Agent]
		}
	}
	return acts
}

// markReaders — то же у сводки чтений.
func (s *Server) markReaders(list []ReadsOf) []ReadsOf {
	names := s.personNames()
	for i := range list {
		list[i].OfPerson = names[list[i].Agent]
	}
	return list
}
