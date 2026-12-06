package mcpserver

// own — квитанция этого шлюза, подписанная его ключом, с полями PostgreSQL
// (mcpcore.Core.Own): тело — Receipt, step — её шаг.
func (s *Server) own(line []byte) (Receipt, string, bool) {
	e, ok := s.core.Own(line)
	if !ok {
		return Receipt{}, "", false
	}
	return receiptFrom(e), e.Step, true
}

// actionLock — замок действий агента (mcpcore.Core.ActionLock): держит его
// за «другой сеанс» в тестах.
func (s *Server) actionLock() (func(), error) { return s.core.ActionLock(s.ctx) }
