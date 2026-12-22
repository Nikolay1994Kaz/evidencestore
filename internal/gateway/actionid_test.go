package gateway

import (
	"strings"
	"testing"
	"time"
)

func TestActionID(t *testing.T) {
	at := time.Date(2026, 12, 22, 15, 15, 30, 0, time.FixedZone("", 5*3600))
	a, b := NewActionID(at), NewActionID(at)
	if !strings.HasPrefix(a, "20261222T101530Z-") || a == b || !IsActionID(a) || !IsActionID(b) || strings.Index(a, "Z-") != ActionIDZ {
		t.Errorf("%s %s", a, b)
	}
	for _, s := range []string{"", "a-1", a[1:], a + "0", strings.ToUpper(a[:18]) + strings.ToUpper("ab12cd34ef5"), "20261222T101530Z_ab12cd34ef56",
		"20261222 101530Z-ab12cd34ef56", "2026122ZT01530Z-ab12cd34ef56", "20261222T101530Z-ab12cd34ef5g", "20261222T10153aZ-ab12cd34ef56"} {
		if IsActionID(s) {
			t.Errorf("%q passes for an action's number", s)
		}
	}
}
