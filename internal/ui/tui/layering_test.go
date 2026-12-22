package tui

import (
	"testing"

	"github.com/seolcu/hostveil/internal/ui/uitest"
)

// TestUIStaysThin holds production TUI code to importing the engine and value types
// only. Fix logic reached from here would be duplicated in the dashboard.
func TestUIStaysThin(t *testing.T) { uitest.AssertThinUI(t) }
