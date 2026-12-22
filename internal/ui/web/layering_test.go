package web

import (
	"testing"

	"github.com/seolcu/hostveil/internal/ui/uitest"
)

func TestUIStaysThin(t *testing.T) { uitest.AssertThinUI(t) }
