package output

import (
	"strings"
	"testing"

	"github.com/mithun/sthunt/internal/report"
)

func TestRenderHumanIncludesProxySummary(t *testing.T) {
	rep := report.New("example.com")
	rep.ProxySummary = report.ProxySummary{Loaded: 2, Valid: 1, ExportedTo: "proxy.txt"}
	got := RenderHuman(rep)
	for _, want := range []string{"Target: example.com", "Loaded 2 proxies", "1 valid", "Exported to proxy.txt"} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected %q in output:\n%s", want, got)
		}
	}
}
