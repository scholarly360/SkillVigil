package dependency

import (
	"github.com/scholarly360/SkillVigil/internal/artifact"
	"strings"
	"testing"
)

func TestRequirementsWithHashes(t *testing.T) {
	hash := strings.Repeat("a", 64)
	src := "# synthetic\r\n  Demo_Pkg==1.0rc1 \\\r\n    --hash=sha256:" + hash + " \\\r\n    --hash sha256:" + hash + " # comment\r\nother==1.2\n"
	inv := Parse(artifact.Artifact{Path: "requirements.txt", Text: src})
	if inv.Gap != "" || len(inv.Pins) != 2 || inv.Pins[0].Name != "demo-pkg" || inv.Pins[0].Line != 2 || inv.Pins[0].Column != 3 || inv.Pins[1].Line != 5 {
		t.Fatal(inv)
	}
	for _, bad := range []string{"x==1 \\", "x==1 --hash=bad", "x==1 --hash=sha256:" + hash + " --other", "x==1 ; python_version > '3'"} {
		inv = Parse(artifact.Artifact{Path: "requirements.txt", Text: bad})
		if inv.Gap == "" || len(inv.Pins) != 0 {
			t.Error(bad, inv)
		}
	}
}
func TestNpmAliases(t *testing.T) {
	inv := Parse(artifact.Artifact{Path: "package.json", Text: `{"dependencies":{"alias":"npm:@Some/Thing@1.0.0","missing":"npm:example","next":"npm:demo@2.0.0"}}`})
	if inv.Gap == "" || len(inv.Pins) != 2 || inv.Pins[0].Name != "@some/thing" || inv.Pins[0].Version != "1.0.0" || inv.Pins[0].Kind != "declared" || inv.Pins[1].Name != "demo" {
		t.Fatal(inv)
	}
}
