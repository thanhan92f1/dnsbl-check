package dnsbl

import (
	"os"
	"strings"
	"testing"
)

// TestREADMEListsCatalogue keeps the usage-policy table in README.md in
// step with the built-in catalogue.
func TestREADMEListsCatalogue(t *testing.T) {
	b, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	readme := string(b)
	for _, l := range Builtin().Lists {
		row := "| `" + l.Name + "` | " + l.Zone + " | " + string(l.Type) + " |"
		if !strings.Contains(readme, row) {
			t.Errorf("README.md has no table row starting with %q", row)
		}
	}
}
