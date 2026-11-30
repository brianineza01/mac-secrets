package cli

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// TestManPageCoversCommandTree keeps docs/mac-secrets.1 in step with the CLI:
// every visible command needs an entry and every flag must be mentioned.
func TestManPageCoversCommandTree(t *testing.T) {
	data, err := os.ReadFile("../../docs/mac-secrets.1")
	if err != nil {
		t.Fatal(err)
	}
	page := string(data)

	var walk func(c *cobra.Command, path string)
	walk = func(c *cobra.Command, path string) {
		for _, sub := range c.Commands() {
			if sub.Hidden {
				continue
			}
			name := strings.TrimSpace(path + " " + sub.Name())
			if len(sub.Commands()) == 0 {
				// ".It Cm name ..." or, for long synopses, ".It Xo" then ".Cm name ..."
				entry := regexp.MustCompile(`(?m)^\.(It |It Xo\n\.)Cm ` + regexp.QuoteMeta(name) + `( |$)`)
				if !entry.MatchString(page) {
					t.Errorf("man page has no entry for %q", name)
				}
			}
			sub.LocalFlags().VisitAll(func(f *pflag.Flag) {
				if f.Name == "help" {
					return
				}
				if !strings.Contains(page, "Fl -"+f.Name) {
					t.Errorf("man page does not mention --%s of %q", f.Name, name)
				}
			})
			walk(sub, name)
		}
	}
	walk(NewRootCmd(&App{}), "")
}
