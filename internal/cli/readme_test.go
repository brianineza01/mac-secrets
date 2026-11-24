package cli

import (
	"os"
	"strings"
	"testing"
)

func TestReadmeStatesVerificationAndLimits(t *testing.T) {
	data, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, phrase := range []string{
		"## Verification status",
		"docs/ANALYSIS.md",
		"Not yet verified by hand",
		"Touch ID sheets",
		"Keychain access prompt after",
		"NSPasteboard",
		"interactive",
		"length reveals the value length",
		"saved context in the clear",
		"Soft-deleted rows keep their",
		"Files you export or import are plaintext",
		"hard-deletes its secret rows",
		"fail-closed",
		"eject` restores it",
		"passes any name",
		"does not affect a `shell`",
		"export --tf -f tfvars",
	} {
		if !strings.Contains(text, phrase) {
			t.Errorf("README missing %q", phrase)
		}
	}
}
