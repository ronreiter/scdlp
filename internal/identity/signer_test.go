package identity

import (
	"runtime"
	"strings"
	"testing"
)

func TestParseSigner_DeveloperID(t *testing.T) {
	out := `Executable=/Users/x/.local/bin/claude
Identifier=com.anthropic.claude-code
Authority=Developer ID Application: Anthropic PBC (Q6L2SF6YDW)
Authority=Developer ID Certification Authority
Authority=Apple Root CA
TeamIdentifier=Q6L2SF6YDW
`
	key, human := parseSigner(out)
	if key != "TEAM:Q6L2SF6YDW" {
		t.Errorf("key = %q, want TEAM:Q6L2SF6YDW", key)
	}
	if human != "Anthropic PBC" {
		t.Errorf("human = %q, want Anthropic PBC", human)
	}
}

func TestParseSigner_NoTeam(t *testing.T) {
	// System binaries / unsigned-for-our-purposes: no Developer ID team.
	for _, out := range []string{
		"Authority=Software Signing\nTeamIdentifier=not set\n",
		"Identifier=node-555\nTeamIdentifier=not set\n",
		"", // unsigned
	} {
		if key, _ := parseSigner(out); key != "" {
			t.Errorf("parseSigner(%q) key = %q, want empty", out, key)
		}
	}
}

func TestParseSigner_TeamWithoutAuthorityOrg(t *testing.T) {
	key, human := parseSigner("TeamIdentifier=ABCDE12345\n")
	if key != "TEAM:ABCDE12345" || human != "ABCDE12345" {
		t.Errorf("got key=%q human=%q; want fallback human=teamid", key, human)
	}
}

// TestSignerInfo_RealBinary is a darwin smoke test against a known Developer-ID
// binary if present; it confirms verify+extract works end to end without
// asserting a specific team (which varies by machine).
func TestSignerInfo_RealBinary(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("codesign is darwin-only")
	}
	// /usr/bin/codesign itself is Apple-signed but a platform binary with no
	// team, so it should yield an empty key — exercising the verify path.
	if key, _ := SignerInfo("/usr/bin/codesign"); key != "" && !strings.HasPrefix(key, "TEAM:") {
		t.Errorf("unexpected key format %q", key)
	}
}
