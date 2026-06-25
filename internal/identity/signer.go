package identity

import (
	"strings"
	"sync"
)

// signerCache memoizes the (key, human) signer of an executable path. Computing
// it shells out to codesign, which is too slow to repeat on the decision path;
// a given path's signature is stable across a session (and a binary update keeps
// the same team), so caching by path is safe and matches the exe-only trust model.
var signerCache sync.Map // exe path → [2]string{key, human}

// SignerInfo returns the code-signing identity of the executable at exe:
//   - key:   "TEAM:<TeamIdentifier>" — the stable match key for a codesign rule,
//     or "" if the binary is unsigned, ad-hoc signed, or its signature is invalid.
//   - human: the signing org for display (e.g. "Anthropic PBC"), or "".
//
// The key is empty unless the signature both verifies (chains to a trusted
// anchor) and carries a Developer ID team — so a forged authority string on a
// tampered binary can never produce a signer rule.
func SignerInfo(exe string) (key, human string) {
	if v, ok := signerCache.Load(exe); ok {
		p := v.([2]string)
		return p[0], p[1]
	}
	k, h := computeSigner(exe)
	signerCache.Store(exe, [2]string{k, h})
	return k, h
}

// parseSigner extracts the team id and signing org from `codesign -d --verbose=2`
// output. Returns ("","") when there is no Developer ID team identifier.
func parseSigner(out string) (key, human string) {
	var team, auth string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(line, "TeamIdentifier="); ok {
			team = strings.TrimSpace(v)
			continue
		}
		if auth == "" {
			if v, ok := strings.CutPrefix(line, "Authority="); ok {
				auth = strings.TrimSpace(v)
			}
		}
	}
	if team == "" || team == "not set" {
		return "", ""
	}
	human = orgFromAuthority(auth)
	if human == "" {
		human = team
	}
	return "TEAM:" + team, human
}

// orgFromAuthority pulls the org name out of a leaf Authority line, e.g.
// "Developer ID Application: Anthropic PBC (Q6L2SF6YDW)" → "Anthropic PBC".
func orgFromAuthority(auth string) string {
	if i := strings.Index(auth, ": "); i >= 0 {
		auth = auth[i+2:]
	}
	if i := strings.LastIndex(auth, " ("); i >= 0 {
		auth = auth[:i]
	}
	return strings.TrimSpace(auth)
}
