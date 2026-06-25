//go:build darwin

package identity

import "os/exec"

// computeSigner verifies the code signature of exe and, if valid, returns its
// Developer ID team key + org. Verification (--verify --strict) is the security
// gate: codesign -d alone would happily print a forged authority embedded in a
// tampered binary, so we only trust the displayed team after the seal validates.
func computeSigner(exe string) (key, human string) {
	if exe == "" {
		return "", ""
	}
	if err := exec.Command("/usr/bin/codesign", "--verify", "--strict", exe).Run(); err != nil {
		return "", ""
	}
	out, err := exec.Command("/usr/bin/codesign", "-d", "--verbose=2", exe).CombinedOutput()
	if err != nil {
		return "", ""
	}
	return parseSigner(string(out))
}
