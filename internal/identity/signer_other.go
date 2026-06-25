//go:build !darwin

package identity

// computeSigner is a stub on non-darwin platforms (no code signing to inspect).
func computeSigner(exe string) (key, human string) { return "", "" }
