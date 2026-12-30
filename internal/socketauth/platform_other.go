//go:build !windows

package socketauth

// enabled reports whether local socket token credentials are enforced.
func enabled() bool { return false }

// Enabled reports whether this platform uses socket token credentials.
func Enabled() bool { return enabled() }
