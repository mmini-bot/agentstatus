//go:build !linux

package adapter

import "testing"

func m7CanOverrideProcRoot() bool { return false }

func m7UnverifiableProcRootEnable(t *testing.T) func() {
	t.Helper()
	return func() {}
}
