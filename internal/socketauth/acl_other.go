//go:build !windows

package socketauth

import "os"

// Unix platforms do not create token files, so the token file ACL hooks are
// no-ops; callers still chmod files to 0600 and directories to 0700.
func secureTokenFile(path string) error { return nil }

func verifyTokenFile(path string) error { return nil }

func securePrivateDir(dir string) error { return os.Chmod(dir, 0o700) }

func verifyPrivateDir(dir string) error { return nil }

func createPrivateTempFile(dir, pattern string) (*os.File, error) {
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return nil, err
	}
	name := f.Name()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(name)
		return nil, err
	}
	return f, nil
}

func mkdirTempPrivate(base, pattern string) (string, error) {
	dir, err := os.MkdirTemp(base, pattern)
	if err != nil {
		return "", err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.Remove(dir)
		return "", err
	}
	return dir, nil
}

// Unix platforms do not use socket token credentials; in-process serialization
// in withTokenLock is sufficient for the file helpers exercised by tests.
func lockTokenPath(path string) (func(), error) { return func() {}, nil }
