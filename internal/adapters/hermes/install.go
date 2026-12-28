package hermes

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	shimembed "github.com/mmini-bot/agentstatus/adapters/hermes/shim"
)

// InstallShim writes the verified plugin layout into dir: plugin.yaml and the
// Python module __init__.py. Every file is created exclusively; an existing
// file is never overwritten and a partial install is removed on failure.
func InstallShim(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	files := []struct {
		name string
		data []byte
	}{
		{"plugin.yaml", shimembed.PluginManifest},
		{"__init__.py", shimembed.ShimSource},
	}
	for _, f := range files {
		path := filepath.Join(dir, f.name)
		if _, err := os.Lstat(path); err == nil {
			return fmt.Errorf("refusing to overwrite existing file %s", path)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	written := make([]string, 0, len(files))
	for _, f := range files {
		path := filepath.Join(dir, f.name)
		fh, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			for _, done := range written {
				_ = os.Remove(done)
			}
			if errors.Is(err, os.ErrExist) {
				return fmt.Errorf("refusing to overwrite existing file %s", path)
			}
			return err
		}
		if _, err := fh.Write(f.data); err != nil {
			_ = fh.Close()
			_ = os.Remove(path)
			for _, done := range written {
				_ = os.Remove(done)
			}
			return err
		}
		if err := fh.Close(); err != nil {
			_ = os.Remove(path)
			for _, done := range written {
				_ = os.Remove(done)
			}
			return err
		}
		written = append(written, path)
	}
	return nil
}
