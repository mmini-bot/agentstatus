package supervisor

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func readPIDFiles(pidFile, startFile string) (int, string) {
	data, err := os.ReadFile(pidFile)
	if err != nil {
		return 0, ""
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 0 {
		return 0, ""
	}
	startData, err := os.ReadFile(startFile)
	if err != nil {
		return 0, ""
	}
	return pid, strings.TrimSpace(string(startData))
}

// writePIDFiles writes the PID and start-time files atomically and reports
// errors. Endpoints normally publish these together with the identity record;
// this helper remains for callers that need the same reliable write path.
func writePIDFiles(pidFile, startFile string, pid int, start string) error {
	if pidFile == "" || pid <= 0 {
		return errors.New("invalid pid file target")
	}
	if err := writeFileAtomic(pidFile, []byte(strconv.Itoa(pid)+"\n"), 0o600); err != nil {
		return err
	}
	if startFile != "" && start != "" {
		if err := writeFileAtomic(startFile, []byte(start+"\n"), 0o600); err != nil {
			return err
		}
	}
	return nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".pid-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(name)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	ok = true
	return nil
}

func removePIDFiles(pidFile, startFile string) {
	if pidFile != "" {
		_ = os.Remove(pidFile)
	}
	if startFile != "" {
		_ = os.Remove(startFile)
	}
}

func fileExists(path string) bool {
	if path == "" {
		return false
	}
	_, err := os.Stat(path)
	return err == nil
}
