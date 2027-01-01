//go:build !windows

package hermes

import (
	"errors"
)

func windowsProcessImage(pid int) (string, error) {
	return "", errors.New("QueryFullProcessImageNameW is only available on Windows")
}

func windowsProcessUserCheck(pid int) error {
	return nil
}
