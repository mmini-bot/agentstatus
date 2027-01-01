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

func windowsProcessSessionID(pid int) (uint32, error) {
	return windowsUnknownSessionID, nil
}

func windowsListProcessPIDs() ([]int, error) {
	return nil, errors.New("process scan is only available on Windows")
}
