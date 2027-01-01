//go:build windows

package hermes

import (
	"fmt"
	"syscall"
	"unsafe"
)

var (
	attachQueryImageProc = attachKernel32.NewProc("QueryFullProcessImageNameW")
)

func windowsProcessImage(pid int) (string, error) {
	if pid <= 0 {
		return "", fmt.Errorf("invalid pid %d", pid)
	}
	h, err := syscall.OpenProcess(processQueryLimited, false, uint32(pid))
	if err != nil {
		return "", fmt.Errorf("OpenProcess %d: %w", pid, err)
	}
	defer syscall.CloseHandle(h)
	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	r1, _, callErr := attachQueryImageProc.Call(
		uintptr(h),
		0,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
	)
	if r1 == 0 {
		if errno, ok := callErr.(syscall.Errno); ok && errno != 0 {
			return "", fmt.Errorf("QueryFullProcessImageNameW %d: %w", pid, errno)
		}
		return "", fmt.Errorf("QueryFullProcessImageNameW %d failed", pid)
	}
	if size == 0 || int(size) > len(buf) {
		return "", fmt.Errorf("QueryFullProcessImageNameW %d returned invalid length", pid)
	}
	return syscall.UTF16ToString(buf[:size]), nil
}

func windowsProcessUserCheck(pid int) error {
	return verifyWindowsProcessSameUser(pid)
}
