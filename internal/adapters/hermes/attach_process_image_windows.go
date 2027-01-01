//go:build windows

package hermes

import (
	"fmt"
	"syscall"
	"unsafe"
)

var (
	attachQueryImageProc     = attachKernel32.NewProc("QueryFullProcessImageNameW")
	attachProcessSessionProc = attachKernel32.NewProc("ProcessIdToSessionId")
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

func windowsProcessSessionID(pid int) (uint32, error) {
	if pid <= 0 {
		return 0, fmt.Errorf("invalid pid %d", pid)
	}
	var session uint32
	r1, _, callErr := attachProcessSessionProc.Call(
		uintptr(uint32(pid)),
		uintptr(unsafe.Pointer(&session)),
	)
	if r1 == 0 {
		if errno, ok := callErr.(syscall.Errno); ok && errno != 0 {
			return 0, fmt.Errorf("ProcessIdToSessionId %d: %w", pid, errno)
		}
		return 0, fmt.Errorf("ProcessIdToSessionId %d failed", pid)
	}
	return session, nil
}

func windowsListProcessPIDs() ([]int, error) {
	snapshot, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer syscall.CloseHandle(snapshot)
	var entry syscall.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := syscall.Process32First(snapshot, &entry); err != nil {
		return nil, err
	}
	var pids []int
	for {
		if entry.ProcessID != 0 {
			pids = append(pids, int(entry.ProcessID))
		}
		err := syscall.Process32Next(snapshot, &entry)
		if err != nil {
			if err == syscall.ERROR_NO_MORE_FILES {
				break
			}
			return nil, err
		}
	}
	return pids, nil
}
