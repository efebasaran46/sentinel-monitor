//go:build windows

package httpapi

import "syscall"

const (
	processQueryLimitedInformation = 0x1000
	stillActiveExitCode            = 259
)

func processExists(pid uint32) bool {
	if pid == 0 {
		return false
	}
	handle, err := syscall.OpenProcess(processQueryLimitedInformation, false, pid)
	if err != nil {
		return err == syscall.ERROR_ACCESS_DENIED
	}
	defer syscall.CloseHandle(handle)
	var exitCode uint32
	if err := syscall.GetExitCodeProcess(handle, &exitCode); err != nil {
		return true
	}
	return exitCode == stillActiveExitCode
}
