//go:build !windows

package httpapi

func processExists(pid uint32) bool {
	return pid != 0
}
