package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"unsafe"
)

const (
	swHide       = 0
	swShowNormal = 1
)

var (
	shell32DLL            = syscall.NewLazyDLL("shell32.dll")
	advapi32DLL           = syscall.NewLazyDLL("advapi32.dll")
	procShellExecuteW     = shell32DLL.NewProc("ShellExecuteW")
	procOpenProcessToken  = advapi32DLL.NewProc("OpenProcessToken")
	procGetTokenInfo      = advapi32DLL.NewProc("GetTokenInformation")
	procSetPriorityClass  = kernel32DLL.NewProc("SetPriorityClass")
	procGetConsoleMode    = kernel32DLL.NewProc("GetConsoleMode")
	procSetConsoleMode    = kernel32DLL.NewProc("SetConsoleMode")
	procGetStdHandle      = kernel32DLL.NewProc("GetStdHandle")
	procGetCurrentProcess = kernel32DLL.NewProc("GetCurrentProcess")
	procCloseHandle       = kernel32DLL.NewProc("CloseHandle")
)

func shellExecute(verb, file, params, directory string, show int) error {
	verbPtr, err := syscall.UTF16PtrFromString(verb)
	if err != nil {
		return err
	}
	filePtr, err := syscall.UTF16PtrFromString(file)
	if err != nil {
		return err
	}
	var paramsPtr *uint16
	if params != "" {
		paramsPtr, err = syscall.UTF16PtrFromString(params)
		if err != nil {
			return err
		}
	}
	var dirPtr *uint16
	if directory != "" {
		dirPtr, err = syscall.UTF16PtrFromString(directory)
		if err != nil {
			return err
		}
	}
	result, _, _ := procShellExecuteW.Call(
		0,
		uintptr(unsafe.Pointer(verbPtr)),
		uintptr(unsafe.Pointer(filePtr)),
		uintptr(unsafe.Pointer(paramsPtr)),
		uintptr(unsafe.Pointer(dirPtr)),
		uintptr(show),
	)
	if result <= 32 {
		return fmt.Errorf("Windows ShellExecute failed with code %d", result)
	}
	return nil
}

func openBrowser(url string) error {
	return shellExecute("open", url, "", "", swShowNormal)
}

func setHighPriority(pid int) error {
	handle, err := syscall.OpenProcess(0x0200, false, uint32(pid))
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(handle)
	result, _, callErr := procSetPriorityClass.Call(uintptr(handle), 0x00000080)
	if result == 0 {
		return callErr
	}
	return nil
}

func isElevated() bool {
	var token syscall.Handle
	current, _, _ := procGetCurrentProcess.Call()
	result, _, _ := procOpenProcessToken.Call(current, 0x0008, uintptr(unsafe.Pointer(&token)))
	if result == 0 {
		return false
	}
	defer procCloseHandle.Call(uintptr(token))
	var elevation struct {
		TokenIsElevated uint32
	}
	var returned uint32
	result, _, _ = procGetTokenInfo.Call(
		uintptr(token),
		20,
		uintptr(unsafe.Pointer(&elevation)),
		uintptr(unsafe.Sizeof(elevation)),
		uintptr(unsafe.Pointer(&returned)),
	)
	return result != 0 && elevation.TokenIsElevated != 0
}

func findExecutable(exeDir, name string) (string, error) {
	direct := filepath.Join(exeDir, name)
	if info, err := os.Stat(direct); err == nil && !info.IsDir() {
		return direct, nil
	}
	type candidate struct {
		path    string
		modTime int64
	}
	var candidates []candidate
	_ = filepath.WalkDir(exeDir, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if entry.IsDir() {
			lower := strings.ToLower(entry.Name())
			if path != exeDir && (lower == ".git" || lower == "node_modules" || lower == ".vs" || lower == "sertificate" || lower == "contracts") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.EqualFold(entry.Name(), name) {
			return nil
		}
		info, infoErr := entry.Info()
		if infoErr != nil {
			return nil
		}
		candidates = append(candidates, candidate{path: path, modTime: info.ModTime().UnixNano()})
		return nil
	})
	if len(candidates) == 0 {
		return "", fmt.Errorf("%s was not found under %s", name, exeDir)
	}
	sort.Slice(candidates, func(i, j int) bool {
		return candidates[i].modTime > candidates[j].modTime
	})
	return candidates[0].path, nil
}

func isPortAvailable(network, address string) bool {
	listener, err := net.Listen(network, address)
	if err != nil {
		return false
	}
	_ = listener.Close()
	return true
}

func copyFile(source, destination string) error {
	input, err := os.Open(source)
	if err != nil {
		return err
	}
	defer input.Close()
	info, err := input.Stat()
	if err != nil {
		return err
	}
	output, err := os.OpenFile(destination, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, info.Mode().Perm())
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(output, input)
	closeErr := output.Close()
	if copyErr != nil {
		return copyErr
	}
	return closeErr
}

func readLine(reader *bufio.Reader) string {
	line, _ := reader.ReadString('\n')
	return strings.TrimSpace(line)
}

func readPassword(reader *bufio.Reader) string {
	stdin, _, _ := procGetStdHandle.Call(uintptr(0xFFFFFFF6))
	var mode uint32
	masked := false
	if result, _, _ := procGetConsoleMode.Call(stdin, uintptr(unsafe.Pointer(&mode))); result != 0 {
		if setResult, _, _ := procSetConsoleMode.Call(stdin, uintptr(mode&^0x0004)); setResult != 0 {
			masked = true
		}
	}
	password := readLine(reader)
	if masked {
		_, _, _ = procSetConsoleMode.Call(stdin, uintptr(mode))
		fmt.Println()
	}
	return password
}

func createDesktopShortcut(targetPath, workingDir string) error {
	vbs := fmt.Sprintf(`Set shell = CreateObject("WScript.Shell")
Set shortcut = shell.CreateShortcut(shell.SpecialFolders("Desktop") & "\Sentinel Monitor.lnk")
shortcut.TargetPath = %s
shortcut.WorkingDirectory = %s
shortcut.Description = "Sentinel Monitor"
shortcut.Save
`, vbsQuote(targetPath), vbsQuote(workingDir))
	tempDir, err := os.MkdirTemp("", "sentinel-shortcut-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tempDir)
	scriptPath := filepath.Join(tempDir, "shortcut.vbs")
	if err := os.WriteFile(scriptPath, []byte(vbs), 0o600); err != nil {
		return err
	}
	output, err := exec.Command("cscript", "//nologo", scriptPath).CombinedOutput()
	if err != nil {
		return fmt.Errorf("create desktop shortcut: %w: %s", err, strings.TrimSpace(string(output)))
	}
	return nil
}

func vbsQuote(value string) string {
	return `"` + strings.ReplaceAll(value, `"`, `""`) + `"`
}

func executableDirectory() (string, error) {
	path, err := os.Executable()
	if err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err == nil {
		path = resolved
	}
	return filepath.Dir(path), nil
}

func programFilesDir() (string, error) {
	root := os.Getenv("ProgramFiles")
	if root == "" {
		root = `C:\Program Files`
	}
	if _, err := os.Stat(root); err != nil {
		return "", errors.New("Program Files directory is unavailable")
	}
	return filepath.Join(root, "SentinelEDR"), nil
}
