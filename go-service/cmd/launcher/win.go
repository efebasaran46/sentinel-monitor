package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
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
	shell32DLL               = syscall.NewLazyDLL("shell32.dll")
	ole32DLL                 = syscall.NewLazyDLL("ole32.dll")
	advapi32DLL              = syscall.NewLazyDLL("advapi32.dll")
	user32DLL                = syscall.NewLazyDLL("user32.dll")
	procShellExecuteW        = shell32DLL.NewProc("ShellExecuteW")
	procSHGetKnownFolderPath = shell32DLL.NewProc("SHGetKnownFolderPath")
	procCoInitializeEx       = ole32DLL.NewProc("CoInitializeEx")
	procCoUninitialize       = ole32DLL.NewProc("CoUninitialize")
	procCoCreateInstance     = ole32DLL.NewProc("CoCreateInstance")
	procCoTaskMemFree        = ole32DLL.NewProc("CoTaskMemFree")
	procSendMessageTimeoutW  = user32DLL.NewProc("SendMessageTimeoutW")
	procOpenProcessToken     = advapi32DLL.NewProc("OpenProcessToken")
	procGetTokenInfo         = advapi32DLL.NewProc("GetTokenInformation")
	procRegOpenKeyExW        = advapi32DLL.NewProc("RegOpenKeyExW")
	procRegQueryValueExW     = advapi32DLL.NewProc("RegQueryValueExW")
	procRegSetValueExW       = advapi32DLL.NewProc("RegSetValueExW")
	procRegCloseKey          = advapi32DLL.NewProc("RegCloseKey")
	procSetPriorityClass     = kernel32DLL.NewProc("SetPriorityClass")
	procGetConsoleMode       = kernel32DLL.NewProc("GetConsoleMode")
	procSetConsoleMode       = kernel32DLL.NewProc("SetConsoleMode")
	procGetStdHandle         = kernel32DLL.NewProc("GetStdHandle")
	procGetCurrentProcess    = kernel32DLL.NewProc("GetCurrentProcess")
	procCloseHandle          = kernel32DLL.NewProc("CloseHandle")
	procCreateToolhelp32     = kernel32DLL.NewProc("CreateToolhelp32Snapshot")
	procProcess32FirstW      = kernel32DLL.NewProc("Process32FirstW")
	procProcess32NextW       = kernel32DLL.NewProc("Process32NextW")
	procTerminateProcess     = kernel32DLL.NewProc("TerminateProcess")
	procWaitForSingleObject  = kernel32DLL.NewProc("WaitForSingleObject")
	procOpenProcess          = kernel32DLL.NewProc("OpenProcess")
)

type processEntry32W struct {
	Size            uint32
	Usage           uint32
	ProcessID       uint32
	DefaultHeapID   uintptr
	ModuleID        uint32
	Threads         uint32
	ParentProcessID uint32
	PriorityClass   int32
	Flags           uint32
	ExeFile         [260]uint16
}

func terminateStaleProcesses(names ...string) int {
	if len(names) == 0 {
		return 0
	}
	wanted := make(map[string]bool, len(names))
	for _, name := range names {
		wanted[strings.ToLower(name)] = true
	}
	const (
		th32csSnapProcess   = 0x00000002
		processTerminate    = 0x0001
		synchronize         = 0x00100000
		infiniteWaitTimeout = 5000
	)
	snapshot, _, _ := procCreateToolhelp32.Call(th32csSnapProcess, 0)
	if snapshot == 0 || snapshot == ^uintptr(0) {
		return 0
	}
	defer procCloseHandle.Call(snapshot)

	var entry processEntry32W
	entry.Size = uint32(unsafe.Sizeof(entry))
	killed := 0
	self := uint32(os.Getpid())
	result, _, _ := procProcess32FirstW.Call(snapshot, uintptr(unsafe.Pointer(&entry)))
	for result != 0 {
		processName := strings.ToLower(syscall.UTF16ToString(entry.ExeFile[:]))
		if wanted[processName] && entry.ProcessID != 0 && entry.ProcessID != self {
			handle, _, _ := procOpenProcess.Call(
				uintptr(processTerminate|synchronize),
				0,
				uintptr(entry.ProcessID),
			)
			if handle != 0 {
				terminated, _, _ := procTerminateProcess.Call(handle, 1)
				if terminated != 0 {
					killed++
					procWaitForSingleObject.Call(handle, infiniteWaitTimeout)
				}
				procCloseHandle.Call(handle)
			}
		}
		entry.Size = uint32(unsafe.Sizeof(entry))
		result, _, _ = procProcess32NextW.Call(snapshot, uintptr(unsafe.Pointer(&entry)))
	}
	return killed
}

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

type comGUID struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

var (
	clsidShellLink  = comGUID{0x00021401, 0x0000, 0x0000, [8]byte{0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}}
	iidIShellLinkW  = comGUID{0x000214F9, 0x0000, 0x0000, [8]byte{0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}}
	iidIPersistFile = comGUID{0x0000010B, 0x0000, 0x0000, [8]byte{0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}}
	folderIDDesktop = comGUID{0xB4BFCC3A, 0xDB2C, 0x424C, [8]byte{0xB0, 0x29, 0x7F, 0xE9, 0x9A, 0x87, 0xC6, 0x41}}
)

type comObject struct {
	vtbl *[21]uintptr
}

func (o *comObject) queryInterface(iid *comGUID) (*comObject, error) {
	var result *comObject
	hr, _, _ := syscall.SyscallN(
		o.vtbl[0],
		uintptr(unsafe.Pointer(o)),
		uintptr(unsafe.Pointer(iid)),
		uintptr(unsafe.Pointer(&result)),
	)
	if hr != 0 {
		return nil, fmt.Errorf("COM QueryInterface failed: 0x%08x", uint32(hr))
	}
	return result, nil
}

func (o *comObject) release() {
	if o == nil {
		return
	}
	_, _, _ = syscall.SyscallN(o.vtbl[2], uintptr(unsafe.Pointer(o)))
}

func utf16PtrToString(ptr *uint16) string {
	if ptr == nil {
		return ""
	}
	end := unsafe.Pointer(ptr)
	length := 0
	for *(*uint16)(end) != 0 {
		end = unsafe.Add(end, 2)
		length++
	}
	return syscall.UTF16ToString(unsafe.Slice(ptr, length))
}

func desktopDirectory() (string, error) {
	var rawPath *uint16
	hr, _, _ := procSHGetKnownFolderPath.Call(
		uintptr(unsafe.Pointer(&folderIDDesktop)),
		0,
		0,
		uintptr(unsafe.Pointer(&rawPath)),
	)
	if hr == 0 && rawPath != nil {
		defer procCoTaskMemFree.Call(uintptr(unsafe.Pointer(rawPath)))
		path := utf16PtrToString(rawPath)
		if path != "" {
			return path, nil
		}
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, "Desktop"), nil
	}
	return "", fmt.Errorf("locate Desktop folder: 0x%08x", uint32(hr))
}

func createDesktopShortcut(targetPath, workingDir string) error {
	desktopDir, err := desktopDirectory()
	if err != nil {
		return fmt.Errorf("create desktop shortcut: %w", err)
	}
	linkPath := filepath.Join(desktopDir, "Sentinel Monitor.lnk")
	if err := createShortcutFile(linkPath, targetPath, workingDir, "Sentinel Monitor"); err != nil {
		return fmt.Errorf("create desktop shortcut: %w", err)
	}
	return nil
}

func createShortcutFile(linkPath, targetPath, workingDir, description string) error {
	const (
		coInitApartmentThreaded = 0x2
		clsCtxInprocServer      = 0x1
		sOK                     = 0x0
		sFalse                  = 0x1
		rpcEChangedMode         = 0x80010106
	)
	hr, _, _ := procCoInitializeEx.Call(0, coInitApartmentThreaded)
	switch uint32(hr) {
	case sOK, sFalse:
		defer procCoUninitialize.Call()
	case rpcEChangedMode:
		// Thread already initialized COM in a different concurrency model.
	default:
		return fmt.Errorf("CoInitializeEx failed: 0x%08x", uint32(hr))
	}

	var shellLink *comObject
	hr, _, _ = procCoCreateInstance.Call(
		uintptr(unsafe.Pointer(&clsidShellLink)),
		0,
		clsCtxInprocServer,
		uintptr(unsafe.Pointer(&iidIShellLinkW)),
		uintptr(unsafe.Pointer(&shellLink)),
	)
	if hr != 0 || shellLink == nil {
		return fmt.Errorf("CoCreateInstance(IShellLinkW) failed: 0x%08x", uint32(hr))
	}
	defer shellLink.release()

	targetPtr, err := syscall.UTF16PtrFromString(targetPath)
	if err != nil {
		return err
	}
	dirPtr, err := syscall.UTF16PtrFromString(workingDir)
	if err != nil {
		return err
	}
	descPtr, err := syscall.UTF16PtrFromString(description)
	if err != nil {
		return err
	}
	linkPtr, err := syscall.UTF16PtrFromString(linkPath)
	if err != nil {
		return err
	}

	// IShellLinkW::SetPath (vtable index 20)
	if hr, _, _ = syscall.SyscallN(shellLink.vtbl[20], uintptr(unsafe.Pointer(shellLink)), uintptr(unsafe.Pointer(targetPtr))); hr != 0 {
		return fmt.Errorf("IShellLinkW::SetPath failed: 0x%08x", uint32(hr))
	}
	// IShellLinkW::SetWorkingDirectory (vtable index 9)
	if hr, _, _ = syscall.SyscallN(shellLink.vtbl[9], uintptr(unsafe.Pointer(shellLink)), uintptr(unsafe.Pointer(dirPtr))); hr != 0 {
		return fmt.Errorf("IShellLinkW::SetWorkingDirectory failed: 0x%08x", uint32(hr))
	}
	// IShellLinkW::SetDescription (vtable index 7)
	if hr, _, _ = syscall.SyscallN(shellLink.vtbl[7], uintptr(unsafe.Pointer(shellLink)), uintptr(unsafe.Pointer(descPtr))); hr != 0 {
		return fmt.Errorf("IShellLinkW::SetDescription failed: 0x%08x", uint32(hr))
	}

	persistFile, err := shellLink.queryInterface(&iidIPersistFile)
	if err != nil {
		return err
	}
	defer persistFile.release()

	// IPersistFile::Save (vtable index 6)
	if hr, _, _ = syscall.SyscallN(persistFile.vtbl[6], uintptr(unsafe.Pointer(persistFile)), uintptr(unsafe.Pointer(linkPtr)), 1); hr != 0 {
		return fmt.Errorf("IPersistFile::Save failed: 0x%08x", uint32(hr))
	}
	return nil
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

func normalizePathEntry(entry string) string {
	entry = strings.TrimSpace(entry)
	entry = strings.Trim(entry, `"`)
	if entry == "" {
		return ""
	}
	return strings.TrimRight(filepath.Clean(entry), `\/`)
}

func appendPathEntry(existing, directory string) string {
	directory = strings.TrimSpace(directory)
	if directory == "" {
		return existing
	}
	target := normalizePathEntry(directory)
	if target == "" {
		return existing
	}
	for _, entry := range strings.Split(existing, ";") {
		candidate := normalizePathEntry(entry)
		if candidate != "" && strings.EqualFold(candidate, target) {
			return existing
		}
	}
	trimmed := strings.TrimRight(existing, ";")
	if strings.TrimSpace(trimmed) == "" {
		return directory
	}
	return trimmed + ";" + directory
}

func addUserPath(directory string) (bool, error) {
	directory = strings.TrimSpace(directory)
	if directory == "" {
		return false, errors.New("PATH directory cannot be empty")
	}
	const (
		hkeyCurrentUser = uintptr(0x80000001)
		keyQueryValue   = uintptr(0x0001)
		keySetValue     = uintptr(0x0002)
		regSZ           = uint32(1)
		regExpandSZ     = uint32(2)
	)
	keyName, err := syscall.UTF16PtrFromString(`Environment`)
	if err != nil {
		return false, err
	}
	var hkey uintptr
	result, _, callErr := procRegOpenKeyExW.Call(
		hkeyCurrentUser,
		uintptr(unsafe.Pointer(keyName)),
		0,
		keyQueryValue|keySetValue,
		uintptr(unsafe.Pointer(&hkey)),
	)
	if result != 0 {
		return false, fmt.Errorf("open user environment registry key: %w", callErr)
	}
	defer procRegCloseKey.Call(hkey)

	valueName, err := syscall.UTF16PtrFromString("Path")
	if err != nil {
		return false, err
	}
	var valueType uint32
	var size uint32
	result, _, callErr = procRegQueryValueExW.Call(
		hkey,
		uintptr(unsafe.Pointer(valueName)),
		0,
		uintptr(unsafe.Pointer(&valueType)),
		0,
		uintptr(unsafe.Pointer(&size)),
	)
	existing := ""
	if result == 0 && size > 0 {
		buffer := make([]uint16, (size+1)/2)
		result, _, callErr = procRegQueryValueExW.Call(
			hkey,
			uintptr(unsafe.Pointer(valueName)),
			0,
			uintptr(unsafe.Pointer(&valueType)),
			uintptr(unsafe.Pointer(&buffer[0])),
			uintptr(unsafe.Pointer(&size)),
		)
		if result != 0 {
			return false, fmt.Errorf("read user PATH: %w", callErr)
		}
		existing = syscall.UTF16ToString(buffer)
	} else if result != 0 && result != 2 {
		return false, fmt.Errorf("read user PATH: %w", callErr)
	}
	updated := appendPathEntry(existing, directory)
	if updated == existing {
		return false, nil
	}
	if valueType != regSZ && valueType != regExpandSZ {
		valueType = regExpandSZ
	}
	data, err := syscall.UTF16FromString(updated)
	if err != nil {
		return false, fmt.Errorf("encode user PATH: %w", err)
	}
	result, _, callErr = procRegSetValueExW.Call(
		hkey,
		uintptr(unsafe.Pointer(valueName)),
		0,
		uintptr(valueType),
		uintptr(unsafe.Pointer(&data[0])),
		uintptr(len(data)*2),
	)
	if result != 0 {
		return false, fmt.Errorf("update user PATH: %w", callErr)
	}
	notifyEnvironmentChanged()
	return true, nil
}

func notifyEnvironmentChanged() {
	const (
		hwndBroadcast    = uintptr(0xffff)
		wmSettingChange  = uintptr(0x001A)
		smtoAbortIfHung  = uintptr(0x0002)
		messageTimeoutMS = uintptr(5000)
	)
	valueName, err := syscall.UTF16PtrFromString("Environment")
	if err != nil {
		return
	}
	var result uintptr
	_, _, _ = procSendMessageTimeoutW.Call(
		hwndBroadcast,
		wmSettingChange,
		0,
		uintptr(unsafe.Pointer(valueName)),
		smtoAbortIfHung,
		messageTimeoutMS,
		uintptr(unsafe.Pointer(&result)),
	)
}
