package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
	"unsafe"
)

const (
	stdInputHandle  = uintptr(0xFFFFFFF6)
	stdOutputHandle = uintptr(0xFFFFFFF5)

	enableProcessedInput      = 0x0001
	enableLineInput           = 0x0002
	enableEchoInput           = 0x0004
	enableQuickEditMode       = 0x0040
	enableExtendedFlags       = 0x0080
	enableVirtualTerminalIn   = 0x0200
	enableVirtualTerminalProc = 0x0004
)

var (
	procGetConsoleMode       = kernel32DLL.NewProc("GetConsoleMode")
	procSetConsoleMode       = kernel32DLL.NewProc("SetConsoleMode")
	procGetStdHandle         = kernel32DLL.NewProc("GetStdHandle")
	procGetConsoleOutputCP   = kernel32DLL.NewProc("GetConsoleOutputCP")
	procSetConsoleOutputCP   = kernel32DLL.NewProc("SetConsoleOutputCP")
	procGetConsoleCP         = kernel32DLL.NewProc("GetConsoleCP")
	procSetConsoleCP         = kernel32DLL.NewProc("SetConsoleCP")
	procGetConsoleScreenInfo = kernel32DLL.NewProc("GetConsoleScreenBufferInfo")
)

type consoleCoord struct {
	X int16
	Y int16
}

type consoleRect struct {
	Left   int16
	Top    int16
	Right  int16
	Bottom int16
}

type consoleScreenBufferInfo struct {
	Size              consoleCoord
	CursorPosition    consoleCoord
	Attributes        uint16
	Window            consoleRect
	MaximumWindowSize consoleCoord
}

type terminal struct {
	inHandle    uintptr
	outHandle   uintptr
	oldInMode   uint32
	oldOutMode  uint32
	oldOutputCP uint32
	oldInputCP  uint32
	active      bool
}

func openTerminal() (*terminal, error) {
	inHandle, _, _ := procGetStdHandle.Call(stdInputHandle)
	outHandle, _, _ := procGetStdHandle.Call(stdOutputHandle)
	if inHandle == 0 || inHandle == ^uintptr(0) || outHandle == 0 || outHandle == ^uintptr(0) {
		return nil, errors.New("interactive console handles are unavailable")
	}
	var inMode, outMode uint32
	if result, _, _ := procGetConsoleMode.Call(inHandle, uintptr(unsafe.Pointer(&inMode))); result == 0 {
		return nil, errors.New("sentinel-cli TUI requires an interactive terminal; try 'sentinel-cli status'")
	}
	if result, _, _ := procGetConsoleMode.Call(outHandle, uintptr(unsafe.Pointer(&outMode))); result == 0 {
		return nil, errors.New("sentinel-cli TUI requires an interactive terminal; try 'sentinel-cli status'")
	}

	rawMode := inMode &^ (enableProcessedInput | enableLineInput | enableEchoInput | enableQuickEditMode)
	rawMode |= enableExtendedFlags | enableVirtualTerminalIn
	if result, _, _ := procSetConsoleMode.Call(inHandle, uintptr(rawMode)); result == 0 {
		rawMode &^= enableVirtualTerminalIn
		if fallback, _, _ := procSetConsoleMode.Call(inHandle, uintptr(rawMode)); fallback == 0 {
			return nil, fmt.Errorf("enable raw console input: %w", syscall.EINVAL)
		}
	}
	vtOutMode := outMode | enableVirtualTerminalProc
	if result, _, _ := procSetConsoleMode.Call(outHandle, uintptr(vtOutMode)); result == 0 {
		_, _, _ = procSetConsoleMode.Call(inHandle, uintptr(inMode))
		return nil, fmt.Errorf("enable virtual terminal output: %w", syscall.EINVAL)
	}

	term := &terminal{
		inHandle:   inHandle,
		outHandle:  outHandle,
		oldInMode:  inMode,
		oldOutMode: outMode,
	}
	if oldCP, _, _ := procGetConsoleOutputCP.Call(); oldCP != 0 {
		term.oldOutputCP = uint32(oldCP)
		_, _, _ = procSetConsoleOutputCP.Call(65001)
	}
	if oldCP, _, _ := procGetConsoleCP.Call(); oldCP != 0 {
		term.oldInputCP = uint32(oldCP)
		_, _, _ = procSetConsoleCP.Call(65001)
	}
	_, _ = os.Stdout.WriteString("\x1b[?1049h\x1b[?25l\x1b[2J\x1b[H")
	term.active = true
	return term, nil
}

func (t *terminal) close() {
	if t == nil || !t.active {
		return
	}
	_, _ = os.Stdout.WriteString("\x1b[0m\x1b[?25h\x1b[?1049l")
	_, _, _ = procSetConsoleMode.Call(t.inHandle, uintptr(t.oldInMode))
	_, _, _ = procSetConsoleMode.Call(t.outHandle, uintptr(t.oldOutMode))
	if t.oldOutputCP != 0 {
		_, _, _ = procSetConsoleOutputCP.Call(uintptr(t.oldOutputCP))
	}
	if t.oldInputCP != 0 {
		_, _, _ = procSetConsoleCP.Call(uintptr(t.oldInputCP))
	}
	t.active = false
}

func readPasswordLine(reader *bufio.Reader, writer io.Writer) (string, error) {
	inHandle, _, _ := procGetStdHandle.Call(stdInputHandle)
	if inHandle == 0 || inHandle == ^uintptr(0) {
		return readPromptLine(reader)
	}
	var mode uint32
	if result, _, _ := procGetConsoleMode.Call(inHandle, uintptr(unsafe.Pointer(&mode))); result == 0 {
		return readPromptLine(reader)
	}
	masked := mode &^ enableEchoInput
	if result, _, _ := procSetConsoleMode.Call(inHandle, uintptr(masked)); result == 0 {
		return readPromptLine(reader)
	}
	defer func() {
		_, _, _ = procSetConsoleMode.Call(inHandle, uintptr(mode))
		_, _ = io.WriteString(writer, "\n")
	}()
	return readPromptLine(reader)
}

func (t *terminal) size() (int, int) {
	var info consoleScreenBufferInfo
	result, _, _ := procGetConsoleScreenInfo.Call(t.outHandle, uintptr(unsafe.Pointer(&info)))
	if result == 0 {
		return 80, 24
	}
	width := int(info.Window.Right-info.Window.Left) + 1
	height := int(info.Window.Bottom-info.Window.Top) + 1
	if width < 20 || height < 8 {
		return 80, 24
	}
	return width, height
}
