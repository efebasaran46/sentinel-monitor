package main

import (
	"context"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

type keyKind int

const (
	keyNone keyKind = iota
	keyRune
	keyUp
	keyDown
	keyLeft
	keyRight
	keyPgUp
	keyPgDn
	keyHome
	keyEnd
	keyTab
	keyShiftTab
	keyEnter
	keyEsc
	keyBackspace
	keyDelete
	keyCtrlC
)

type keyEvent struct {
	kind keyKind
	ch   rune
}

func parseOneKey(data []byte) (keyEvent, int, bool, bool) {
	if len(data) == 0 {
		return keyEvent{}, 0, true, false
	}
	if data[0] == 0x1b {
		if len(data) == 1 {
			return keyEvent{}, 0, true, true
		}
		switch data[1] {
		case '[':
			for index := 2; index < len(data) && index < 20; index++ {
				current := data[index]
				if current >= 0x40 && current <= 0x7e {
					return parseCSIKey(data[2:index], current), index + 1, false, false
				}
				if current < 0x20 || current > 0x3f {
					return keyEvent{kind: keyEsc}, 1, false, false
				}
			}
			if len(data) >= 20 {
				return keyEvent{kind: keyNone}, 1, false, false
			}
			return keyEvent{}, 0, true, true
		case 'O':
			if len(data) < 3 {
				return keyEvent{}, 0, true, true
			}
			return parseSS3Key(data[2]), 3, false, false
		default:
			return keyEvent{kind: keyEsc}, 1, false, false
		}
	}
	switch data[0] {
	case 0x03:
		return keyEvent{kind: keyCtrlC}, 1, false, false
	case '\r':
		if len(data) > 1 && data[1] == '\n' {
			return keyEvent{kind: keyEnter}, 2, false, false
		}
		return keyEvent{kind: keyEnter}, 1, false, false
	case '\n':
		return keyEvent{kind: keyEnter}, 1, false, false
	case '\t':
		return keyEvent{kind: keyTab}, 1, false, false
	case 0x7f, 0x08:
		return keyEvent{kind: keyBackspace}, 1, false, false
	}
	if data[0] < 0x20 {
		return keyEvent{kind: keyNone}, 1, false, false
	}
	if data[0] >= 0x80 {
		if !utf8.FullRune(data) && len(data) < utf8.UTFMax {
			return keyEvent{}, 0, true, false
		}
		value, size := utf8.DecodeRune(data)
		if value == utf8.RuneError && size == 1 {
			return keyEvent{kind: keyNone}, 1, false, false
		}
		return keyEvent{kind: keyRune, ch: value}, size, false, false
	}
	return keyEvent{kind: keyRune, ch: rune(data[0])}, 1, false, false
}

func parseCSIKey(params []byte, final byte) keyEvent {
	switch final {
	case 'A':
		return keyEvent{kind: keyUp}
	case 'B':
		return keyEvent{kind: keyDown}
	case 'C':
		return keyEvent{kind: keyRight}
	case 'D':
		return keyEvent{kind: keyLeft}
	case 'H':
		return keyEvent{kind: keyHome}
	case 'F':
		return keyEvent{kind: keyEnd}
	case 'Z':
		return keyEvent{kind: keyShiftTab}
	case '~':
		first := strings.SplitN(string(params), ";", 2)[0]
		number, err := strconv.Atoi(first)
		if err != nil {
			return keyEvent{kind: keyNone}
		}
		switch number {
		case 1, 7:
			return keyEvent{kind: keyHome}
		case 4, 8:
			return keyEvent{kind: keyEnd}
		case 5:
			return keyEvent{kind: keyPgUp}
		case 6:
			return keyEvent{kind: keyPgDn}
		case 3:
			return keyEvent{kind: keyDelete}
		default:
			return keyEvent{kind: keyNone}
		}
	default:
		return keyEvent{kind: keyNone}
	}
}

func parseSS3Key(final byte) keyEvent {
	switch final {
	case 'A':
		return keyEvent{kind: keyUp}
	case 'B':
		return keyEvent{kind: keyDown}
	case 'C':
		return keyEvent{kind: keyRight}
	case 'D':
		return keyEvent{kind: keyLeft}
	case 'H':
		return keyEvent{kind: keyHome}
	case 'F':
		return keyEvent{kind: keyEnd}
	default:
		return keyEvent{kind: keyNone}
	}
}

func startKeyReader(ctx context.Context) <-chan keyEvent {
	chunks := make(chan []byte, 16)
	go func() {
		defer close(chunks)
		buffer := make([]byte, 256)
		for {
			read, err := os.Stdin.Read(buffer)
			if read > 0 {
				chunk := append([]byte(nil), buffer[:read]...)
				select {
				case chunks <- chunk:
				case <-ctx.Done():
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()

	keys := make(chan keyEvent, 64)
	go func() {
		defer close(keys)
		var pending []byte
		var timer *time.Timer
		var timerC <-chan time.Time
		stopTimer := func() {
			if timer != nil && timerC != nil {
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
			}
			timerC = nil
		}
		armTimer := func() {
			if timer == nil {
				timer = time.NewTimer(60 * time.Millisecond)
			} else {
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(60 * time.Millisecond)
			}
			timerC = timer.C
		}
		defer func() {
			if timer != nil {
				timer.Stop()
			}
		}()
		emit := func(key keyEvent) bool {
			select {
			case keys <- key:
				return true
			case <-ctx.Done():
				return false
			}
		}
		for {
			select {
			case chunk, ok := <-chunks:
				if !ok {
					return
				}
				pending = append(pending, chunk...)
			case <-timerC:
				timerC = nil
				if len(pending) > 0 && pending[0] == 0x1b {
					if !emit(keyEvent{kind: keyEsc}) {
						return
					}
					pending = pending[1:]
				}
			case <-ctx.Done():
				return
			}
			for len(pending) > 0 {
				key, consumed, needMore, escapePending := parseOneKey(pending)
				if needMore {
					if escapePending {
						armTimer()
					} else {
						stopTimer()
					}
					break
				}
				stopTimer()
				pending = pending[consumed:]
				if key.kind != keyNone {
					if !emit(key) {
						return
					}
				}
			}
			if len(pending) == 0 {
				stopTimer()
			}
		}
	}()
	return keys
}
