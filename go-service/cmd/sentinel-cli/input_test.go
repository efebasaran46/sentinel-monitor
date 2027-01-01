package main

import "testing"

func TestParseOneKeyEscapeSequences(t *testing.T) {
	tests := []struct {
		name         string
		input        []byte
		wantKind     keyKind
		wantChar     rune
		wantConsumed int
	}{
		{name: "arrow up csi", input: []byte("\x1b[A"), wantKind: keyUp, wantConsumed: 3},
		{name: "arrow down ss3", input: []byte("\x1bOB"), wantKind: keyDown, wantConsumed: 3},
		{name: "arrow left", input: []byte("\x1b[D"), wantKind: keyLeft, wantConsumed: 3},
		{name: "arrow right", input: []byte("\x1b[C"), wantKind: keyRight, wantConsumed: 3},
		{name: "shift tab", input: []byte("\x1b[Z"), wantKind: keyShiftTab, wantConsumed: 3},
		{name: "page up", input: []byte("\x1b[5~"), wantKind: keyPgUp, wantConsumed: 4},
		{name: "page down", input: []byte("\x1b[6~"), wantKind: keyPgDn, wantConsumed: 4},
		{name: "home tilde", input: []byte("\x1b[1~"), wantKind: keyHome, wantConsumed: 4},
		{name: "end tilde", input: []byte("\x1b[4~"), wantKind: keyEnd, wantConsumed: 4},
		{name: "delete", input: []byte("\x1b[3~"), wantKind: keyDelete, wantConsumed: 4},
		{name: "carriage return line feed", input: []byte("\r\n"), wantKind: keyEnter, wantConsumed: 2},
		{name: "tab", input: []byte("\t"), wantKind: keyTab, wantConsumed: 1},
		{name: "backspace del", input: []byte{0x7f}, wantKind: keyBackspace, wantConsumed: 1},
		{name: "backspace ctrl h", input: []byte{0x08}, wantKind: keyBackspace, wantConsumed: 1},
		{name: "ctrl c", input: []byte{0x03}, wantKind: keyCtrlC, wantConsumed: 1},
		{name: "ascii rune", input: []byte("q"), wantKind: keyRune, wantChar: 'q', wantConsumed: 1},
		{name: "utf8 rune", input: []byte("ğ"), wantKind: keyRune, wantChar: 'ğ', wantConsumed: 2},
		{name: "utf8 multi byte", input: []byte("ş"), wantKind: keyRune, wantChar: 'ş', wantConsumed: 2},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			key, consumed, needMore, escapePending := parseOneKey(test.input)
			if needMore {
				t.Fatalf("parseOneKey() unexpectedly requested more input")
			}
			if escapePending {
				t.Fatalf("parseOneKey() unexpectedly requested an escape timeout")
			}
			if key.kind != test.wantKind || key.ch != test.wantChar || consumed != test.wantConsumed {
				t.Fatalf("parseOneKey() = (%+v, %d), want kind=%v ch=%q consumed=%d",
					key, consumed, test.wantKind, test.wantChar, test.wantConsumed)
			}
		})
	}
}

func TestParseOneKeyPendingInput(t *testing.T) {
	key, consumed, needMore, escapePending := parseOneKey([]byte{0x1b})
	if !needMore || !escapePending || consumed != 0 {
		t.Fatalf("single ESC = key=%+v consumed=%d needMore=%v escapePending=%v", key, consumed, needMore, escapePending)
	}
	key, consumed, needMore, escapePending = parseOneKey([]byte("\x1b["))
	if !needMore || !escapePending || consumed != 0 {
		t.Fatalf("partial CSI = key=%+v consumed=%d needMore=%v escapePending=%v", key, consumed, needMore, escapePending)
	}
	key, consumed, needMore, escapePending = parseOneKey([]byte{0xc4})
	if !needMore || escapePending || consumed != 0 {
		t.Fatalf("partial UTF-8 = key=%+v consumed=%d needMore=%v escapePending=%v", key, consumed, needMore, escapePending)
	}
	key, consumed, needMore, escapePending = parseOneKey([]byte{0x1b, 'x'})
	if needMore || escapePending || key.kind != keyEsc || consumed != 1 {
		t.Fatalf("ESC + text = key=%+v consumed=%d needMore=%v escapePending=%v", key, consumed, needMore, escapePending)
	}
}
