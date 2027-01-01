package main

import (
	"bufio"
	"bytes"
	"strings"
	"testing"
)

func TestPromptCredentialsAcceptsDefaultsAfterRetry(t *testing.T) {
	saved := savedConfig{Username: "admin", Password: "correct-horse-battery"}
	input := "\nwrong-password\n\ncorrect-horse-battery\n"
	var output bytes.Buffer
	result, err := promptCredentials(bufio.NewReader(strings.NewReader(input)), &output, saved)
	if err != nil {
		t.Fatalf("promptCredentials error: %v", err)
	}
	if result != saved {
		t.Fatalf("promptCredentials result = %+v, want saved credentials", result)
	}
	if !strings.Contains(output.String(), "Invalid username or password. 2 attempts left.") {
		t.Fatalf("missing retry notice in output: %q", output.String())
	}
}

func TestPromptCredentialsCustomUsername(t *testing.T) {
	saved := savedConfig{Username: "admin", Password: "correct-horse-battery"}
	input := "admin\ncorrect-horse-battery\n"
	var output bytes.Buffer
	if _, err := promptCredentials(bufio.NewReader(strings.NewReader(input)), &output, saved); err != nil {
		t.Fatalf("promptCredentials error: %v", err)
	}
	if !strings.Contains(output.String(), "Username [admin]:") {
		t.Fatalf("missing saved username hint in output: %q", output.String())
	}
}

func TestPromptCredentialsRejectsAfterThreeAttempts(t *testing.T) {
	saved := savedConfig{Username: "admin", Password: "correct-horse-battery"}
	input := "\nwrong-one\n\nwrong-two\n\nwrong-three\n"
	var output bytes.Buffer
	_, err := promptCredentials(bufio.NewReader(strings.NewReader(input)), &output, saved)
	if err == nil {
		t.Fatal("promptCredentials expected error after three failures")
	}
	if strings.Contains(output.String(), "0 attempts left") {
		t.Fatalf("unexpected zero-attempt notice: %q", output.String())
	}
}

func TestPromptCredentialsRejectsWrongUsername(t *testing.T) {
	saved := savedConfig{Username: "admin", Password: "correct-horse-battery"}
	input := "other\ncorrect-horse-battery\n\ncorrect-horse-battery\n"
	var output bytes.Buffer
	if _, err := promptCredentials(bufio.NewReader(strings.NewReader(input)), &output, saved); err != nil {
		t.Fatalf("promptCredentials error: %v", err)
	}
	if !strings.Contains(output.String(), "Invalid username or password. 2 attempts left.") {
		t.Fatalf("missing retry notice for wrong username: %q", output.String())
	}
}

func TestPromptCredentialsReportsEOF(t *testing.T) {
	saved := savedConfig{Username: "admin", Password: "correct-horse-battery"}
	var output bytes.Buffer
	_, err := promptCredentials(bufio.NewReader(strings.NewReader("")), &output, saved)
	if err == nil {
		t.Fatal("promptCredentials expected error on empty input")
	}
}

func TestCredentialsMatchUsesExactPassword(t *testing.T) {
	saved := savedConfig{Username: "admin", Password: "Correct-Horse-Battery"}
	if !credentialsMatch(saved, "admin", "Correct-Horse-Battery") {
		t.Fatal("expected matching credentials to pass")
	}
	if credentialsMatch(saved, "admin", "correct-horse-battery") {
		t.Fatal("password comparison should be case-sensitive")
	}
	if credentialsMatch(saved, "Admin", "Correct-Horse-Battery") {
		t.Fatal("username comparison should be case-sensitive")
	}
}
