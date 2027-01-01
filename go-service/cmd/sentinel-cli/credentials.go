package main

import (
	"bufio"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"strings"
)

const credentialPromptAttempts = 3

var errAuthenticationCancelled = errors.New("authentication cancelled")

func promptCredentials(reader *bufio.Reader, writer io.Writer, saved savedConfig) (savedConfig, error) {
	for attempt := 0; attempt < credentialPromptAttempts; attempt++ {
		if attempt > 0 {
			remaining := credentialPromptAttempts - attempt
			if remaining == 1 {
				fmt.Fprintln(writer, "Invalid username or password. 1 attempt left.")
			} else {
				fmt.Fprintf(writer, "Invalid username or password. %d attempts left.\n", remaining)
			}
		}
		fmt.Fprintf(writer, "Username [%s]: ", sanitizeText(saved.Username))
		usernameLine, err := readPromptLine(reader)
		if err != nil {
			return savedConfig{}, fmt.Errorf("%w: %v", errAuthenticationCancelled, err)
		}
		username := strings.TrimSpace(usernameLine)
		if username == "" {
			username = saved.Username
		}
		fmt.Fprint(writer, "Password: ")
		password, err := readPasswordLine(reader, writer)
		if err != nil {
			return savedConfig{}, fmt.Errorf("%w: %v", errAuthenticationCancelled, err)
		}
		if credentialsMatch(saved, username, password) {
			return saved, nil
		}
	}
	return savedConfig{}, errors.New("invalid username or password")
}

func credentialsMatch(saved savedConfig, username, password string) bool {
	usernameHash := sha256.Sum256([]byte(username))
	savedUsernameHash := sha256.Sum256([]byte(saved.Username))
	passwordHash := sha256.Sum256([]byte(password))
	savedPasswordHash := sha256.Sum256([]byte(saved.Password))
	usernameOK := subtle.ConstantTimeCompare(usernameHash[:], savedUsernameHash[:])
	passwordOK := subtle.ConstantTimeCompare(passwordHash[:], savedPasswordHash[:])
	return usernameOK&passwordOK == 1
}

func readPromptLine(reader *bufio.Reader) (string, error) {
	line, err := reader.ReadString('\n')
	if err != nil && len(line) == 0 {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}
