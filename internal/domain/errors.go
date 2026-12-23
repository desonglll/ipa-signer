package domain

import (
	"errors"
	"fmt"
)

// ErrorKind categorizes domain failures for programmatic handling and exit codes.
type ErrorKind string

const (
	ErrKindInvalidInput ErrorKind = "invalid_input"
	ErrKindKeychain     ErrorKind = "keychain"
	ErrKindProvision    ErrorKind = "provisioning_profile"
	ErrKindArchive      ErrorKind = "ipa_structure"
	ErrKindSigning      ErrorKind = "codesign"
	ErrKindDevice       ErrorKind = "device"
	ErrKindCommand      ErrorKind = "command"
)

// Error is a structured domain error carrying an optional user-facing remediation suggestion.
type Error struct {
	Kind       ErrorKind
	Message    string
	Suggestion string
	Cause      error
}

func (e *Error) Error() string {
	if e.Cause != nil && e.Message != "" {
		return fmt.Sprintf("%s: %v", e.Message, e.Cause)
	}
	if e.Message != "" {
		return e.Message
	}
	if e.Cause != nil {
		return e.Cause.Error()
	}
	return string(e.Kind)
}

func (e *Error) Unwrap() error { return e.Cause }

func NewError(kind ErrorKind, message string, suggestion string, cause error) *Error {
	return &Error{
		Kind:       kind,
		Message:    message,
		Suggestion: suggestion,
		Cause:      cause,
	}
}

func IsKind(err error, kind ErrorKind) bool {
	var derr *Error
	if errors.As(err, &derr) {
		return derr.Kind == kind
	}
	return false
}
