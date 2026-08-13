package detector

import (
	"testing"
)

func TestSlackTokenDetector(t *testing.T) {
	detector := NewSlackTokenDetector()

	tests := []struct {
		name     string
		input    string
		expected int
	}{
		{
			name:     "valid slack bot token",
			input:    "xoxb-1234567890-1234567890-abcdefghijklmnopqrstuvwx",
			expected: 1,
		},
		{
			name:     "valid slack app token",
			input:    "xoxa-1234567890-1234567890-abcdefghijklmnopqrstuvwx",
			expected: 1,
		},
		{
			name:     "no match",
			input:    "some text",
			expected: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			matches := detector.Detect([]byte(tt.input))
			if len(matches) != tt.expected {
				t.Errorf("expected %d matches, got %d", tt.expected, len(matches))
			}
		})
	}
}

func TestJWTDetector(t *testing.T) {
	detector := NewJWTDetector()

	tests := []struct {
		name     string
		input    string
		expected int
	}{
		{
			name:     "valid jwt",
			input:    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
			expected: 1,
		},
		{
			name:     "no match",
			input:    "some text",
			expected: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			matches := detector.Detect([]byte(tt.input))
			if len(matches) != tt.expected {
				t.Errorf("expected %d matches, got %d", tt.expected, len(matches))
			}
		})
	}
}

func TestPrivateKeyDetector(t *testing.T) {
	detector := NewPrivateKeyDetector()

	tests := []struct {
		name     string
		input    string
		expected int
	}{
		{
			name:     "rsa private key",
			input:    "-----BEGIN RSA PRIVATE KEY-----",
			expected: 1,
		},
		{
			name:     "ec private key",
			input:    "-----BEGIN EC PRIVATE KEY-----",
			expected: 1,
		},
		{
			name:     "generic private key",
			input:    "-----BEGIN PRIVATE KEY-----",
			expected: 1,
		},
		{
			name:     "no match",
			input:    "some text",
			expected: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			matches := detector.Detect([]byte(tt.input))
			if len(matches) != tt.expected {
				t.Errorf("expected %d matches, got %d", tt.expected, len(matches))
			}
		})
	}
}
