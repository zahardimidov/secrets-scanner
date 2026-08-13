package detector

import (
	"testing"
)

func TestGenericAPIKeyDetector(t *testing.T) {
	detector := NewGenericAPIKeyDetector()

	tests := []struct {
		name     string
		input    string
		expected int
	}{
		{
			name:     "api key with underscore",
			input:    "api_key = sk_live_1234567890abcdefghijklmnopqrstuvwxyz",
			expected: 1,
		},
		{
			name:     "apikey without separator",
			input:    `apikey="1234567890abcdefghijklmnopqrstuvwxyz"`,
			expected: 1,
		},
		{
			name:     "no match short key",
			input:    "api_key = short",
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

func TestDatabaseURLDetector(t *testing.T) {
	detector := NewDatabaseURLDetector()

	tests := []struct {
		name     string
		input    string
		expected int
	}{
		{
			name:     "postgres url",
			input:    "postgres://user:password@localhost:5432/db",
			expected: 1,
		},
		{
			name:     "mysql url",
			input:    "mysql://admin:secret@db.example.com:3306/mydb",
			expected: 1,
		},
		{
			name:     "mongodb url",
			input:    "mongodb://user:pass@mongo.local:27017/database",
			expected: 1,
		},
		{
			name:     "redis url",
			input:    "redis://user:pass@redis.local:6379",
			expected: 1,
		},
		{
			name:     "no match",
			input:    "http://example.com",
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

func TestPasswordDetector(t *testing.T) {
	detector := NewPasswordDetector()

	tests := []struct {
		name     string
		input    string
		expected int
	}{
		{
			name:     "password with quotes",
			input:    `password = "MySecretPass123"`,
			expected: 1,
		},
		{
			name:     "passwd variant",
			input:    `passwd='AnotherSecret456'`,
			expected: 1,
		},
		{
			name:     "no match short password",
			input:    `password = "short"`,
			expected: 0,
		},
		{
			name:     "no match no quotes",
			input:    "password = noQuotesPassword",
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
