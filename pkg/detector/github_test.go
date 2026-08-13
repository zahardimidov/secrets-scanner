package detector

import (
	"testing"
)

func TestGitHubTokenDetector(t *testing.T) {
	detector := NewGitHubTokenDetector()

	tests := []struct {
		name     string
		input    string
		expected int
	}{
		{
			name:     "valid github pat",
			input:    "github_token = ghp_1234567890abcdefghijklmnopqrstuvwxyz",
			expected: 1,
		},
		{
			name:     "valid github oauth",
			input:    "GITHUB_TOKEN=gho_1234567890abcdefghijklmnopqrstuvwxyz",
			expected: 1,
		},
		{
			name:     "no match",
			input:    "some text",
			expected: 0,
		},
		{
			name:     "github app token",
			input:    "gh_token=ghs_1234567890abcdefghijklmnopqrstuvwxyz",
			expected: 1,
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

func TestGitHubDetectorKeywords(t *testing.T) {
	detector := NewGitHubTokenDetector()
	keywords := detector.Keywords()

	if len(keywords) == 0 {
		t.Error("expected keywords, got none")
	}
}
