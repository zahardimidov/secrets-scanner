package detector

import (
	"testing"
)

func TestAWSKeyDetector(t *testing.T) {
	detector := NewAWSKeyDetector()

	tests := []struct {
		name     string
		input    string
		expected int
	}{
		{
			name:     "valid aws key",
			input:    "aws_access_key_id = AKIAIOSFODNN7EXAMPLE",
			expected: 1,
		},
		{
			name:     "valid aws key uppercase",
			input:    "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
			expected: 1,
		},
		{
			name:     "no match",
			input:    "some random text",
			expected: 0,
		},
		{
			name:     "case insensitive",
			input:    "Aws_Access_Key_Id = AKIAIOSFODNN7EXAMPLE",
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

func TestAWSSecretDetector(t *testing.T) {
	detector := NewAWSSecretDetector()

	tests := []struct {
		name     string
		input    string
		expected int
	}{
		{
			name:     "valid secret",
			input:    "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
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

func TestAWSDetectorKeywords(t *testing.T) {
	detector := NewAWSKeyDetector()
	keywords := detector.Keywords()

	if len(keywords) == 0 {
		t.Error("expected keywords, got none")
	}

	expectedKeywords := map[string]bool{
		"aws":    true,
		"amazon": true,
		"AKIA":   true,
	}

	for _, kw := range keywords {
		if !expectedKeywords[kw] {
			t.Errorf("unexpected keyword: %s", kw)
		}
	}
}

func TestAWSDetectorType(t *testing.T) {
	detector := NewAWSKeyDetector()
	if detector.Type() != "AWS Access Key" {
		t.Errorf("expected 'AWS Access Key', got '%s'", detector.Type())
	}

	secretDetector := NewAWSSecretDetector()
	if secretDetector.Type() != "AWS Secret Key" {
		t.Errorf("expected 'AWS Secret Key', got '%s'", secretDetector.Type())
	}
}
