package output

import (
	"bytes"
	"strings"
	"testing"

	"secret-scanner/pkg/scanner"
)

func TestHTMLFormatter(t *testing.T) {
	results := []scanner.Result{
		{
			File:   "test.txt",
			Line:   10,
			Type:   "AWS Access Key",
			Secret: "AKIAIOSFODNN7EXAMPLE",
		},
		{
			File:   "config.py",
			Line:   25,
			Type:   "GitHub Token",
			Secret: "ghp_1234567890abcdefghijklmnopqrstuvwxyz",
		},
	}

	t.Run("format with results", func(t *testing.T) {
		formatter := &HTMLFormatter{}
		var buf bytes.Buffer

		err := formatter.Format(&buf, results)
		if err != nil {
			t.Fatalf("Format failed: %v", err)
		}

		output := buf.String()

		if !strings.Contains(output, "<!DOCTYPE html>") {
			t.Error("expected HTML doctype")
		}

		if !strings.Contains(output, "Сканер секретов") {
			t.Error("expected title in output")
		}

		if !strings.Contains(output, "Всего секретов") {
			t.Error("expected stats in output")
		}

		if !strings.Contains(output, "test.txt") {
			t.Error("expected file name in output")
		}

		if !strings.Contains(output, "AWS Access Key") {
			t.Error("expected secret type in output")
		}

		if !strings.Contains(output, "AKIAIOSFODNN7EXAMPLE") {
			t.Error("expected secret value in output")
		}

		if !strings.Contains(output, "</html>") {
			t.Error("expected closing html tag")
		}
	})

	t.Run("format with no results", func(t *testing.T) {
		formatter := &HTMLFormatter{}
		var buf bytes.Buffer

		err := formatter.Format(&buf, []scanner.Result{})
		if err != nil {
			t.Fatalf("Format failed: %v", err)
		}

		output := buf.String()

		if !strings.Contains(output, "Секреты не найдены") {
			t.Error("expected 'no secrets found' message")
		}

		if !strings.Contains(output, "<!DOCTYPE html>") {
			t.Error("expected HTML doctype")
		}
	})

	t.Run("html escaping", func(t *testing.T) {
		formatter := &HTMLFormatter{}
		var buf bytes.Buffer

		results := []scanner.Result{
			{
				File:   "<script>alert('xss')</script>",
				Line:   1,
				Type:   "Test <b>Type</b>",
				Secret: "<script>",
			},
		}

		err := formatter.Format(&buf, results)
		if err != nil {
			t.Fatalf("Format failed: %v", err)
		}

		output := buf.String()

		if strings.Contains(output, "<script>alert") {
			t.Error("HTML should be escaped")
		}

		if !strings.Contains(output, "&lt;script&gt;") {
			t.Error("expected escaped HTML entities")
		}
	})
}

func TestBadgeClassForType(t *testing.T) {
	tests := []struct {
		secretType string
		expected   string
	}{
		{"AWS Access Key", "aws"},
		{"AWS Secret Key", "aws"},
		{"GitHub Token", "github"},
		{"Slack Token", "slack"},
		{"Private Key", "key"},
		{"Database Connection String", "db"},
		{"JWT Token", "jwt"},
		{"Google API Key", "google"},
		{"Password", "password"},
		{"Generic API Key", "generic"},
		{"Base64 Encoded Secret", "generic"},
		{"Unknown Type", "generic"},
	}

	for _, tt := range tests {
		t.Run(tt.secretType, func(t *testing.T) {
			result := BadgeClassForType(tt.secretType)
			if result != tt.expected {
				t.Errorf("expected %s, got %s", tt.expected, result)
			}
		})
	}
}
