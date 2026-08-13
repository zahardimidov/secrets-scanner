package output

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"secret-scanner/pkg/scanner"
)

func TestTextFormatter(t *testing.T) {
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
		formatter := &TextFormatter{Verbose: false}
		var buf bytes.Buffer

		err := formatter.Format(&buf, results)
		if err != nil {
			t.Fatalf("Format failed: %v", err)
		}

		output := buf.String()

		if !strings.Contains(output, "Найдено секретов") {
			t.Error("expected count in output")
		}

		if !strings.Contains(output, "test.txt") {
			t.Error("expected file name in output")
		}

		if !strings.Contains(output, "AKIAIOSFODNN7EXAMPLE") {
			t.Error("expected secret value in output")
		}
	})

	t.Run("format with no results", func(t *testing.T) {
		formatter := &TextFormatter{Verbose: false}
		var buf bytes.Buffer

		err := formatter.Format(&buf, []scanner.Result{})
		if err != nil {
			t.Fatalf("Format failed: %v", err)
		}

		output := buf.String()

		if !strings.Contains(output, "Секреты не найдены") {
			t.Error("expected 'no secrets found' message")
		}
	})
}

func TestJSONFormatter(t *testing.T) {
	results := []scanner.Result{
		{
			File:   "test.txt",
			Line:   10,
			Type:   "AWS Access Key",
			Secret: "AKIAIOSFODNN7EXAMPLE",
		},
	}

	t.Run("format json", func(t *testing.T) {
		formatter := &JSONFormatter{}
		var buf bytes.Buffer

		err := formatter.Format(&buf, results)
		if err != nil {
			t.Fatalf("Format failed: %v", err)
		}

		var decoded []struct {
			File        string  `json:"file"`
			Line        int     `json:"line"`
			Type        string  `json:"type"`
			Risk        string  `json:"risk"`
			Secret      string  `json:"secret"`
			Entropy     float64 `json:"entropy"`
			Remediation string  `json:"remediation"`
		}
		if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
			t.Fatalf("failed to decode JSON: %v", err)
		}

		if len(decoded) != 1 {
			t.Errorf("expected 1 result, got %d", len(decoded))
		}

		if decoded[0].File != "test.txt" {
			t.Errorf("expected file 'test.txt', got '%s'", decoded[0].File)
		}

		if decoded[0].Line != 10 {
			t.Errorf("expected line 10, got %d", decoded[0].Line)
		}

		if decoded[0].Type != "AWS Access Key" {
			t.Errorf("expected type 'AWS Access Key', got '%s'", decoded[0].Type)
		}

		if decoded[0].Risk == "" {
			t.Error("expected risk field to be set in JSON output")
		}

		if decoded[0].Remediation == "" {
			t.Error("expected remediation field to be set in JSON output")
		}
	})

	t.Run("format empty json", func(t *testing.T) {
		formatter := &JSONFormatter{}
		var buf bytes.Buffer

		err := formatter.Format(&buf, []scanner.Result{})
		if err != nil {
			t.Fatalf("Format failed: %v", err)
		}

		var decoded []json.RawMessage
		if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
			t.Fatalf("failed to decode JSON: %v", err)
		}

		if len(decoded) != 0 {
			t.Errorf("expected 0 results, got %d", len(decoded))
		}
	})
}

func TestFormatterInterface(t *testing.T) {
	results := []scanner.Result{
		{File: "test.txt", Line: 1, Type: "Test", Secret: "secret"},
	}

	formatters := []Formatter{
		&TextFormatter{},
		&JSONFormatter{},
	}

	for _, formatter := range formatters {
		var buf bytes.Buffer
		err := formatter.Format(&buf, results)
		if err != nil {
			t.Errorf("formatter failed: %v", err)
		}

		if buf.Len() == 0 {
			t.Error("expected output, got empty buffer")
		}
	}
}
