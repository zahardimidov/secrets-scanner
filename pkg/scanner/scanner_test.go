package scanner

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"secret-scanner/pkg/detector"
)

func TestScannerNew(t *testing.T) {
	registry := detector.DefaultRegistry()
	config := Config{
		Workers:      4,
		SkipBinaries: true,
	}

	s := New(registry, config)

	if s == nil {
		t.Fatal("expected scanner, got nil")
	}

	if s.config.Workers != 4 {
		t.Errorf("expected 4 workers, got %d", s.config.Workers)
	}
}

func TestScanFile(t *testing.T) {
	tmpDir := t.TempDir()
	testFile := filepath.Join(tmpDir, "test.txt")

	content := `
aws_access_key_id = AKIAIOSFODNN7EXAMPLE
github_token = ghp_1234567890abcdefghijklmnopqrstuvwxyz
`
	if err := os.WriteFile(testFile, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	registry := detector.DefaultRegistry()
	config := Config{Workers: 1, SkipBinaries: true}
	s := New(registry, config)

	results, err := s.scanFile(testFile)
	if err != nil {
		t.Fatalf("scanFile failed: %v", err)
	}

	if len(results) < 2 {
		t.Errorf("expected at least 2 results, got %d", len(results))
	}

	foundAWS := false
	foundGitHub := false
	for _, r := range results {
		if r.Type == "AWS Access Key" {
			foundAWS = true
		}
		if r.Type == "GitHub Token" {
			foundGitHub = true
		}
	}

	if !foundAWS {
		t.Error("expected to find AWS key")
	}
	if !foundGitHub {
		t.Error("expected to find GitHub token")
	}
}

func TestScanDirectory(t *testing.T) {
	tmpDir := t.TempDir()

	file1 := filepath.Join(tmpDir, "file1.txt")
	file2 := filepath.Join(tmpDir, "file2.txt")

	content1 := "aws_access_key_id = AKIAIOSFODNN7EXAMPLE"
	content2 := "slack_token = xoxb-1234567890-1234567890-abcdefghijklmnopqrstuvwx"

	if err := os.WriteFile(file1, []byte(content1), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file2, []byte(content2), 0644); err != nil {
		t.Fatal(err)
	}

	registry := detector.DefaultRegistry()
	config := Config{Workers: 2, SkipBinaries: true}
	s := New(registry, config)

	ctx := context.Background()
	results, err := s.Scan(ctx, tmpDir)
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}

	if len(results) < 2 {
		t.Errorf("expected at least 2 results, got %d", len(results))
	}
}

func TestScanWithContext(t *testing.T) {
	tmpDir := t.TempDir()
	testFile := filepath.Join(tmpDir, "test.txt")

	content := "aws_access_key_id = AKIAIOSFODNN7EXAMPLE"
	if err := os.WriteFile(testFile, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	registry := detector.DefaultRegistry()
	config := Config{Workers: 1, SkipBinaries: true}
	s := New(registry, config)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := s.Scan(ctx, tmpDir)
	if err != context.Canceled {
		t.Errorf("expected context.Canceled error, got %v", err)
	}
}

func TestIsBinary(t *testing.T) {
	tmpDir := t.TempDir()

	textFile := filepath.Join(tmpDir, "text.txt")
	binaryFile := filepath.Join(tmpDir, "binary.bin")

	if err := os.WriteFile(textFile, []byte("hello world"), 0644); err != nil {
		t.Fatal(err)
	}

	binaryContent := make([]byte, 100)
	binaryContent[50] = 0
	if err := os.WriteFile(binaryFile, binaryContent, 0644); err != nil {
		t.Fatal(err)
	}

	registry := detector.DefaultRegistry()
	config := Config{Workers: 1, SkipBinaries: true}
	s := New(registry, config)

	if s.isBinary(textFile) {
		t.Error("text file detected as binary")
	}

	if !s.isBinary(binaryFile) {
		t.Error("binary file not detected as binary")
	}
}

func TestSkipBinariesConfig(t *testing.T) {
	tmpDir := t.TempDir()
	binaryFile := filepath.Join(tmpDir, "binary.bin")

	binaryContent := make([]byte, 100)
	binaryContent[50] = 0
	if err := os.WriteFile(binaryFile, binaryContent, 0644); err != nil {
		t.Fatal(err)
	}

	registry := detector.DefaultRegistry()

	t.Run("skip binaries enabled", func(t *testing.T) {
		config := Config{Workers: 1, SkipBinaries: true}
		s := New(registry, config)

		if !s.isBinary(binaryFile) {
			t.Error("expected binary detection")
		}
	})

	t.Run("skip binaries disabled", func(t *testing.T) {
		config := Config{Workers: 1, SkipBinaries: false}
		s := New(registry, config)

		if s.isBinary(binaryFile) {
			t.Error("should not detect binary when disabled")
		}
	})
}

func TestScanWithSkipPath(t *testing.T) {
	tmpDir := t.TempDir()
	subDir := filepath.Join(tmpDir, "skip_me")
	if err := os.Mkdir(subDir, 0755); err != nil {
		t.Fatal(err)
	}
	secretInSkipped := filepath.Join(subDir, "secret.txt")
	if err := os.WriteFile(secretInSkipped, []byte("aws_access_key_id = AKIAIOSFODNN7EXAMPLE"), 0644); err != nil {
		t.Fatal(err)
	}
	normalFile := filepath.Join(tmpDir, "ok.txt")
	if err := os.WriteFile(normalFile, []byte("aws_access_key_id = AKIAIOSFODNN7EXAMPLE"), 0644); err != nil {
		t.Fatal(err)
	}

	registry := detector.DefaultRegistry()
	skipPath := func(rel string) bool {
		return rel == "skip_me"
	}
	cfg := Config{Workers: 1, SkipBinaries: true, SkipPath: skipPath}
	s := New(registry, cfg)

	results, err := s.Scan(context.Background(), tmpDir)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(results) != 1 {
		t.Errorf("expected 1 result (only from ok.txt), got %d", len(results))
	}
	if len(results) > 0 && results[0].File != normalFile {
		t.Errorf("result file = %s, want %s", results[0].File, normalFile)
	}
}
