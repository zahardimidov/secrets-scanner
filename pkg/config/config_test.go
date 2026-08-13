package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoad(t *testing.T) {
	empty, err := Load("")
	if err != nil {
		t.Fatalf("Load empty path: %v", err)
	}
	if empty != nil {
		t.Error("Load(\"\") should return nil config")
	}

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	content := `
min_entropy: 4
ignore:
  - .git/
  - "*.log"
use_gitignore: true
exclude_secrets:
  - type: "Generic API Key"
  - value_pattern: "^(test|example)"
`
	if err := os.WriteFile(cfgPath, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	f, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if f.MinEntropy != 4 {
		t.Errorf("MinEntropy: got %v", f.MinEntropy)
	}
	if len(f.Ignore) != 2 {
		t.Errorf("Ignore: got %d items", len(f.Ignore))
	}
	if !f.UseGitignore {
		t.Error("UseGitignore: expected true")
	}
	if len(f.ExcludeSecret) != 2 {
		t.Errorf("ExcludeSecret: got %d items", len(f.ExcludeSecret))
	}
}

func TestLoad_FileNotExist(t *testing.T) {
	_, err := Load(filepath.Join(t.TempDir(), "nonexistent.yaml"))
	if err == nil {
		t.Error("Load nonexistent file should return error")
	}
}

func TestCompileExclude_InvalidRegex(t *testing.T) {
	_, err := CompileExclude([]ExcludeRule{{ValuePattern: `[invalid(regex`}})
	if err == nil {
		t.Error("CompileExclude with invalid regex should return error")
	}
}

func TestCompileExclude_MatchResult(t *testing.T) {
	rules := []ExcludeRule{
		{Type: "Generic API Key"},
		{ValuePattern: "^(test|example)"},
	}
	c, err := CompileExclude(rules)
	if err != nil {
		t.Fatal(err)
	}

	if c.MatchResult("AWS Access Key", "AKIAXXX") {
		t.Error("should not match AWS")
	}
	if !c.MatchResult("Generic API Key", "anything") {
		t.Error("should match by type")
	}
	if !c.MatchResult("Password", "test123") {
		t.Error("should match by value_pattern")
	}
	if !c.MatchResult("Password", "example_secret") {
		t.Error("should match by value_pattern")
	}
}

func TestCompileExclude_MatchResult_NilReceiver(t *testing.T) {
	var c *CompiledExclude
	if c.MatchResult("Any", "value") {
		t.Error("nil receiver should not match")
	}
}
