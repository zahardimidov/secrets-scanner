package detector

import (
	"testing"
)

func TestNewRegexDetector(t *testing.T) {
	d, err := NewRegexDetector("Test", []string{"key"}, `sk_live_[a-zA-Z0-9]+`)
	if err != nil {
		t.Fatalf("NewRegexDetector: %v", err)
	}
	if d.Type() != "Test" {
		t.Errorf("Type() = %q, want Test", d.Type())
	}
	kw := d.Keywords()
	if len(kw) != 1 || kw[0] != "key" {
		t.Errorf("Keywords() = %v, want [key]", kw)
	}
}

func TestNewRegexDetector_InvalidPattern(t *testing.T) {
	_, err := NewRegexDetector("Test", nil, `[invalid`)
	if err == nil {
		t.Error("expected error for invalid regex")
	}
}

func TestRegexDetector_Detect_FullMatch(t *testing.T) {
	d, err := NewRegexDetector("Stripe", []string{"stripe"}, `sk_live_[a-zA-Z0-9]{24,}`)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("key = sk_live_abcdefghij1234567890ABCD")
	matches := d.Detect(data)
	if len(matches) != 1 {
		t.Fatalf("expected 1 match, got %d", len(matches))
	}
	if matches[0].Value != "sk_live_abcdefghij1234567890ABCD" {
		t.Errorf("Value = %q", matches[0].Value)
	}
}

func TestRegexDetector_Detect_CaptureGroup(t *testing.T) {
	d, err := NewRegexDetector("API", []string{"api"}, `api_key\s*=\s*["']?([a-zA-Z0-9]{32})["']?`)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte(`api_key = "deadbeefdeadbeefdeadbeefdeadbeef"`)
	matches := d.Detect(data)
	if len(matches) != 1 {
		t.Fatalf("expected 1 match, got %d", len(matches))
	}
	if matches[0].Value != "deadbeefdeadbeefdeadbeefdeadbeef" {
		t.Errorf("Value = %q (expected captured group)", matches[0].Value)
	}
}

func TestRegexDetector_Detect_NoMatch(t *testing.T) {
	d, err := NewRegexDetector("X", []string{"x"}, `sk_live_[a-z]+`)
	if err != nil {
		t.Fatal(err)
	}
	matches := d.Detect([]byte("no secret here"))
	if matches != nil {
		t.Errorf("expected nil, got %v", matches)
	}
}

func TestDefaultDetectors(t *testing.T) {
	list := DefaultDetectors()
	if len(list) != 11 {
		t.Errorf("expected 11 default detectors, got %d", len(list))
	}
	seen := make(map[string]bool)
	for _, d := range list {
		if seen[d.Type()] {
			t.Errorf("duplicate type %q", d.Type())
		}
		seen[d.Type()] = true
		if len(d.Keywords()) == 0 {
			t.Errorf("detector %q has no keywords", d.Type())
		}
	}
}

func TestRegistryFromDefaults_Disable(t *testing.T) {
	r := RegistryFromDefaults([]string{"Generic API Key"}, nil)
	all := r.All()
	types := make(map[string]bool)
	for _, d := range all {
		types[d.Type()] = true
	}
	if types["Generic API Key"] {
		t.Error("Generic API Key should be disabled")
	}
	if !types["AWS Access Key"] {
		t.Error("AWS Access Key should be present")
	}
	if len(all) != 10 {
		t.Errorf("expected 10 detectors after disabling one, got %d", len(all))
	}
}

func TestRegistryFromDefaults_Custom(t *testing.T) {
	custom, err := NewRegexDetector("Custom", []string{"custom"}, `custom_[a-z]+`)
	if err != nil {
		t.Fatal(err)
	}
	r := RegistryFromDefaults(nil, []Detector{custom})
	all := r.All()
	var found bool
	for _, d := range all {
		if d.Type() == "Custom" {
			found = true
			break
		}
	}
	if !found {
		t.Error("custom detector should be registered")
	}
	if len(all) != 12 {
		t.Errorf("expected 12 detectors (11 default + 1 custom), got %d", len(all))
	}
}
