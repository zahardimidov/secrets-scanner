package detector

import (
	"testing"
)

func TestRegistry(t *testing.T) {
	t.Run("new registry is empty", func(t *testing.T) {
		r := NewRegistry()
		if len(r.All()) != 0 {
			t.Errorf("expected empty registry, got %d detectors", len(r.All()))
		}
	})

	t.Run("register detector", func(t *testing.T) {
		r := NewRegistry()
		d := NewAWSKeyDetector()
		r.Register(d)

		if len(r.All()) != 1 {
			t.Errorf("expected 1 detector, got %d", len(r.All()))
		}
	})

	t.Run("register multiple detectors", func(t *testing.T) {
		r := NewRegistry()
		r.Register(NewAWSKeyDetector())
		r.Register(NewGitHubTokenDetector())
		r.Register(NewSlackTokenDetector())

		if len(r.All()) != 3 {
			t.Errorf("expected 3 detectors, got %d", len(r.All()))
		}
	})
}

func TestDefaultRegistry(t *testing.T) {
	r := DefaultRegistry()

	if len(r.All()) == 0 {
		t.Error("expected default registry to have detectors")
	}

	expectedCount := 11
	if len(r.All()) != expectedCount {
		t.Errorf("expected %d detectors in default registry, got %d", expectedCount, len(r.All()))
	}

	detectorTypes := make(map[string]bool)
	for _, d := range r.All() {
		detectorTypes[d.Type()] = true
	}

	expectedTypes := []string{
		"AWS Access Key",
		"AWS Secret Key",
		"GitHub Token",
		"Private Key",
		"Slack Token",
		"Google API Key",
		"JWT Token",
		"Generic API Key",
		"Database Connection String",
		"Password",
		"Base64 Encoded Secret",
	}

	for _, expectedType := range expectedTypes {
		if !detectorTypes[expectedType] {
			t.Errorf("expected detector type '%s' not found", expectedType)
		}
	}
}

func TestDetectorInterface(t *testing.T) {
	detectors := []Detector{
		NewAWSKeyDetector(),
		NewAWSSecretDetector(),
		NewGitHubTokenDetector(),
		NewSlackTokenDetector(),
		NewJWTDetector(),
		NewPrivateKeyDetector(),
		NewGoogleAPIKeyDetector(),
		NewGenericAPIKeyDetector(),
		NewDatabaseURLDetector(),
		NewPasswordDetector(),
		NewBase64SecretDetector(),
	}

	for _, d := range detectors {
		t.Run(d.Type(), func(t *testing.T) {
			if len(d.Keywords()) == 0 {
				t.Error("detector should have keywords")
			}

			if d.Type() == "" {
				t.Error("detector should have a type")
			}

			matches := d.Detect([]byte("test data"))
			if len(matches) != 0 {
				t.Errorf("expected no matches on unrelated text, got %v", matches)
			}
		})
	}
}
