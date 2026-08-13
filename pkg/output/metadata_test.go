package output

import (
	"strings"
	"testing"
)

func TestRiskForType(t *testing.T) {
	tests := []struct {
		typeName string
		want     string
	}{
		{"AWS Access Key", RiskMedium},
		{"AWS Secret Key", RiskHigh},
		{"Password", RiskHigh},
		{"Generic API Key", RiskLow},
		{"Unknown Type", RiskLow},
	}
	for _, tt := range tests {
		t.Run(tt.typeName, func(t *testing.T) {
			got := RiskForType(tt.typeName)
			if got != tt.want {
				t.Errorf("RiskForType(%q) = %q, want %q", tt.typeName, got, tt.want)
			}
		})
	}
}

func TestRiskLabel(t *testing.T) {
	tests := []struct {
		risk string
		want string
	}{
		{RiskHigh, "Высокий"},
		{RiskMedium, "Средний"},
		{RiskLow, "Низкий"},
		{"", "Низкий"},
		{"unknown", "Низкий"},
	}
	for _, tt := range tests {
		t.Run(tt.risk, func(t *testing.T) {
			got := RiskLabel(tt.risk)
			if got != tt.want {
				t.Errorf("RiskLabel(%q) = %q, want %q", tt.risk, got, tt.want)
			}
		})
	}
}

func TestRemediationForType(t *testing.T) {
	got := RemediationForType("AWS Access Key")
	if got == "" {
		t.Error("RemediationForType should return non-empty for known type")
	}
	if !strings.Contains(got, "AWS") {
		t.Error("remediation for AWS should mention AWS")
	}

	unknown := RemediationForType("Unknown Type XYZ")
	if unknown == "" {
		t.Error("RemediationForType should return default for unknown type")
	}
	if !strings.Contains(unknown, "переменные окружения") {
		t.Error("default remediation should mention env or secrets")
	}
}
