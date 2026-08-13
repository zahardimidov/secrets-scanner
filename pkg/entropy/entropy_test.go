package entropy

import (
	"math"
	"testing"
)

func TestShannonEntropy(t *testing.T) {
	tests := []struct {
		name string
		s    string
		want float64
	}{
		{"empty", "", 0},
		{"single char", "a", 0},
		{"same chars", "aaaa", 0},
		{"two symbols equal", "abab", 1},
		{"four symbols equal", "abcd", 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ShannonEntropy(tt.s)
			if math.Abs(got-tt.want) > 1e-9 {
				t.Errorf("ShannonEntropy(%q) = %v, want %v", tt.s, got, tt.want)
			}
		})
	}
}
