package detector

import (
	"regexp"

	"secret-scanner/pkg/entropy"
)

// Base64SecretDetector находит base64-закодированные строки высокой энтропии
// в контексте присвоений (после = или :), типичных для хранения секретов.
type Base64SecretDetector struct {
	pattern *regexp.Regexp
}

func NewBase64SecretDetector() *Base64SecretDetector {
	return &Base64SecretDetector{
		// Ищем base64-строку длиной 24+ символов после = или : (с опциональными кавычками)
		pattern: regexp.MustCompile(`(?i)(?:=|:)\s*['"]?([A-Za-z0-9+/]{24,}={0,2})['"]?`),
	}
}

func (d *Base64SecretDetector) Keywords() []string {
	return []string{"base64", "b64", "encoded", "encode"}
}

func (d *Base64SecretDetector) Type() string {
	return "Base64 Encoded Secret"
}

func (d *Base64SecretDetector) Detect(data []byte) []Match {
	matches := d.pattern.FindAllSubmatchIndex(data, -1)
	results := make([]Match, 0, len(matches))
	for _, m := range matches {
		if len(m) < 4 {
			continue
		}
		val := string(data[m[2]:m[3]])
		// Принимаем только строки с энтропией >= 4.0 бит (случайные данные)
		if entropy.ShannonEntropy(val) >= 4.0 {
			results = append(results, Match{Value: val, Offset: m[2]})
		}
	}
	return results
}
