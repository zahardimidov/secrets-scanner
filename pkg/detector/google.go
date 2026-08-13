package detector

func NewGoogleAPIKeyDetector() *RegexDetector {
	return mustRegexDetector(
		"Google API Key",
		[]string{"google", "gcp", "api_key", "apikey"},
		`(?i)(?:google|gcp)[_\-\s]*(?:api[_\-\s]?key)?[_\-\s]*[:=]\s*['"]?([A-Za-z0-9_\-]{39})['"]?`,
	)
}
