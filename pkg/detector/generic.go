package detector

func NewGenericAPIKeyDetector() *RegexDetector {
	return mustRegexDetector(
		"Generic API Key",
		[]string{"api_key", "apikey", "api-key", "access_token"},
		`(?i)(?:api[_\-\s]?key|apikey|access[_\-\s]?token)[_\-\s]*[:=]\s*['"]?([a-zA-Z0-9_\-]{32,})['"]?`,
	)
}

func NewDatabaseURLDetector() *RegexDetector {
	return mustRegexDetector(
		"Database Connection String",
		[]string{"postgres://", "mysql://", "mongodb://", "redis://"},
		`(?i)(?:postgres|mysql|mongodb|redis)://[a-zA-Z0-9_\-]+:[a-zA-Z0-9_\-@!#$%^&*()+=]+@[a-zA-Z0-9_\-.:]+(?:/[a-zA-Z0-9_\-]+)?`,
	)
}

func NewPasswordDetector() *RegexDetector {
	return mustRegexDetector(
		"Password",
		[]string{"password", "passwd", "pwd"},
		`(?i)(?:password|passwd|pwd)[_\-\s]*[:=]\s*['"]([^'"]{8,})['"]`,
	)
}
