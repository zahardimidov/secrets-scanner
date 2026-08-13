package detector

func NewJWTDetector() *RegexDetector {
	return mustRegexDetector(
		"JWT Token",
		[]string{"eyJ", "jwt", "token"},
		`eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`,
	)
}
