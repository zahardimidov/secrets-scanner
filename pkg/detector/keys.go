package detector

func NewPrivateKeyDetector() *RegexDetector {
	return mustRegexDetector(
		"Private Key",
		[]string{"BEGIN", "PRIVATE KEY"},
		`-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----`,
	)
}
