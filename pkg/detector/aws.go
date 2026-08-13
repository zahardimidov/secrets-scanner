package detector

func NewAWSKeyDetector() *RegexDetector {
	return mustRegexDetector(
		"AWS Access Key",
		[]string{"aws", "amazon", "AKIA"},
		`(?i)(?:aws|amazon)(?:[_\-\s])?(?:access[_\-\s]?key[_\-\s]?id)?[_\-\s]*[:=]\s*['"]?([A-Z0-9]{20})['"]?`,
	)
}

func NewAWSSecretDetector() *RegexDetector {
	return mustRegexDetector(
		"AWS Secret Key",
		[]string{"aws", "amazon", "secret"},
		`(?i)(?:aws|amazon)(?:[_\-\s])?(?:secret[_\-\s]?(?:access[_\-\s]?)?key)?[_\-\s]*[:=]\s*['"]?([A-Za-z0-9/+=]{40})['"]?`,
	)
}
