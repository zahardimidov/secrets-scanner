package detector

func NewGitHubTokenDetector() *RegexDetector {
	return mustRegexDetector(
		"GitHub Token",
		[]string{"github", "ghp_", "gho_", "ghu_", "ghs_", "ghr_"},
		`(?i)(?:github|gh)[_\-\s]*(?:token|pat|key)?[_\-\s]*[:=]\s*['"]?(ghp_[a-zA-Z0-9]{36}|gho_[a-zA-Z0-9]{36}|ghu_[a-zA-Z0-9]{36}|ghs_[a-zA-Z0-9]{36}|ghr_[a-zA-Z0-9]{36})['"]?`,
	)
}
