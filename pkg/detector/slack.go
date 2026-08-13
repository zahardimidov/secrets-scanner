package detector

func NewSlackTokenDetector() *RegexDetector {
	return mustRegexDetector(
		"Slack Token",
		[]string{"xoxb", "xoxa", "xoxp", "xoxr", "xoxs", "slack"},
		`xox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24,32}`,
	)
}
