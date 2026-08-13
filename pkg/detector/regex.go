package detector

import "regexp"

type RegexDetector struct {
	typeName string
	keywords []string
	pattern  *regexp.Regexp
}

func NewRegexDetector(typeName string, keywords []string, pattern string) (*RegexDetector, error) {
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, err
	}
	return &RegexDetector{typeName: typeName, keywords: keywords, pattern: re}, nil
}

// mustRegexDetector builds a RegexDetector from a pattern known at compile time
// to be valid, mirroring regexp.MustCompile for the built-in detectors below.
func mustRegexDetector(typeName string, keywords []string, pattern string) *RegexDetector {
	d, err := NewRegexDetector(typeName, keywords, pattern)
	if err != nil {
		panic(err)
	}
	return d
}

func (d *RegexDetector) Type() string {
	return d.typeName
}

func (d *RegexDetector) Keywords() []string {
	return d.keywords
}

func (d *RegexDetector) Detect(data []byte) []Match {
	matches := d.pattern.FindAllSubmatchIndex(data, -1)
	if len(matches) == 0 {
		return nil
	}
	result := make([]Match, 0, len(matches))
	for _, m := range matches {
		if len(m) >= 4 {
			result = append(result, Match{Value: string(data[m[2]:m[3]]), Offset: m[2]})
		} else if len(m) >= 2 {
			result = append(result, Match{Value: string(data[m[0]:m[1]]), Offset: m[0]})
		}
	}
	return result
}

func DefaultDetectors() []Detector {
	return []Detector{
		NewAWSKeyDetector(),
		NewAWSSecretDetector(),
		NewGitHubTokenDetector(),
		NewPrivateKeyDetector(),
		NewSlackTokenDetector(),
		NewGoogleAPIKeyDetector(),
		NewJWTDetector(),
		NewGenericAPIKeyDetector(),
		NewDatabaseURLDetector(),
		NewPasswordDetector(),
		NewBase64SecretDetector(),
	}
}

func sliceContains(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

func RegistryFromDefaults(disable []string, custom []Detector) *Registry {
	r := NewRegistry()
	for _, d := range DefaultDetectors() {
		if !sliceContains(disable, d.Type()) {
			r.Register(d)
		}
	}
	for _, d := range custom {
		r.Register(d)
	}
	return r
}
