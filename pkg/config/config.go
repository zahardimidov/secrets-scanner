package config

import (
	"os"
	"regexp"

	"gopkg.in/yaml.v3"
)

type File struct {
	MinEntropy      float64          `yaml:"min_entropy"`
	Ignore          []string         `yaml:"ignore"`
	UseGitignore    bool             `yaml:"use_gitignore"`
	ExcludeSecret   []ExcludeRule    `yaml:"exclude_secrets"`
	Disable         []string         `yaml:"disable"`
	CustomDetectors []CustomDetector `yaml:"custom_detectors"`
}

type CustomDetector struct {
	Type     string   `yaml:"type"`
	Keywords []string `yaml:"keywords"`
	Pattern  string   `yaml:"pattern"`
}

type ExcludeRule struct {
	Type         string `yaml:"type"`
	ValuePattern string `yaml:"value_pattern"`
}

func Load(path string) (*File, error) {
	if path == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f File
	if err := yaml.Unmarshal(data, &f); err != nil {
		return nil, err
	}
	return &f, nil
}

type CompiledExclude struct {
	rules []compiledRule
}

type compiledRule struct {
	typeMatch string
	valueRe   *regexp.Regexp
}

func CompileExclude(rules []ExcludeRule) (*CompiledExclude, error) {
	c := &CompiledExclude{}
	for _, r := range rules {
		var valueRe *regexp.Regexp
		if r.ValuePattern != "" {
			var err error
			valueRe, err = regexp.Compile(r.ValuePattern)
			if err != nil {
				return nil, err
			}
		}
		c.rules = append(c.rules, compiledRule{typeMatch: r.Type, valueRe: valueRe})
	}
	return c, nil
}

func (c *CompiledExclude) MatchResult(typeName, secretValue string) bool {
	if c == nil {
		return false
	}
	for _, r := range c.rules {
		if r.typeMatch != "" && typeName == r.typeMatch {
			return true
		}
		if r.valueRe != nil && r.valueRe.MatchString(secretValue) {
			return true
		}
	}
	return false
}
