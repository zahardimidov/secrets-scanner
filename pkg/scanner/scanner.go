package scanner

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	ahocorasick "github.com/BobuSumisu/aho-corasick"
	"golang.org/x/sync/errgroup"
	"secret-scanner/pkg/detector"
	"secret-scanner/pkg/entropy"
)

type Config struct {
	Workers      int
	SkipBinaries bool
	SkipPath     func(relPath string) bool
}

type Scanner struct {
	registry  *detector.Registry
	prefilter *ahocorasick.Trie
	keywords  map[string][]int
	config    Config
}

func New(registry *detector.Registry, config Config) *Scanner {
	detectors := registry.All()

	var keywords []string
	keywordMap := make(map[string][]int)

	for i, d := range detectors {
		for _, kw := range d.Keywords() {
			kwLower := strings.ToLower(kw)
			keywords = append(keywords, kwLower)
			keywordMap[kwLower] = append(keywordMap[kwLower], i)
		}
	}

	trie := ahocorasick.NewTrieBuilder().AddStrings(keywords).Build()

	return &Scanner{
		registry:  registry,
		prefilter: trie,
		keywords:  keywordMap,
		config:    config,
	}
}

func (s *Scanner) Scan(ctx context.Context, path string) ([]Result, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}

	if info.IsDir() {
		return s.scanDirectory(ctx, path)
	}
	return s.scanFile(path)
}

func (s *Scanner) scanDirectory(ctx context.Context, path string) ([]Result, error) {
	var (
		mu      sync.Mutex
		results []Result
	)

	fileChan := make(chan string, 100)
	g, ctx := errgroup.WithContext(ctx)

	for i := 0; i < s.config.Workers; i++ {
		g.Go(func() error {
			for {
				select {
				case <-ctx.Done():
					return ctx.Err()
				case file, ok := <-fileChan:
					if !ok {
						return nil
					}
					fileResults, err := s.scanFile(file)
					if err == nil {
						mu.Lock()
						results = append(results, fileResults...)
						mu.Unlock()
					}
				}
			}
		})
	}

	walkErr := filepath.Walk(path, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		rel, relErr := filepath.Rel(path, p)
		if relErr != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		if relSlash == "." {
			relSlash = ""
		}
		if s.config.SkipPath != nil && s.config.SkipPath(relSlash) {
			if info.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}

		if !info.IsDir() && !s.isBinary(p) {
			fileChan <- p
		}
		return nil
	})

	close(fileChan)

	if err := g.Wait(); err != nil && err != context.Canceled {
		return results, err
	}

	return results, walkErr
}

func (s *Scanner) scanFile(path string) ([]Result, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var results []Result
	scanner := bufio.NewScanner(file)
	lineNum := 0

	for scanner.Scan() {
		lineNum++
		line := scanner.Bytes()
		lineLower := bytes.ToLower(line)

		matches := s.prefilter.Match(lineLower)
		if len(matches) == 0 {
			continue
		}

		detectorSet := make(map[int]bool)
		for _, match := range matches {
			keyword := match.MatchString()
			for _, detectorIdx := range s.keywords[keyword] {
				detectorSet[detectorIdx] = true
			}
		}

		detectors := s.registry.All()
		for detectorIdx := range detectorSet {
			d := detectors[detectorIdx]
			secrets := d.Detect(line)
			for _, secret := range secrets {
				results = append(results, Result{
					File:    path,
					Line:    lineNum,
					Type:    d.Type(),
					Secret:  secret.Value,
					Entropy: entropy.ShannonEntropy(secret.Value),
				})
			}
		}
	}

	if err := scanner.Err(); err != nil {
		return results, err
	}

	return results, nil
}

func (s *Scanner) isBinary(path string) bool {
	if !s.config.SkipBinaries {
		return false
	}

	file, err := os.Open(path)
	if err != nil {
		return false
	}
	defer file.Close()

	buf := make([]byte, 512)
	n, err := file.Read(buf)
	if err != nil && err != io.EOF {
		return false
	}

	for i := 0; i < n; i++ {
		if buf[i] == 0 {
			return true
		}
	}

	return false
}
