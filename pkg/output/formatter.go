package output

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"

	"secret-scanner/pkg/scanner"
)

func RiskOrder(risk string) int {
	switch risk {
	case RiskHigh:
		return 0
	case RiskMedium:
		return 1
	default:
		return 2
	}
}

func riskColor(risk string) string {
	switch risk {
	case RiskHigh:
		return "\033[31m"
	case RiskMedium:
		return "\033[33m"
	default:
		return "\033[32m"
	}
}

type Formatter interface {
	Format(w io.Writer, results []scanner.Result) error
}

type TextFormatter struct {
	Verbose bool
}

func (f *TextFormatter) Format(w io.Writer, results []scanner.Result) error {
	if len(results) == 0 {
		fmt.Fprintln(w, "\033[32m✓\033[0m Секреты не найдены")
		return nil
	}

	sorted := make([]scanner.Result, len(results))
	copy(sorted, results)
	sort.Slice(sorted, func(i, j int) bool {
		ri := RiskOrder(RiskForType(sorted[i].Type))
		rj := RiskOrder(RiskForType(sorted[j].Type))
		if ri != rj {
			return ri < rj
		}
		return sorted[i].Entropy > sorted[j].Entropy
	})

	var high, medium, low int
	for _, r := range sorted {
		switch RiskForType(r.Type) {
		case RiskHigh:
			high++
		case RiskMedium:
			medium++
		default:
			low++
		}
	}

	fmt.Fprintf(w, "\033[1mНайдено секретов:\033[0m \033[31m%d\033[0m\n\n", len(sorted))

	for i, result := range sorted {
		risk := RiskForType(result.Type)
		color := riskColor(risk)
		fmt.Fprintf(w, "\033[36m%s\033[0m\n", result.Type)
		fmt.Fprintf(w, "  Файл:   %s:%d\n", result.File, result.Line)
		fmt.Fprintf(w, "  Риск:   %s%s\033[0m\n", color, RiskLabel(risk))
		fmt.Fprintf(w, "  Секрет: \033[33m%s\033[0m\n", result.Secret)
		if f.Verbose {
			fmt.Fprintf(w, "  Энтропия:     %.2f бит\n", result.Entropy)
			fmt.Fprintf(w, "  Рекомендация: %s\n", RemediationForType(result.Type))
		}
		if i < len(sorted)-1 {
			fmt.Fprintln(w, "")
		}
	}

	fmt.Fprintln(w, "\n────────────────────────────────────────────────────────────")
	fmt.Fprintf(w, "Итого: %d  |  \033[31mВысокий: %d\033[0m  |  \033[33mСредний: %d\033[0m  |  \033[32mНизкий: %d\033[0m\n",
		len(sorted), high, medium, low)
	return nil
}

type JSONFormatter struct{}

type jsonResult struct {
	File        string  `json:"file"`
	Line        int     `json:"line"`
	Type        string  `json:"type"`
	Risk        string  `json:"risk"`
	Secret      string  `json:"secret"`
	Entropy     float64 `json:"entropy"`
	Remediation string  `json:"remediation"`
}

func (f *JSONFormatter) Format(w io.Writer, results []scanner.Result) error {
	out := make([]jsonResult, len(results))
	for i, r := range results {
		out[i] = jsonResult{
			File:        r.File,
			Line:        r.Line,
			Type:        r.Type,
			Risk:        RiskForType(r.Type),
			Secret:      r.Secret,
			Entropy:     r.Entropy,
			Remediation: RemediationForType(r.Type),
		}
	}
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(out)
}
