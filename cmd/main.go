package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"github.com/sabhiram/go-gitignore"
	"secret-scanner/pkg/config"
	"secret-scanner/pkg/detector"
	"secret-scanner/pkg/output"
	"secret-scanner/pkg/scanner"
)

type CLI struct {
	JSONOutput   bool
	HTMLOutput   bool
	Verbose      bool
	Workers      int
	SkipBinaries bool
	MinEntropy   float64
	Fail         bool
}

func main() {
	var configPath string
	flag.StringVar(&configPath, "config", "", "Путь к файлу конфигурации (YAML)")

	cli := CLI{}
	flag.BoolVar(&cli.JSONOutput, "json", false, "Вывод в формате JSON")
	flag.BoolVar(&cli.HTMLOutput, "html", false, "Вывод в формате HTML")
	flag.BoolVar(&cli.Verbose, "v", false, "Подробный вывод")
	flag.IntVar(&cli.Workers, "workers", runtime.NumCPU(), "Количество воркеров")
	flag.BoolVar(&cli.SkipBinaries, "skip-binaries", true, "Пропускать бинарные файлы")
	flag.Float64Var(&cli.MinEntropy, "min-entropy", 0, "Показывать только секреты с энтропией не ниже указанной (бит)")
	flag.BoolVar(&cli.Fail, "fail", false, "Выход с кодом 1 если найдены секреты (для CI/CD и git hooks)")
	flag.Parse()

	if flag.NArg() < 1 {
		printUsage()
		os.Exit(1)
	}

	if flag.Arg(0) == "install-hook" {
		if err := installHook(); err != nil {
			fmt.Fprintf(os.Stderr, "❌ %v\n", err)
			os.Exit(1)
		}
		os.Exit(0)
	}

	if flag.Arg(0) == "uninstall-hook" {
		if err := uninstallHook(); err != nil {
			fmt.Fprintf(os.Stderr, "❌ %v\n", err)
			os.Exit(1)
		}
		os.Exit(0)
	}

	path := flag.Arg(0)

	fileCfg, err := config.Load(configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "❌ Ошибка конфига: %v\n", err)
		os.Exit(1)
	}

	minEntropy := cli.MinEntropy
	if minEntropy == 0 && fileCfg != nil && fileCfg.MinEntropy > 0 {
		minEntropy = fileCfg.MinEntropy
	}

	var excludeFilter *config.CompiledExclude
	if fileCfg != nil && len(fileCfg.ExcludeSecret) > 0 {
		excludeFilter, err = config.CompileExclude(fileCfg.ExcludeSecret)
		if err != nil {
			fmt.Fprintf(os.Stderr, "❌ Ошибка правил исключения: %v\n", err)
			os.Exit(1)
		}
	}

	skipPath := buildSkipPath(fileCfg, path)

	var registry *detector.Registry
	if fileCfg != nil && (len(fileCfg.Disable) > 0 || len(fileCfg.CustomDetectors) > 0) {
		var custom []detector.Detector
		for _, c := range fileCfg.CustomDetectors {
			if c.Type == "" || c.Pattern == "" {
				continue
			}
			keywords := c.Keywords
			if len(keywords) == 0 {
				keywords = []string{strings.ToLower(c.Type)}
			}
			d, err := detector.NewRegexDetector(c.Type, keywords, c.Pattern)
			if err != nil {
				fmt.Fprintf(os.Stderr, "❌ Ошибка кастомного детектора %q: %v\n", c.Type, err)
				os.Exit(1)
			}
			custom = append(custom, d)
		}
		registry = detector.RegistryFromDefaults(fileCfg.Disable, custom)
	} else {
		registry = detector.DefaultRegistry()
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigChan
		cancel()
	}()

	scannerConfig := scanner.Config{
		Workers:      cli.Workers,
		SkipBinaries: cli.SkipBinaries,
		SkipPath:     skipPath,
	}

	s := scanner.New(registry, scannerConfig)

	results, err := s.Scan(ctx, path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "❌ Ошибка: %v\n", err)
		os.Exit(1)
	}

	if minEntropy > 0 {
		filtered := results[:0]
		for _, r := range results {
			if r.Entropy >= minEntropy {
				filtered = append(filtered, r)
			}
		}
		results = filtered
	}

	if excludeFilter != nil {
		filtered := results[:0]
		for _, r := range results {
			if !excludeFilter.MatchResult(r.Type, r.Secret) {
				filtered = append(filtered, r)
			}
		}
		results = filtered
	}

	var formatter output.Formatter
	if cli.JSONOutput {
		formatter = &output.JSONFormatter{}
	} else if cli.HTMLOutput {
		formatter = &output.HTMLFormatter{}
	} else {
		formatter = &output.TextFormatter{Verbose: cli.Verbose}
	}

	if err := formatter.Format(os.Stdout, results); err != nil {
		fmt.Fprintf(os.Stderr, "❌ Ошибка форматирования: %v\n", err)
		os.Exit(1)
	}

	if cli.Fail && len(results) > 0 {
		os.Exit(1)
	}
}

func installHook() error {
	out, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
	if err != nil {
		return fmt.Errorf("не удалось найти корень git-репозитория (запустите команду внутри git-проекта)")
	}
	gitRoot := strings.TrimSpace(string(out))

	execPath, err := os.Executable()
	if err != nil {
		execPath = "secret-scanner"
	}
	execPath, _ = filepath.Abs(execPath)

	hookPath := filepath.Join(gitRoot, ".git", "hooks", "pre-commit")

	if data, err := os.ReadFile(hookPath); err == nil {
		if !strings.Contains(string(data), "secret-scanner") {
			return fmt.Errorf("файл %s уже существует и не принадлежит secret-scanner.\nУдалите его вручную или добавьте вызов сканера в существующий хук.", hookPath)
		}
	}

	if err := os.WriteFile(hookPath, []byte(buildHookScript(execPath)), 0755); err != nil {
		return fmt.Errorf("не удалось записать хук: %v", err)
	}

	fmt.Printf("✓ pre-commit хук установлен\n")
	fmt.Printf("  Файл:   %s\n", hookPath)
	fmt.Printf("  Сканер: %s\n", execPath)
	fmt.Printf("\nТеперь при каждом git commit staged-файлы будут проверяться на секреты.\n")
	fmt.Printf("Для отключения проверки: git commit --no-verify\n")
	return nil
}

func uninstallHook() error {
	out, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
	if err != nil {
		return fmt.Errorf("не удалось найти корень git-репозитория (запустите команду внутри git-проекта)")
	}
	hookPath := filepath.Join(strings.TrimSpace(string(out)), ".git", "hooks", "pre-commit")

	data, err := os.ReadFile(hookPath)
	if err != nil {
		if os.IsNotExist(err) {
			fmt.Println("pre-commit хук не установлен")
			return nil
		}
		return fmt.Errorf("не удалось прочитать хук: %v", err)
	}

	if !strings.Contains(string(data), "secret-scanner") {
		return fmt.Errorf("файл %s не принадлежит secret-scanner — удалите его вручную", hookPath)
	}

	if err := os.Remove(hookPath); err != nil {
		return fmt.Errorf("не удалось удалить хук: %v", err)
	}

	fmt.Printf("✓ pre-commit хук удалён (%s)\n", hookPath)
	return nil
}

func buildHookScript(scannerPath string) string {
	return fmt.Sprintf(`#!/bin/sh
# Installed by: secret-scanner install-hook
# Scans staged files for secrets before each commit.
# To bypass: git commit --no-verify

SCANNER="%s"

# Fallback to PATH if binary was moved
if [ ! -x "$SCANNER" ]; then
  if command -v secret-scanner >/dev/null 2>&1; then
    SCANNER="secret-scanner"
  else
    echo "[secret-scanner] binary not found, skipping pre-commit check" >&2
    exit 0
  fi
fi

STAGED=$(git diff --cached --name-only --diff-filter=ACM 2>/dev/null)
if [ -z "$STAGED" ]; then
  exit 0
fi

echo "[secret-scanner] Scanning staged files..."

TMPFILE=$(mktemp)
FAILED=0

for FILE in $STAGED; do
  if [ -f "$FILE" ]; then
    if ! "$SCANNER" -fail "$FILE" > "$TMPFILE" 2>&1; then
      cat "$TMPFILE" >&2
      FAILED=1
    fi
  fi
done

rm -f "$TMPFILE"

if [ "$FAILED" -eq 1 ]; then
  echo "" >&2
  echo "❌ Коммит заблокирован: обнаружены потенциальные секреты." >&2
  echo "   Удалите секреты из кода или вынесите их в переменные окружения / Vault." >&2
  echo "   Для принудительного коммита (не рекомендуется): git commit --no-verify" >&2
  exit 1
fi

exit 0
`, scannerPath)
}

func buildSkipPath(fileCfg *config.File, scanPath string) func(string) bool {
	if fileCfg == nil {
		return nil
	}
	if !fileCfg.UseGitignore && len(fileCfg.Ignore) == 0 {
		return nil
	}

	rootDir := scanPath
	if info, err := os.Stat(scanPath); err == nil && !info.IsDir() {
		rootDir = filepath.Dir(scanPath)
	}

	var ignorer *ignore.GitIgnore
	if fileCfg.UseGitignore {
		gitignorePath := filepath.Join(rootDir, ".gitignore")
		gi, err := ignore.CompileIgnoreFileAndLines(gitignorePath, fileCfg.Ignore...)
		if err == nil {
			ignorer = gi
		}
	}
	if ignorer == nil {
		ignorer = ignore.CompileIgnoreLines(fileCfg.Ignore...)
	}

	return func(relPath string) bool {
		return ignorer.MatchesPath(relPath)
	}
}

func printUsage() {
	fmt.Println("Secret Scanner - поиск секретов в файлах и директориях")
	fmt.Println()
	fmt.Println("Использование:")
	fmt.Println("  secret-scanner [опции] <путь>")
	fmt.Println("  secret-scanner install-hook")
	fmt.Println("  secret-scanner uninstall-hook")
	fmt.Println()
	fmt.Println("Команды:")
	fmt.Println("  install-hook       Установить git pre-commit хук в текущем репозитории")
	fmt.Println("  uninstall-hook     Удалить git pre-commit хук")
	fmt.Println()
	fmt.Println("Аргументы:")
	fmt.Println("  <путь>    Файл или директория для сканирования")
	fmt.Println()
	fmt.Println("Опции:")
	fmt.Println("  -config path       Файл конфигурации (YAML): ignore, exclude_secrets, min_entropy")
	fmt.Println("  -json              Вывод в формате JSON")
	fmt.Println("  -html              Вывод в формате HTML")
	fmt.Println("  -v                 Подробный вывод")
	fmt.Println("  -fail              Выход с кодом 1 если найдены секреты (для CI/CD и git hooks)")
	fmt.Println("  -workers N         Количество воркеров (по умолчанию: CPU cores)")
	fmt.Println("  -skip-binaries     Пропускать бинарные файлы (по умолчанию: true)")
	fmt.Println("  -min-entropy N     Показывать только секреты с энтропией >= N бит")
	fmt.Println()
	fmt.Println("Примеры:")
	fmt.Println("  secret-scanner ./src")
	fmt.Println("  secret-scanner -fail ./src              # exit 1 если найдены секреты")
	fmt.Println("  secret-scanner install-hook             # установить pre-commit хук")
	fmt.Println("  secret-scanner -config .secret-scanner.yaml ./")
	fmt.Println("  secret-scanner -json ./src")
}
