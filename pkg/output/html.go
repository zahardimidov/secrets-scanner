package output

import (
	"fmt"
	"html"
	"io"
	"sort"
	"strings"
	"time"

	"secret-scanner/pkg/scanner"
)

// shortPath показывает последние n сегментов пути, предваряя «…/» если путь длиннее.
func shortPath(path string, n int) string {
	path = strings.ReplaceAll(path, "\\", "/")
	parts := strings.Split(path, "/")
	if len(parts) <= n {
		return path
	}
	return "…/" + strings.Join(parts[len(parts)-n:], "/")
}

type HTMLFormatter struct{}

func (f *HTMLFormatter) Format(w io.Writer, results []scanner.Result) error {
	fmt.Fprint(w, htmlHeader())

	if len(results) == 0 {
		fmt.Fprint(w, `<div class="no-results"><span class="no-results-icon">✓</span><p>Секреты не найдены</p></div>`)
		fmt.Fprint(w, htmlFooter())
		return nil
	}

	total := len(results)
	highRisk := countHighRisk(results)
	filesAffected := countUniqueFiles(results)

	fmt.Fprint(w, `<div class="stats">`)
	fmt.Fprintf(w, `<div class="stat-card"><span class="stat-value">%d</span><span class="stat-label">Всего секретов</span></div>`, total)
	fmt.Fprintf(w, `<div class="stat-card stat-high"><span class="stat-value">%d</span><span class="stat-label">Высокий риск</span></div>`, highRisk)
	fmt.Fprintf(w, `<div class="stat-card"><span class="stat-value">%d</span><span class="stat-label">Затронуто файлов</span></div>`, filesAffected)
	fmt.Fprint(w, `</div>`)

	fmt.Fprint(w, `<div class="toolbar">`)
	fmt.Fprint(w, `<div class="search-wrap"><input type="text" class="search-input" placeholder="Поиск по файлам, типам..." id="search" aria-label="Поиск"/></div>`)
	fmt.Fprint(w, `<div class="filter-entropy-wrap"><label for="filter-entropy" class="filter-entropy-label">Мин. энтропия</label><input type="number" class="filter-entropy" id="filter-entropy" placeholder="0" min="0" step="0.1" aria-label="Минимальная энтропия (бит)"/></div>`)
	fmt.Fprint(w, `<div class="filters">`)
	fmt.Fprint(w, `<select class="filter-select" id="filter-type" aria-label="Фильтр по типу"><option value="">Все типы</option>`)
	for _, t := range uniqueTypes(results) {
		fmt.Fprintf(w, `<option value="%s">%s</option>`, html.EscapeString(t), html.EscapeString(t))
	}
	fmt.Fprint(w, `</select>`)
	fmt.Fprint(w, `<select class="filter-select" id="filter-file" aria-label="Фильтр по файлу"><option value="">Все файлы</option>`)
	for _, f := range uniqueFiles(results) {
		fmt.Fprintf(w, `<option value="%s">%s</option>`, html.EscapeString(f), html.EscapeString(f))
	}
	fmt.Fprint(w, `</select>`)
	fmt.Fprint(w, `<select class="filter-select" id="filter-risk" aria-label="Фильтр по риску"><option value="">Все уровни риска</option><option value="high">Высокий</option><option value="medium">Средний</option><option value="low">Низкий</option></select>`)
	fmt.Fprint(w, `</div></div>`)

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

	fmt.Fprint(w, `<div class="table-card"><table><thead><tr><th>Файл</th><th>Строка</th><th>Тип</th><th>Риск</th><th>Энтропия</th><th>Рекомендация</th><th>Секрет</th></tr></thead><tbody>`)

	for _, r := range sorted {
		typeClass := BadgeClassForType(r.Type)
		riskClass := RiskForType(r.Type)
		riskLabel := RiskLabel(riskClass)
		fileEsc := html.EscapeString(r.File)
		secretEsc := html.EscapeString(r.Secret)
		typeEsc := html.EscapeString(r.Type)

		fmt.Fprintf(w, `<tr data-type="%s" data-file="%s" data-risk="%s" data-entropy="%.4f">`,
			typeEsc, fileEsc, riskClass, r.Entropy)
		fmt.Fprintf(w, `<td class="cell-file" title="%s"><span class="file-icon" aria-hidden="true"></span><span class="file-path">%s</span></td>`, fileEsc, html.EscapeString(shortPath(r.File, 4)))
		fmt.Fprintf(w, `<td class="cell-line">%d</td>`, r.Line)
		fmt.Fprintf(w, `<td class="cell-type"><span class="badge badge-type %s">%s</span></td>`, typeClass, typeEsc)
		fmt.Fprintf(w, `<td class="cell-risk"><span class="badge badge-risk %s">%s</span></td>`, riskClass, riskLabel)
		fmt.Fprintf(w, `<td class="cell-entropy">%.2f</td>`, r.Entropy)
		fmt.Fprintf(w, `<td class="cell-remediation">%s</td>`, html.EscapeString(RemediationForType(r.Type)))
		fmt.Fprintf(w, `<td class="cell-secret"><span class="secret-masked">••••••••</span><span class="secret-value" data-secret="%s" style="display:none"></span><button type="button" class="btn-reveal" title="Показать секрет" aria-label="Показать секрет">Показать</button><button type="button" class="btn-copy" title="Копировать секрет" aria-label="Копировать секрет">Копировать</button></td>`,
			secretEsc)
		fmt.Fprint(w, `</tr>`)
	}

	fmt.Fprint(w, `</tbody></table></div>`)
	fmt.Fprint(w, htmlFooter())
	return nil
}

func countHighRisk(results []scanner.Result) int {
	n := 0
	for _, r := range results {
		if RiskForType(r.Type) == RiskHigh {
			n++
		}
	}
	return n
}

func countUniqueFiles(results []scanner.Result) int {
	seen := make(map[string]bool)
	for _, r := range results {
		seen[r.File] = true
	}
	return len(seen)
}

func uniqueTypes(results []scanner.Result) []string {
	seen := make(map[string]bool)
	for _, r := range results {
		seen[r.Type] = true
	}
	out := make([]string, 0, len(seen))
	for t := range seen {
		out = append(out, t)
	}
	return out
}

func uniqueFiles(results []scanner.Result) []string {
	seen := make(map[string]bool)
	for _, r := range results {
		seen[r.File] = true
	}
	out := make([]string, 0, len(seen))
	for f := range seen {
		out = append(out, f)
	}
	return out
}

func htmlHeader() string {
	return fmt.Sprintf(`<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Отчёт сканера секретов</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
<style>
:root {
    --bg: #f6f8fa;
    --bg-elevated: #ffffff;
    --text: #1f2937;
    --text-muted: #6b7280;
    --border: #e5e7eb;
    --border-subtle: #f3f4f6;
    --accent: #0969da;
    --accent-hover: #0550ae;
    --accent-soft: #ddf4ff;
    --danger: #cf222e;
    --danger-soft: #ffebe9;
    --success: #1a7f37;
    --success-soft: #dafbe1;
    --warning: #9a6700;
    --warning-soft: #fff8c5;
    --radius: 12px;
    --radius-sm: 6px;
    --shadow: 0 1px 2px rgba(0,0,0,0.04);
    --shadow-md: 0 4px 12px rgba(0,0,0,0.06);
    --font: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
    --font-mono: 'JetBrains Mono', 'SF Mono', Monaco, monospace;
}
@media (prefers-color-scheme: dark) {
    :root {
        --bg: #0d1117;
        --bg-elevated: #161b22;
        --text: #e6edf3;
        --text-muted: #8b949e;
        --border: #30363d;
        --border-subtle: #21262d;
        --accent: #58a6ff;
        --accent-hover: #79b8ff;
        --accent-soft: #1c3a5e;
        --danger: #f85149;
        --danger-soft: #3d1f23;
        --success: #3fb950;
        --success-soft: #1a2f1c;
        --warning: #d29922;
        --warning-soft: #3d2e00;
        --shadow: 0 1px 2px rgba(0,0,0,0.2);
        --shadow-md: 0 4px 12px rgba(0,0,0,0.3);
    }
}

* { margin: 0; padding: 0; box-sizing: border-box; }

body {
    font-family: var(--font);
    background: var(--bg);
    color: var(--text);
    min-height: 100vh;
    padding: 24px 16px 48px;
    line-height: 1.5;
    font-size: 14px;
}

.page {
    max-width: 1200px;
    margin: 0 auto;
}

.page-header {
    margin-bottom: 24px;
}

.page-header h1 {
    font-size: 24px;
    font-weight: 600;
    letter-spacing: -0.02em;
    color: var(--text);
}

.page-header .timestamp {
    font-size: 13px;
    color: var(--text-muted);
    margin-top: 4px;
}

.stats {
    display: grid;
    grid-template-columns: repeat(3, 1fr);
    gap: 16px;
    margin-bottom: 24px;
}

.stat-card {
    background: var(--bg-elevated);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 20px;
    box-shadow: var(--shadow);
}

.stat-card.stat-high { border-color: var(--danger); background: var(--danger-soft); }

.stat-value {
    display: block;
    font-size: 28px;
    font-weight: 600;
    letter-spacing: -0.02em;
    color: var(--text);
}

.stat-card.stat-high .stat-value { color: var(--danger); }

.stat-label {
    font-size: 13px;
    color: var(--text-muted);
    margin-top: 4px;
}

.toolbar {
    display: flex;
    flex-wrap: wrap;
    gap: 12px;
    margin-bottom: 16px;
    align-items: center;
}

.search-wrap { flex: 1; min-width: 200px; }

.filter-entropy-wrap {
    display: flex;
    align-items: center;
    gap: 8px;
}
.filter-entropy-label {
    font-size: 13px;
    color: var(--text-muted);
    white-space: nowrap;
}
.filter-entropy {
    width: 88px;
    padding: 8px 12px;
    font-family: var(--font);
    font-size: 13px;
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    background: var(--bg-elevated);
    color: var(--text);
}
.filter-entropy:focus {
    outline: none;
    border-color: var(--accent);
}
.filter-entropy::-webkit-inner-spin-button { opacity: 0.5; }

.search-input {
    width: 100%%;
    padding: 10px 14px;
    font-family: var(--font);
    font-size: 14px;
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    background: var(--bg-elevated);
    color: var(--text);
}

.search-input::placeholder { color: var(--text-muted); }
.search-input:focus {
    outline: none;
    border-color: var(--accent);
    box-shadow: 0 0 0 2px var(--accent-soft);
}

.filters { display: flex; flex-wrap: wrap; gap: 8px; }

.filter-select {
    padding: 8px 12px;
    font-family: var(--font);
    font-size: 13px;
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    background: var(--bg-elevated);
    color: var(--text);
    min-width: 140px;
}

.table-card {
    background: var(--bg-elevated);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    box-shadow: var(--shadow);
    overflow: hidden;
}

table {
    width: 100%%;
    border-collapse: collapse;
    font-size: 13px;
    table-layout: fixed;
}

table th:nth-child(1), table td:nth-child(1) { width: 28%%; min-width: 260px; }
table th:nth-child(2), table td:nth-child(2) { width: 72px; }
table th:nth-child(3), table td:nth-child(3) { width: 160px; }
table th:nth-child(4), table td:nth-child(4) { width: 88px; }
table th:nth-child(5), table td:nth-child(5) { width: 80px; }
table th:nth-child(6), table td:nth-child(6) { width: 22%%; min-width: 160px; }
table th:nth-child(7), table td:nth-child(7) { width: auto; min-width: 200px; }

thead {
    background: var(--border-subtle);
}

th {
    padding: 12px 16px;
    text-align: left;
    font-weight: 600;
    font-size: 12px;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--text-muted);
    border-bottom: 1px solid var(--border);
}

tbody tr {
    border-bottom: 1px solid var(--border-subtle);
    transition: background 0.12s ease;
}

tbody tr:last-child { border-bottom: none; }
tbody tr:hover { background: var(--accent-soft); }
tbody tr.hidden { display: none; }

td {
    padding: 12px 16px;
    vertical-align: top;
}

.cell-file {
    font-family: var(--font-mono);
    font-size: 13px;
    overflow: hidden;
    white-space: nowrap;
    text-overflow: ellipsis;
    max-width: 0;
}

.file-icon {
    display: inline-block;
    width: 16px;
    height: 16px;
    margin-right: 8px;
    vertical-align: middle;
    background: currentColor;
    opacity: 0.6;
    -webkit-mask: url("data:image/svg+xml,%%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16'%%3E%%3Cpath d='M2 1.75C2 .784 2.784 0 3.75 0h6.586c.464 0 .909.184 1.237.513l2.914 2.914c.329.328.513.773.513 1.237v9.586A1.75 1.75 0 0 1 13.25 16h-9.5A1.75 1.75 0 0 1 2 14.25Zm1.75-.25a.25.25 0 0 0-.25.25v12.5c0 .138.112.25.25.25h9.5a.25.25 0 0 0 .25-.25V6h-2.75A1.75 1.75 0 0 1 9 4.25V1.5Z' fill='currentColor'/%%3E%%3C/svg%%3E") center/contain no-repeat;
    mask: url("data:image/svg+xml,%%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16'%%3E%%3Cpath d='M2 1.75C2 .784 2.784 0 3.75 0h6.586c.464 0 .909.184 1.237.513l2.914 2.914c.329.328.513.773.513 1.237v9.586A1.75 1.75 0 0 1 13.25 16h-9.5A1.75 1.75 0 0 1 2 14.25Zm1.75-.25a.25.25 0 0 0-.25.25v12.5c0 .138.112.25.25.25h9.5a.25.25 0 0 0 .25-.25V6h-2.75A1.75 1.75 0 0 1 9 4.25V1.5Z' fill='currentColor'/%%3E%%3C/svg%%3E") center/contain no-repeat;
}

.cell-line {
    font-variant-numeric: tabular-nums;
    color: var(--text-muted);
    font-size: 13px;
    font-weight: 500;
}

.badge {
    display: inline-block;
    padding: 4px 10px;
    border-radius: 999px;
    font-size: 12px;
    font-weight: 500;
}

.badge-type.aws { background: #fef3c7; color: #92400e; }
.badge-type.github { background: #dbeafe; color: #1e40af; }
.badge-type.slack { background: #fce7f3; color: #9d174d; }
.badge-type.key { background: #d1fae5; color: #065f46; }
.badge-type.db { background: #ede9fe; color: #5b21b6; }
.badge-type.jwt { background: #f3e8ff; color: #6b21a8; }
.badge-type.google { background: #fef2f2; color: #b91c1c; }
.badge-type.password { background: #fef9c3; color: #854d0e; }
.badge-type.generic { background: #e0f2fe; color: #0e7490; }
@media (prefers-color-scheme: dark) {
    .badge-type.aws { background: #3d2e00; color: #fcd34d; }
    .badge-type.github { background: #1e3a5f; color: #93c5fd; }
    .badge-type.slack { background: #3d1f2e; color: #f9a8d4; }
    .badge-type.key { background: #052e16; color: #6ee7b7; }
    .badge-type.db { background: #2e1065; color: #c4b5fd; }
    .badge-type.jwt { background: #3b0764; color: #e9d5ff; }
    .badge-type.google { background: #450a0a; color: #fca5a5; }
    .badge-type.password { background: #422006; color: #fde047; }
    .badge-type.generic { background: #0c4a6e; color: #7dd3fc; }
}

.badge-risk.high { background: var(--danger-soft); color: var(--danger); }
.badge-risk.medium { background: var(--warning-soft); color: var(--warning); }
.badge-risk.low { background: var(--success-soft); color: var(--success); }

.cell-secret {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    min-width: 0;
    overflow: hidden;
}

.secret-masked, .secret-value {
    font-family: var(--font-mono);
    font-size: 12px;
    color: var(--text-muted);
    flex-shrink: 0;
}

.secret-value {
    word-break: break-all;
    max-width: 100%%;
    min-width: 0;
    overflow-x: auto;
    color: var(--danger);
}

.cell-secret .btn-reveal, .cell-secret .btn-copy {
    padding: 4px 10px;
    font-size: 12px;
    font-family: var(--font);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    background: var(--bg-elevated);
    color: var(--text);
    cursor: pointer;
    transition: background 0.15s, border-color 0.15s;
}

.cell-secret .btn-reveal:hover, .cell-secret .btn-copy:hover {
    background: var(--border-subtle);
    border-color: var(--text-muted);
}

.cell-secret .btn-reveal.revealed {
    background: var(--accent-soft);
    border-color: var(--accent);
    color: var(--accent);
}

.no-results {
    text-align: center;
    padding: 64px 24px;
    background: var(--bg-elevated);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    box-shadow: var(--shadow);
}

.no-results-icon {
    display: inline-block;
    width: 48px;
    height: 48px;
    line-height: 48px;
    border-radius: 50%%;
    background: var(--success-soft);
    color: var(--success);
    font-size: 24px;
    font-weight: 600;
    margin-bottom: 16px;
}

.no-results p {
    font-size: 16px;
    color: var(--text-muted);
}

@media (max-width: 768px) {
    .stats { grid-template-columns: 1fr; }
    .toolbar { flex-direction: column; align-items: stretch; }
    .filters { flex-direction: column; }
    .filter-select { min-width: 0; }
    th, td { padding: 10px 12px; font-size: 12px; }
    .cell-secret { flex-direction: column; align-items: flex-start; }
}
</style>
</head>
<body>
<div class="page">
<header class="page-header">
<h1>Сканер секретов</h1>
<div class="timestamp">Сгенерировано: %s</div>
</header>
<div class="content">
`, time.Now().Format("2006-01-02 15:04"))
}

func htmlFooter() string {
	return `
</div>
</div>
<script>
(function() {
    var table = document.querySelector('.table-card table');
    if (!table) return;
    var tbody = table.querySelector('tbody');
    var rows = tbody ? tbody.querySelectorAll('tr') : [];
    var searchEl = document.getElementById('search');
    var filterType = document.getElementById('filter-type');
    var filterFile = document.getElementById('filter-file');
    var filterRisk = document.getElementById('filter-risk');
    var filterEntropy = document.getElementById('filter-entropy');

    function applyFilters() {
        var q = (searchEl && searchEl.value) ? searchEl.value.toLowerCase() : '';
        var typeVal = filterType ? filterType.value : '';
        var fileVal = filterFile ? filterFile.value : '';
        var riskVal = filterRisk ? filterRisk.value : '';
        var minEntropy = NaN;
        if (filterEntropy && filterEntropy.value !== '') {
            minEntropy = parseFloat(filterEntropy.value, 10);
        }
        rows.forEach(function(row) {
            var type = (row.getAttribute('data-type') || '').toLowerCase();
            var file = (row.getAttribute('data-file') || '').toLowerCase();
            var risk = row.getAttribute('data-risk') || '';
            var text = (file + ' ' + type + ' ' + risk).toLowerCase();
            var matchSearch = !q || text.indexOf(q) >= 0;
            var matchType = !typeVal || row.getAttribute('data-type') === typeVal;
            var matchFile = !fileVal || row.getAttribute('data-file') === fileVal;
            var matchRisk = !riskVal || risk === riskVal;
            var rowEntropy = parseFloat(row.getAttribute('data-entropy'), 10);
            var matchEntropy = isNaN(minEntropy) || rowEntropy >= minEntropy;
            row.classList.toggle('hidden', !(matchSearch && matchType && matchFile && matchRisk && matchEntropy));
        });
    }
    if (searchEl) searchEl.addEventListener('input', applyFilters);
    if (filterType) filterType.addEventListener('change', applyFilters);
    if (filterFile) filterFile.addEventListener('change', applyFilters);
    if (filterRisk) filterRisk.addEventListener('change', applyFilters);
    if (filterEntropy) { filterEntropy.addEventListener('input', applyFilters); filterEntropy.addEventListener('change', applyFilters); }

    rows.forEach(function(row) {
        var secretCell = row.querySelector('.cell-secret');
        if (!secretCell) return;
        var masked = secretCell.querySelector('.secret-masked');
        var secretVal = secretCell.querySelector('.secret-value');
        var btnReveal = secretCell.querySelector('.btn-reveal');
        var btnCopy = secretCell.querySelector('.btn-copy');
        var rawSecret = secretVal ? (secretVal.getAttribute('data-secret') || '') : '';

        if (btnReveal && secretVal) {
            btnReveal.addEventListener('click', function() {
                var isRevealed = secretVal.style.display !== 'none';
                if (isRevealed) {
                    secretVal.style.display = 'none';
                    secretVal.textContent = '';
                    if (masked) masked.style.display = '';
                    btnReveal.textContent = 'Показать';
                    btnReveal.classList.remove('revealed');
                } else {
                    secretVal.textContent = rawSecret;
                    secretVal.style.display = 'inline';
                    if (masked) masked.style.display = 'none';
                    btnReveal.textContent = 'Скрыть';
                    btnReveal.classList.add('revealed');
                }
            });
        }

        if (btnCopy) {
            btnCopy.addEventListener('click', function() {
                var toCopy = rawSecret;
                if (secretVal && secretVal.style.display !== 'none') toCopy = secretVal.textContent || rawSecret;
                if (navigator.clipboard && navigator.clipboard.writeText) {
                    navigator.clipboard.writeText(toCopy).then(function() {
                        var t = btnCopy.textContent;
                        btnCopy.textContent = 'Скопировано';
                        setTimeout(function() { btnCopy.textContent = t; }, 1500);
                    });
                }
            });
        }
    });
})();
</script>
</body>
</html>`
}
