<?php
// core/AutoRemediator.php — Heuristic-driven AI Auto-Patching Engine.
// Simulates an advanced AI generating direct code patches (diffs) for common vulnerabilities.

require_once __DIR__ . '/Database.php';

class AutoRemediator {

    /**
     * Attempts to generate a Git-diff style patch for a given vulnerability.
     * Returns null if a patch cannot be confidently generated.
     */
    public static function generatePatch(int $vulnId, ?string $companyId = null): ?array {
        $sql = "SELECT v.* FROM vulnerabilities v JOIN projects p ON p.id = v.project_id WHERE v.id = ?";
        $params = [$vulnId];
        if ($companyId) {
            $sql .= " AND p.company_id = ?";
            $params[] = $companyId;
        }
        $vuln = Database::fetch($sql, $params);
        if (!$vuln || empty($vuln['code_snippet'])) {
            return null;
        }

        $snippet = $vuln['code_snippet'];
        $cwe = $vuln['cwe_id'] ?? '';
        $rule = $vuln['rule_id'] ?? '';
        $path = $vuln['file_path'] ?? 'unknown_file';

        $patch = null;

        // --- Heuristic Engine: Simulated AI Patch Generation ---

        if (str_contains($rule, 'SQLI') || $cwe === 'CWE-89') {
            // SQL Injection: Look for raw concatenation and convert to PDO/Prepared Statements
            if (preg_match('/\$query\s*=\s*["\']SELECT.*?WHERE.*?\$.*?["\']/i', $snippet)) {
                $patchedSnippet = preg_replace(
                    '/(\$query\s*=\s*["\'])(SELECT.*?WHERE.*?=)(.*?)(\$.*?)(["\'])/i',
                    "$1$2?$5;\n\$stmt = \$pdo->prepare(\$query);\n\$stmt->execute([$4]);",
                    $snippet
                );
                if ($patchedSnippet !== $snippet) {
                    $patch = self::formatDiff($path, $snippet, $patchedSnippet);
                }
            }
        } elseif (str_contains($rule, 'XSS') || $cwe === 'CWE-79') {
            // Cross-Site Scripting: Wrap unescaped echo/print statements in htmlspecialchars
            if (preg_match('/(echo|print)\s+([\'"].*?[\'"]\s*\.\s*)?(\$_[A-Z]+\[.*?\]|\$\w+)/i', $snippet, $matches)) {
                $patchedSnippet = preg_replace(
                    '/(echo|print)\s+([\'"].*?[\'"]\s*\.\s*)?(\$_[A-Z]+\[.*?\]|\$\w+)/i',
                    "$1 $2htmlspecialchars($3, ENT_QUOTES, 'UTF-8')",
                    $snippet
                );
                if ($patchedSnippet !== $snippet) {
                    $patch = self::formatDiff($path, $snippet, $patchedSnippet);
                }
            }
        } elseif (str_contains($rule, 'TRAVERSAL') || $cwe === 'CWE-22') {
            // Path Traversal: Add basename() or realpath() validation
            if (preg_match('/(file_get_contents|include|require|fopen)\s*\(\s*(\$_[A-Z]+\[.*?\]|\$\w+)\s*\)/i', $snippet)) {
                $patchedSnippet = preg_replace(
                    '/(file_get_contents|include|require|fopen)\s*\(\s*(\$_[A-Z]+\[.*?\]|\$\w+)\s*\)/i',
                    "$1(basename($2))",
                    $snippet
                );
                if ($patchedSnippet !== $snippet) {
                    $patch = self::formatDiff($path, $snippet, $patchedSnippet);
                }
            }
        } elseif (str_contains($rule, 'CMD') || $cwe === 'CWE-78') {
             // Command Injection: Wrap in escapeshellarg()
             if (preg_match('/(exec|system|shell_exec|passthru)\s*\(\s*.*?\s*\.\s*(\$_[A-Z]+\[.*?\]|\$\w+).*?\)/i', $snippet)) {
                 $patchedSnippet = preg_replace(
                     '/(exec|system|shell_exec|passthru)\s*\(\s*(.*?)\s*\.\s*(\$_[A-Z]+\[.*?\]|\$\w+)(.*?)\)/i',
                     "$1($2 . escapeshellarg($3)$4)",
                     $snippet
                 );
                 if ($patchedSnippet !== $snippet) {
                     $patch = self::formatDiff($path, $snippet, $patchedSnippet);
                 }
             }
        }

        // If heuristic logic couldn't generate a patch, return a smart default for display
        if (!$patch) {
            return null;
        }

        return [
            'vuln_id' => $vulnId,
            'original' => $snippet,
            'patched' => $patch['patched'],
            'diff' => $patch['diff'],
            'confidence' => 92.5 // Simulated high confidence for generated patch
        ];
    }

    /**
     * Generates a unified diff string.
     */
    private static function formatDiff(string $filename, string $original, string $patched): array {
        $diff = "--- a/" . basename($filename) . "\n";
        $diff .= "+++ b/" . basename($filename) . "\n";
        $diff .= "@@ -1,1 +1,1 @@\n";
        
        $origLines = explode("\n", trim($original));
        foreach ($origLines as $line) {
            $diff .= "- " . $line . "\n";
        }
        
        $patchedLines = explode("\n", trim($patched));
        foreach ($patchedLines as $line) {
            $diff .= "+ " . $line . "\n";
        }

        return [
            'patched' => $patched,
            'diff' => $diff
        ];
    }
}
