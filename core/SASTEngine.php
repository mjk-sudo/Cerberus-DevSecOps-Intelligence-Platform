<?php
// core/SASTEngine.php — Pure PHP Static Application Security Testing Engine
// Scans real source files with regex-based pattern matching for actual vulnerabilities.
// Zero mock findings — every result points to real code in real files.

class SASTEngine {

    /**
     * Scan a directory of source files for security vulnerabilities.
     * Returns array of findings with real file paths, line numbers, and code snippets.
     */
    public static function scan(string $sourceDir, string $lang = 'php'): array {
        $sourceDir = rtrim(str_replace('\\', '/', $sourceDir), '/');
        if (!is_dir($sourceDir)) {
            return ['error' => "Source directory not accessible: $sourceDir"];
        }

        $findings = [];
        $filesScanned = 0;
        $linesScanned = 0;
        $startTime = microtime(true);

        $extMap = [
            'php'    => ['php','phtml','inc'],
            'java'   => ['java'],
            'python' => ['py'],
            'javascript' => ['js','jsx','ts','tsx'],
            'cpp'    => ['cpp','cc','cxx','h','hpp','c'],
            'go'     => ['go'],
            'ruby'   => ['rb'],
            'csharp' => ['cs'],
            'rust'   => ['rs'],
            'multi'  => ['php','phtml','inc','java','py','js','jsx','ts','tsx','cpp','cc','cxx','h','hpp','c','go','rb','cs','rs'],
        ];
        $extensions = $extMap[$lang] ?? $extMap['multi'];

        $files = self::collectFiles($sourceDir, $extensions);

        foreach ($files as $filePath) {
            $content = @file_get_contents($filePath);
            if (!$content || strlen($content) > 2 * 1024 * 1024) continue; // skip files > 2MB

            $filesScanned++;
            $lines = explode("\n", $content);
            $linesScanned += count($lines);
            $ext = strtolower(pathinfo($filePath, PATHINFO_EXTENSION));
            $relPath = self::relativePath($filePath, $sourceDir);

            // Get applicable rules for this file extension
            $rules = self::getRulesForExtension($ext);

            foreach ($lines as $lineIdx => $lineContent) {
                $lineNum = $lineIdx + 1;
                $trimmed = trim($lineContent);
                if ($trimmed === '' || str_starts_with($trimmed, '//') || str_starts_with($trimmed, '#') || str_starts_with($trimmed, '*')) {
                    continue; // skip blank lines and comments
                }

                foreach ($rules as $rule) {
                    if (!preg_match($rule['pattern'], $lineContent)) continue;

                    // Check anti-patterns (false positive filters)
                    $isFalsePositive = false;
                    foreach ($rule['anti_patterns'] as $ap) {
                        if (preg_match($ap, $lineContent)) {
                            $isFalsePositive = true;
                            break;
                        }
                    }
                    if ($isFalsePositive) continue;

                    $findings[] = [
                        'rule_id'      => $rule['rule_id'],
                        'title'        => $rule['title'],
                        'description'  => $rule['description'],
                        'severity'     => $rule['severity'],
                        'owasp'        => $rule['owasp'],
                        'cwe'          => $rule['cwe'],
                        'file'         => $relPath,
                        'line_start'   => $lineNum,
                        'line_end'     => $lineNum,
                        'code_snippet' => mb_substr($trimmed, 0, 300),
                        'remediation'  => $rule['remediation'],
                    ];
                }
            }
        }

        $durationMs = (int)((microtime(true) - $startTime) * 1000);

        return [
            'files_scanned'  => $filesScanned,
            'lines_scanned'  => $linesScanned,
            'duration_ms'    => $durationMs,
            'engine_version' => '3.0.0-CerberusPHP',
            'findings'       => $findings,
            'summary'        => self::summarize($findings),
        ];
    }

    // ── File Collection ──────────────────────────────────────────────

    private static function collectFiles(string $dir, array $extensions): array {
        $files = [];
        $skipDirs = ['.git','node_modules','vendor','.idea','__pycache__','dist','build','.next','.nuxt','storage','cache'];
        try {
            $dirIter = new RecursiveDirectoryIterator($dir, RecursiveDirectoryIterator::SKIP_DOTS);
            $filter = new RecursiveCallbackFilterIterator($dirIter, function ($current) use ($skipDirs) {
                if ($current->isDir()) {
                    return !in_array(strtolower($current->getFilename()), $skipDirs);
                }
                return true;
            });
            $iter = new RecursiveIteratorIterator($filter);
            foreach ($iter as $file) {
                if ($file->isDir()) continue;
                if (in_array(strtolower($file->getExtension()), $extensions)) {
                    $files[] = $file->getPathname();
                }
            }
        } catch (Exception $e) {
            error_log('[SASTEngine] File collection error: ' . $e->getMessage());
        }
        return $files;
    }

    private static function relativePath(string $file, string $base): string {
        $file = str_replace('\\', '/', $file);
        $base = rtrim(str_replace('\\', '/', $base), '/') . '/';
        if (stripos($file, $base) === 0) {
            return substr($file, strlen($base));
        }
        return basename($file);
    }

    private static function summarize(array $findings): array {
        $s = ['critical'=>0,'high'=>0,'medium'=>0,'low'=>0,'info'=>0,'total'=>count($findings)];
        foreach ($findings as $f) {
            $sev = $f['severity'] ?? 'info';
            if (isset($s[$sev])) $s[$sev]++;
        }
        return $s;
    }

    // ── Rule Definitions ─────────────────────────────────────────────

    private static function getRulesForExtension(string $ext): array {
        $all = self::allRules();
        return array_filter($all, fn($r) => in_array($ext, $r['extensions']));
    }

    private static function allRules(): array {
        return [
            // ═══════════════════════════════════════════════════════════
            // PHP RULES
            // ═══════════════════════════════════════════════════════════

            // SQL Injection — concatenation with superglobals
            [
                'rule_id' => 'SAST-001', 'title' => 'SQL Injection via String Concatenation',
                'description' => 'User input from a superglobal ($_GET/$_POST/$_REQUEST/$_COOKIE) is concatenated directly into an SQL query string.',
                'severity' => 'critical', 'owasp' => 'A03', 'cwe' => 'CWE-89',
                'pattern' => '/(?:query|exec|execute|fetchAll|fetch)\s*\([^;]*\.\s*\$_(?:GET|POST|REQUEST|COOKIE)\s*\[/i',
                'anti_patterns' => ['/\bprepare\s*\(/i'],
                'extensions' => ['php','phtml','inc'],
                'remediation' => 'Use prepared statements with parameter binding (PDO::prepare with ? or :named placeholders).',
            ],
            // SQL Injection — variable interpolation in double-quoted SQL
            [
                'rule_id' => 'SAST-002', 'title' => 'SQL Injection via Variable Interpolation',
                'description' => 'A PHP variable is interpolated directly inside a double-quoted SQL query string passed to a query function.',
                'severity' => 'high', 'owasp' => 'A03', 'cwe' => 'CWE-89',
                'pattern' => '/(?:query|exec|execute)\s*\(\s*"[^"]*(?:SELECT|INSERT|UPDATE|DELETE|WHERE)\b[^"]*\$(?!this\b)[a-zA-Z_]/i',
                'anti_patterns' => ['/\bprepare\s*\(/i', '/\bescapeString/i', '/intval\s*\(/i'],
                'extensions' => ['php','phtml','inc'],
                'remediation' => 'Never interpolate variables into SQL. Use parameterized queries.',
            ],
            // XSS — echo/print with unsanitized superglobals
            [
                'rule_id' => 'SAST-003', 'title' => 'Reflected Cross-Site Scripting (XSS)',
                'description' => 'User input from $_GET/$_POST/$_REQUEST is printed directly to the page without output encoding.',
                'severity' => 'high', 'owasp' => 'A03', 'cwe' => 'CWE-79',
                'pattern' => '/\b(?:echo|print)\s+.*\$_(?:GET|POST|REQUEST|COOKIE)\s*\[/i',
                'anti_patterns' => ['/htmlspecialchars/i', '/htmlentities/i', '/\bh\s*\(/i', '/strip_tags/i', '/esc_html/i', '/esc_attr/i', '/\be\s*\(/i'],
                'extensions' => ['php','phtml','inc'],
                'remediation' => 'Wrap output with htmlspecialchars($input, ENT_QUOTES, "UTF-8") before rendering.',
            ],
            // Command Injection
            [
                'rule_id' => 'SAST-004', 'title' => 'OS Command Injection',
                'description' => 'User input is passed to a system command execution function without sanitization.',
                'severity' => 'critical', 'owasp' => 'A03', 'cwe' => 'CWE-78',
                'pattern' => '/\b(?:exec|system|passthru|shell_exec|popen|proc_open)\s*\([^)]*\$_(?:GET|POST|REQUEST|COOKIE)/i',
                'anti_patterns' => ['/escapeshellarg/i', '/escapeshellcmd/i'],
                'extensions' => ['php','phtml','inc'],
                'remediation' => 'Avoid passing user input to OS commands. Use escapeshellarg() if unavoidable.',
            ],
            // Local File Inclusion
            [
                'rule_id' => 'SAST-005', 'title' => 'Local File Inclusion (LFI)',
                'description' => 'User-controlled input is used in an include/require statement, allowing arbitrary file inclusion.',
                'severity' => 'critical', 'owasp' => 'A03', 'cwe' => 'CWE-98',
                'pattern' => '/\b(?:include|require|include_once|require_once)\s*\(?\s*\$_(?:GET|POST|REQUEST|COOKIE)/i',
                'anti_patterns' => ['/basename\s*\(/i', '/in_array\s*\(/i', '/allowlist/i', '/whitelist/i'],
                'extensions' => ['php','phtml','inc'],
                'remediation' => 'Never use user input in include/require. Use a whitelist of allowed files.',
            ],
            // Path Traversal via file operations
            [
                'rule_id' => 'SAST-006', 'title' => 'Path Traversal in File Operations',
                'description' => 'User input is used in file read/write operations without path validation.',
                'severity' => 'high', 'owasp' => 'A01', 'cwe' => 'CWE-22',
                'pattern' => '/\b(?:file_get_contents|fopen|readfile|file_put_contents|unlink|copy|rename)\s*\([^)]*\$_(?:GET|POST|REQUEST|COOKIE)/i',
                'anti_patterns' => ['/basename\s*\(/i', '/realpath\s*\(/i'],
                'extensions' => ['php','phtml','inc'],
                'remediation' => 'Use basename() and validate paths against an allowed directory with realpath().',
            ],
            // Insecure Deserialization
            [
                'rule_id' => 'SAST-007', 'title' => 'Insecure Deserialization',
                'description' => 'User-controlled data is passed to unserialize(), risking remote code execution via object injection.',
                'severity' => 'critical', 'owasp' => 'A08', 'cwe' => 'CWE-502',
                'pattern' => '/\bunserialize\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)/i',
                'anti_patterns' => [],
                'extensions' => ['php','phtml','inc'],
                'remediation' => 'Use json_decode() instead. If unserialize is required, use the allowed_classes option.',
            ],
            // Open Redirect
            [
                'rule_id' => 'SAST-008', 'title' => 'Open Redirect',
                'description' => 'User input is used directly in an HTTP redirect header, enabling phishing attacks.',
                'severity' => 'medium', 'owasp' => 'A01', 'cwe' => 'CWE-601',
                'pattern' => '/\bheader\s*\(\s*["\']Location:\s*["\']?\s*\.\s*\$_(?:GET|POST|REQUEST)/i',
                'anti_patterns' => ['/filter_var/i', '/parse_url/i'],
                'extensions' => ['php','phtml','inc'],
                'remediation' => 'Validate redirect URLs against a whitelist of allowed domains.',
            ],
            // Weak Password Hashing
            [
                'rule_id' => 'SAST-009', 'title' => 'Weak Password Hashing (MD5/SHA1)',
                'description' => 'MD5 or SHA1 is used for password hashing, which is cryptographically weak for this purpose.',
                'severity' => 'medium', 'owasp' => 'A02', 'cwe' => 'CWE-328',
                'pattern' => '/\b(?:md5|sha1)\s*\(\s*\$.*(?:pass|password|pwd|passwd)/i',
                'anti_patterns' => ['/password_hash/i', '/bcrypt/i', '/argon/i'],
                'extensions' => ['php','phtml','inc'],
                'remediation' => 'Use password_hash() with PASSWORD_BCRYPT or PASSWORD_ARGON2ID.',
            ],
            // phpinfo() exposure
            [
                'rule_id' => 'SAST-010', 'title' => 'Information Disclosure via phpinfo()',
                'description' => 'phpinfo() exposes sensitive server configuration, PHP settings, and environment variables.',
                'severity' => 'medium', 'owasp' => 'A05', 'cwe' => 'CWE-200',
                'pattern' => '/\bphpinfo\s*\(\s*\)/i',
                'anti_patterns' => [],
                'extensions' => ['php','phtml','inc'],
                'remediation' => 'Remove phpinfo() calls from production code.',
            ],
            // eval() usage
            [
                'rule_id' => 'SAST-011', 'title' => 'Code Injection via eval()',
                'description' => 'eval() executes arbitrary PHP code. If user input reaches eval, it enables full remote code execution.',
                'severity' => 'critical', 'owasp' => 'A03', 'cwe' => 'CWE-95',
                'pattern' => '/\beval\s*\(\s*\$/i',
                'anti_patterns' => [],
                'extensions' => ['php','phtml','inc'],
                'remediation' => 'Avoid eval() entirely. Use structured data or dedicated parsers.',
            ],
            // Hardcoded credentials
            [
                'rule_id' => 'SAST-012', 'title' => 'Hardcoded Password or Secret',
                'description' => 'A password, secret, or API key appears to be hardcoded directly in the source code.',
                'severity' => 'high', 'owasp' => 'A07', 'cwe' => 'CWE-798',
                'pattern' => '/\b(?:password|passwd|pwd|secret|api_key|apikey|auth_token|client_secret|private_key|token|access_key)\s*[:=]\s*["\'][a-zA-Z0-9_\-\.\/]{8,}["\']/i',
                'anti_patterns' => ['/getenv/i', '/\$_ENV/i', '/\$_SERVER/i', '/env\s*\(/i', '/password_hash/i', '/changeme/i', '/example/i', '/your_/i', '/TODO/i', '/REPLACE/i', '/placeholder/i'],
                'extensions' => ['php','phtml','inc','py','js','jsx','ts','tsx','java','go','rb','cs','rs'],
                'remediation' => 'Store secrets in environment variables or a secrets manager, not in source code.',
            ],
            // SSRF
            [
                'rule_id' => 'SAST-013', 'title' => 'Server-Side Request Forgery (SSRF)',
                'description' => 'User input is used as a URL in a server-side HTTP request, allowing internal network scanning.',
                'severity' => 'high', 'owasp' => 'A10', 'cwe' => 'CWE-918',
                'pattern' => '/\b(?:curl_setopt|file_get_contents|fopen)\s*\([^)]*\$_(?:GET|POST|REQUEST)/i',
                'anti_patterns' => ['/filter_var.*FILTER_VALIDATE_URL/i', '/parse_url/i'],
                'extensions' => ['php','phtml','inc'],
                'remediation' => 'Validate and whitelist allowed URLs/domains. Block internal IP ranges.',
            ],
            // Insecure cookie
            [
                'rule_id' => 'SAST-014', 'title' => 'Cookie Set Without Secure Flags',
                'description' => 'setcookie() is called without httponly or secure flags, exposing cookies to XSS theft.',
                'severity' => 'low', 'owasp' => 'A05', 'cwe' => 'CWE-614',
                'pattern' => '/\bsetcookie\s*\(\s*["\'][^"\']+["\']\s*,\s*[^,]+\s*\)/i',
                'anti_patterns' => ['/httponly/i', '/secure/i'],
                'extensions' => ['php','phtml','inc'],
                'remediation' => 'Use setcookie() with httponly=true and secure=true flags.',
            ],
            // Error display in production
            [
                'rule_id' => 'SAST-015', 'title' => 'Error Display Enabled',
                'description' => 'display_errors is enabled, which can leak sensitive information in production.',
                'severity' => 'low', 'owasp' => 'A05', 'cwe' => 'CWE-209',
                'pattern' => '/\bini_set\s*\(\s*["\']display_errors["\']\s*,\s*["\']1["\']\s*\)/i',
                'anti_patterns' => [],
                'extensions' => ['php','phtml','inc'],
                'remediation' => 'Set display_errors to 0 in production and log errors to a file instead.',
            ],

            // ═══════════════════════════════════════════════════════════
            // JAVASCRIPT RULES
            // ═══════════════════════════════════════════════════════════

            // DOM XSS via innerHTML
            [
                'rule_id' => 'SAST-JS-001', 'title' => 'DOM-Based XSS via innerHTML',
                'description' => 'User-controlled data is assigned to innerHTML, enabling DOM-based cross-site scripting.',
                'severity' => 'high', 'owasp' => 'A03', 'cwe' => 'CWE-79',
                'pattern' => '/\.innerHTML\s*=\s*(?![\s]*["\']<).*(?:location|document\.URL|document\.referrer|window\.name|\$_GET|\breq\b)/i',
                'anti_patterns' => ['/DOMPurify/i', '/sanitize/i', '/escape/i'],
                'extensions' => ['js','jsx','ts','tsx'],
                'remediation' => 'Use textContent instead of innerHTML, or sanitize with DOMPurify.',
            ],
            // eval() in JavaScript
            [
                'rule_id' => 'SAST-JS-002', 'title' => 'Dynamic Code Execution via eval()',
                'description' => 'eval() executes arbitrary JavaScript. Any user-controlled input reaching eval enables XSS or RCE.',
                'severity' => 'high', 'owasp' => 'A03', 'cwe' => 'CWE-95',
                'pattern' => '/\beval\s*\(\s*(?!\s*["\'])/i',
                'anti_patterns' => ['/JSON\.parse/i'],
                'extensions' => ['js','jsx','ts','tsx'],
                'remediation' => 'Replace eval() with JSON.parse() for data or Function constructor for controlled execution.',
            ],
            // document.write
            [
                'rule_id' => 'SAST-JS-003', 'title' => 'DOM XSS via document.write()',
                'description' => 'document.write() can inject unsanitized content into the page DOM.',
                'severity' => 'medium', 'owasp' => 'A03', 'cwe' => 'CWE-79',
                'pattern' => '/\bdocument\.write(?:ln)?\s*\(/i',
                'anti_patterns' => [],
                'extensions' => ['js','jsx','ts','tsx'],
                'remediation' => 'Use DOM APIs (createElement, appendChild) instead of document.write().',
            ],
            // Insecure postMessage
            [
                'rule_id' => 'SAST-JS-004', 'title' => 'Insecure postMessage Origin',
                'description' => 'postMessage is called with "*" as targetOrigin, allowing any site to receive the message.',
                'severity' => 'medium', 'owasp' => 'A01', 'cwe' => 'CWE-346',
                'pattern' => '/\.postMessage\s*\([^)]+,\s*["\']\\*["\']\s*\)/i',
                'anti_patterns' => [],
                'extensions' => ['js','jsx','ts','tsx'],
                'remediation' => 'Specify the exact target origin instead of "*".',
            ],
            // DOM LocalStorage
            [
                'rule_id' => 'SAST-JS-005', 'title' => 'Insecure Client-Side Storage (LocalStorage/SessionStorage)',
                'description' => 'Sensitive data stored in localStorage or sessionStorage is vulnerable to access via XSS attacks.',
                'severity' => 'low', 'owasp' => 'A04', 'cwe' => 'CWE-922',
                'pattern' => '/\b(?:localStorage|sessionStorage)\.(?:setItem|getItem|removeItem)\s*\(/i',
                'anti_patterns' => [],
                'extensions' => ['js','jsx','ts','tsx'],
                'remediation' => 'Use secure HTTP-only cookies to store sensitive authentication states and session tokens.',
            ],
            // Insecure random
            [
                'rule_id' => 'SAST-JS-006', 'title' => 'Cryptographically Insecure Random Number Generation',
                'description' => 'Math.random() is cryptographically weak and must not be used for generating secure keys, passwords, or security-sensitive values.',
                'severity' => 'medium', 'owasp' => 'A02', 'cwe' => 'CWE-338',
                'pattern' => '/\bMath\.random\s*\(\s*\)/i',
                'anti_patterns' => ['/Crypto/i', '/window\.crypto/i'],
                'extensions' => ['js','jsx','ts','tsx'],
                'remediation' => 'Use window.crypto.getRandomValues() or the Web Crypto API for cryptographically secure pseudo-random number generation.',
            ],

            // ═══════════════════════════════════════════════════════════
            // JAVA RULES
            // ═══════════════════════════════════════════════════════════

            // Java SQL Injection
            [
                'rule_id' => 'SAST-J-001', 'title' => 'SQL Injection via String Concatenation',
                'description' => 'User input is concatenated into an SQL query string passed to executeQuery/executeUpdate.',
                'severity' => 'critical', 'owasp' => 'A03', 'cwe' => 'CWE-89',
                'pattern' => '/(?:executeQuery|executeUpdate|execute)\s*\(\s*["\'].*(?:SELECT|INSERT|UPDATE|DELETE)\b.*["\']\s*\+/i',
                'anti_patterns' => ['/prepareStatement/i', '/PreparedStatement/i'],
                'extensions' => ['java'],
                'remediation' => 'Use PreparedStatement with parameterized queries.',
            ],
            // Java Command Injection
            [
                'rule_id' => 'SAST-J-002', 'title' => 'OS Command Injection',
                'description' => 'User-controlled input is passed to Runtime.exec() or ProcessBuilder.',
                'severity' => 'critical', 'owasp' => 'A03', 'cwe' => 'CWE-78',
                'pattern' => '/Runtime\.getRuntime\(\)\.exec\s*\(\s*[^"\')\s]/i',
                'anti_patterns' => [],
                'extensions' => ['java'],
                'remediation' => 'Use ProcessBuilder with a fixed command array. Never pass user input to shell commands.',
            ],
            // Java XXE
            [
                'rule_id' => 'SAST-J-003', 'title' => 'XML External Entity (XXE) Injection',
                'description' => 'XML parser is created without disabling external entity processing.',
                'severity' => 'high', 'owasp' => 'A05', 'cwe' => 'CWE-611',
                'pattern' => '/DocumentBuilderFactory\.newInstance\(\)/i',
                'anti_patterns' => ['/setFeature.*disallow-doctype/i', '/FEATURE_SECURE_PROCESSING/i', '/setExpandEntityReferences.*false/i'],
                'extensions' => ['java'],
                'remediation' => 'Disable DTDs and external entities on the XML parser factory.',
            ],
            // Java Insecure Deserialization
            [
                'rule_id' => 'SAST-J-004', 'title' => 'Insecure Deserialization',
                'description' => 'ObjectInputStream is used to deserialize untrusted data, enabling remote code execution.',
                'severity' => 'critical', 'owasp' => 'A08', 'cwe' => 'CWE-502',
                'pattern' => '/new\s+ObjectInputStream\s*\(/i',
                'anti_patterns' => ['/ValidatingObjectInputStream/i', '/ObjectInputFilter/i'],
                'extensions' => ['java'],
                'remediation' => 'Avoid Java native deserialization. Use JSON or implement ObjectInputFilter.',
            ],

            // ═══════════════════════════════════════════════════════════
            // PYTHON RULES
            // ═══════════════════════════════════════════════════════════

            // Python SQL Injection
            [
                'rule_id' => 'SAST-PY-001', 'title' => 'SQL Injection via String Formatting',
                'description' => 'User input is formatted directly into an SQL query string using f-strings, .format(), or % operator.',
                'severity' => 'critical', 'owasp' => 'A03', 'cwe' => 'CWE-89',
                'pattern' => '/(?:cursor\.execute|\.execute)\s*\(\s*(?:f["\']|["\'].*\.format\(|["\'].*%\s*\()/i',
                'anti_patterns' => ['/\?\s*,/i', '/%s.*,\s*\(/i'],
                'extensions' => ['py'],
                'remediation' => 'Use parameterized queries: cursor.execute("SELECT * FROM users WHERE id=?", (user_id,))',
            ],
            // Python Command Injection
            [
                'rule_id' => 'SAST-PY-002', 'title' => 'OS Command Injection',
                'description' => 'User input may reach os.system(), subprocess.call(), or similar command execution functions.',
                'severity' => 'critical', 'owasp' => 'A03', 'cwe' => 'CWE-78',
                'pattern' => '/\b(?:os\.system|os\.popen|subprocess\.call|subprocess\.run|subprocess\.Popen)\s*\(\s*(?:f["\']|[^)]*\+|[^)]*\.format|[^)]*%)/i',
                'anti_patterns' => ['/shlex\.quote/i', '/shell\s*=\s*False/i'],
                'extensions' => ['py'],
                'remediation' => 'Use subprocess with shell=False and a list of arguments. Use shlex.quote() if shell=True is required.',
            ],
            // Python eval/exec
            [
                'rule_id' => 'SAST-PY-003', 'title' => 'Code Injection via eval()/exec()',
                'description' => 'eval() or exec() is called with a non-literal argument, risking arbitrary code execution.',
                'severity' => 'critical', 'owasp' => 'A03', 'cwe' => 'CWE-95',
                'pattern' => '/\b(?:eval|exec)\s*\(\s*(?![\s]*["\'](?:True|False|None|print)["\'])[^)]*(?:\+|request|input|argv|sys\.stdin)/i',
                'anti_patterns' => [],
                'extensions' => ['py'],
                'remediation' => 'Avoid eval()/exec() with user data. Use ast.literal_eval() for safe evaluation of literals.',
            ],
            // Python pickle
            [
                'rule_id' => 'SAST-PY-004', 'title' => 'Insecure Deserialization via pickle',
                'description' => 'pickle.loads() deserializes untrusted data, enabling arbitrary code execution.',
                'severity' => 'high', 'owasp' => 'A08', 'cwe' => 'CWE-502',
                'pattern' => '/\bpickle\.(?:loads?|Unpickler)\s*\(/i',
                'anti_patterns' => [],
                'extensions' => ['py'],
                'remediation' => 'Use JSON or other safe serialization formats instead of pickle for untrusted data.',
            ],
            // Python debug mode
            [
                'rule_id' => 'SAST-PY-005', 'title' => 'Debug Mode Enabled in Production',
                'description' => 'Flask or Django debug mode is enabled, which exposes a debugger and stack traces.',
                'severity' => 'medium', 'owasp' => 'A05', 'cwe' => 'CWE-215',
                'pattern' => '/(?:app\.run\s*\([^)]*debug\s*=\s*True|DEBUG\s*=\s*True)/i',
                'anti_patterns' => ['/os\.environ/i', '/env\s*\(/i'],
                'extensions' => ['py'],
                'remediation' => 'Set DEBUG=False in production. Use environment variables to control debug mode.',
            ],
            // Python PRNG Insecurity
            [
                'rule_id' => 'SAST-PY-006', 'title' => 'Insecure Pseudo-Random Number Generator',
                'description' => 'The standard random module uses a cryptographically weak algorithm and should not be used for generating security-sensitive values.',
                'severity' => 'medium', 'owasp' => 'A02', 'cwe' => 'CWE-338',
                'pattern' => '/\bimport\s+random\b|\brandom\.(?:randint|choice|random|randrange|uniform)\s*\(/i',
                'anti_patterns' => ['/secrets/i'],
                'extensions' => ['py'],
                'remediation' => 'Use the Python secrets module for generating cryptographically strong random numbers.',
            ],
            // Python PyYAML Code Injection
            [
                'rule_id' => 'SAST-PY-007', 'title' => 'Arbitrary Code Execution via Insecure YAML Load',
                'description' => 'yaml.load() without Loader=SafeLoader can execute arbitrary Python commands during deserialization.',
                'severity' => 'critical', 'owasp' => 'A08', 'cwe' => 'CWE-502',
                'pattern' => '/\byaml\.load\s*\(\s*(?!.*Loader\s*=\s*(?:SafeLoader|safe_load|BaseLoader))/i',
                'anti_patterns' => ['/SafeLoader/i', '/safe_load/i'],
                'extensions' => ['py'],
                'remediation' => 'Use yaml.safe_load() or specify Loader=yaml.SafeLoader.',
            ],
            // Python Weak Hash
            [
                'rule_id' => 'SAST-PY-008', 'title' => 'Weak Cryptographic Hash Function (MD5/SHA-1)',
                'description' => 'MD5 or SHA-1 hashes are cryptographically broken and vulnerable to collision attacks.',
                'severity' => 'medium', 'owasp' => 'A02', 'cwe' => 'CWE-328',
                'pattern' => '/\bhashlib\.(?:md5|sha1)\s*\(/i',
                'anti_patterns' => [],
                'extensions' => ['py'],
                'remediation' => 'Use SHA-256 or SHA-3 (e.g., hashlib.sha256()) for secure hashing.',
            ],

            // ═══════════════════════════════════════════════════════════
            // C/C++ RULES
            // ═══════════════════════════════════════════════════════════
            [
                'rule_id' => 'SAST-CPP-001', 'title' => 'Use of Cryptographically Unsafe or Overflow-Prone Function',
                'description' => 'Function gets(), strcpy(), sprintf(), or strcat() is prone to buffer overflows if target buffers are exceeded.',
                'severity' => 'high', 'owasp' => 'A06', 'cwe' => 'CWE-120',
                'pattern' => '/\b(?:gets|strcpy|sprintf|strcat)\s*\(/i',
                'anti_patterns' => ['/\bsnprintf/i'],
                'extensions' => ['cpp','cc','cxx','h','hpp','c'],
                'remediation' => 'Use safer alternatives like fgets(), strncpy(), snprintf(), or std::string.',
            ],
            [
                'rule_id' => 'SAST-CPP-002', 'title' => 'Format String Vulnerability',
                'description' => 'Passing a non-literal string to printf() or similar functions without format specifiers can lead to info disclosure or memory corruption.',
                'severity' => 'high', 'owasp' => 'A03', 'cwe' => 'CWE-134',
                'pattern' => '/\b(?:printf|fprintf|sprintf)\s*\(\s*(?!\s*["\'])(?!.*%)[a-zA-Z_]/i',
                'anti_patterns' => [],
                'extensions' => ['cpp','cc','cxx','h','hpp','c'],
                'remediation' => 'Always supply a format string literal, e.g., printf("%s", variable) instead of printf(variable).',
            ],
            [
                'rule_id' => 'SAST-CPP-003', 'title' => 'Potential OS Command Injection',
                'description' => 'Executing commands dynamically using system() or popen() with concatenated string variables.',
                'severity' => 'critical', 'owasp' => 'A03', 'cwe' => 'CWE-78',
                'pattern' => '/\b(?:system|popen)\s*\(\s*(?!\s*["\'][^"\']+["\']\s*\))(?!\s*NULL\s*)/i',
                'anti_patterns' => [],
                'extensions' => ['cpp','cc','cxx','h','hpp','c'],
                'remediation' => 'Avoid using system(). Use execve() or create processes via platform-specific secure APIs with arguments lists.',
            ],

            // ═══════════════════════════════════════════════════════════
            // GO RULES
            // ═══════════════════════════════════════════════════════════
            [
                'rule_id' => 'SAST-GO-001', 'title' => 'SQL Injection via String Concatenation',
                'description' => 'Constructing SQL queries by concatenating variables directly in db.Query(), db.Exec(), or similar can lead to SQL Injection.',
                'severity' => 'critical', 'owasp' => 'A03', 'cwe' => 'CWE-89',
                'pattern' => '/\b(?:Query|QueryRow|Exec)(?:Context)?\s*\([^,]*fmt\.Sprintf\s*\(/i',
                'anti_patterns' => [],
                'extensions' => ['go'],
                'remediation' => 'Use parameterized placeholders (e.g. ? or $1) and pass parameters as separate arguments.',
            ],
            [
                'rule_id' => 'SAST-GO-002', 'title' => 'Potential OS Command Injection',
                'description' => 'Passing unsanitized strings or shells to exec.Command() can result in command injection if arguments are built insecurely.',
                'severity' => 'critical', 'owasp' => 'A03', 'cwe' => 'CWE-78',
                'pattern' => '/\bexec\.Command\s*\(\s*(?:["\']/bin/sh["\']|["\']/bin/bash["\']|["\']cmd["\'])\s*,\s*(?:["\']-c["\']|["\']/c["\'])\s*,\s*[^)]*(?:\+|fmt\.Sprintf)/i',
                'anti_patterns' => [],
                'extensions' => ['go'],
                'remediation' => 'Avoid passing execution strings to sh/bash/cmd. Call commands directly using separate arguments in exec.Command(command, arg1, arg2).',
            ],
            [
                'rule_id' => 'SAST-GO-003', 'title' => 'Path Traversal via File Operations',
                'description' => 'Reading or writing files without sanitizing paths can lead to arbitrary file access.',
                'severity' => 'high', 'owasp' => 'A01', 'cwe' => 'CWE-22',
                'pattern' => '/\b(?:os\.Open|os\.OpenFile|ioutil\.ReadFile|os\.ReadFile)\s*\([^)]*(?:\+|fmt\.Sprintf)/i',
                'anti_patterns' => ['/\bfilepath\.Clean/i', '/\bfilepath\.Base/i'],
                'extensions' => ['go'],
                'remediation' => 'Use filepath.Clean() and ensure paths are restricted to a safe base directory before performing operations.',
            ],

            // ═══════════════════════════════════════════════════════════
            // RUBY RULES
            // ═══════════════════════════════════════════════════════════
            [
                'rule_id' => 'SAST-RB-001', 'title' => 'Potential OS Command Injection',
                'description' => 'Passing unsanitized strings or parameters to system(), exec(), io.popen(), or backticks can enable command injection.',
                'severity' => 'critical', 'owasp' => 'A03', 'cwe' => 'CWE-78',
                'pattern' => '/\b(?:system|exec|IO\.popen)\s*(?:\([^)]*\+.*|.*#\{.*|\s+["\'][^"\']*#\{.*["\'])|`[^`]*#\{[^`]*`/i',
                'anti_patterns' => [],
                'extensions' => ['rb'],
                'remediation' => 'Avoid passing execution strings to shell. Pass command arguments as discrete array parameters to system/exec, e.g. system("ls", "-la", path).',
            ],
            [
                'rule_id' => 'SAST-RB-002', 'title' => 'SQL Injection via String Interpolation',
                'description' => 'Concatenating or interpolating variables directly inside ActiveRecord queries bypasses parameterized safety mechanisms.',
                'severity' => 'critical', 'owasp' => 'A03', 'cwe' => 'CWE-89',
                'pattern' => '/\.\b(?:where|select|find_by|group|having|order)\s*\(\s*["\'][^"\']*#\{[^"\']*\}["\']/i',
                'anti_patterns' => [],
                'extensions' => ['rb'],
                'remediation' => 'Use parameterized placeholder syntax, e.g. where("name = ?", name) instead of interpolating strings.',
            ],
            [
                'rule_id' => 'SAST-RB-003', 'title' => 'Dynamic Code Execution via eval',
                'description' => 'Using eval() on arbitrary user-provided input allows remote code execution.',
                'severity' => 'critical', 'owasp' => 'A03', 'cwe' => 'CWE-95',
                'pattern' => '/\beval\s*\(\s*[^)]*(?:\+|#\{)/i',
                'anti_patterns' => [],
                'extensions' => ['rb'],
                'remediation' => 'Avoid dynamic evaluation of code. Use structured formats like JSON or safe class constant lookup.',
            ],

            // ═══════════════════════════════════════════════════════════
            // C# RULES
            // ═══════════════════════════════════════════════════════════
            [
                'rule_id' => 'SAST-CS-001', 'title' => 'SQL Injection via String Formatting or Concatenation',
                'description' => 'Constructing SQL queries using string formatting, interpolation, or direct concatenation in SqlCommand or Entity Framework raw queries.',
                'severity' => 'critical', 'owasp' => 'A03', 'cwe' => 'CWE-89',
                'pattern' => '/\bSqlCommand\s*\(\s*(?:\$.*|.*\.Format\(|.*\+.*)(?:SELECT|INSERT|UPDATE|DELETE)/i',
                'anti_patterns' => [],
                'extensions' => ['cs'],
                'remediation' => 'Use parameterized queries by adding to parameters collections (e.g. command.Parameters.AddWithValue).',
            ],
            [
                'rule_id' => 'SAST-CS-002', 'title' => 'Potential OS Command Injection',
                'description' => 'Setting ProcessStartInfo.Arguments using string interpolation or string formatting.',
                'severity' => 'critical', 'owasp' => 'A03', 'cwe' => 'CWE-78',
                'pattern' => '/\.Arguments\s*=\s*(?:\$.*|.*Format\(|.*\+)/i',
                'anti_patterns' => [],
                'extensions' => ['cs'],
                'remediation' => 'Sanitize command arguments, or pass them in safe, split argument forms if launching custom processes.',
            ],

            // ═══════════════════════════════════════════════════════════
            // RUST RULES
            // ═══════════════════════════════════════════════════════════
            [
                'rule_id' => 'SAST-RS-001', 'title' => 'Potential OS Command Injection',
                'description' => 'Passing dynamic strings to sh/bash arguments in Command::new can lead to Command Injection.',
                'severity' => 'critical', 'owasp' => 'A03', 'cwe' => 'CWE-78',
                'pattern' => '/Command::new\s*\(\s*["\'](?:sh|bash|cmd)["\']\s*\)(?:\s*\.arg\s*\(\s*["\'](?:-c|\/c)["\']\s*\))?\s*\.arg\s*\(\s*format!\s*\(/i',
                'anti_patterns' => [],
                'extensions' => ['rs'],
                'remediation' => 'Avoid passing formatted strings to shells. Execute sub-processes directly via Command::new(command).arg(arg1).arg(arg2).',
            ],
            [
                'rule_id' => 'SAST-RS-002', 'title' => 'Use of Unsafe Blocks',
                'description' => 'Using the "unsafe" block bypasses Rust\'s safety guarantees and can introduce memory corruption if not verified.',
                'severity' => 'low', 'owasp' => 'A06', 'cwe' => 'CWE-119',
                'pattern' => '/\bunsafe\s*\{/i',
                'anti_patterns' => [],
                'extensions' => ['rs'],
                'remediation' => 'Minimize unsafe code and thoroughly document/verify the safety guarantees of any unsafe blocks.',
            ],
        ];
    }
}
