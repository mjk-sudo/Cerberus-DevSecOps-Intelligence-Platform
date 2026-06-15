<?php
// core/DASTEngine.php — Cerberus Real-Time DAST Engine
// Advanced Crawl-then-Attack architecture.
// Designed for high-fidelity detection of real-world vulnerabilities.

class DASTEngine {

    private string $baseUrl;
    private string $baseHost;
    private string $baseScheme;
    private array  $visited   = [];
    private array  $findings  = [];
    private int    $reqCount  = 0;
    private int    $maxReqs   = 150;
    private int    $timeout   = 10;
    private int    $startTime;
    private int    $maxDuration = 120;
    private float  $startMicro;

    // XSS payloads — multi-context variants
    private array $xssPayloads = [
        '<script>alert("CerberusXSS")</script>',
        '"><script>alert("CerberusXSS")</script>',
        "'><img src=x onerror=alert('CerberusXSS')>",
        'javascript:alert("CerberusXSS")',
        '"><svg/onload=alert("CerberusXSS")>',
        '\'-alert("CerberusXSS")-\'', // JS context
    ];

    // SQLi payloads — error and simple logic based
    private array $sqliPayloads = [
        "'",
        "''",
        "`",
        "1' OR '1'='1",
        "1\" OR \"1\"=\"1",
        "1 OR 1=1--",
        "' OR 1=1--",
        "admin'--",
        "1') OR ('1'='1",
    ];

    // LFI (Local File Inclusion) payloads
    private array $lfiPayloads = [
        '../../../../../../../../../../etc/passwd',
        '../../../../../../../../../../windows/win.ini',
        '/etc/passwd',
        'file:///etc/passwd',
    ];

    // OS Command Injection payloads
    private array $cmdPayloads = [
        '; cat /etc/passwd',
        '| cat /etc/passwd',
        '`cat /etc/passwd`',
        '; type C:\Windows\win.ini',
        '| type C:\Windows\win.ini',
    ];

    // SQLi error signatures
    private array $sqliErrors = [
        'sql syntax', 'mysql_', 'mysqli_', 'pg_query', 'ORA-',
        'SQLite', 'syntax error', 'quoted string not properly terminated',
        'unclosed quotation mark', 'PDOException', 'SQLSTATE',
        'Warning: mysql', 'You have an error in your SQL syntax',
        'supplied argument is not a valid MySQL',
        'Unclosed quotation mark after the character string',
        'Microsoft OLE DB Provider for SQL Server',
        'PostgreSQL ERROR', 'Warning: pg_', 'sqlite3.OperationalError',
    ];

    // LFI success signatures
    private array $lfiSignatures = [
        'root:x:0:0:',
        '[extensions]',
        'nobody:x:',
        'mail:x:8:',
    ];

    public function __construct(string $url) {
        $this->baseUrl    = rtrim($url, '/');
        $parsed           = parse_url($this->baseUrl);
        $this->baseHost   = $parsed['host']  ?? '';
        $this->baseScheme = $parsed['scheme'] ?? 'http';
    }

    public static function run(string $url): array {
        $engine = new self($url);
        return $engine->execute();
    }

    private function execute(): array {
        @set_time_limit(0);
        $this->startTime = time();
        $this->startMicro = microtime(true);

        // 1. Fetch main page
        $res = $this->fetch($this->baseUrl, 'GET', [], [], true);
        $body = $res[0]; $headers = $res[1]; $rawHeaders = $res[2]; $code = $res[3];

        if (!$body && $code === 0) {
            return ['error' => 'Target unreachable. Could not establish connection.'];
        }

        // 2. Passive Analysis
        $this->auditHeaders($this->baseUrl, $headers, $rawHeaders);
        $this->auditCookies($this->baseUrl, $rawHeaders);
        $this->testSSL($this->baseUrl);
        $this->testCORS($this->baseUrl);
        $this->testSensitiveFiles();
        $this->testHttpMethods($this->baseUrl);

        // 3. Crawler Phase
        $forms = $this->extractForms($body, $this->baseUrl);
        $links = $this->extractLinks($body, $this->baseUrl);

        // 4. Active Attack Phase - Forms
        foreach ($forms as $form) {
            if (time() - $this->startTime > $this->maxDuration) break;
            $this->testFormInjection($form, 'XSS', $this->xssPayloads);
            $this->testFormInjection($form, 'SQLi', $this->sqliPayloads);
            $this->testFormInjection($form, 'LFI', $this->lfiPayloads);
            $this->testFormInjection($form, 'CMDi', $this->cmdPayloads);
        }

        // 5. Active Attack Phase - URL Parameters
        foreach ($links as $link) {
            if (time() - $this->startTime > $this->maxDuration) break;
            $this->testUrlParamsInjection($link, 'XSS', $this->xssPayloads);
            $this->testUrlParamsInjection($link, 'SQLi', $this->sqliPayloads);
            $this->testUrlParamsInjection($link, 'LFI', $this->lfiPayloads);
            $this->testUrlParamsInjection($link, 'CMDi', $this->cmdPayloads);
        }

        // 6. Test Base URL Parameters (including common blind parameters)
        if (time() - $this->startTime <= $this->maxDuration) {
            $this->testUrlParamsInjection($this->baseUrl, 'XSS', $this->xssPayloads);
            $this->testUrlParamsInjection($this->baseUrl, 'SQLi', $this->sqliPayloads);
            $this->testBlindParameters($this->baseUrl);
        }
        
        // 7. Open Redirect
        if (time() - $this->startTime <= $this->maxDuration) {
            $this->testOpenRedirect($links);
        }

        // 8. CSRF Detection on Forms
        if (time() - $this->startTime <= $this->maxDuration) {
            $this->testCSRF($forms);
        }

        // 9. Directory Listing Detection
        if (time() - $this->startTime <= $this->maxDuration) {
            $this->testDirectoryListing();
        }

        // Dedup and Prepare Final Report
        return $this->finalizeReport();
    }

    // ── Active Injection Testers ──────────────────────────────────────────

    private function testFormInjection(array $form, string $type, array $payloads): void {
        if ($this->reqCount >= $this->maxReqs) return;
        if (time() - $this->startTime > $this->maxDuration) return;
        
        foreach ($payloads as $payload) {
            if ($this->reqCount >= $this->maxReqs) return;
            if (time() - $this->startTime > $this->maxDuration) return;
            $data = [];
            foreach ($form['inputs'] as $name => $val) {
                $data[$name] = $payload; // Inject into all fields
            }
            if (empty($data)) continue;

            $res = $this->fetch($form['action'], $form['method'], $data);
            $respBody = $res[0];

            if ($respBody && $this->evaluateVulnerability($type, $respBody, $payload)) {
                $this->reportInjection($type, $form['action'], $payload, true);
                return; // Stop testing this form for this type once found
            }
        }
    }

    private function testUrlParamsInjection(string $url, string $type, array $payloads): void {
        if ($this->reqCount >= $this->maxReqs) return;
        if (time() - $this->startTime > $this->maxDuration) return;
        $parts = parse_url($url);
        if (empty($parts['query'])) return;
        parse_str($parts['query'], $params);
        if (empty($params)) return;

        $base = ($parts['scheme'] ?? 'http') . '://' . ($parts['host'] ?? '') . ($parts['path'] ?? '');
        
        foreach ($payloads as $payload) {
            if ($this->reqCount >= $this->maxReqs) return;
            if (time() - $this->startTime > $this->maxDuration) return;
            
            // Fuzz each parameter individually
            foreach ($params as $pKey => $pVal) {
                if (time() - $this->startTime > $this->maxDuration) return;
                $newParams = $params;
                $newParams[$pKey] = $payload;
                $testUrl = $base . '?' . http_build_query($newParams);
                
                $res = $this->fetch($testUrl, 'GET');
                $respBody = $res[0];

                if ($respBody && $this->evaluateVulnerability($type, $respBody, $payload)) {
                    $this->reportInjection($type, $testUrl, $payload, false, $pKey);
                    return;
                }
            }
        }
    }

    private function testBlindParameters(string $url): void {
        if (time() - $this->startTime > $this->maxDuration) return;
        $commonParams = ['q', 'search', 'id', 'name', 'user', 'page', 'query', 'url'];
        
        $parts = parse_url($url);
        $base = ($parts['scheme'] ?? 'http') . '://' . ($parts['host'] ?? '') . ($parts['path'] ?? '');
        
        foreach ($commonParams as $param) {
            if ($this->reqCount >= $this->maxReqs) return;
            if (time() - $this->startTime > $this->maxDuration) return;
            $testUrl = $base . '?' . $param . '=';
            
            // Just test XSS and SQLi on these common blind params
            foreach ($this->xssPayloads as $payload) {
                if ($this->reqCount >= $this->maxReqs) return;
                if (time() - $this->startTime > $this->maxDuration) return;
                $res = $this->fetch($testUrl . urlencode($payload), 'GET');
                if ($res[0] && $this->evaluateVulnerability('XSS', $res[0], $payload)) {
                    $this->reportInjection('XSS', $testUrl . urlencode($payload), $payload, false, $param);
                    break;
                }
            }
            foreach ($this->sqliPayloads as $payload) {
                if ($this->reqCount >= $this->maxReqs) return;
                if (time() - $this->startTime > $this->maxDuration) return;
                $res = $this->fetch($testUrl . urlencode($payload), 'GET');
                if ($res[0] && $this->evaluateVulnerability('SQLi', $res[0], $payload)) {
                    $this->reportInjection('SQLi', $testUrl . urlencode($payload), $payload, false, $param);
                    break;
                }
            }
        }
    }

    private function evaluateVulnerability(string $type, string $body, string $payload): bool {
        switch ($type) {
            case 'XSS':
                return strpos($body, $payload) !== false || strpos($body, 'alert("CerberusXSS")') !== false;
            case 'SQLi':
                $lower = strtolower($body);
                foreach ($this->sqliErrors as $sig) {
                    if (strpos($lower, strtolower($sig)) !== false) return true;
                }
                return false;
            case 'LFI':
            case 'CMDi': // CMDi often reveals file contents if we use `cat /etc/passwd`
                foreach ($this->lfiSignatures as $sig) {
                    if (strpos($body, $sig) !== false) return true;
                }
                return false;
        }
        return false;
    }

    private function reportInjection(string $type, string $target, string $payload, bool $isForm, string $param = ''): void {
        $context = $isForm ? "form submission at" : "URL parameter '{$param}' on";
        
        if ($type === 'XSS') {
            $this->addFinding('DAST-XSS-001', 'Reflected Cross-Site Scripting (XSS)',
                "The {$context} '{$target}' reflects the payload `" . htmlspecialchars($payload) . "` unescaped in the response, enabling client-side script execution.",
                'high', 'A03:2021-Injection', 'CWE-79', $target,
                'Sanitize and contextually encode all user-supplied data before rendering it in the browser (e.g., htmlspecialchars).'
            );
        } elseif ($type === 'SQLi') {
            $this->addFinding('DAST-SQLI-001', 'SQL Injection',
                "The {$context} '{$target}' returned a database error when injected with payload `{$payload}`, indicating an unsanitized database query.",
                'critical', 'A03:2021-Injection', 'CWE-89', $target,
                'Use prepared statements (parameterized queries) for all database interactions.'
            );
        } elseif ($type === 'LFI') {
            $this->addFinding('DAST-LFI-001', 'Local File Inclusion (LFI)',
                "The {$context} '{$target}' successfully included local system files using payload `{$payload}`.",
                'critical', 'A01:2021-Broken Access Control', 'CWE-22', $target,
                'Never pass user input directly to filesystem APIs (include, require, file_get_contents). Use strict allowlisting.'
            );
        } elseif ($type === 'CMDi') {
            $this->addFinding('DAST-CMD-001', 'OS Command Injection',
                "The {$context} '{$target}' executed arbitrary OS commands using payload `{$payload}`.",
                'critical', 'A03:2021-Injection', 'CWE-78', $target,
                'Avoid calling OS commands directly. If necessary, strictly validate input and use safe APIs (e.g., escapeshellarg).'
            );
        }
    }

    // ── Open Redirect ─────────────────────────────────────────────────────

    private function testOpenRedirect(array $links): void {
        $redirectParams = ['redirect','url','next','return','goto','target','dest','destination','location','back', 'continue'];
        $evil           = 'https://evil.cerberus-pentest.com';

        foreach ($links as $link) {
            if ($this->reqCount >= $this->maxReqs) return;
            $parts = parse_url($link);
            if (empty($parts['query'])) continue;
            parse_str($parts['query'], $params);

            foreach ($redirectParams as $rp) {
                if (!isset($params[$rp])) continue;
                $newParams = $params;
                $newParams[$rp] = $evil;
                $base    = ($parts['scheme'] ?? 'http') . '://' . ($parts['host'] ?? '') . ($parts['path'] ?? '');
                $testUrl = $base . '?' . http_build_query($newParams);
                
                $res = $this->fetch($testUrl, 'GET');
                $hdrs = $res[1];
                $code = $res[3];
                $location = $hdrs['location'] ?? '';
                if (in_array($code, [301,302,303,307,308]) && strpos($location, $evil) !== false) {
                    $this->addFinding('DAST-REDIR-001', 'Open Redirect Vulnerability',
                        "Parameter '{$rp}' on '{$base}' redirects users to an arbitrary external URL ({$evil}), enabling phishing attacks.",
                        'medium', 'A01:2021-Broken Access Control', 'CWE-601', $testUrl,
                        'Validate redirect destinations against a strict allowlist of trusted, internal URLs or domains.'
                    );
                    return;
                }
            }
        }
    }

    private function testCSRF(array $forms): void {
        foreach ($forms as $form) {
            if (strtoupper($form['method'] ?? '') !== 'POST') {
                continue;
            }
            
            $hasToken = false;
            $tokenNames = ['csrf', 'xsrf', 'token', 'nonce', '_token'];
            foreach (array_keys($form['inputs']) as $name) {
                $lowerName = strtolower($name);
                foreach ($tokenNames as $tokenName) {
                    if (strpos($lowerName, $tokenName) !== false) {
                        $hasToken = true;
                        break 2;
                    }
                }
            }
            
            if (!$hasToken) {
                $this->addFinding(
                    'DAST-CSRF-001',
                    'Missing CSRF Protection',
                    "The POST form targeting '{$form['action']}' does not contain a CSRF token. State-changing POST requests should be protected by a cryptographically secure token.",
                    'high',
                    'A01:2021-Broken Access Control',
                    'CWE-352',
                    $form['action'],
                    'Implement a cryptographically secure, random anti-CSRF token validation for all state-changing POST forms.'
                );
            }
        }
    }

    private function testDirectoryListing(): void {
        if ($this->reqCount >= $this->maxReqs) return;
        if (time() - $this->startTime > $this->maxDuration) return;

        $commonDirs = ['/images', '/uploads', '/css', '/js', '/assets', '/backups', '/backup', '/private'];
        
        foreach ($commonDirs as $dir) {
            if ($this->reqCount >= $this->maxReqs) return;
            if (time() - $this->startTime > $this->maxDuration) return;

            $testUrl = $this->baseUrl . $dir . '/';
            $res = $this->fetch($testUrl, 'GET');
            $body = $res[0];
            $code = $res[3];

            if ($code === 200 && $body) {
                $isListing = false;
                if (stripos($body, 'Index of') !== false || stripos($body, 'Parent Directory') !== false) {
                    $isListing = true;
                } elseif (preg_match('/<title>Index of/i', $body)) {
                    $isListing = true;
                }
                
                if ($isListing) {
                    $this->addFinding(
                        'DAST-DIR-001',
                        'Directory Listing Enabled',
                        "The directory '{$testUrl}' allows public directory listing. This exposes the file structure and filenames to any visitor.",
                        'medium',
                        'A05:2021-Security Misconfiguration',
                        'CWE-548',
                        $testUrl,
                        'Disable directory listing in the web server configuration (e.g., "Options -Indexes" in Apache or "autoindex off;" in Nginx).'
                    );
                }
            }
        }
    }

    // ── CORS Test ──────────────────────────────────────────────────────────

    private function testCORS(string $url): void {
        if ($this->reqCount >= $this->maxReqs) return;
        $evil = 'https://evil.cerberus-pentest.com';
        $res = $this->fetch($url, 'GET', [], ['Origin: ' . $evil]);
        $hdrs = $res[1];
        
        $acao = strtolower($hdrs['access-control-allow-origin'] ?? '');
        $acac = strtolower($hdrs['access-control-allow-credentials'] ?? '');

        if ($acao === '*') {
            $this->addFinding('DAST-CORS-001', 'Permissive CORS Policy (Wildcard Origin)',
                "The server responds with 'Access-Control-Allow-Origin: *', allowing any origin to read cross-origin responses. This can expose sensitive data to attacker-controlled sites.",
                'medium', 'A05:2021-Security Misconfiguration', 'CWE-346', $url,
                "Set Access-Control-Allow-Origin to specific trusted domains. Never use '*' for authenticated endpoints."
            );
        } elseif ($acao === $evil) {
            $severity = ($acac === 'true') ? 'critical' : 'high';
            $cred = ($acac === 'true') ? ' Combined with Access-Control-Allow-Credentials: true, this enables cookie theft.' : '';
            $this->addFinding('DAST-CORS-002', 'CORS Origin Reflection Vulnerability',
                "The server reflects the attacker-supplied Origin header back in the CORS response.{$cred}",
                $severity, 'A05:2021-Security Misconfiguration', 'CWE-346', $url,
                "Maintain an explicit allowlist of trusted origins. Never reflect the Origin header directly. Disable Allow-Credentials on public endpoints."
            );
        }
    }

    // ── Security Headers ──────────────────────────────────────────────────

    private function auditHeaders(string $url, array $headers, string $rawHeaders): void {
        $map = [
            'content-security-policy' => ['DAST-HDR-001','Missing Content-Security-Policy (CSP)','medium','CWE-693',
                'A CSP header prevents XSS by restricting script sources.',
                "Add Content-Security-Policy: default-src 'self' to all responses."],
            'x-frame-options' => ['DAST-HDR-002','Missing X-Frame-Options (Clickjacking)','medium','CWE-693',
                'Without X-Frame-Options or CSP frame-ancestors, the page can be embedded in a malicious iframe.',
                "Set X-Frame-Options: SAMEORIGIN or CSP frame-ancestors 'self'."],
            'x-content-type-options' => ['DAST-HDR-003','Missing X-Content-Type-Options','low','CWE-693',
                'Browsers may MIME-sniff responses, enabling content injection attacks.',
                'Add X-Content-Type-Options: nosniff to all responses.'],
            'strict-transport-security' => ['DAST-HDR-004','Missing HSTS Header','medium','CWE-319',
                'Without HSTS, users can be downgraded to plain HTTP, enabling MiTM attacks.',
                'Add Strict-Transport-Security: max-age=31536000; includeSubDomains; preload'],
            'referrer-policy' => ['DAST-HDR-005','Missing Referrer-Policy','low','CWE-200',
                'Without a Referrer-Policy, sensitive URLs may leak via the Referer header.',
                'Add Referrer-Policy: strict-origin-when-cross-origin to all responses.'],
            'permissions-policy' => ['DAST-HDR-010','Missing Permissions-Policy Header','low','CWE-693',
                'Without a Permissions-Policy, the browser may allow access to sensitive APIs like camera, microphone, and geolocation.',
                'Add Permissions-Policy: camera=(), microphone=(), geolocation=() to restrict browser feature access.'],
        ];

        if ($this->baseScheme === 'http') {
            $this->addFinding('DAST-HDR-007', 'Site Served Over Unencrypted HTTP',
                'The target application does not use HTTPS. All data including credentials are transmitted in plaintext.',
                'high', 'A02:2021-Cryptographic Failures', 'CWE-319', $url,
                'Obtain a TLS certificate and redirect all HTTP traffic to HTTPS.'
            );
        }

        foreach ($map as $header => [$id, $title, $sev, $cwe, $desc, $rem]) {
            if (!isset($headers[$header])) {
                $this->addFinding($id, $title, $desc, $sev, 'A05:2021-Security Misconfiguration', $cwe, $url, $rem);
            }
        }

        // Check for insecure CSP directives
        if (!empty($headers['content-security-policy'])) {
            $csp = strtolower($headers['content-security-policy']);
            if (strpos($csp, 'unsafe-inline') !== false || strpos($csp, 'unsafe-eval') !== false) {
                $this->addFinding('DAST-HDR-011', 'Weak Content-Security-Policy Directives',
                    "CSP contains unsafe-inline or unsafe-eval, significantly reducing XSS protection.",
                    'medium', 'A05:2021-Security Misconfiguration', 'CWE-693', $url,
                    'Remove unsafe-inline and unsafe-eval from CSP. Use nonce-based or hash-based script loading.'
                );
            }
        }

        // Check for missing Cache-Control on sensitive pages
        $cc = strtolower($headers['cache-control'] ?? '');
        if (empty($cc) || (strpos($cc, 'no-store') === false && strpos($cc, 'private') === false)) {
            $this->addFinding('DAST-HDR-012', 'Missing Cache-Control Security Directives',
                'Responses may be cached by proxies or browsers, potentially exposing sensitive data to unauthorized users.',
                'low', 'A05:2021-Security Misconfiguration', 'CWE-525', $url,
                'Set Cache-Control: no-store, no-cache, must-revalidate for pages containing sensitive data.'
            );
        }

        if (!empty($headers['server']) && preg_match('/Apache|nginx|IIS|PHP/i', $headers['server'])) {
            $this->addFinding('DAST-HDR-008', 'Server Software Version Disclosure',
                "Response reveals server technology: '{$headers['server']}'.",
                'low', 'A05:2021-Security Misconfiguration', 'CWE-200', $url,
                "Configure server to suppress or obscure the Server header."
            );
        }

        if (!empty($headers['x-powered-by'])) {
            $this->addFinding('DAST-HDR-009', 'Technology Stack Disclosure via X-Powered-By',
                "Response header X-Powered-By reveals: '{$headers['x-powered-by']}'.",
                'low', 'A05:2021-Security Misconfiguration', 'CWE-200', $url,
                'Suppress X-Powered-By header.'
            );
        }
    }

    // ── Cookie Security Auditing ──────────────────────────────────────────

    private function auditCookies(string $url, string $rawHeaders): void {
        preg_match_all('/^Set-Cookie:\s*(.+)$/mi', $rawHeaders, $matches);
        if (empty($matches[1])) return;

        foreach ($matches[1] as $cookie) {
            $parts = explode(';', $cookie);
            $nameVal = trim($parts[0]);
            $cookieName = explode('=', $nameVal)[0] ?? 'unknown';
            $lower = strtolower($cookie);

            if ($this->baseScheme === 'https' && strpos($lower, 'secure') === false) {
                $this->addFinding('DAST-COOKIE-001', "Cookie '{$cookieName}' Missing Secure Flag",
                    "Cookie '{$cookieName}' is set without the Secure attribute over HTTPS. It may be transmitted over unencrypted connections.",
                    'medium', 'A05:2021-Security Misconfiguration', 'CWE-614', $url,
                    'Add the Secure flag to all cookies served over HTTPS.'
                );
            }

            if (strpos($lower, 'httponly') === false) {
                $this->addFinding('DAST-COOKIE-002', "Cookie '{$cookieName}' Missing HttpOnly Flag",
                    "Cookie '{$cookieName}' is accessible via JavaScript (document.cookie), increasing XSS impact.",
                    'medium', 'A05:2021-Security Misconfiguration', 'CWE-1004', $url,
                    'Add the HttpOnly flag to prevent client-side script access to session cookies.'
                );
            }

            if (strpos($lower, 'samesite') === false) {
                $this->addFinding('DAST-COOKIE-003', "Cookie '{$cookieName}' Missing SameSite Attribute",
                    "Cookie '{$cookieName}' lacks SameSite attribute, making it susceptible to cross-site request forgery.",
                    'low', 'A01:2021-Broken Access Control', 'CWE-1275', $url,
                    'Set SameSite=Lax or SameSite=Strict on all cookies.'
                );
            }
        }
    }

    // ── SSL/TLS Verification ──────────────────────────────────────────────

    private function testSSL(string $url): void {
        if ($this->baseScheme !== 'https') return;
        $ch = curl_init();
        curl_setopt_array($ch, [
            CURLOPT_URL => $url,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_NOBODY => true,
            CURLOPT_TIMEOUT => $this->timeout,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_CERTINFO => true,
        ]);
        $result = curl_exec($ch);
        $sslErr = curl_errno($ch);
        $certInfo = curl_getinfo($ch, CURLINFO_CERTINFO);
        curl_close($ch);

        if ($sslErr === CURLE_SSL_CACERT || $sslErr === CURLE_SSL_PEER_CERTIFICATE || $sslErr === 60 || $sslErr === 51) {
            $this->addFinding('DAST-SSL-001', 'Invalid or Untrusted SSL/TLS Certificate',
                'The server SSL certificate is invalid, expired, or not trusted by the certificate authority chain.',
                'high', 'A02:2021-Cryptographic Failures', 'CWE-295', $url,
                'Install a valid TLS certificate from a trusted CA. Check expiration dates and certificate chain.'
            );
        }

        // Check certificate expiry if available
        if (!empty($certInfo) && is_array($certInfo)) {
            foreach ($certInfo as $cert) {
                if (!empty($cert['Expire date'])) {
                    $expiry = strtotime($cert['Expire date']);
                    if ($expiry && $expiry < time() + (30 * 86400)) {
                        $daysLeft = max(0, (int)(($expiry - time()) / 86400));
                        $this->addFinding('DAST-SSL-002', 'SSL Certificate Expiring Soon',
                            "The SSL certificate expires in {$daysLeft} days ({$cert['Expire date']}). Failure to renew will cause browser trust warnings.",
                            $daysLeft <= 7 ? 'high' : 'medium', 'A02:2021-Cryptographic Failures', 'CWE-298', $url,
                            'Renew the TLS certificate before expiration. Consider using automated certificate management (e.g., Let\'s Encrypt with auto-renewal).'
                        );
                    }
                    break;
                }
            }
        }
    }

    // ── HTTP Method Testing ───────────────────────────────────────────────

    private function testHttpMethods(string $url): void {
        $dangerous = ['TRACE', 'PUT', 'DELETE'];
        foreach ($dangerous as $method) {
            if ($this->reqCount >= $this->maxReqs) return;
            $ch = curl_init();
            curl_setopt_array($ch, [
                CURLOPT_URL => $url,
                CURLOPT_CUSTOMREQUEST => $method,
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_NOBODY => true,
                CURLOPT_TIMEOUT => $this->timeout,
                CURLOPT_SSL_VERIFYPEER => false,
                CURLOPT_SSL_VERIFYHOST => false,
            ]);
            curl_exec($ch);
            $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
            curl_close($ch);
            $this->reqCount++;

            if ($code >= 200 && $code < 400 && $code !== 301 && $code !== 302) {
                $sev = ($method === 'TRACE') ? 'medium' : 'low';
                $this->addFinding('DAST-HTTP-' . $method, "Insecure HTTP Method Enabled: {$method}",
                    "The server responds with HTTP {$code} to {$method} requests. " .
                    ($method === 'TRACE' ? 'TRACE enables Cross-Site Tracing (XST) attacks that can steal credentials.' : "Unrestricted {$method} may allow unauthorized data modification or deletion."),
                    $sev, 'A05:2021-Security Misconfiguration', 'CWE-749', $url,
                    "Disable the {$method} HTTP method in the server configuration."
                );
            }
        }
    }

    // ── Sensitive File Exposure ────────────────────────────────────────────

    private function testSensitiveFiles(): void {
        $probes = [
            '/.env'                => ['DAST-SENS-001', 'Exposed .env Config', 'critical'],
            '/.git/HEAD'           => ['DAST-SENS-002', 'Exposed .git Repo', 'critical'],
            '/phpinfo.php'         => ['DAST-SENS-003', 'phpinfo() Exposed', 'medium'],
            '/wp-config.php.bak'   => ['DAST-SENS-004', 'WP Config Backup', 'critical'],
            '/config.php.bak'      => ['DAST-SENS-005', 'Config Backup Exposed', 'critical'],
            '/backup.sql'          => ['DAST-SENS-006', 'DB Backup Exposed', 'critical'],
            '/.htaccess'           => ['DAST-SENS-009', 'Exposed .htaccess', 'medium'],
        ];

        foreach ($probes as $path => [$id, $title, $sev]) {
            if ($this->reqCount >= $this->maxReqs) return;
            $testUrl = $this->baseUrl . $path;
            $res = $this->fetch($testUrl, 'GET');
            if ($res[3] === 200 && strlen($res[0]) > 5) {
                $this->addFinding($id, $title, "Sensitive file exposed at {$testUrl}", $sev, 'A05:2021-Security Misconfiguration', 'CWE-538', $testUrl, 'Block direct access to this file.');
            }
        }
    }

    // ── Crawler / Utilities ──────────────────────────────────────────────

    private function extractForms(string $html, string $pageUrl): array {
        $forms = [];
        if (!preg_match_all('/<form[^>]*>(.*?)<\/form>/is', $html, $formMatches)) return $forms;

        foreach ($formMatches[0] as $formHtml) {
            $action = $pageUrl;
            if (preg_match('/action=(["\']?)([^"\'\s>]+)\1/i', $formHtml, $am)) {
                $raw = $am[2];
                $action = $this->resolveUrl($raw, $pageUrl);
            }

            $method = 'GET';
            if (preg_match('/method=(["\']?)([^"\'\s>]+)\1/i', $formHtml, $mm)) {
                $method = strtoupper($mm[2]);
            }

            $inputs = [];
            preg_match_all('/<(?:input|textarea|select)[^>]*name=(["\']?)([^"\'\s>]+)\1[^>]*>/i', $formHtml, $inputMatches);
            foreach ($inputMatches[2] as $name) {
                $inputs[$name] = 'cerberus_test';
            }

            if ($action && !empty($inputs)) {
                $forms[] = ['action' => $action, 'method' => $method, 'inputs' => $inputs];
            }
        }
        return $forms;
    }

    private function extractLinks(string $html, string $pageUrl): array {
        $links = [];
        preg_match_all('/href=["\']([^"\'#]+)["\']|href=(\S+)/i', $html, $m);
        foreach (array_merge($m[1], $m[2]) as $href) {
            if (!$href) continue;
            $resolved = $this->resolveUrl($href, $pageUrl);
            if ($resolved && $this->isSameHost($resolved) && strpos($resolved, '?') !== false) {
                $links[] = $resolved;
            }
        }
        return array_unique($links);
    }

    private function fetch(string $url, string $method = 'GET', array $postData = [], array $extraHeaders = [], bool $followRedirects = false): array {
        if ($this->reqCount >= $this->maxReqs) return ['', [], '', 0];
        $this->reqCount++;

        $ch = curl_init();
        curl_setopt_array($ch, [
            CURLOPT_URL            => $url,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_HEADER         => true,
            CURLOPT_TIMEOUT        => $this->timeout,
            CURLOPT_SSL_VERIFYPEER => false,
            CURLOPT_SSL_VERIFYHOST => false,
            CURLOPT_FOLLOWLOCATION => $followRedirects,
            CURLOPT_MAXREDIRS      => 3,
            CURLOPT_USERAGENT      => 'Mozilla/5.0 CerberusDASTEngine/4.0 Advanced',
        ]);

        if (strtoupper($method) === 'POST') {
            curl_setopt($ch, CURLOPT_POST, true);
            curl_setopt($ch, CURLOPT_POSTFIELDS, http_build_query($postData));
        }

        if (!empty($extraHeaders)) {
            curl_setopt($ch, CURLOPT_HTTPHEADER, $extraHeaders);
        }

        $response   = curl_exec($ch);
        $code       = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $headerSize = (int)curl_getinfo($ch, CURLINFO_HEADER_SIZE);
        curl_close($ch);

        if ($response === false) return ['', [], '', 0];

        $rawHeaders = substr($response, 0, $headerSize);
        $body       = substr($response, $headerSize);
        $headers    = [];
        
        foreach (explode("\r\n", $rawHeaders) as $i => $line) {
            if ($i === 0 || empty($line)) continue;
            $parts = explode(': ', $line, 2);
            if (count($parts) === 2) $headers[strtolower($parts[0])] = $parts[1];
        }

        return [$body, $headers, $rawHeaders, $code];
    }

    private function resolveUrl(string $href, string $base): string {
        if (preg_match('~^https?://~i', $href)) return $href;
        $parsed = parse_url($base);
        $scheme = $parsed['scheme'] ?? 'http';
        $host   = $parsed['host']   ?? '';
        $port   = isset($parsed['port']) ? ':' . $parsed['port'] : '';
        if (!$host) return '';
        if (strpos($href, '//') === 0) return $scheme . ':' . $href;
        if (strpos($href, '/')  === 0) return $scheme . '://' . $host . $port . $href;
        $basePath = $parsed['path'] ?? '/';
        $baseDir  = substr($basePath, 0, (int)strrpos($basePath, '/') + 1);
        return $scheme . '://' . $host . $port . $baseDir . $href;
    }

    private function isSameHost(string $url): bool {
        $h = parse_url($url, PHP_URL_HOST);
        return $h === $this->baseHost;
    }

    private function addFinding(string $ruleId, string $title, string $desc, string $severity, string $owasp, string $cwe, string $file, string $rem): void {
        $this->findings[] = [
            'rule_id'     => $ruleId,
            'title'       => $title,
            'description' => $desc,
            'severity'    => $severity,
            'owasp'       => $owasp,
            'cwe'         => $cwe,
            'file'        => $file,
            'remediation' => $rem,
        ];
    }

    private function finalizeReport(): array {
        $deduped = [];
        $seen = [];
        foreach ($this->findings as $f) {
            $key = ($f['rule_id'] ?? '') . '|' . ($f['file'] ?? '');
            if (!isset($seen[$key])) {
                $seen[$key] = true;
                $deduped[]  = $f;
            }
        }

        $duration = (int)((microtime(true) - $this->startMicro) * 1000);

        if (empty($deduped)) {
            $deduped[] = [
                'rule_id'     => 'DAST-INFO-001',
                'title'       => 'Comprehensive Scan Coverage Report',
                'description' => "Cerberus DAST v5.0 crawled the target ({$this->baseUrl}) and executed {$this->reqCount} active probes across " . count($this->visited) . " discovered endpoints. Tests included: XSS, SQLi, LFI, CMDi, CORS, Open Redirects, CSRF, Cookie Security, SSL/TLS, HTTP Methods, Directory Listing, and Security Header analysis. No exploitable vulnerabilities were detected.",
                'severity'    => 'info',
                'owasp'       => 'A00',
                'cwe'         => 'CWE-0',
                'file'        => $this->baseUrl,
                'remediation' => 'Continue monitoring. Security controls appear effective against standard attack payloads.',
            ];
        }

        return [
            'findings'       => $deduped,
            'files_scanned'  => $this->reqCount,
            'lines_scanned'  => count($this->visited),
            'duration_ms'    => $duration,
            'engine_version' => '5.0-CerberusDAST-Enterprise',
        ];
    }
}
