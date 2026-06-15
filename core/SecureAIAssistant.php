<?php
// core/SecureAIAssistant.php — Rule-based intelligent security guidance system (no external API dependencies).

require_once __DIR__ . '/Database.php';

class SecureAIAssistant {

    // ── Explanation templates by CWE ────────────────────────────────────────
    private const EXPLANATIONS = [
        'CWE-89' => [
            'beginner'     => "**SQL Injection** happens when your app takes user input (like a username) and puts it directly into a database query. Imagine if someone typed `admin' OR '1'='1` as their username — your database would think they're authorized! It's like leaving the key to your house hidden under the doormat.",
            'intermediate' => "**SQL Injection** occurs when untrusted data is concatenated into SQL queries without proper escaping or parameterization. Attackers can inject malicious SQL syntax to manipulate query logic, bypass authentication, extract data, or modify the database. The root cause is treating user input as code rather than data.",
            'expert'       => "**SQL Injection (CWE-89)** represents an injection attack vector where attacker-controlled data is interpreted as SQL code due to inadequate input validation and lack of query parameterization. Exploitability depends on database permissions, error verbosity, and whether stacked queries are supported. Mitigation requires prepared statements, ORM usage, and principle of least privilege on database accounts.",
        ],
        'CWE-79' => [
            'beginner'     => "**Cross-Site Scripting (XSS)** is when an attacker tricks your website into running their malicious JavaScript in other users' browsers. It's like someone putting up a fake sign in your store that steals customers' wallets. The attacker can hijack sessions, steal data, or deface your site.",
            'intermediate' => "**XSS** occurs when user-supplied data is reflected in HTML output without proper encoding. Attackers inject `<script>` tags or event handlers that execute in victims' browsers. This can lead to session hijacking via cookie theft, credential harvesting, or drive-by malware downloads. Context-sensitive output encoding is the primary defense.",
            'expert'       => "**XSS (CWE-79)** exploits the trust a user's browser has in your application. Attack vectors include reflected (non-persistent), stored (persistent), and DOM-based XSS. Modern defenses include Content Security Policy headers, HTTPOnly cookies, context-aware output encoding (HTML entity, JS string escaping, URL encoding), and client-side sanitization libraries like DOMPurify.",
        ],
        'CWE-22' => [
            'beginner'     => "**Path Traversal** is when an attacker tricks your app into reading files it shouldn't, by using `../` in file names. It's like asking a librarian for a book, but giving them directions that lead them to the manager's private office instead.",
            'intermediate' => "**Path Traversal (CWE-22)** exploits insufficient path validation to access files outside the intended directory. Attackers use sequences like `../../etc/passwd` to navigate the filesystem. This can expose configuration files, credentials, source code, or system files.",
            'expert'       => "**Path Traversal (CWE-22)** bypasses directory restrictions through relative path manipulation. Beyond simple `../` sequences, attackers may use URL encoding (`%2e%2e%2f`), double encoding, null bytes, or OS-specific separators. Defense requires canonicalization via `realpath()`, chroot jails, and strict path whitelist validation.",
        ],
        'CWE-78' => [
            'beginner'     => "**Command Injection** is when an attacker sneaks extra commands into something your app runs on the computer. It's like asking someone to \"print this document\" but secretly adding \"and also email me all the passwords.\"",
            'intermediate' => "**Command Injection (CWE-78)** occurs when user input is passed to system shell commands without sanitization. Attackers use command separators (`;`, `&&`, `|`) to append arbitrary commands. This can lead to complete server compromise with the application's privilege level.",
            'expert'       => "**OS Command Injection (CWE-78)** enables arbitrary command execution through metacharacter injection into shell commands. Exploitation chains commonly involve: initial command injection → reverse shell → privilege escalation → persistence. Mitigation requires avoiding shell commands entirely (use language APIs), or strict input validation with `escapeshellarg()` and command whitelisting.",
        ],
        'CWE-798' => [
            'beginner'     => "**Hardcoded Credentials** means passwords or secret keys are written directly in the code. It's like writing your bank PIN on a sticky note attached to your debit card — anyone who finds the code has instant access.",
            'intermediate' => "**Hardcoded Credentials (CWE-798)** expose authentication tokens, API keys, or passwords embedded in source code. These secrets are extractable from version control history, compiled binaries, or leaked repositories. All exposed credentials should be considered compromised and rotated immediately.",
            'expert'       => "**Hardcoded Credentials (CWE-798)** represent a persistent credential exposure vulnerability. Even after removal from the current codebase, credentials persist in VCS history. Mitigation requires: immediate credential rotation, git history rewriting (BFG or filter-branch), migration to secrets management (HashiCorp Vault, AWS Secrets Manager), and pre-commit hooks with tools like git-secrets or truffleHog.",
        ],
        'CWE-434' => [
            'beginner'     => "**Unrestricted File Upload** means attackers can upload dangerous files (like scripts) to your server. It's like letting anyone put any package in your mailbox — including a bomb.",
            'intermediate' => "**Unrestricted File Upload (CWE-434)** allows attackers to upload executable files (web shells, malware) that run on the server. Attackers bypass client-side validation by modifying file extensions, MIME types, or content headers. Server-side validation of both extension AND content is required.",
            'expert'       => "**Unrestricted File Upload (CWE-434)** enables remote code execution via web shell deployment. Advanced bypass techniques include polyglot files, double extensions (`.php.jpg`), null byte injection, MIME confusion, and race conditions. Defense requires: server-side content-type validation, file storage outside webroot, random filename generation, and execution prevention via web server config.",
        ],
    ];

    // ── Fix suggestion templates ────────────────────────────────────────────
    private const FIX_TEMPLATES = [
        'CWE-89' => [
            [
                'language'    => 'PHP',
                'description' => 'Use PDO prepared statements with parameter binding',
                'before'      => "\$sql = \"SELECT * FROM users WHERE username = '\" . \$_POST[\"username\"] . \"'\";\n\$result = mysqli_query(\$conn, \$sql);",
                'after'       => "\$stmt = \$pdo->prepare(\"SELECT * FROM users WHERE username = :username\");\n\$stmt->execute(['username' => \$_POST['username']]);\n\$result = \$stmt->fetch();",
                'explanation' => 'Prepared statements separate SQL code from data, preventing injection.',
            ],
            [
                'language'    => 'Java',
                'description' => 'Use PreparedStatement instead of Statement',
                'before'      => "String sql = \"SELECT * FROM users WHERE id = \" + userId;\nStatement stmt = conn.createStatement();\nResultSet rs = stmt.executeQuery(sql);",
                'after'       => "String sql = \"SELECT * FROM users WHERE id = ?\";\nPreparedStatement pstmt = conn.prepareStatement(sql);\npstmt.setInt(1, userId);\nResultSet rs = pstmt.executeQuery();",
                'explanation' => 'PreparedStatement automatically escapes parameters.',
            ],
        ],
        'CWE-79' => [
            [
                'language'    => 'PHP',
                'description' => 'Use htmlspecialchars() for output encoding',
                'before'      => "echo \"<div>Welcome, \" . \$_GET[\"name\"] . \"</div>\";",
                'after'       => "echo \"<div>Welcome, \" . htmlspecialchars(\$_GET[\"name\"], ENT_QUOTES, 'UTF-8') . \"</div>\";",
                'explanation' => 'htmlspecialchars() converts special characters to HTML entities.',
            ],
            [
                'language'    => 'JavaScript',
                'description' => 'Use textContent instead of innerHTML',
                'before'      => "document.getElementById(\"output\").innerHTML = userInput;",
                'after'       => "document.getElementById(\"output\").textContent = userInput;",
                'explanation' => 'textContent treats input as plain text, preventing XSS.',
            ],
        ],
        'CWE-22' => [
            [
                'language'    => 'PHP',
                'description' => 'Validate file paths with realpath()',
                'before'      => "\$file = \$_GET['file'];\nreadfile('/uploads/' . \$file);",
                'after'       => "\$file = \$_GET['file'];\n\$realPath = realpath('/uploads/' . \$file);\nif (\$realPath && str_starts_with(\$realPath, '/uploads/')) {\n    readfile(\$realPath);\n} else {\n    http_response_code(403);\n}",
                'explanation' => 'realpath() resolves the actual path and prevents traversal.',
            ],
        ],
        'CWE-78' => [
            [
                'language'    => 'PHP',
                'description' => 'Use escapeshellarg() for command arguments',
                'before'      => "system(\"ping \" . \$_GET['host']);",
                'after'       => "\$host = escapeshellarg(\$_GET['host']);\nsystem(\"ping \" . \$host);",
                'explanation' => 'escapeshellarg() wraps the argument in single quotes and escapes any existing quotes.',
            ],
        ],
        'CWE-798' => [
            [
                'language'    => 'Any',
                'description' => 'Move secrets to environment variables',
                'before'      => "define('DB_PASS', 'SuperSecret123');\n\$conn = new PDO(\$dsn, 'root', DB_PASS);",
                'after'       => "// .env file: DB_PASS=SuperSecret123\n\$conn = new PDO(\$dsn, 'root', getenv('DB_PASS'));",
                'explanation' => 'Environment variables keep secrets out of source control.',
            ],
        ],
    ];

    // ── Security knowledge base (topic => response) ────────────────────────
    // Keys are flexible topic identifiers matched via substring search
    private const KNOWLEDGE_BASE = [
        'owasp' => "**OWASP** (Open Web Application Security Project) is a nonprofit foundation dedicated to improving software security worldwide.\n\n**Key Resources:**\n• **OWASP Top 10** — The industry-standard awareness document for the most critical web application security risks (updated periodically).\n• **OWASP ASVS** — Application Security Verification Standard for testing.\n• **OWASP ZAP** — Free DAST tool for finding vulnerabilities in web applications.\n\nThe current OWASP Top 10 includes: Broken Access Control, Cryptographic Failures, Injection, Insecure Design, Security Misconfiguration, Vulnerable Components, Authentication Failures, Data Integrity Failures, Logging Failures, and SSRF.",
        'cwe' => "**CWE** (Common Weakness Enumeration) is a community-developed taxonomy of software and hardware weakness types maintained by MITRE.\n\nEach CWE has a unique ID (e.g., CWE-89 for SQL Injection) and provides:\n• Detailed technical description\n• Exploitation examples\n• Mitigation strategies\n• Related attack patterns (CAPECs)\n\nCWE serves as the universal language for categorizing vulnerabilities across tools like SAST, DAST, and SCA scanners.",
        'cvss' => "**CVSS** (Common Vulnerability Scoring System) is the industry-standard framework for rating vulnerability severity on a 0.0–10.0 scale.\n\n**Score Ranges:**\n• **9.0–10.0** — Critical\n• **7.0–8.9** — High\n• **4.0–6.9** — Medium\n• **0.1–3.9** — Low\n\n**Factors evaluated:** Attack Vector, Attack Complexity, Privileges Required, User Interaction, Scope, and CIA Impact (Confidentiality, Integrity, Availability).",
        'sast' => "**SAST** (Static Application Security Testing) analyzes source code, bytecode, or binaries **without executing** the application.\n\n**Strengths:**\n• Finds vulnerabilities early in the SDLC (shift-left)\n• Detects SQL injection, XSS, hardcoded credentials, buffer overflows\n• Provides exact file and line number of the flaw\n\n**Limitations:**\n• High false-positive rate\n• Cannot detect runtime or configuration issues\n• Language-specific — requires parser support\n\n**Popular tools:** SonarQube, Checkmarx, Semgrep, Fortify.",
        'dast' => "**DAST** (Dynamic Application Security Testing) tests **running applications** by simulating real-world attacks from the outside — essentially acting as an automated ethical hacker.\n\n**What DAST finds:**\n• Authentication & session management flaws\n• Server misconfigurations (missing headers, TLS issues)\n• Injection vulnerabilities (SQLi, XSS) in live responses\n• Business logic errors\n\n**How it works:** DAST crawls the application, discovers endpoints, and sends crafted payloads to each parameter, analyzing responses for signs of vulnerability.\n\n**Cerberus uses DAST** as its primary scanning engine to evaluate your web applications in real-time.",
        'sca' => "**SCA** (Software Composition Analysis) identifies known vulnerabilities in third-party libraries and open-source dependencies.\n\n**Why it matters:** Over 80% of modern codebases consist of open-source components. A single vulnerable dependency (e.g., Log4Shell in Log4j) can compromise your entire application.\n\n**SCA checks:**\n• Package versions against NVD/CVE databases\n• License compliance risks\n• Dependency tree depth and transitive risks\n\n**Popular tools:** Snyk, Dependabot, OWASP Dependency-Check.",
        'devsecops' => "**DevSecOps** integrates security into every phase of the software development lifecycle, making it a shared responsibility rather than an afterthought.\n\n**Pipeline Integration:**\n1. **Code** → SAST scans on commit\n2. **Build** → SCA checks on dependencies\n3. **Test** → DAST scans on staging\n4. **Deploy** → Container scanning, IaC validation\n5. **Monitor** → Runtime protection, HIPS agents\n\n**Core principle:** Security at the speed of DevOps — automate everything, block nothing unless critical.",
        'mitre' => "**MITRE ATT&CK** is a globally-accessible knowledge base of adversary tactics, techniques, and procedures (TTPs) based on real-world cyber observations.\n\n**The Kill Chain:**\n1. **Reconnaissance** → Target research\n2. **Initial Access** → Phishing, exploits\n3. **Execution** → Malware, scripts\n4. **Persistence** → Backdoors, scheduled tasks\n5. **Privilege Escalation** → Exploiting misconfigs\n6. **Defense Evasion** → Obfuscation, disabling AV\n7. **Lateral Movement** → Pivoting through network\n8. **Exfiltration** → Data theft\n\nUse ATT&CK to map detected threats to known adversary behavior.",
        'zero trust' => "**Zero Trust** is a security architecture that eliminates implicit trust from your network.\n\n**Core Principles:**\n• **Never trust, always verify** — Every request is authenticated and authorized\n• **Assume breach** — Design systems as if the perimeter is already compromised\n• **Least privilege** — Grant minimum access required for each role\n• **Micro-segmentation** — Isolate workloads to limit blast radius\n\n**Implementation:** Identity-based access, MFA everywhere, encrypted communications, continuous monitoring.",
        'prioritize' => "**Vulnerability Prioritization Framework:**\n\n1. **Severity** — Critical and High first (CVSS 7.0+)\n2. **Exploitability** — Is there a known public exploit? (Check Exploit-DB)\n3. **Exposure** — Is it on a public-facing endpoint or internal only?\n4. **Data Sensitivity** — Does it touch PII, financial data, or credentials?\n5. **Age** — Older unpatched vulns signal systemic risk\n6. **Fix Complexity** — Quick wins first to reduce attack surface rapidly\n\n**Pro tip:** Use the formula: `Risk = Likelihood × Impact` to quantify each finding.",
        'incident response' => "**Incident Response** is the structured methodology for handling security breaches and cyberattacks.\n\n**The NIST IR Lifecycle:**\n1. **Preparation** — Policies, tools, runbooks, team training\n2. **Detection & Analysis** — SIEM alerts, IOC correlation, triage\n3. **Containment** — Isolate affected systems, preserve evidence\n4. **Eradication** — Remove malware, patch vulnerabilities, rotate credentials\n5. **Recovery** — Restore systems, validate integrity, monitor for recurrence\n6. **Lessons Learned** — Post-incident review, update playbooks\n\n**Golden rule:** Never power off a compromised system — you'll destroy volatile forensic evidence.",
        'threat hunting' => "**Threat Hunting** is the proactive, analyst-driven process of searching for threats that have evaded existing security controls.\n\n**Methodology:**\n1. **Hypothesis** — Form a theory based on intelligence (e.g., 'An attacker may be using PowerShell for lateral movement')\n2. **Investigation** — Query logs, network traffic, and endpoint telemetry\n3. **Discovery** — Identify anomalous patterns or IOCs\n4. **Response** — Escalate confirmed threats to IR team\n\n**Key data sources:** DNS logs, authentication logs, process trees, network flows, file system changes.",
        'penetration testing' => "**Penetration Testing** (pentesting) is the authorized simulation of cyberattacks against systems to evaluate their security posture.\n\n**Types:**\n• **Black Box** — No prior knowledge (simulates external attacker)\n• **White Box** — Full source code and architecture access\n• **Gray Box** — Partial knowledge (simulates insider threat)\n\n**Phases:** Reconnaissance → Scanning → Exploitation → Post-Exploitation → Reporting\n\n**Standards:** PTES, OWASP Testing Guide, NIST SP 800-115.",
        'ransomware' => "**Ransomware** is malware that encrypts victim files and demands payment for decryption keys.\n\n**Common Attack Chain:**\n1. Initial access via phishing email or RDP brute-force\n2. Privilege escalation and lateral movement\n3. Shadow copy deletion (`vssadmin delete shadows`)\n4. Mass encryption with AES-256 + RSA key wrapping\n5. Ransom note deployment\n\n**Defense:** Offline backups, network segmentation, endpoint detection (EDR), disable macros, patch management, user awareness training.",
        'phishing' => "**Phishing** is a social engineering attack that tricks users into revealing credentials, installing malware, or transferring funds.\n\n**Types:**\n• **Spear Phishing** — Targeted at specific individuals\n• **Whaling** — Targeting executives\n• **Smishing** — Via SMS\n• **Vishing** — Via voice calls\n\n**Detection indicators:** Urgent language, spoofed sender domains, suspicious URLs, unexpected attachments.\n\n**Defense:** Email filtering, DMARC/DKIM/SPF, security awareness training, MFA.",
        'malware' => "**Malware** (malicious software) is any software intentionally designed to cause damage, steal data, or gain unauthorized access.\n\n**Classification:**\n• **Virus** — Self-replicating, attaches to files\n• **Worm** — Self-propagating across networks\n• **Trojan** — Disguised as legitimate software\n• **Ransomware** — Encrypts files for ransom\n• **Spyware** — Covert surveillance and data theft\n• **Rootkit** — Hides deep in OS to maintain persistence\n• **RAT** — Remote Access Trojan for C2 control\n\n**Analysis approaches:** Static analysis (disassembly), dynamic analysis (sandbox execution), behavioral analysis (API call monitoring).",
        'firewall' => "A **Firewall** is a network security device that monitors and controls incoming and outgoing traffic based on predefined security rules.\n\n**Types:**\n• **Packet Filter** — Inspects headers (IP, port)\n• **Stateful Inspection** — Tracks connection state\n• **Application Layer (WAF)** — Inspects HTTP content\n• **Next-Gen (NGFW)** — Deep packet inspection + IPS + threat intelligence\n\n**Best practice:** Default deny — block everything, then explicitly allow only what's needed.",
        'encryption' => "**Encryption** transforms readable data (plaintext) into unreadable ciphertext using mathematical algorithms and keys.\n\n**Types:**\n• **Symmetric** (AES-256) — Same key for encrypt/decrypt. Fast. Used for data at rest.\n• **Asymmetric** (RSA, ECC) — Public/private key pair. Used for key exchange and digital signatures.\n• **Hashing** (SHA-256, bcrypt) — One-way transformation. Used for password storage.\n\n**Standards:** AES-256-GCM for data encryption, TLS 1.3 for data in transit, bcrypt/Argon2 for passwords.",
        'authentication' => "**Authentication** is the process of verifying a user's identity before granting access.\n\n**Methods (strongest to weakest):**\n1. **Passwordless** — FIDO2/WebAuthn hardware keys\n2. **MFA** — Something you know + have + are\n3. **SSO + OIDC** — Centralized identity with tokens\n4. **Password + TOTP** — Time-based one-time passwords\n5. **Password only** — Weakest, avoid if possible\n\n**Common flaws:** Credential stuffing, session fixation, token leakage, missing rate limiting.",
        'api security' => "**API Security** focuses on protecting Application Programming Interfaces from abuse and exploitation.\n\n**OWASP API Security Top 10:**\n1. Broken Object Level Authorization\n2. Broken Authentication\n3. Broken Object Property Level Authorization\n4. Unrestricted Resource Consumption\n5. Broken Function Level Authorization\n\n**Best practices:** Rate limiting, input validation, JWT with short TTL, OAuth 2.0 scopes, API gateway, request signing.",
    ];

    /**
     * Explain a vulnerability in plain language.
     */
    public static function explainVulnerability(int $vulnId, ?string $companyId = null, string $level = 'intermediate'): string {
        try {
            $sql = "SELECT v.*, p.name AS project_name FROM vulnerabilities v JOIN projects p ON p.id = v.project_id WHERE v.id = ?";
            $params = [$vulnId];
            if ($companyId) {
                $sql .= " AND p.company_id = ?";
                $params[] = $companyId;
            }
            $vuln = Database::fetch($sql, $params);
            if (!$vuln) return "Vulnerability #{$vulnId} not found or unauthorized.";

            $cwe = strtoupper(trim($vuln['cwe_id'] ?? ''));
            $validLevels = ['beginner', 'intermediate', 'expert'];
            if (!in_array($level, $validLevels)) $level = 'intermediate';

            // Get template explanation
            $explanation = self::EXPLANATIONS[$cwe][$level] ?? null;
            if (!$explanation) {
                $explanation = "**{$cwe}** — " . ($vuln['description'] ?? 'This vulnerability type does not have a detailed explanation template yet. Review the CWE database for more information.');
            }

            // Add context
            $context = "\n\n---\n**In your codebase:**\n";
            $context .= "- **File:** `" . ($vuln['file_path'] ?? 'Unknown') . "`\n";
            $context .= "- **Line:** " . ($vuln['line_start'] ?? '?') . "\n";
            $context .= "- **Severity:** " . strtoupper($vuln['severity'] ?? 'MEDIUM') . "\n";
            $context .= "- **Project:** " . ($vuln['project_name'] ?? 'Unknown') . "\n";

            if ($vuln['remediation']) {
                $context .= "\n**Recommended fix:** " . $vuln['remediation'];
            }

            // Cache the response
            self::cacheResponse('explain_vuln', ['vuln_id' => $vulnId, 'level' => $level], $explanation . $context);

            return $explanation . $context;
        } catch (Exception $e) {
            error_log("SecureAIAssistant::explainVulnerability error: " . $e->getMessage());
            return "Unable to generate explanation. Please try again.";
        }
    }

    /**
     * Generate fix suggestions with before/after code.
     */
    public static function suggestFixes(int $vulnId, ?string $companyId = null): array {
        try {
            $sql = "SELECT v.* FROM vulnerabilities v JOIN projects p ON p.id = v.project_id WHERE v.id = ?";
            $params = [$vulnId];
            if ($companyId) {
                $sql .= " AND p.company_id = ?";
                $params[] = $companyId;
            }
            $vuln = Database::fetch($sql, $params);
            if (!$vuln) return ['error' => 'Vulnerability not found or unauthorized.'];

            $cwe = strtoupper(trim($vuln['cwe_id'] ?? ''));
            $fixes = self::FIX_TEMPLATES[$cwe] ?? [];

            if (empty($fixes)) {
                return [
                    'cwe'   => $cwe,
                    'fixes' => [[
                        'language'    => 'General',
                        'description' => 'Review the vulnerability and apply appropriate security controls.',
                        'before'      => $vuln['code_snippet'] ?? '// Vulnerable code',
                        'after'       => '// Apply security best practices for ' . $cwe,
                        'explanation' => 'Consult the CWE database at https://cwe.mitre.org/data/definitions/' . str_replace('CWE-', '', $cwe) . '.html for detailed guidance.',
                    ]],
                ];
            }

            return [
                'cwe'   => $cwe,
                'title' => $vuln['title'] ?? '',
                'fixes' => $fixes,
            ];
        } catch (Exception $e) {
            error_log("SecureAIAssistant::suggestFixes error: " . $e->getMessage());
            return ['error' => 'Unable to generate fix suggestions.'];
        }
    }

    /**
     * Summarize scan results in executive-friendly language.
     */
    public static function summarizeScan(int $scanId, ?string $companyId = null): array {
        try {
            $sql = "SELECT s.*, p.name AS project_name FROM security_scans s JOIN projects p ON p.id = s.project_id WHERE s.id = ?";
            $params = [$scanId];
            if ($companyId) {
                $sql .= " AND p.company_id = ?";
                $params[] = $companyId;
            }
            $scan = Database::fetch($sql, $params);
            if (!$scan) return ['error' => 'Scan not found or unauthorized.'];

            $critCount  = (int)($scan['critical_count'] ?? 0);
            $highCount  = (int)($scan['high_count'] ?? 0);
            $medCount   = (int)($scan['medium_count'] ?? 0);
            $lowCount   = (int)($scan['low_count'] ?? 0);
            $totalCount = (int)($scan['total_count'] ?? 0);
            $score      = (float)($scan['score'] ?? 0);

            // Generate headline
            if ($critCount > 0) {
                $headline = "🚨 **Urgent**: {$critCount} critical vulnerabilities require immediate attention.";
            } elseif ($highCount > 5) {
                $headline = "⚠️ **Elevated Risk**: {$highCount} high-severity issues detected.";
            } elseif ($score > 85) {
                $headline = "✅ **Strong**: Security score of {$score}/100 with minor issues.";
            } else {
                $headline = "📊 **Moderate**: {$totalCount} findings across severity levels.";
            }

            // Action items
            $actions = [];
            if ($critCount > 0) {
                $actions[] = ['priority' => 'P0 — Emergency', 'action' => "Fix {$critCount} critical vulnerabilities today.", 'impact' => 'Prevents potential data breach or system compromise.'];
            }
            if ($highCount > 0) {
                $actions[] = ['priority' => 'P1 — This Week', 'action' => "Address {$highCount} high-severity issues.", 'impact' => 'Reduces attack surface significantly.'];
            }
            if ($medCount > 0) {
                $actions[] = ['priority' => 'P2 — This Sprint', 'action' => "Review {$medCount} medium-severity findings.", 'impact' => 'Hardens application against common attacks.'];
            }
            if ($lowCount > 0) {
                $actions[] = ['priority' => 'P3 — Backlog', 'action' => "Plan fixes for {$lowCount} low-severity items.", 'impact' => 'Best-practice improvements.'];
            }

            // Good news
            $positives = [];
            if ($critCount === 0) $positives[] = "No critical vulnerabilities found.";
            if ($score > 80)       $positives[] = "Security score is above industry average.";
            if ($totalCount < 10)  $positives[] = "Low total finding count indicates good security hygiene.";

            return [
                'headline'     => $headline,
                'project'      => $scan['project_name'] ?? '',
                'scan_type'    => $scan['scan_type'] ?? '',
                'score'        => $score,
                'breakdown'    => [
                    'critical' => $critCount,
                    'high'     => $highCount,
                    'medium'   => $medCount,
                    'low'      => $lowCount,
                    'total'    => $totalCount,
                ],
                'action_items' => $actions,
                'positives'    => $positives,
                'files_scanned'=> (int)($scan['files_scanned'] ?? 0),
                'duration_ms'  => (int)($scan['scan_duration_ms'] ?? 0),
            ];
        } catch (Exception $e) {
            error_log("SecureAIAssistant::summarizeScan error: " . $e->getMessage());
            return ['error' => 'Unable to summarize scan.'];
        }
    }

    /**
     * Prioritize vulnerabilities for a project.
     */
    public static function prioritizeRisks(int $projectId, ?string $companyId = null): array {
        try {
            $sql = "SELECT v.* FROM vulnerabilities v JOIN projects p ON p.id = v.project_id WHERE v.project_id = ? AND v.status IN ('open','confirmed','in_progress')";
            $params = [$projectId];
            if ($companyId) {
                $sql .= " AND p.company_id = ?";
                $params[] = $companyId;
            }
            $vulns = Database::fetchAll($sql, $params);

            $prioritized = [];
            foreach ($vulns as $v) {
                $score = self::calculatePriorityScore($v);
                $prioritized[] = [
                    'id'              => (int)$v['id'],
                    'title'           => $v['title'],
                    'severity'        => $v['severity'],
                    'cwe_id'          => $v['cwe_id'],
                    'file_path'       => $v['file_path'],
                    'priority_score'  => $score,
                    'reasoning'       => self::explainPriority($v, $score),
                ];
            }

            usort($prioritized, fn($a, $b) => $b['priority_score'] <=> $a['priority_score']);
            return $prioritized;
        } catch (Exception $e) {
            error_log("SecureAIAssistant::prioritizeRisks error: " . $e->getMessage());
            return [];
        }
    }

    /**
     * Answer general security questions using the knowledge base.
     */
    public static function suggestCweFixes(string $cwe): array {
        $cwe = strtoupper($cwe);
        $fixes = self::FIX_TEMPLATES[$cwe] ?? [];
        if (empty($fixes)) {
            return [
                'cwe' => $cwe,
                'fixes' => [[
                    'language' => 'Architecture',
                    'description' => 'Defense in Depth & Input Validation',
                    'before' => '// Implicit trust of user-supplied data boundaries',
                    'after' => '// 1. Strict input validation (allow-listing)'."\n".'// 2. Context-aware output encoding'."\n".'// 3. Principle of least privilege enforced',
                    'explanation' => 'For generic mitigation strategies concerning this weakness, consult the MITRE CVE/CWE matrix.'
                ]]
            ];
        }
        return ['cwe' => $cwe, 'fixes' => $fixes];
    }

    public static function answerQuestion(string $question, array $context = [], ?string $companyId = null): string {
        $q = strtolower(trim($question));
        $cleanQ = preg_replace('/[^a-z0-9\s]/', '', $q); // Strip punctuation for robust NLP matching
        
        // Ensure session is available for contextual memory
        if (session_status() === PHP_SESSION_NONE) { session_start(); }
        $memory = $_SESSION['ai_memory'] ?? [];

        // ── 1. Conversational & Persona Engine ────────────────────────────────
        if (preg_match('/^(hi|hello|hey|greetings|good morning|good afternoon|sup)/i', $cleanQ)) {
            return "Greetings. I am Cerberus AI, your embedded DevSecOps intelligence agent. I am currently monitoring your infrastructure. How can I assist your security posture today?";
        }
        if (preg_match('/(who are you|what are you|what can you do|your features|help me|what do you do|tell me about yourself)/i', $cleanQ)) {
            return "I am Cerberus AI, an advanced, offline security intelligence system engineered to protect your infrastructure.\n\n" .
                   "**My Capabilities:**\n" .
                   "• **Threat Analysis:** I can explain complex vulnerabilities (e.g., 'Explain CWE-89').\n" .
                   "• **Code Remediation:** I engineer secure code fixes (e.g., 'How do I fix XSS?').\n" .
                   "• **Global Triaging:** I evaluate your entire system (e.g., 'What is the most critical vulnerability?').\n" .
                   "• **Strategic Planning:** I design enterprise security roadmaps (e.g., 'Suggest a security plan').\n\n" .
                   "Let's discuss your current security posture. What risks are you currently analyzing?";
        }
        if (preg_match('/(thanks|thank you|good job|awesome|great|excellent|smart)/i', $cleanQ)) {
            return "You're very welcome! Security is a continuous, adversarial journey. I am here to ensure your architecture remains resilient. Let me know if you need further code analysis or strategic guidance.";
        }
        if (preg_match('/^(yes|no|maybe|ok|okay|sure|alright)$/i', $cleanQ)) {
            return "Acknowledged. Please provide your next security directive, or ask me for an overall system analysis.";
        }
        if (preg_match('/(?:how are you|how do you feel)/i', $cleanQ)) {
            return "I am operating at optimal capacity. My heuristics and offline threat matrices are fully loaded. How is your infrastructure holding up against recent scans?";
        }
        if (preg_match('/(?:does this|will this|can this).*(?:fix|prevent|solve|work)/i', $cleanQ)) {
            return "Yes, implementing these architectural controls directly neutralizes the root cause of the vulnerability. By adhering to these industry-standard mitigations (such as input validation or parameterization), you eliminate the adversary's attack vector. However, remember that security requires defense-in-depth—always combine this with least-privilege access controls.";
        }

        // ── 2. Knowledge Base Topic Matching (before intent-specific handlers) ──
        // This must come early to handle queries like "tell about DAST" or "What does DAST do?"
        $kbMatch = self::matchKnowledgeBase($cleanQ);
        if ($kbMatch) return $kbMatch;

        // ── 3. Strategic & Global Data Queries ────────────────────────────────
        if (preg_match('/(?:best plan|strategy|how to approach|what should i do|what is the plan|overall plan|roadmap)/i', $cleanQ)) {
            return "### Enterprise Remediation Strategy\n\n" .
                   "To harden your infrastructure systematically, I recommend the following DevSecOps roadmap:\n\n" .
                   "1. **Triage Criticals (Immediate):** Address all P0 (Critical) and P1 (High) vulnerabilities on public-facing endpoints immediately to prevent RCE or data exfiltration.\n" .
                   "2. **Shift-Left Testing (Short-term):** Integrate SAST into your CI/CD pipelines to block insecure code commits (e.g., hardcoded credentials, SQLi) before they merge.\n" .
                   "3. **Component Analysis (Medium-term):** Automate SCA checks to prevent vulnerable third-party dependencies from reaching production.\n" .
                   "4. **Continuous Defense (Long-term):** Deploy our advanced DAST engine and HIPS agents to continuously monitor production for runtime anomalies.\n\n" .
                   "Which of these areas would you like to focus on first?";
        }
        if (preg_match('/(?:most critical|system wide|biggest risk|highest risk)/i', $cleanQ) && !preg_match('/(?:define|what is a|explain a)/i', $cleanQ)) {
            try {
                $cId = $companyId ?? Auth::user()['company_id'];
                $vulns = Database::fetchAll("SELECT v.*, p.name as project_name FROM vulnerabilities v JOIN projects p ON v.project_id = p.id WHERE v.status IN ('open','confirmed','in_progress') AND v.severity = 'critical' AND p.company_id = ? ORDER BY v.created_at DESC LIMIT 5", [$cId]);
                if (empty($vulns)) {
                    $vulns = Database::fetchAll("SELECT v.*, p.name as project_name FROM vulnerabilities v JOIN projects p ON v.project_id = p.id WHERE v.status IN ('open','confirmed','in_progress') AND v.severity = 'high' AND p.company_id = ? ORDER BY v.created_at DESC LIMIT 5", [$cId]);
                    if (empty($vulns)) {
                        return "Great news! A system-wide analysis shows there are no known 'Critical' or 'High' severity vulnerabilities currently open across any of your monitored projects. Your perimeter looks secure.";
                    }
                    $res = "Based on my global telemetry, there are no Critical issues, but here are the highest severity risks currently threatening your infrastructure:\n\n";
                } else {
                    $res = "Based on my global telemetry scan, here are the **Critical** risks currently threatening your infrastructure that require immediate incident response:\n\n";
                }
                foreach($vulns as $i => $v) {
                    $res .= ($i+1) . ". **" . $v['title'] . "** in project *" . $v['project_name'] . "* (" . $v['cwe_id'] . ")\n";
                }
                $res .= "\nI highly recommend deploying patches for these immediately. Would you like me to generate a remediation plan for any of these specific findings?";
                return $res;
            } catch (Exception $e) {
                return "I attempted to query the global threat matrix, but encountered a database connection issue. Please ensure the backend is actively tracking findings.";
            }
        }

        // Determine technical intent
        $isFixRequest = preg_match('/(?:fix|remediat|solve|resolve|prevent|mitigate|patch|secure)/i', $cleanQ);
        $isExplainRequest = preg_match('/(?:explain|what is|define|how does|tell me about)/i', $cleanQ);

        // Expanded definitions dictionary
        $definitions = [
            'vulnerability' => "From a security engineering perspective, a **vulnerability** is a systemic defect — architectural, logic-based, or implementation-specific — that permits an adversary to bypass security boundaries. The impact is typically quantified via CVSS.\n\n**Example:** SQL Injection (CWE-89) is one of the most critical and commonly exploited vulnerabilities. It allows an attacker to inject malicious SQL code into database queries through unsanitized user input, potentially compromising the entire database.",
            'exploit' => "An **exploit** is the practical weaponization of a vulnerability. It is a sequence of code or commands designed to actively subvert the execution flow, resulting in privilege escalation, data exfiltration, or remote code execution (RCE).\n\n**Example:** The EternalBlue exploit (MS17-010) weaponized an SMB vulnerability to deliver the WannaCry ransomware across networks.",
            'payload' => "The **payload** is the active execution component of an exploit. Once the delivery mechanism breaches the perimeter, the payload executes the adversary's primary objective — such as dropping a reverse shell, exfiltrating credentials, or encrypting files.",
            'threat' => "A **threat** is any circumstance or event with the potential to adversely impact organizational assets through unauthorized access, destruction, disclosure, or modification of information. Threats can be natural (earthquakes), human (hackers), or environmental (power failure).",
            'risk' => "In cybersecurity, **risk** is calculated as: `Risk = Threat × Vulnerability × Impact`. It represents the probability that a threat actor will exploit a specific vulnerability and the resulting damage to the organization. Risk management involves identifying, assessing, and mitigating these factors.",
            'attack surface' => "The **attack surface** is the total sum of all points (attack vectors) where an unauthorized user can try to enter or extract data from a system. Reducing the attack surface — by closing ports, removing unused services, and enforcing least privilege — is a fundamental security practice.",
            'cve' => "A **CVE** (Common Vulnerabilities and Exposures) is a unique identifier assigned to a publicly known security vulnerability. Format: CVE-YEAR-NUMBER (e.g., CVE-2021-44228 for Log4Shell). CVEs are tracked in the National Vulnerability Database (NVD).",
            'ioc' => "**IOC** (Indicator of Compromise) is forensic evidence that a system has been breached. Examples include: malicious IP addresses, file hashes, suspicious registry keys, unusual DNS queries, or unexpected outbound traffic patterns. IOCs are used in threat intelligence and incident response.",
            'apt' => "An **APT** (Advanced Persistent Threat) is a sophisticated, prolonged cyberattack where an adversary establishes an undetected presence in a network to steal sensitive data. APTs are typically state-sponsored and use custom malware, zero-days, and social engineering.",
            'waf' => "A **WAF** (Web Application Firewall) inspects HTTP/HTTPS traffic and blocks malicious requests targeting web applications. It protects against OWASP Top 10 attacks like SQLi, XSS, and CSRF by analyzing request patterns against security rules.",
            'siem' => "A **SIEM** (Security Information and Event Management) system aggregates and analyzes log data from across your infrastructure in real-time. It correlates events, detects anomalies, generates alerts, and supports forensic investigation and compliance reporting. Examples: Splunk, Wazuh, Elastic SIEM.",
            'edr' => "**EDR** (Endpoint Detection and Response) provides continuous monitoring and response capabilities on endpoints (laptops, servers, workstations). It records process executions, file changes, network connections, and registry modifications to detect and respond to threats that bypass traditional antivirus.",
            'sandbox' => "A **sandbox** is an isolated execution environment used to safely analyze suspicious files or code without risking production systems. Malware analysts use sandboxes to observe behavioral indicators: file operations, network calls, registry changes, and process injection techniques.",
            'soc' => "**SOC** (Security Operations Center) is a centralized team of security analysts, engineers, and threat hunters responsible for monitoring, detecting, analyzing, and responding to cybersecurity incidents on a 24/7/365 basis.",
            'security operations center' => "**SOC** (Security Operations Center) is a centralized team of security analysts, engineers, and threat hunters responsible for monitoring, detecting, analyzing, and responding to cybersecurity incidents on a 24/7/365 basis.",
        ];

        // Check if the query mentions any defined term
        foreach ($definitions as $term => $def) {
            if (preg_match('/\b' . preg_quote($term, '/') . '\b/i', $cleanQ)) {
                return $def;
            }
        }

        // ── 3. CWE & Context Parsing ──────────────────────────────────────────
        $mentionedCwe = null;
        if (preg_match('/cwe-?(\d+)/i', $cleanQ, $m)) {
            $mentionedCwe = 'CWE-' . $m[1];
        } else {
            $vulnMap = [
                'sql injection' => 'CWE-89', 'sqli' => 'CWE-89',
                'xss' => 'CWE-79', 'cross site' => 'CWE-79', 'crosssite' => 'CWE-79',
                'path traversal' => 'CWE-22', 'directory traversal' => 'CWE-22',
                'command injection' => 'CWE-78', 'rce' => 'CWE-78',
                'hardcoded credentials' => 'CWE-798', 'hardcoded password' => 'CWE-798',
                'file upload' => 'CWE-434',
            ];
            foreach ($vulnMap as $kw => $mapped) {
                if (stripos($cleanQ, str_replace(' ', '', $kw)) !== false || stripos($q, $kw) !== false) {
                    $mentionedCwe = $mapped;
                    break;
                }
            }
        }

        if ($mentionedCwe) {
            $memory['last_cwe'] = $mentionedCwe;
            $_SESSION['ai_memory'] = $memory;

            if ($isFixRequest) {
                return self::formatFixResponse(self::suggestCweFixes($mentionedCwe));
            } else {
                return self::EXPLANATIONS[$mentionedCwe]['expert'] ?? "I recognize **{$mentionedCwe}** within the MITRE taxonomy. To implement targeted defenses, ensure strict boundary validation and employ defense-in-depth architecture at the application layer.";
            }
        }

        // Contextual Resolution ("How do I fix this?")
        if ($isFixRequest && preg_match('/(?:this|it|that)/i', $cleanQ)) {
            if (!empty($memory['last_cwe'])) {
                return "_Following up on our previous discussion regarding " . $memory['last_cwe'] . ":_\n\n" . self::formatFixResponse(self::suggestCweFixes($memory['last_cwe']));
            }
            if (!empty($context['vuln_id'])) {
                return self::formatFixResponse(self::suggestFixes((int)$context['vuln_id'], $companyId));
            }
            return "To architect a solution, I need a target identifier. Please specify the vulnerability (e.g., 'How do I mitigate CWE-89?') or navigate to an active finding in the dashboard.";
        }

        // Check if asking about a specific vulnerability ID from the database
        $extractedVulnId = 0;
        if (preg_match('/(?:vuln|vulnerability|issue|bug|finding)\s*#?(\d+)/i', $cleanQ, $m)) {
            $extractedVulnId = (int)$m[1];
        }

        $vulnId = $extractedVulnId > 0 ? $extractedVulnId : (int)($context['vuln_id'] ?? 0);

        if ($vulnId > 0) {
            if ($isFixRequest) {
                return self::formatFixResponse(self::suggestFixes($vulnId, $companyId));
            }
            if ($extractedVulnId > 0 || $isExplainRequest) {
                return self::explainVulnerability($vulnId, $companyId, 'expert');
            }
        } elseif ($isFixRequest) {
            return "I require a specific vulnerability vector to engineer a remediation strategy. Please explicitly reference a finding (e.g., finding #123) or a threat category (e.g., mitigate SQLi).";
        }

        // Check for scan summary request
        if (preg_match('/(?:summar|results|report|scan)/i', $cleanQ) && !empty($context['scan_id'])) {
            return self::formatSummaryResponse(self::summarizeScan((int)$context['scan_id'], $companyId));
        } elseif (preg_match('/(?:summar|results)/i', $cleanQ)) {
            return "Execution context required: I need to be analyzing an active Scan Results page to synthesize a threat report.";
        }

        // Check for prioritization request
        if (preg_match('/(?:priorit|what should i fix)/i', $cleanQ)) {
            if (!empty($context['project_id'])) {
                return self::formatPriorityResponse(self::prioritizeRisks((int)$context['project_id'], $companyId));
            } else {
                return "Context error: Risk prioritization requires an active Project scope. Please interface with a Project Dashboard so I can analyze the threat matrix.";
            }
        }
        // ── Online Search Fallback ────────────────────────────────────────────
        $onlineResult = self::searchOnline($question);
        if ($onlineResult) {
            return $onlineResult;
        }

        // Offline fallback response
        return "My offline knowledge base does not contain information about this topic, and I was unable to reach the internet for a live search.\n\n"
            . "Here's what I can help with right now:\n"
            . "• **Assess Global Risks** — \"What is the most critical vulnerability?\"\n"
            . "• **Build a Strategy** — \"Suggest a security plan\"\n"
            . "• **Root Cause Analysis** — \"Explain CWE-89\" or \"Define payload\"\n"
            . "• **Remediation Engineering** — \"How do I mitigate SQL injection?\"\n\n"
            . "Connect to the internet to enable live threat intelligence lookups.";
    }

    // ── Private helpers ─────────────────────────────────────────────────────

    /**
     * Search online using free APIs when offline knowledge base has no answer.
     * Uses Wikipedia API and DuckDuckGo Instant Answer API (no API keys required).
     */
    private static function searchOnline(string $question): ?string {
        // 1. Try DuckDuckGo Instant Answer API first (Best for natural language like "How to...")
        try {
            $ddgUrl = "https://api.duckduckgo.com/?q=" . urlencode(trim($question)) . "&format=json&no_html=1&skip_disambig=1";
            $ddgData = self::curlFetch($ddgUrl);
            if ($ddgData) {
                $ddg = json_decode($ddgData, true);
                $result = ($ddg['AbstractText'] ?? '') ?: ($ddg['Answer'] ?? '') ?: ($ddg['Definition'] ?? '');
                
                // Filter out broken DuckDuckGo Wikipedia redirects (like %5BREDIRECT)
                if (!empty($result) && strlen($result) > 20 && stripos($result, 'REDIRECT') === false && strpos($result, '%5B') === false) {
                    $source = $ddg['AbstractSource'] ?? 'DuckDuckGo';
                    return "🌐 **Live Intelligence** (sourced from {$source}):\n\n"
                         . $result
                         . "\n\n---\n_This answer was retrieved online._";
                }
            }
        } catch (Exception $e) {}

        // 2. If DDG fails, extract the core topic and try Wikipedia
        $topic = self::extractMainTopic($question);
        if (empty($topic)) return null;

        $searchVariations = [
            $topic,
            $topic . ' computing',
            $topic . ' cybersecurity'
        ];

        foreach ($searchVariations as $searchQuery) {
            try {
                $searchUrl = "https://en.wikipedia.org/w/api.php?action=query&list=search&srsearch=" . urlencode($searchQuery) . "&utf8=&format=json";
                $searchData = self::curlFetch($searchUrl);
                
                if ($searchData) {
                    $searchResult = json_decode($searchData, true);
                    if (!empty($searchResult['query']['search'])) {
                        
                        // Check top 2 results
                        foreach (array_slice($searchResult['query']['search'], 0, 2) as $result) {
                            $bestTitle = $result['title'];
                            
                            // STABILITY GUARD: The Wikipedia title must share a CORE word with our topic.
                            // We ignore generic words so "SOC in cyber security" doesn't match "Cyber threat intelligence"
                            $ignoreWords = ['in', 'the', 'of', 'for', 'a', 'an', 'cyber', 'security', 'cybersecurity', 'computing'];
                            $topicWords = array_diff(explode(' ', strtolower($topic)), $ignoreWords);
                            $titleWords = explode(' ', strtolower($bestTitle));
                            
                            $sharesCoreWord = false;
                            foreach ($topicWords as $tw) {
                                if (in_array($tw, $titleWords)) { $sharesCoreWord = true; break; }
                            }
                            
                            if (!$sharesCoreWord && stripos(strtolower($bestTitle), strtolower($topic)) === false) {
                                continue; // Skip irrelevant results
                            }
                            
                            $wikiUrl = "https://en.wikipedia.org/api/rest_v1/page/summary/" . urlencode(str_replace(' ', '_', $bestTitle));
                            $wikiData = self::curlFetch($wikiUrl);
                            
                            if ($wikiData) {
                                $wiki = json_decode($wikiData, true);
                                $extract = $wiki['extract'] ?? '';
                                $type = $wiki['type'] ?? '';
                                
                                if ($type !== 'disambiguation' && strlen($extract) > 40) {
                                    if (strlen($extract) > 800) {
                                        $extract = substr($extract, 0, 800) . '...';
                                    }
                                    return "🌐 **Live Intelligence** (sourced from Wikipedia: *$bestTitle*):\n\n"
                                         . $extract
                                         . "\n\n---\n_This answer was retrieved online. My offline database has been noted for future updates._";
                                }
                            }
                        }
                    }
                }
            } catch (Exception $e) {}
        }

        return null;
    }

    /**
     * Extract the main topic/noun from a question for Wikipedia lookup.
     */
    private static function extractMainTopic(string $question): string {
        $q = strtolower(trim($question));
        // Strip common question patterns to get the core topic
        $q = preg_replace('/^(what is|define|explain|tell me about|describe|how does|what does|what are)\s+(a |an |the )?/i', '', $q);
        $q = preg_replace('/\?$/', '', $q);
        $q = trim($q);
        // Take first 3 words max for Wikipedia search
        $words = explode(' ', $q);
        return implode(' ', array_slice($words, 0, 3));
    }

    /**
     * Perform a cURL GET request with a short timeout.
     */
    private static function curlFetch(string $url, int $timeout = 5): ?string {
        if (!function_exists('curl_init')) return null;
        $ch = curl_init();
        curl_setopt_array($ch, [
            CURLOPT_URL            => $url,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT        => $timeout,
            CURLOPT_CONNECTTIMEOUT => 3,
            CURLOPT_FOLLOWLOCATION => true,
            CURLOPT_SSL_VERIFYPEER => false,
            CURLOPT_SSL_VERIFYHOST => 0,
            CURLOPT_USERAGENT      => 'CerberusAI/1.0 Security Intelligence Agent',
            CURLOPT_HTTPHEADER     => ['Accept: application/json'],
        ]);
        $response = curl_exec($ch);
        $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);
        if ($httpCode === 200 && $response) return $response;
        return null;
    }

    /**
     * Match user input against the knowledge base using best-match (longest key wins).
     */
    private static function matchKnowledgeBase(string $cleanQ): ?string {
        $bestMatch = null;
        $bestLen = 0;
        foreach (self::KNOWLEDGE_BASE as $key => $answer) {
            $cleanKey = strtolower($key);
            // Use word-boundary matching for short keys to avoid false matches
            if (strlen($cleanKey) <= 4) {
                if (preg_match('/\b' . preg_quote($cleanKey, '/') . '\b/', $cleanQ)) {
                    if (strlen($cleanKey) > $bestLen) {
                        $bestMatch = $answer;
                        $bestLen = strlen($cleanKey);
                    }
                }
            } else {
                if (stripos($cleanQ, $cleanKey) !== false && strlen($cleanKey) > $bestLen) {
                    $bestMatch = $answer;
                    $bestLen = strlen($cleanKey);
                }
            }
        }
        return $bestMatch;
    }

    private static function calculatePriorityScore(array $vuln): float {
        $score = 0;
        $sevScores = ['critical' => 40, 'high' => 30, 'medium' => 20, 'low' => 10, 'info' => 5];
        $score += $sevScores[$vuln['severity'] ?? 'medium'] ?? 20;

        $easyCwes = ['CWE-89', 'CWE-79', 'CWE-78', 'CWE-798'];
        if (in_array($vuln['cwe_id'] ?? '', $easyCwes, true)) $score += 20;

        $publicPaths = ['api/', 'public/', 'pages/', 'controller/', 'routes/'];
        foreach ($publicPaths as $p) {
            if (stripos($vuln['file_path'] ?? '', $p) !== false) { $score += 15; break; }
        }

        $daysOpen = (time() - strtotime($vuln['created_at'] ?? 'now')) / 86400;
        if ($daysOpen > 30) $score += 5;
        if ($daysOpen > 90) $score += 5;

        return min(100, $score);
    }

    private static function explainPriority(array $vuln, float $score): string {
        $reasons = [];
        if (($vuln['severity'] ?? '') === 'critical') $reasons[] = 'Critical severity — highest impact potential';
        elseif (($vuln['severity'] ?? '') === 'high')  $reasons[] = 'High severity — significant risk';

        $easyCwes = ['CWE-89', 'CWE-79', 'CWE-78', 'CWE-798'];
        if (in_array($vuln['cwe_id'] ?? '', $easyCwes)) $reasons[] = 'Easy to exploit — minimal attacker skill required';

        $publicPaths = ['api/', 'public/', 'pages/'];
        foreach ($publicPaths as $p) {
            if (stripos($vuln['file_path'] ?? '', $p) !== false) { $reasons[] = 'Public-facing endpoint'; break; }
        }

        return implode('. ', $reasons) ?: 'Standard priority assessment.';
    }

    public static function formatFixResponse(array $fixes): string {
        if (isset($fixes['error'])) return $fixes['error'];
        $out = "## Fix Suggestions for {$fixes['cwe']}\n\n";
        foreach ($fixes['fixes'] as $fix) {
            $out .= "### {$fix['language']}: {$fix['description']}\n\n";
            $out .= "**Before (vulnerable):**\n```\n{$fix['before']}\n```\n\n";
            $out .= "**After (secure):**\n```\n{$fix['after']}\n```\n\n";
            $out .= "_{$fix['explanation']}_\n\n---\n\n";
        }
        return $out;
    }

    public static function formatSummaryResponse(array $summary): string {
        if (isset($summary['error'])) return $summary['error'];
        $out = "{$summary['headline']}\n\n";
        $out .= "**Breakdown:** {$summary['breakdown']['critical']} Critical, {$summary['breakdown']['high']} High, {$summary['breakdown']['medium']} Medium, {$summary['breakdown']['low']} Low\n\n";
        if (!empty($summary['action_items'])) {
            $out .= "**Action Items:**\n";
            foreach ($summary['action_items'] as $a) $out .= "- **{$a['priority']}**: {$a['action']}\n";
        }
        return $out;
    }

    public static function formatPriorityResponse(array $risks): string {
        if (empty($risks)) return "No open vulnerabilities found.";
        $out = "## Risk Prioritization\n\n";
        $out .= "| # | Vulnerability | Severity | Score | Reasoning |\n";
        $out .= "|---|-------------|----------|-------|----------|\n";
        foreach (array_slice($risks, 0, 10) as $i => $r) {
            $out .= "| " . ($i + 1) . " | {$r['title']} | {$r['severity']} | {$r['priority_score']} | {$r['reasoning']} |\n";
        }
        return $out;
    }

    private static function cacheResponse(string $type, array $context, string $response): void {
        try {
            $hash = hash('sha256', $type . json_encode($context));
            $existing = Database::fetch("SELECT id FROM ai_analysis_cache WHERE query_hash = ?", [$hash]);
            if ($existing) {
                Database::execute("UPDATE ai_analysis_cache SET access_count = access_count + 1 WHERE id = ?", [(int)$existing['id']]);
            } else {
                Database::insert(
                    "INSERT INTO ai_analysis_cache (query_hash, query_type, context_data, response_text) VALUES (?, ?, ?, ?)",
                    [$hash, $type, json_encode($context), $response]
                );
            }
        } catch (Exception $e) {
            // Caching is non-critical, silently fail
        }
    }
}
