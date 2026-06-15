<?php
// core/SecurityAdvisor.php — AI Security Advisor.
// Provides contextual, rule-based intelligence without external API dependency.
// Analyzes project security posture, vulnerability patterns, and generates
// actionable remediation plans with prioritized recommendations.

require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/RiskPrioritizer.php';
require_once __DIR__ . '/../config/constants.php';

class SecurityAdvisor {

    // --- Knowledge base: CWE → detailed remediation context ------------------
    private const REMEDIATION_KB = [
        'CWE-89' => [
            'category'    => 'Injection',
            'threat'      => 'An attacker can execute arbitrary SQL commands, potentially reading, modifying, or deleting all data in the database.',
            'fix_steps'   => [
                'Replace all string-concatenated SQL queries with parameterized prepared statements.',
                'Use an ORM (e.g., Hibernate, Eloquent, SQLAlchemy) that enforces parameterization by default.',
                'Apply the principle of least privilege to database accounts used by the application.',
                'Implement input validation as a defense-in-depth measure (do not rely on it alone).',
            ],
            'references'  => ['OWASP SQL Injection Prevention Cheat Sheet', 'CWE-89: Improper Neutralization of Special Elements'],
        ],
        'CWE-79' => [
            'category'    => 'Cross-Site Scripting',
            'threat'      => 'An attacker can inject malicious scripts that execute in victims\' browsers, enabling session hijacking, credential theft, and defacement.',
            'fix_steps'   => [
                'Apply context-sensitive output encoding (HTML, JavaScript, URL, CSS) to all user-controlled data.',
                'Use a Content Security Policy (CSP) header to restrict script sources.',
                'Adopt a template engine with auto-escaping enabled by default (e.g., Twig, Blade, Jinja2).',
                'Sanitize rich-text inputs with a library like DOMPurify on the client side.',
            ],
            'references'  => ['OWASP XSS Prevention Cheat Sheet', 'CWE-79: Improper Neutralization of Input During Web Page Generation'],
        ],
        'CWE-78' => [
            'category'    => 'Command Injection',
            'threat'      => 'An attacker can execute arbitrary operating system commands, potentially gaining full control of the server.',
            'fix_steps'   => [
                'Avoid passing user input to system commands entirely.',
                'If unavoidable, use language-specific safe APIs (e.g., escapeshellarg in PHP, ProcessBuilder in Java).',
                'Implement a strict allowlist of permitted commands and arguments.',
                'Run the application with minimal OS-level privileges.',
            ],
            'references'  => ['OWASP Command Injection Defense', 'CWE-78: Improper Neutralization of Special Elements used in an OS Command'],
        ],
        'CWE-22' => [
            'category'    => 'Path Traversal',
            'threat'      => 'An attacker can access files outside the intended directory, potentially reading sensitive system files like /etc/passwd or application configuration.',
            'fix_steps'   => [
                'Canonicalize user-supplied file paths using realpath() and validate against an expected base directory.',
                'Reject inputs containing ".." or path separator characters.',
                'Use a chroot jail or containerized environment to limit accessible file system scope.',
            ],
            'references'  => ['OWASP Path Traversal', 'CWE-22: Improper Limitation of a Pathname to a Restricted Directory'],
        ],
        'CWE-798' => [
            'category'    => 'Hardcoded Credentials',
            'threat'      => 'Credentials embedded in source code are accessible to anyone with repository access and cannot be rotated without a code change.',
            'fix_steps'   => [
                'Move all secrets to environment variables or a dedicated secrets manager (e.g., HashiCorp Vault, AWS Secrets Manager).',
                'Immediately rotate any credentials that were committed to version control.',
                'Add secret scanning to the CI/CD pipeline to prevent future occurrences.',
                'Use .gitignore to exclude configuration files containing secrets.',
            ],
            'references'  => ['OWASP Credential Management', 'CWE-798: Use of Hard-coded Credentials'],
        ],
        'CWE-502' => [
            'category'    => 'Insecure Deserialization',
            'threat'      => 'An attacker can craft malicious serialized objects that execute arbitrary code upon deserialization.',
            'fix_steps'   => [
                'Avoid deserializing data from untrusted sources.',
                'Use data-only formats like JSON instead of native serialization.',
                'Implement integrity checks (digital signatures, HMACs) on serialized data.',
                'Use deserialization filters to restrict allowed classes.',
            ],
            'references'  => ['OWASP Deserialization Cheat Sheet', 'CWE-502: Deserialization of Untrusted Data'],
        ],
        'CWE-327' => [
            'category'    => 'Weak Cryptography',
            'threat'      => 'Use of outdated or weak cryptographic algorithms (MD5, SHA-1, DES) can be broken by modern hardware, exposing protected data.',
            'fix_steps'   => [
                'Replace MD5 and SHA-1 with SHA-256 or SHA-3 for hashing.',
                'Replace DES/3DES with AES-256-GCM for encryption.',
                'Use bcrypt, scrypt, or Argon2 for password hashing.',
                'Establish a cryptographic standard policy and enforce it via SAST rules.',
            ],
            'references'  => ['OWASP Cryptographic Storage', 'CWE-327: Use of a Broken or Risky Cryptographic Algorithm'],
        ],
        'CWE-611' => [
            'category'    => 'XML External Entity',
            'threat'      => 'An attacker can exploit XML parsers to read local files, perform SSRF, or cause denial of service.',
            'fix_steps'   => [
                'Disable DTD processing and external entity resolution in all XML parsers.',
                'Use defused XML libraries where available.',
                'Validate and sanitize XML input against a strict schema.',
            ],
            'references'  => ['OWASP XXE Prevention', 'CWE-611: Improper Restriction of XML External Entity Reference'],
        ],
        'CWE-918' => [
            'category'    => 'Server-Side Request Forgery',
            'threat'      => 'An attacker can force the server to make requests to internal services, potentially accessing sensitive data or internal APIs.',
            'fix_steps'   => [
                'Validate and sanitize all user-supplied URLs against an allowlist of permitted domains.',
                'Block requests to private IP ranges (10.x, 172.16-31.x, 192.168.x, 127.x) and metadata endpoints.',
                'Use a dedicated egress proxy for outbound HTTP requests.',
            ],
            'references'  => ['OWASP SSRF Prevention', 'CWE-918: Server-Side Request Forgery'],
        ],
    ];

    /**
     * Generate a comprehensive security advisory for a project.
     * Returns structured analysis with prioritized recommendations.
     */
    public static function analyzeProject(int $projectId, ?string $companyId = null): array {
        $sql = "SELECT * FROM projects WHERE id = ?";
        $params = [$projectId];
        if ($companyId) {
            $sql .= " AND company_id = ?";
            $params[] = $companyId;
        }
        $proj = Database::fetch($sql, $params);
        if (!$proj) return ['error' => 'Project not found.'];

        $prioritized = RiskPrioritizer::prioritizeProject($projectId);
        $summary = RiskPrioritizer::projectRiskSummary($projectId);

        // Aggregate vulnerability patterns
        $patterns = self::detectPatterns($prioritized);

        // Generate posture assessment
        $posture = self::assessPosture($proj, $summary, $patterns);

        // Build remediation roadmap
        $roadmap = self::buildRoadmap($prioritized, $patterns);

        // Generate executive summary
        $execSummary = self::generateExecutiveSummary($proj, $summary, $patterns, $posture);

        return [
            'project'           => $proj,
            'risk_summary'      => $summary,
            'posture_grade'     => $posture['grade'],
            'posture_analysis'  => $posture['analysis'],
            'vulnerability_patterns' => $patterns,
            'remediation_roadmap'    => $roadmap,
            'executive_summary'      => $execSummary,
            'generated_at'           => date('Y-m-d H:i:s'),
        ];
    }

    /**
     * Get targeted advice for a specific vulnerability.
     */
    public static function adviseOnVulnerability(int $vulnId): array {
        $vuln = Database::fetch(
            "SELECT v.*, p.name AS project_name, p.risk_level
             FROM vulnerabilities v
             JOIN projects p ON p.id = v.project_id
             WHERE v.id = ?",
            [$vulnId]
        );
        if (!$vuln) return ['error' => 'Vulnerability not found.'];

        $proj = ['risk_level' => $vuln['risk_level']];
        $riskData = RiskPrioritizer::scoreVulnerability($vuln, $proj);
        $cwe = $vuln['cwe_id'] ?? '';
        $kb = self::REMEDIATION_KB[$cwe] ?? null;

        $advice = [
            'vulnerability'   => $vuln,
            'risk_analysis'   => $riskData,
            'threat_context'  => $kb['threat'] ?? 'This vulnerability type can be exploited by attackers to compromise application security.',
            'fix_steps'       => $kb['fix_steps'] ?? ['Review the finding details and apply the recommended remediation.'],
            'references'      => $kb['references'] ?? [],
            'urgency'         => self::urgencyLabel($riskData['risk_score']),
        ];

        // Context-aware narrative
        $advice['narrative'] = self::buildVulnNarrative($vuln, $riskData, $kb);

        return $advice;
    }

    /**
     * Generate a security trend analysis across recent scans for a project.
     */
    public static function trendAnalysis(int $projectId, int $scanLimit = 10): array {
        $scans = Database::fetchAll(
            "SELECT * FROM security_scans
             WHERE project_id = ? AND status = 'completed'
             ORDER BY completed_at DESC
             LIMIT ?",
            [$projectId, $scanLimit]
        );

        if (count($scans) < 2) {
            return [
                'trend'   => 'insufficient_data',
                'message' => 'At least two completed scans are needed to determine a security trend.',
            ];
        }

        $latest = $scans[0];
        $previous = $scans[1];

        $scoreDelta = (float)$latest['score'] - (float)$previous['score'];
        $critDelta = (int)$latest['critical_count'] - (int)$previous['critical_count'];
        $totalDelta = (int)$latest['total_count'] - (int)$previous['total_count'];

        if ($scoreDelta > 5) $trend = 'improving';
        elseif ($scoreDelta < -5) $trend = 'degrading';
        else $trend = 'stable';

        $messages = [];
        if ($trend === 'improving') {
            $messages[] = "The security score has improved by " . abs(round($scoreDelta, 1)) . " points since the last scan.";
        } elseif ($trend === 'degrading') {
            $messages[] = "Warning: The security score has decreased by " . abs(round($scoreDelta, 1)) . " points since the last scan.";
        }

        if ($critDelta > 0) {
            $messages[] = "$critDelta new critical-severity vulnerabilities were introduced.";
        } elseif ($critDelta < 0) {
            $messages[] = abs($critDelta) . " critical-severity vulnerabilities have been resolved.";
        }

        if ($totalDelta > 0) {
            $messages[] = "The total finding count increased by $totalDelta.";
        } elseif ($totalDelta < 0) {
            $messages[] = "The total finding count decreased by " . abs($totalDelta) . ".";
        }

        return [
            'trend'       => $trend,
            'score_delta' => round($scoreDelta, 2),
            'crit_delta'  => $critDelta,
            'total_delta' => $totalDelta,
            'messages'    => $messages,
            'scan_history' => array_map(fn($s) => [
                'id'    => $s['id'],
                'type'  => $s['scan_type'],
                'score' => (float)$s['score'],
                'total' => (int)$s['total_count'],
                'date'  => $s['completed_at'],
            ], $scans),
        ];
    }

    // =========================================================================
    // Private helpers
    // =========================================================================

    private static function detectPatterns(array $vulns): array {
        $byCWE = [];
        $byOWASP = [];
        $byFile = [];
        $byRule = [];

        foreach ($vulns as $v) {
            $cwe = $v['cwe_id'] ?? 'Unknown';
            $owasp = $v['owasp_category'] ?? 'Unknown';
            $file = $v['file_path'] ?? 'Unknown';
            $rule = $v['rule_id'] ?? 'Unknown';

            $byCWE[$cwe] = ($byCWE[$cwe] ?? 0) + 1;
            $byOWASP[$owasp] = ($byOWASP[$owasp] ?? 0) + 1;
            $byFile[$file] = ($byFile[$file] ?? 0) + 1;
            $byRule[$rule] = ($byRule[$rule] ?? 0) + 1;
        }

        arsort($byCWE);
        arsort($byOWASP);
        arsort($byFile);
        arsort($byRule);

        return [
            'top_cwes'        => array_slice($byCWE, 0, 5, true),
            'top_owasp'       => array_slice($byOWASP, 0, 5, true),
            'hotspot_files'   => array_slice($byFile, 0, 5, true),
            'frequent_rules'  => array_slice($byRule, 0, 5, true),
            'total_open'      => count($vulns),
        ];
    }

    private static function assessPosture(array $proj, array $summary, array $patterns): array {
        $score = (float)($proj['security_score'] ?? 100);

        if ($score >= 85) { $grade = 'A'; $label = 'Strong'; }
        elseif ($score >= 70) { $grade = 'B'; $label = 'Adequate'; }
        elseif ($score >= 50) { $grade = 'C'; $label = 'Needs Improvement'; }
        elseif ($score >= 30) { $grade = 'D'; $label = 'Weak'; }
        else { $grade = 'F'; $label = 'Critical'; }

        $analysis = [];
        if ($summary['critical_count'] > 0) {
            $analysis[] = "There are {$summary['critical_count']} critical-priority vulnerabilities that require immediate attention. These represent the highest risk to the application and should be addressed before the next production deployment.";
        }

        $topCWEs = array_keys($patterns['top_cwes'] ?? []);
        if (!empty($topCWEs)) {
            $cweList = implode(', ', array_slice($topCWEs, 0, 3));
            $analysis[] = "The most prevalent weakness categories are $cweList. This pattern suggests a systemic gap in secure coding practices related to these vulnerability classes.";
        }

        $hotspots = array_keys($patterns['hotspot_files'] ?? []);
        if (!empty($hotspots)) {
            $fileList = implode(', ', array_map('basename', array_slice($hotspots, 0, 3)));
            $analysis[] = "The files $fileList contain the highest concentration of findings. Targeted code review of these files would yield the most efficient risk reduction.";
        }

        if ($summary['total'] === 0) {
            $analysis[] = "No open vulnerabilities were detected. Continue monitoring with regular scans to maintain this clean posture.";
        }

        return [
            'grade'    => $grade,
            'label'    => $label,
            'score'    => $score,
            'analysis' => $analysis,
        ];
    }

    private static function buildRoadmap(array $vulns, array $patterns): array {
        $phases = [];

        // Phase 1: Critical findings (immediate)
        $critical = array_filter($vulns, fn($v) => $v['priority'] === 'critical');
        if (!empty($critical)) {
            $phases[] = [
                'phase'    => 1,
                'name'     => 'Immediate Remediation',
                'timeline' => '0–48 hours',
                'items'    => array_map(fn($v) => [
                    'id'         => $v['id'],
                    'title'      => $v['title'],
                    'risk_score' => $v['risk_score'],
                    'file'       => basename($v['file_path'] ?? ''),
                    'action'     => self::REMEDIATION_KB[$v['cwe_id'] ?? '']['fix_steps'][0] ?? $v['remediation'] ?? 'Apply the recommended fix.',
                ], array_slice($critical, 0, 10)),
            ];
        }

        // Phase 2: High-priority findings
        $high = array_filter($vulns, fn($v) => $v['priority'] === 'high');
        if (!empty($high)) {
            $phases[] = [
                'phase'    => 2,
                'name'     => 'Short-Term Hardening',
                'timeline' => '1–2 weeks',
                'items'    => array_map(fn($v) => [
                    'id'         => $v['id'],
                    'title'      => $v['title'],
                    'risk_score' => $v['risk_score'],
                    'file'       => basename($v['file_path'] ?? ''),
                    'action'     => self::REMEDIATION_KB[$v['cwe_id'] ?? '']['fix_steps'][0] ?? $v['remediation'] ?? 'Apply the recommended fix.',
                ], array_slice($high, 0, 15)),
            ];
        }

        // Phase 3: Systemic improvements
        $systemicActions = [];
        foreach ($patterns['top_cwes'] ?? [] as $cwe => $count) {
            if ($count >= 3) {
                $kb = self::REMEDIATION_KB[$cwe] ?? null;
                $systemicActions[] = "Address the systemic pattern of $cwe (" . ($kb['category'] ?? 'Unknown') . ") across $count instances by " . ($kb['fix_steps'][1] ?? 'applying a project-wide remediation strategy') . ".";
            }
        }
        if (!empty($systemicActions)) {
            $phases[] = [
                'phase'    => 3,
                'name'     => 'Systemic Improvements',
                'timeline' => '2–4 weeks',
                'items'    => $systemicActions,
            ];
        }

        return $phases;
    }

    private static function generateExecutiveSummary(array $proj, array $summary, array $patterns, array $posture): string {
        $name = $proj['name'] ?? 'the project';
        $grade = $posture['grade'];
        $label = $posture['label'];
        $total = $summary['total'];
        $critCount = $summary['critical_count'];
        $avgRisk = $summary['avg_risk'];

        $text = "Security Assessment for $name — Grade: $grade ($label). ";

        if ($total === 0) {
            $text .= "No open vulnerabilities were detected. The project maintains a clean security posture. ";
        } else {
            $text .= "There are $total open vulnerabilities with an average risk score of $avgRisk out of 100. ";
            if ($critCount > 0) {
                $text .= "$critCount of these are classified as critical priority and require immediate remediation. ";
            }
        }

        $topCWEs = array_keys($patterns['top_cwes'] ?? []);
        if (!empty($topCWEs)) {
            $text .= "The dominant vulnerability categories are " . implode(', ', array_slice($topCWEs, 0, 3)) . ". ";
        }

        $text .= "It is recommended to follow the phased remediation roadmap to systematically reduce risk exposure.";

        return $text;
    }

    private static function buildVulnNarrative(array $vuln, array $riskData, ?array $kb): string {
        $title = $vuln['title'] ?? 'This vulnerability';
        $file = basename($vuln['file_path'] ?? 'an unknown file');
        $line = $vuln['line_start'] ?? 'an unspecified location';
        $severity = strtoupper($vuln['severity'] ?? 'unknown');
        $score = $riskData['risk_score'];
        $priority = $riskData['priority'];
        $proj = $vuln['project_name'] ?? 'the project';

        $narrative = "$title was detected in $proj at $file (line $line). ";
        $narrative .= "This is a $severity severity finding with a composite risk score of $score, classified as $priority priority. ";

        if ($kb) {
            $narrative .= $kb['threat'] . " ";
            $narrative .= "The recommended first step is to " . strtolower($kb['fix_steps'][0] ?? 'apply the suggested remediation') . ".";
        } else {
            $narrative .= "Review the finding details and apply the recommended remediation as described in the scan report.";
        }

        return $narrative;
    }

    private static function urgencyLabel(float $score): string {
        if ($score >= 75) return 'Immediate action required';
        if ($score >= 55) return 'Address within the current sprint';
        if ($score >= 35) return 'Schedule for upcoming sprint';
        if ($score >= 15) return 'Add to backlog';
        return 'Monitor only';
    }
}
