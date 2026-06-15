<?php
// core/RiskPrioritizer.php — Security Risk Prioritization Engine.
// Scores and ranks vulnerabilities by multi-factor weighted analysis:
//   CVSS base, exploitability, asset criticality, exposure age, and fix complexity.

require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/../config/constants.php';

class RiskPrioritizer {

    // --- Factor weights (sum = 1.0) ------------------------------------------
    private const W_SEVERITY     = 0.30;
    private const W_EXPLOIT      = 0.25;
    private const W_ASSET        = 0.20;
    private const W_AGE          = 0.15;
    private const W_FIX_COMPLEX  = 0.10;

    // --- Severity base scores ------------------------------------------------
    private const SEVERITY_SCORES = [
        'critical' => 10.0,
        'high'     => 8.0,
        'medium'   => 5.0,
        'low'      => 2.5,
        'info'     => 1.0,
    ];

    // --- CWE → exploitability (0–10 scale) -----------------------------------
    // High-exploitability CWEs receive higher scores because public exploit
    // tooling exists for them (sqlmap, XSStrike, Metasploit, etc.).
    private const CWE_EXPLOITABILITY = [
        'CWE-89'  => 9.5,   // SQL Injection
        'CWE-79'  => 9.0,   // XSS
        'CWE-78'  => 9.5,   // OS Command Injection
        'CWE-22'  => 8.0,   // Path Traversal
        'CWE-798' => 8.5,   // Hardcoded Credentials
        'CWE-502' => 8.0,   // Insecure Deserialization
        'CWE-611' => 7.5,   // XXE
        'CWE-918' => 7.0,   // SSRF
        'CWE-90'  => 6.5,   // LDAP Injection
        'CWE-327' => 5.0,   // Weak Crypto
        'CWE-522' => 7.0,   // Insufficient Credential Protection
        'CWE-538' => 6.0,   // File/Dir Info Exposure
        'CWE-693' => 4.0,   // Protection Mechanism Failure
        'CWE-200' => 3.5,   // Info Exposure
        'CWE-319' => 5.5,   // Cleartext Transmission
        'CWE-614' => 4.0,   // Insecure Cookie
        'CWE-1004' => 4.5,  // Missing HttpOnly
        'CWE-862' => 7.0,   // Missing Authorization
        'CWE-639' => 7.5,   // IDOR
        'CWE-915' => 5.5,   // Mass Assignment
        'CWE-384' => 6.0,   // Session Fixation
        'CWE-532' => 3.0,   // Log Injection
        'CWE-209' => 3.5,   // Error Disclosure
        'CWE-489' => 3.0,   // Debug Enabled
        'CWE-367' => 5.0,   // TOCTOU Race
        'CWE-476' => 4.0,   // Null Deref
        'CWE-547' => 2.0,   // Hardcoded IP
        'CWE-732' => 4.5,   // Insecure Permissions
    ];

    // --- Project risk → asset criticality (0–10 scale) -----------------------
    private const ASSET_CRITICALITY = [
        'critical' => 10.0,
        'high'     => 7.5,
        'medium'   => 5.0,
        'low'      => 2.5,
    ];

    // --- Rule-ID prefix → fix complexity (0–10, higher = harder) -------------
    private const FIX_COMPLEXITY = [
        'SQL'     => 3.0,   // Switch to prepared statements
        'XSS'     => 3.5,   // Add output encoding
        'INJ'     => 5.0,   // Command / LDAP injection
        'XXE'     => 4.0,   // Disable DTD
        'SSRF'    => 5.5,   // Allowlist + validation
        'PATH'    => 3.5,   // Canonicalize path
        'CRYPTO'  => 4.0,   // Migrate algorithm
        'DESER'   => 6.0,   // Rearchitect deserialization
        'DATA'    => 2.0,   // Move to env/config
        'ACCESS'  => 5.0,   // Auth/authz refactor
        'SESSION' => 3.0,   // Cookie flags
        'LOG'     => 2.0,   // Mask data
        'ERR'     => 1.5,   // Config toggle
        'RACE'    => 6.5,   // Transaction/lock
        'NULL'    => 2.5,   // Guard clause
        'CONFIG'  => 2.0,   // Permission change
        'DAST'    => 4.0,   // Default for DAST findings
    ];

    /**
     * Compute a composite risk score (0–100) for a single vulnerability row.
     *
     * @param array $vuln  Row from `vulnerabilities` table.
     * @param array $proj  Row from `projects` table (for asset criticality).
     * @return array       ['risk_score'=>float, 'factors'=>[...], 'priority'=>string]
     */
    public static function scoreVulnerability(array $vuln, array $proj): array {
        // 1. Severity factor
        $sevScore = self::SEVERITY_SCORES[$vuln['severity'] ?? 'info'] ?? 1.0;

        // 2. Exploitability factor
        $cwe = $vuln['cwe_id'] ?? '';
        $exploitScore = self::CWE_EXPLOITABILITY[$cwe] ?? 3.0;

        // 3. Asset criticality factor
        $assetScore = self::ASSET_CRITICALITY[$proj['risk_level'] ?? 'medium'] ?? 5.0;

        // 4. Exposure age factor (days open → scaled 0–10)
        $createdAt = $vuln['created_at'] ?? date('Y-m-d');
        $daysOpen = max(0, (time() - strtotime($createdAt)) / 86400);
        $ageScore = min(10.0, $daysOpen / 9.0);  // Caps at 90 days

        // 5. Fix complexity factor (inverted: higher complexity = higher risk)
        $rulePrefix = strtoupper(explode('-', $vuln['rule_id'] ?? 'UNK')[0]);
        $fixScore = self::FIX_COMPLEXITY[$rulePrefix] ?? 3.0;

        // Weighted composite (each factor on 0–10, composite on 0–100)
        $composite = (
            self::W_SEVERITY    * $sevScore +
            self::W_EXPLOIT     * $exploitScore +
            self::W_ASSET       * $assetScore +
            self::W_AGE         * $ageScore +
            self::W_FIX_COMPLEX * $fixScore
        ) * 10.0;

        $composite = round(min(100.0, max(0.0, $composite)), 2);

        // Priority band
        if ($composite >= 75) $priority = 'critical';
        elseif ($composite >= 55) $priority = 'high';
        elseif ($composite >= 35) $priority = 'medium';
        elseif ($composite >= 15) $priority = 'low';
        else $priority = 'info';

        return [
            'risk_score' => $composite,
            'priority'   => $priority,
            'factors'    => [
                'severity'        => round($sevScore, 2),
                'exploitability'  => round($exploitScore, 2),
                'asset_critical'  => round($assetScore, 2),
                'exposure_age'    => round($ageScore, 2),
                'fix_complexity'  => round($fixScore, 2),
            ],
        ];
    }

    /**
     * Prioritize all open vulnerabilities for a project.
     * Returns an array sorted by risk_score DESC.
     */
    public static function prioritizeProject(int $projectId, ?string $companyId = null): array {
        $sql = "SELECT * FROM projects WHERE id = ?";
        $params = [$projectId];
        if ($companyId) {
            $sql .= " AND company_id = ?";
            $params[] = $companyId;
        }
        $proj = Database::fetch($sql, $params);
        if (!$proj) return [];

        $vulns = Database::fetchAll(
            "SELECT * FROM vulnerabilities
             WHERE project_id = ? AND status IN ('open','confirmed','in_progress')
             ORDER BY FIELD(severity,'critical','high','medium','low','info')",
            [$projectId]
        );

        $results = [];
        foreach ($vulns as $v) {
            $scored = self::scoreVulnerability($v, $proj);
            $results[] = array_merge($v, $scored);
        }

        // Sort by composite risk score descending
        usort($results, fn($a, $b) => $b['risk_score'] <=> $a['risk_score']);

        return $results;
    }

    /**
     * Global risk heat-map: top-N most urgent vulnerabilities across all projects.
     */
    public static function globalHeatMap(string $companyId, int $limit = 50): array {
        $vulns = Database::fetchAll(
            "SELECT v.*, p.name AS project_name, p.risk_level
             FROM vulnerabilities v
             JOIN projects p ON p.id = v.project_id
             WHERE v.status IN ('open','confirmed','in_progress') AND p.company_id = ?
             ORDER BY FIELD(v.severity,'critical','high','medium','low','info')
             LIMIT ?",
            [$companyId, $limit]
        );

        $results = [];
        foreach ($vulns as $v) {
            $proj = ['risk_level' => $v['risk_level']];
            $scored = self::scoreVulnerability($v, $proj);
            $results[] = array_merge($v, $scored);
        }

        usort($results, fn($a, $b) => $b['risk_score'] <=> $a['risk_score']);
        return $results;
    }

    /**
     * Summarize risk posture for a project (for dashboard cards).
     */
    public static function projectRiskSummary(int $projectId, ?string $companyId = null): array {
        $prioritized = self::prioritizeProject($projectId, $companyId);
        $total = count($prioritized);
        if ($total === 0) {
            return ['total' => 0, 'avg_risk' => 0, 'max_risk' => 0, 'critical_count' => 0, 'top_vuln' => null];
        }

        $scores = array_column($prioritized, 'risk_score');
        $critCount = count(array_filter($prioritized, fn($v) => $v['priority'] === 'critical'));

        return [
            'total'          => $total,
            'avg_risk'       => round(array_sum($scores) / $total, 2),
            'max_risk'       => round(max($scores), 2),
            'critical_count' => $critCount,
            'top_vuln'       => $prioritized[0] ?? null,
        ];
    }
}
