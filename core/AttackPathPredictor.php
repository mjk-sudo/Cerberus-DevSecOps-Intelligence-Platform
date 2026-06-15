<?php
// core/AttackPathPredictor.php — Predict multi-stage attack chains using rule-based analysis.

require_once __DIR__ . '/Database.php';

class AttackPathPredictor {

    // ── Vulnerability chaining rules ────────────────────────────────────────
    private const CHAIN_RULES = [
        'xss_to_session' => [
            'label'      => 'XSS → Session Theft',
            'from_cwe'   => ['CWE-79', 'CWE-80'],
            'to'         => 'session_hijacking',
            'confidence' => 85,
            'description'=> 'Cross-site scripting enables cookie theft and session hijacking.',
        ],
        'session_to_admin' => [
            'label'      => 'Session Theft → Admin Access',
            'from_cwe'   => [],
            'from_type'  => 'session_hijacking',
            'to'         => 'privilege_escalation',
            'confidence' => 70,
            'description'=> 'Stolen admin sessions grant full application access.',
        ],
        'admin_to_data' => [
            'label'      => 'Admin Access → Data Export',
            'from_type'  => 'privilege_escalation',
            'to'         => 'data_exfiltration',
            'confidence' => 90,
            'description'=> 'Administrative access allows bulk data export.',
        ],
        'sqli_to_data' => [
            'label'      => 'SQL Injection → Database Dump',
            'from_cwe'   => ['CWE-89'],
            'to'         => 'data_exfiltration',
            'confidence' => 95,
            'description'=> 'SQL injection directly exposes the entire database.',
        ],
        'path_traversal_to_creds' => [
            'label'      => 'Path Traversal → Config Read',
            'from_cwe'   => ['CWE-22'],
            'to'         => 'credential_theft',
            'confidence' => 80,
            'description'=> 'Directory traversal exposes configuration files with credentials.',
        ],
        'creds_to_db' => [
            'label'      => 'Config Credentials → Database Access',
            'from_type'  => 'credential_theft',
            'to'         => 'data_exfiltration',
            'confidence' => 88,
            'description'=> 'Exposed database credentials enable direct database access.',
        ],
        'cmdi_to_rce' => [
            'label'      => 'Command Injection → RCE',
            'from_cwe'   => ['CWE-78'],
            'to'         => 'remote_code_execution',
            'confidence' => 92,
            'description'=> 'Command injection leads to arbitrary code execution on the server.',
        ],
        'upload_to_rce' => [
            'label'      => 'File Upload → Web Shell',
            'from_cwe'   => ['CWE-434'],
            'to'         => 'remote_code_execution',
            'confidence' => 88,
            'description'=> 'Unrestricted file upload allows web shell deployment.',
        ],
        'hardcoded_creds_to_access' => [
            'label'      => 'Hardcoded Credentials → System Access',
            'from_cwe'   => ['CWE-798'],
            'to'         => 'privilege_escalation',
            'confidence' => 82,
            'description'=> 'Hardcoded credentials in source code grant unauthorized access.',
        ],
    ];

    // ── MITRE ATT&CK Mapping ───────────────────────────────────────────────
    private const MITRE_MAPPING = [
        'CWE-89'  => ['tactic' => 'Initial Access',        'technique' => 'T1190 - Exploit Public-Facing Application'],
        'CWE-79'  => ['tactic' => 'Initial Access',        'technique' => 'T1189 - Drive-by Compromise'],
        'CWE-78'  => ['tactic' => 'Execution',             'technique' => 'T1059 - Command and Scripting Interpreter'],
        'CWE-22'  => ['tactic' => 'Discovery',             'technique' => 'T1083 - File and Directory Discovery'],
        'CWE-798' => ['tactic' => 'Credential Access',     'technique' => 'T1552 - Unsecured Credentials'],
        'CWE-434' => ['tactic' => 'Persistence',           'technique' => 'T1505 - Server Software Component'],
        'CWE-611' => ['tactic' => 'Initial Access',        'technique' => 'T1190 - Exploit Public-Facing Application'],
        'session_hijacking'      => ['tactic' => 'Credential Access',     'technique' => 'T1539 - Steal Web Session Cookie'],
        'privilege_escalation'   => ['tactic' => 'Privilege Escalation',  'technique' => 'T1078 - Valid Accounts'],
        'data_exfiltration'      => ['tactic' => 'Exfiltration',          'technique' => 'T1041 - Exfiltration Over C2 Channel'],
        'credential_theft'       => ['tactic' => 'Credential Access',     'technique' => 'T1552 - Unsecured Credentials'],
        'remote_code_execution'  => ['tactic' => 'Execution',             'technique' => 'T1059 - Command and Scripting Interpreter'],
    ];

    // ── Impact severity mapping ─────────────────────────────────────────────
    private const IMPACT_LEVELS = [
        'data_exfiltration'      => ['level' => 'critical', 'label' => 'Full Data Breach',       'business' => 'Complete loss of sensitive data, regulatory penalties'],
        'remote_code_execution'  => ['level' => 'critical', 'label' => 'Server Takeover',        'business' => 'Full system compromise, potential lateral movement'],
        'privilege_escalation'   => ['level' => 'high',     'label' => 'Admin Account Takeover', 'business' => 'Unauthorized administrative actions'],
        'session_hijacking'      => ['level' => 'high',     'label' => 'User Impersonation',     'business' => 'Unauthorized access to user accounts and data'],
        'credential_theft'       => ['level' => 'high',     'label' => 'Credential Exposure',    'business' => 'Credentials leaked, lateral movement possible'],
    ];

    /**
     * Predict attack paths from a single vulnerability.
     */
    public static function predictPaths(int $vulnId, int $projectId, ?string $companyId = null): array {
        try {
            $sql = "SELECT v.* FROM vulnerabilities v JOIN projects p ON p.id = v.project_id WHERE v.id = ? AND v.project_id = ?";
            $params = [$vulnId, $projectId];
            if ($companyId) {
                $sql .= " AND p.company_id = ?";
                $params[] = $companyId;
            }
            $vuln = Database::fetch($sql, $params);
            if (!$vuln) return [];

            $chains = self::buildChainsFromVuln($vuln);

            // Store each predicted path
            foreach ($chains as &$chain) {
                $chain['id'] = Database::insert(
                    "INSERT INTO attack_paths (project_id, initial_vulnerability_id, attack_chain, confidence_score, impact_assessment, mitre_tactics)
                     VALUES (?, ?, ?, ?, ?, ?)",
                    [
                        $projectId,
                        $vulnId,
                        json_encode($chain['steps']),
                        $chain['confidence'],
                        json_encode($chain['impact']),
                        json_encode($chain['mitre']),
                    ]
                );
            }
            unset($chain);

            return $chains;
        } catch (Exception $e) {
            error_log("AttackPathPredictor::predictPaths error: " . $e->getMessage());
            return [];
        }
    }

    /**
     * Build the full attack graph for a project.
     */
    public static function buildAttackGraph(int $projectId, string $companyId): array {
        try {
            // Check for cached paths first with company validation
            $cached = Database::fetchAll(
                "SELECT ap.* FROM attack_paths ap 
                 JOIN projects p ON p.id = ap.project_id
                 WHERE ap.project_id = ? AND p.company_id = ? 
                 ORDER BY ap.confidence_score DESC",
                [$projectId, $companyId]
            );
            if (!empty($cached)) {
                return array_map(function ($row) {
                    return [
                        'id'         => (int)$row['id'],
                        'vuln_id'    => (int)$row['initial_vulnerability_id'],
                        'chain'      => json_decode($row['attack_chain'], true),
                        'confidence' => (float)$row['confidence_score'],
                        'impact'     => json_decode($row['impact_assessment'], true),
                        'mitre'      => json_decode($row['mitre_tactics'], true),
                        'created_at' => $row['created_at'],
                    ];
                }, $cached);
            }

            // Generate new paths from all open vulnerabilities with company validation
            $vulns = Database::fetchAll(
                "SELECT v.* FROM vulnerabilities v 
                 JOIN projects p ON p.id = v.project_id
                 WHERE v.project_id = ? AND p.company_id = ? AND v.status IN ('open','confirmed','in_progress') 
                 ORDER BY v.severity",
                [$projectId, $companyId]
            );

            $allPaths = [];
            foreach ($vulns as $v) {
                $chains = self::buildChainsFromVuln($v);
                foreach ($chains as $chain) {
                    $chain['id'] = Database::insert(
                        "INSERT INTO attack_paths (project_id, initial_vulnerability_id, attack_chain, confidence_score, impact_assessment, mitre_tactics)
                         VALUES (?, ?, ?, ?, ?, ?)",
                        [
                            $projectId,
                            (int)$v['id'],
                            json_encode($chain['steps']),
                            $chain['confidence'],
                            json_encode($chain['impact']),
                            json_encode($chain['mitre']),
                        ]
                    );
                    $chain['vuln_id'] = (int)$v['id'];
                    $allPaths[] = $chain;
                }
            }

            // Sort by confidence descending
            usort($allPaths, fn($a, $b) => $b['confidence'] <=> $a['confidence']);
            return $allPaths;
        } catch (Exception $e) {
            error_log("AttackPathPredictor::buildAttackGraph error: " . $e->getMessage());
            return [];
        }
    }

    /**
     * Build chain sequences from a single vulnerability.
     */
    private static function buildChainsFromVuln(array $vuln): array {
        $cwe    = strtoupper(trim($vuln['cwe_id'] ?? ''));
        $chains = [];

        foreach (self::CHAIN_RULES as $ruleKey => $rule) {
            $fromCwes = $rule['from_cwe'] ?? [];
            if (!empty($fromCwes) && in_array($cwe, $fromCwes, true)) {
                $chain = self::expandChain($vuln, $rule, $cwe);
                if ($chain) $chains[] = $chain;
            }
        }

        // If no chains matched, create a single-step path
        if (empty($chains)) {
            $mitre = self::mapToMitre($cwe);
            $chains[] = [
                'steps'      => [['stage' => 'Exploit ' . $cwe, 'description' => $vuln['title'] ?? 'Unknown', 'cwe' => $cwe]],
                'confidence' => self::baseConfidence($vuln),
                'impact'     => ['level' => $vuln['severity'] ?? 'medium', 'label' => 'Direct Exploitation', 'business' => 'Potential data exposure or service disruption'],
                'mitre'      => $mitre ? [$mitre] : [],
            ];
        }

        return $chains;
    }

    /**
     * Recursively expand a chain following the rule graph.
     */
    private static function expandChain(array $vuln, array $startRule, string $startCwe): ?array {
        $steps = [];
        $mitre = [];

        // Step 1: the initial vulnerability
        $m = self::mapToMitre($startCwe);
        if ($m) $mitre[] = $m;
        $steps[] = [
            'stage'       => 'Initial: ' . ($vuln['title'] ?? $startCwe),
            'description' => $startRule['description'] ?? '',
            'cwe'         => $startCwe,
            'confidence'  => $startRule['confidence'],
        ];

        // Step 2: the target of the first rule
        $currentType = $startRule['to'];
        $m = self::mapToMitre($currentType);
        if ($m) $mitre[] = $m;
        $steps[] = [
            'stage'       => $startRule['label'],
            'description' => $startRule['description'],
            'type'        => $currentType,
            'confidence'  => $startRule['confidence'],
        ];

        // Step 3+: follow chain further (max depth 3)
        $combinedConfidence = $startRule['confidence'];
        for ($depth = 0; $depth < 3; $depth++) {
            $nextRule = self::findNextRule($currentType);
            if (!$nextRule) break;

            $currentType = $nextRule['to'];
            $combinedConfidence = ($combinedConfidence * $nextRule['confidence']) / 100;
            $m = self::mapToMitre($currentType);
            if ($m) $mitre[] = $m;
            $steps[] = [
                'stage'       => $nextRule['label'],
                'description' => $nextRule['description'],
                'type'        => $currentType,
                'confidence'  => $nextRule['confidence'],
            ];
        }

        $finalImpact = self::IMPACT_LEVELS[$currentType] ?? [
            'level' => 'medium', 'label' => 'Unknown Impact', 'business' => 'Impact assessment unavailable',
        ];

        return [
            'steps'      => $steps,
            'confidence' => round($combinedConfidence, 2),
            'impact'     => $finalImpact,
            'mitre'      => $mitre,
        ];
    }

    /**
     * Find the next chain rule based on current attack type.
     */
    private static function findNextRule(string $fromType): ?array {
        foreach (self::CHAIN_RULES as $rule) {
            if (isset($rule['from_type']) && $rule['from_type'] === $fromType) {
                return $rule;
            }
        }
        return null;
    }

    /**
     * Map an identifier to MITRE ATT&CK framework.
     */
    private static function mapToMitre(string $id): ?array {
        return self::MITRE_MAPPING[$id] ?? null;
    }

    /**
     * Calculate base confidence for a standalone vulnerability.
     */
    private static function baseConfidence(array $vuln): float {
        $scores = ['critical' => 90, 'high' => 75, 'medium' => 55, 'low' => 30, 'info' => 10];
        return $scores[$vuln['severity'] ?? 'medium'] ?? 55;
    }

    /**
     * Get top predicted paths for the dashboard widget.
     */
    public static function getTopPaths(string $companyId, int $limit = 5): array {
        try {
            return Database::fetchAll(
                "SELECT ap.*, v.title AS vuln_title, v.severity, v.cwe_id, p.name AS project_name
                 FROM attack_paths ap
                 JOIN vulnerabilities v ON v.id = ap.initial_vulnerability_id
                 JOIN projects p ON p.id = ap.project_id
                 WHERE p.company_id = ?
                 ORDER BY ap.confidence_score DESC LIMIT ?",
                [$companyId, $limit]
            );
        } catch (Exception $e) {
            error_log("AttackPathPredictor::getTopPaths error: " . $e->getMessage());
            return [];
        }
    }
}
