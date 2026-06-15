<?php
// api/ci_pipeline.php — CI/CD Pipeline Integration API.
// Allows GitHub Actions, GitLab CI, Jenkins, and any CI tool to trigger scans,
// retrieve results, and enforce security gates programmatically.
//
// Usage:
//   POST /api/ci_pipeline.php?action=scan     — Trigger a scan
//   GET  /api/ci_pipeline.php?action=status   — Check scan status
//   GET  /api/ci_pipeline.php?action=gate     — Evaluate security gate (pass/fail)
//   GET  /api/ci_pipeline.php?action=health   — Get project Cerberus Index
//
// Authentication: API key via X-Cerberus-Key header or ?api_key= parameter.

require_once __DIR__ . '/../core/Database.php';
require_once __DIR__ . '/../core/Scanner.php';
require_once __DIR__ . '/../core/IntelligenceEngine.php';
require_once __DIR__ . '/../core/AuditLogger.php';
require_once __DIR__ . '/../config/constants.php';

header('Content-Type: application/json');
header('X-Cerberus-Engine: 2.0-CerberusPrime');

// --- Authentication ---
$apiKey = $_SERVER['HTTP_X_CERBERUS_KEY'] ?? $_GET['api_key'] ?? $_POST['api_key'] ?? '';
if (!$apiKey) {
    http_response_code(401);
    echo json_encode(['error' => 'Missing API key. Pass via X-Cerberus-Key header or api_key parameter.']);
    exit;
}

// Validate API key against users table
$user = Database::fetch(
    "SELECT id, username, role, company_id FROM users WHERE api_key = ? AND status = 'active'",
    [$apiKey]
);
if (!$user) {
    http_response_code(403);
    echo json_encode(['error' => 'Invalid or expired API key.']);
    exit;
}
$userId = (int)$user['id'];
$companyId = $user['company_id'] ?? 'nexgen';

// --- Action Router ---
$action = $_GET['action'] ?? $_POST['action'] ?? '';

switch ($action) {

    // ─── Trigger a Security Scan ───────────────────────────────────────
    case 'scan':
        $projectId  = (int)($_POST['project_id'] ?? $_GET['project_id'] ?? 0);
        $scanType   = $_POST['scan_type'] ?? $_GET['scan_type'] ?? 'sast';
        $sourcePath = $_POST['source_path'] ?? $_GET['source_path'] ?? '';
        $targetUrl  = $_POST['target_url'] ?? $_GET['target_url'] ?? '';

        if (!$projectId) {
            http_response_code(400);
            echo json_encode(['error' => 'project_id is required.']);
            exit;
        }

        $project = Database::fetch("SELECT * FROM projects WHERE id = ? AND company_id = ?", [$projectId, $companyId]);
        if (!$project) {
            http_response_code(404);
            echo json_encode(['error' => 'Project not found or unauthorized.']);
            exit;
        }

        AuditLogger::log($userId, 'ci_scan_triggered', 'project', $projectId, [
            'scan_type' => $scanType, 'source' => $sourcePath ?: $targetUrl
        ]);

        $result = [];
        switch ($scanType) {
            case 'sast':
                if (!$sourcePath) {
                    http_response_code(400);
                    echo json_encode(['error' => 'source_path is required for SAST scans.']);
                    exit;
                }
                $lang = $_POST['language'] ?? $_GET['language'] ?? $project['language'] ?? 'java';
                $result = Scanner::runSAST($projectId, $sourcePath, $lang, $userId);
                break;
            case 'sca':
                $result = Scanner::runSCA($projectId, $sourcePath ?: null, $userId);
                break;
            case 'dast':
                if (!$targetUrl) {
                    http_response_code(400);
                    echo json_encode(['error' => 'target_url is required for DAST scans.']);
                    exit;
                }
                $result = Scanner::runDAST($projectId, $targetUrl, $userId);
                break;
            case 'secrets':
                $result = Scanner::detectSecrets($projectId, $sourcePath ?: null, $userId);
                break;
            case 'full':
                // Run all available scans
                $results = [];
                if ($sourcePath) {
                    $lang = $_POST['language'] ?? $project['language'] ?? 'java';
                    $results['sast'] = Scanner::runSAST($projectId, $sourcePath, $lang, $userId);
                    $results['sca'] = Scanner::runSCA($projectId, $sourcePath, $userId);
                    $results['secrets'] = Scanner::detectSecrets($projectId, $sourcePath, $userId);
                }
                if ($targetUrl) {
                    $results['dast'] = Scanner::runDAST($projectId, $targetUrl, $userId);
                }
                $result = ['scans' => $results, 'scan_count' => count($results)];
                break;
            default:
                http_response_code(400);
                echo json_encode(['error' => "Unknown scan_type: $scanType. Use: sast, sca, dast, secrets, or full."]);
                exit;
        }

        if (isset($result['error'])) {
            http_response_code(500);
        }
        echo json_encode(['action' => 'scan', 'scan_type' => $scanType, 'result' => $result]);
        break;

    // ─── Check Scan Status ────────────────────────────────────────────
    case 'status':
        $scanId = (int)($_GET['scan_id'] ?? 0);
        if (!$scanId) {
            http_response_code(400);
            echo json_encode(['error' => 'scan_id is required.']);
            exit;
        }
        $scan = Database::fetch("SELECT s.* FROM security_scans s JOIN projects p ON p.id = s.project_id WHERE s.id = ? AND p.company_id = ?", [$scanId, $companyId]);
        if (!$scan) {
            http_response_code(404);
            echo json_encode(['error' => 'Scan not found or unauthorized.']);
            exit;
        }
        echo json_encode(['action' => 'status', 'scan' => $scan]);
        break;

    // ─── Security Gate Evaluation ─────────────────────────────────────
    case 'gate':
        $projectId = (int)($_GET['project_id'] ?? 0);
        $minScore  = (float)($_GET['min_score'] ?? 70.0);
        $maxCritical = (int)($_GET['max_critical'] ?? 0);
        $maxHigh   = (int)($_GET['max_high'] ?? 3);

        if (!$projectId) {
            http_response_code(400);
            echo json_encode(['error' => 'project_id is required.']);
            exit;
        }

        $project = Database::fetch("SELECT * FROM projects WHERE id = ? AND company_id = ?", [$projectId, $companyId]);
        if (!$project) {
            http_response_code(404);
            echo json_encode(['error' => 'Project not found or unauthorized.']);
            exit;
        }

        $score = (float)($project['security_score'] ?? 0);

        // Count open critical/high vulnerabilities
        $counts = Database::fetch(
            "SELECT
                SUM(CASE WHEN severity = 'critical' THEN 1 ELSE 0 END) as criticals,
                SUM(CASE WHEN severity = 'high' THEN 1 ELSE 0 END) as highs
             FROM vulnerabilities
             WHERE project_id = ? AND status IN ('open','confirmed','in_progress')",
            [$projectId]
        );
        $criticals = (int)($counts['criticals'] ?? 0);
        $highs = (int)($counts['highs'] ?? 0);

        // Evaluate gate
        $passed = true;
        $reasons = [];

        if ($score < $minScore) {
            $passed = false;
            $reasons[] = "Security score {$score} is below minimum threshold {$minScore}.";
        }
        if ($criticals > $maxCritical) {
            $passed = false;
            $reasons[] = "{$criticals} critical vulnerabilities exceed maximum allowed ({$maxCritical}).";
        }
        if ($highs > $maxHigh) {
            $passed = false;
            $reasons[] = "{$highs} high vulnerabilities exceed maximum allowed ({$maxHigh}).";
        }

        $gateResult = [
            'action' => 'gate',
            'passed' => $passed,
            'exit_code' => $passed ? 0 : 1,
            'project' => $project['name'],
            'score' => $score,
            'criticals' => $criticals,
            'highs' => $highs,
            'thresholds' => [
                'min_score' => $minScore,
                'max_critical' => $maxCritical,
                'max_high' => $maxHigh,
            ],
            'reasons' => $reasons,
            'verdict' => $passed ? 'GATE PASSED — Pipeline may proceed.' : 'GATE FAILED — Pipeline should be blocked.',
        ];

        AuditLogger::log($userId, 'ci_gate_evaluated', 'project', $projectId, $gateResult);

        // Return appropriate HTTP code for CI tools
        http_response_code($passed ? 200 : 422);
        echo json_encode($gateResult);
        break;

    // ─── Project Health (Cerberus Index) ──────────────────────────────
    case 'health':
        $project = Database::fetch("SELECT id FROM projects WHERE id = ? AND company_id = ?", [$projectId, $companyId]);
        if (!$project) {
            http_response_code(404);
            echo json_encode(['error' => 'Project not found or unauthorized.']);
            exit;
        }
        $health = IntelligenceEngine::getProjectHealth($projectId);
        echo json_encode(['action' => 'health', 'data' => $health]);
        break;

    default:
        http_response_code(400);
        echo json_encode([
            'error' => 'Unknown action. Available: scan, status, gate, health.',
            'docs' => [
                'scan'   => 'POST ?action=scan&project_id=X&scan_type=sast&source_path=/path',
                'status' => 'GET  ?action=status&scan_id=X',
                'gate'   => 'GET  ?action=gate&project_id=X&min_score=70&max_critical=0',
                'health' => 'GET  ?action=health&project_id=X',
            ]
        ]);
}
