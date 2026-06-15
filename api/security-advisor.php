<?php
// api/security-advisor.php — REST endpoint for the AI Security Advisor.
// Returns JSON responses for AJAX consumption by the dashboard.

require_once __DIR__ . '/../core/Auth.php';
require_once __DIR__ . '/../core/Database.php';
require_once __DIR__ . '/../core/SecurityAdvisor.php';
require_once __DIR__ . '/../core/RiskPrioritizer.php';
require_once __DIR__ . '/../core/AnomalyDetector.php';
require_once __DIR__ . '/../core/ReportGenerator.php';

Auth::requireAuth();
header('Content-Type: application/json');

$action = $_GET['action'] ?? '';
$projectId = (int)($_GET['project_id'] ?? 0);
$companyId = Auth::user()['company_id'] ?? 'nexgen';

try {
    switch ($action) {
        case 'analyze':
            if (!$projectId) throw new Exception('project_id required.');
            echo json_encode(SecurityAdvisor::analyzeProject($projectId, $companyId), JSON_PRETTY_PRINT);
            break;

        case 'advise':
            $vulnId = (int)($_GET['vuln_id'] ?? 0);
            if (!$vulnId) throw new Exception('vuln_id required.');
            
            $vuln = Database::fetch("SELECT v.id FROM vulnerabilities v JOIN projects p ON p.id = v.project_id WHERE v.id=? AND p.company_id=?", [$vulnId, $companyId]);
            if (!$vuln) throw new Exception("Vulnerability not found or unauthorized");

            echo json_encode(SecurityAdvisor::adviseOnVulnerability($vulnId), JSON_PRETTY_PRINT);
            break;

        case 'trend':
            if (!$projectId) throw new Exception('project_id required.');
            
            $proj = Database::fetch("SELECT id FROM projects WHERE id=? AND company_id=?", [$projectId, $companyId]);
            if (!$proj) throw new Exception("Project not found or unauthorized");

            echo json_encode(SecurityAdvisor::trendAnalysis($projectId), JSON_PRETTY_PRINT);
            break;

        case 'prioritize':
            if (!$projectId) throw new Exception('project_id required.');
            echo json_encode(RiskPrioritizer::prioritizeProject($projectId, $companyId), JSON_PRETTY_PRINT);
            break;

        case 'risk_summary':
            if (!$projectId) throw new Exception('project_id required.');
            echo json_encode(RiskPrioritizer::projectRiskSummary($projectId, $companyId), JSON_PRETTY_PRINT);
            break;

        case 'heatmap':
            $limit = (int)($_GET['limit'] ?? 50);
            echo json_encode(RiskPrioritizer::globalHeatMap($companyId, $limit), JSON_PRETTY_PRINT);
            break;

        case 'anomaly_build':
            $buildId = (int)($_GET['build_id'] ?? 0);
            if (!$buildId) throw new Exception('build_id required.');
            echo json_encode(AnomalyDetector::analyzeBuild($buildId, $companyId), JSON_PRETTY_PRINT);
            break;

        case 'anomaly_project':
            if (!$projectId) throw new Exception('project_id required.');
            echo json_encode(AnomalyDetector::scanProject($projectId, $companyId), JSON_PRETTY_PRINT);
            break;

        case 'anomaly_global':
            echo json_encode(AnomalyDetector::globalAnomalySummary($companyId), JSON_PRETTY_PRINT);
            break;

        case 'generate_report':
            if (!$projectId) throw new Exception('project_id required.');
            $userId = Auth::user()['id'] ?? null;
            $result = ReportGenerator::generateProjectReport($projectId, $userId, $companyId);
            echo json_encode(['report_id' => $result['report_id'], 'generated' => $result['generated']], JSON_PRETTY_PRINT);
            break;

        case 'narrate_scan':
            $scanId = (int)($_GET['scan_id'] ?? 0);
            if (!$scanId) throw new Exception('scan_id required.');
            
            $scan = Database::fetch("SELECT s.id FROM security_scans s JOIN projects p ON p.id = s.project_id WHERE s.id=? AND p.company_id=?", [$scanId, $companyId]);
            if (!$scan) throw new Exception("Scan not found or unauthorized");

            echo json_encode(['narrative' => ReportGenerator::narrateScan($scanId)], JSON_PRETTY_PRINT);
            break;

        default:
            http_response_code(400);
            echo json_encode(['error' => 'Unknown action. Valid actions: analyze, advise, trend, prioritize, risk_summary, heatmap, anomaly_build, anomaly_project, anomaly_global, generate_report, narrate_scan']);
    }
} catch (Throwable $e) {
    http_response_code(500);
    echo json_encode(['error' => $e->getMessage()]);
}
