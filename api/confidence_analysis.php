<?php
require_once __DIR__ . '/../core/Auth.php';
require_once __DIR__ . '/../core/FalsePositiveReducer.php';

Auth::requireAuth();
header('Content-Type: application/json');

$action = $_GET['action'] ?? 'analyze';

try {
    $companyId = Auth::user()['company_id'] ?? 'nexgen';

    if ($action === 'analyze') {
        $vulnId = (int)($_GET['vuln_id'] ?? 0);
        if ($vulnId <= 0) throw new InvalidArgumentException("Invalid vulnerability ID");
        
        $vuln = Database::fetch("SELECT v.id FROM vulnerabilities v JOIN projects p ON p.id = v.project_id WHERE v.id=? AND p.company_id=?", [$vulnId, $companyId]);
        if (!$vuln) throw new InvalidArgumentException("Vulnerability not found or unauthorized");

        $analysis = FalsePositiveReducer::analyzeVulnerability($vulnId);
        echo json_encode(['success' => true, 'analysis' => $analysis]);
        
    } elseif ($action === 'feedback') {
        $data = json_decode(file_get_contents('php://input'), true);
        $vulnId = (int)($data['vuln_id'] ?? 0);
        $isFp = (bool)($data['is_false_positive'] ?? false);
        $reason = $data['reason'] ?? '';
        
        if ($vulnId <= 0) throw new InvalidArgumentException("Invalid vulnerability ID");

        $vuln = Database::fetch("SELECT v.id FROM vulnerabilities v JOIN projects p ON p.id = v.project_id WHERE v.id=? AND p.company_id=?", [$vulnId, $companyId]);
        if (!$vuln) throw new InvalidArgumentException("Vulnerability not found or unauthorized");
        
        FalsePositiveReducer::recordFeedback($vulnId, Auth::user()['id'], $isFp, $reason);
        echo json_encode(['success' => true]);
        
    } elseif ($action === 'merge_duplicates') {
        $projectId = (int)($_GET['project_id'] ?? 0);
        if ($projectId <= 0) throw new InvalidArgumentException("Invalid project ID");

        $proj = Database::fetch("SELECT id FROM projects WHERE id=? AND company_id=?", [$projectId, $companyId]);
        if (!$proj) throw new InvalidArgumentException("Project not found or unauthorized");
        
        $result = FalsePositiveReducer::mergeDuplicates($projectId);
        echo json_encode(['success' => true, 'result' => $result]);
        
    } else {
        http_response_code(400);
        echo json_encode(['error' => 'Invalid action']);
    }
} catch (Exception $e) {
    http_response_code(500);
    echo json_encode(['error' => $e->getMessage()]);
}
