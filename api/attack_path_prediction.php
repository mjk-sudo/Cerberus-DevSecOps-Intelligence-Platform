<?php
require_once __DIR__ . '/../core/Auth.php';
require_once __DIR__ . '/../core/AttackPathPredictor.php';

Auth::requireAuth();
header('Content-Type: application/json');

$projectId = (int)($_GET['project_id'] ?? 0);
$vulnId    = (int)($_GET['vulnerability_id'] ?? 0);

try {
    $companyId = Auth::user()['company_id'] ?? 'nexgen';
    if ($vulnId > 0 && $projectId > 0) {
        $proj = Database::fetch("SELECT id FROM projects WHERE id=? AND company_id=?", [$projectId, $companyId]);
        if (!$proj) throw new InvalidArgumentException("Project not found or unauthorized");
        $paths = AttackPathPredictor::predictPaths($vulnId, $projectId, $companyId);
    } elseif ($projectId > 0) {
        $paths = AttackPathPredictor::buildAttackGraph($projectId, $companyId);
    } else {
        $paths = AttackPathPredictor::getTopPaths($companyId, 10);
    }
    
    echo json_encode(['success' => true, 'paths' => $paths]);
} catch (Exception $e) {
    http_response_code(500);
    echo json_encode(['error' => 'Failed to generate attack paths: ' . $e->getMessage()]);
}
