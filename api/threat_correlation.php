<?php
require_once __DIR__ . '/../core/Auth.php';
require_once __DIR__ . '/../core/ThreatCorrelationEngine.php';

Auth::requireAuth();
header('Content-Type: application/json');

$action = $_GET['action'] ?? 'active_incidents';

try {
    $companyId = Auth::user()['company_id'] ?? 'nexgen';
    if ($action === 'active_incidents') {
        $limit = (int)($_GET['limit'] ?? 10);
        $incidents = ThreatCorrelationEngine::getActiveIncidents($companyId, $limit);
        echo json_encode(['success' => true, 'incidents' => $incidents]);
        
    } elseif ($action === 'correlate') {
        $projectId = (int)($_GET['project_id'] ?? 0);
        if ($projectId <= 0) throw new InvalidArgumentException("Invalid project ID");
        
        $proj = Database::fetch("SELECT id FROM projects WHERE id=? AND company_id=?", [$projectId, $companyId]);
        if (!$proj) throw new InvalidArgumentException("Project not found or unauthorized");

        $incidents = ThreatCorrelationEngine::correlateEvents($projectId);
        echo json_encode(['success' => true, 'incidents' => $incidents]);
        
    } elseif ($action === 'heatmap') {
        $heatmap = ThreatCorrelationEngine::getMitreHeatmap($companyId);
        echo json_encode(['success' => true, 'heatmap' => $heatmap]);
        
    } else {
        http_response_code(400);
        echo json_encode(['error' => 'Invalid action']);
    }
} catch (Exception $e) {
    http_response_code(500);
    echo json_encode(['error' => $e->getMessage()]);
}
