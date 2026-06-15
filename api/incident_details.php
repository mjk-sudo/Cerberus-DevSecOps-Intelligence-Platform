<?php
require_once __DIR__ . '/../core/Auth.php';
require_once __DIR__ . '/../core/ThreatCorrelationEngine.php';

Auth::requireAuth();
header('Content-Type: application/json');

$incidentId = (int)($_GET['id'] ?? 0);

if ($incidentId <= 0) {
    http_response_code(400);
    echo json_encode(['error' => 'Invalid incident ID']);
    exit;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $input = json_decode(file_get_contents('php://input'), true);
    
    if (!Auth::verifyCSRF($input['csrf_token'] ?? '')) {
        http_response_code(403);
        echo json_encode(['error' => 'Invalid CSRF token']);
        exit;
    }
    
    $status = $input['status'] ?? null;
    $assignee = $input['assigned_to'] ?? null;
    
    if ($status) {
        $companyId = Auth::user()['company_id'] ?? 'nexgen';
        $success = ThreatCorrelationEngine::updateStatus($incidentId, $status, $assignee, $companyId);
        echo json_encode(['success' => $success]);
        exit;
    }
}

try {
    $companyId = Auth::user()['company_id'] ?? 'nexgen';
    $incident = ThreatCorrelationEngine::getIncidentDetails($incidentId, $companyId);
    if (!$incident) {
        http_response_code(404);
        echo json_encode(['error' => 'Incident not found']);
        exit;
    }
    
    echo json_encode(['success' => true, 'incident' => $incident]);
} catch (Exception $e) {
    http_response_code(500);
    echo json_encode(['error' => $e->getMessage()]);
}
