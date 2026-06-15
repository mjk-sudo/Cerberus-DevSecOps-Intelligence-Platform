<?php
require_once __DIR__ . '/../core/Auth.php';
require_once __DIR__ . '/../core/AttackSimulator.php';

Auth::requireAuth();
header('Content-Type: application/json');

$vulnId = (int)($_GET['vulnerability_id'] ?? 0);

if ($vulnId <= 0) {
    http_response_code(400);
    echo json_encode(['error' => 'Invalid vulnerability ID']);
    exit;
}

try {
    $companyId = Auth::user()['company_id'] ?? 'nexgen';
    $vuln = Database::fetch("SELECT v.id FROM vulnerabilities v JOIN projects p ON p.id = v.project_id WHERE v.id = ? AND p.company_id = ?", [$vulnId, $companyId]);
    if (!$vuln) {
        http_response_code(404);
        echo json_encode(['error' => 'Vulnerability not found or unauthorized']);
        exit;
    }

    $attackFlow = AttackSimulator::generateAttackFlow($vulnId, $companyId);
    $graphData  = AttackSimulator::buildFlowGraph($attackFlow['attack_flow']);
    
    echo json_encode([
        'success' => true,
        'data' => [
            'simulation' => $attackFlow,
            'graph'      => $graphData,
        ]
    ]);
} catch (Exception $e) {
    http_response_code(500);
    echo json_encode(['error' => 'Failed to generate attack simulation: ' . $e->getMessage()]);
}
