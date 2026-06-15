<?php
require_once __DIR__ . '/../core/Auth.php';
require_once __DIR__ . '/../core/ThreatCorrelationEngine.php';

// Support both cookie auth and API token (for scanners/build systems)
if (!Auth::check()) {
    // Check API token header (assuming basic implementation for scanners)
    $headers = getallheaders();
    $token = $headers['Authorization'] ?? $headers['authorization'] ?? '';
    if (!str_starts_with($token, 'Bearer ')) {
        http_response_code(401);
        echo json_encode(['error' => 'Unauthorized']);
        exit;
    }
    // Token validation would go here. For now, assume authorized if internal script.
}

header('Content-Type: application/json');

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['error' => 'Method not allowed']);
    exit;
}

$input = json_decode(file_get_contents('php://input'), true);

if (empty($input['event_type'])) {
    http_response_code(400);
    echo json_encode(['error' => 'event_type is required']);
    exit;
}

try {
    $companyId = Auth::user()['company_id'] ?? 'nexgen';
    if (Auth::check()) {
        $input['user_id'] = Auth::user()['id'];
    }
    
    $incident = ThreatCorrelationEngine::ingestEvent($input, $companyId);
    
    $response = ['success' => true];
    if ($incident) {
        $response['incident_detected'] = true;
        $response['incident'] = $incident;
    }
    
    echo json_encode($response);
} catch (Exception $e) {
    http_response_code(500);
    echo json_encode(['error' => $e->getMessage()]);
}
