<?php
require_once __DIR__ . '/../core/Auth.php';
require_once __DIR__ . '/../core/SecureAIAssistant.php';

Auth::requireAuth();
header('Content-Type: application/json');

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['error' => 'Method not allowed']);
    exit;
}

$input = json_decode(file_get_contents('php://input'), true);

if (!Auth::verifyCSRF($input['csrf_token'] ?? '')) {
    http_response_code(403);
    echo json_encode(['error' => 'Invalid CSRF token']);
    exit;
}

$question = $input['question'] ?? '';
$context = $input['context'] ?? [];
$action = $input['action'] ?? null;

try {
    $response = '';
    $companyId = Auth::user()['company_id'] ?? 'nexgen';
    
    if ($action === 'explain-vuln') {
        $response = SecureAIAssistant::explainVulnerability($context['vuln_id'], $companyId, $context['level'] ?? 'intermediate');
    } elseif ($action === 'suggest-fix') {
        $response = SecureAIAssistant::formatFixResponse(SecureAIAssistant::suggestFixes($context['vuln_id'], $companyId));
    } elseif ($action === 'summarize-scan') {
        $response = SecureAIAssistant::formatSummaryResponse(SecureAIAssistant::summarizeScan($context['scan_id'], $companyId));
    } elseif ($action === 'prioritize-risks' || $action === 'prioritize') {
        $response = SecureAIAssistant::formatPriorityResponse(SecureAIAssistant::prioritizeRisks($context['project_id'], $companyId));
    } else {
        $response = SecureAIAssistant::answerQuestion($question, $context, $companyId);
    }
    
    echo json_encode(['success' => true, 'response' => $response]);
} catch (Exception $e) {
    http_response_code(500);
    echo json_encode(['error' => $e->getMessage()]);
}
