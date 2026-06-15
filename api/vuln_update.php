<?php
require_once __DIR__ . '/../core/Auth.php';
require_once __DIR__ . '/../core/Database.php';
require_once __DIR__ . '/../core/AuditLogger.php';
require_once __DIR__ . '/../config/constants.php';
Auth::requireRole(['admin','security_engineer','developer']);
header('Content-Type: application/json');
$body = json_decode(file_get_contents('php://input'), true) ?: [];
if (!Auth::verifyCSRF($body['csrf_token'] ?? '')) { http_response_code(403); echo json_encode(['error'=>'csrf']); exit; }
$id = (int)($body['id'] ?? 0); $status = $body['status'] ?? '';
$companyId = Auth::user()['company_id'] ?? 'nexgen';

// Verify ownership before update
$vuln = Database::fetch("SELECT v.id FROM vulnerabilities v JOIN projects p ON p.id = v.project_id WHERE v.id=? AND p.company_id=?", [$id, $companyId]);
if (!$vuln) { http_response_code(404); echo json_encode(['error'=>'not found']); exit; }

if (!in_array($status, VULN_STATUSES, true)) { http_response_code(400); echo json_encode(['error'=>'bad status']); exit; }
Database::execute("UPDATE vulnerabilities SET status=?, fixed_at=IF(?='fixed',NOW(),fixed_at) WHERE id=?", [$status,$status,$id]);
AuditLogger::log(Auth::user()['id'],'vuln_status_changed','vulnerability',$id,['status'=>$status]);
echo json_encode(['ok'=>true]);
