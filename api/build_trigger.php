<?php
require_once __DIR__ . '/../core/Auth.php';
require_once __DIR__ . '/../core/Database.php';
require_once __DIR__ . '/../core/PolicyEngine.php';
require_once __DIR__ . '/../core/AuditLogger.php';
Auth::requireRole(['admin','security_engineer','developer']);
header('Content-Type: application/json');
$body = json_decode(file_get_contents('php://input'), true) ?: [];
if (!Auth::verifyCSRF($body['csrf_token'] ?? '')) { http_response_code(403); echo json_encode(['error'=>'csrf']); exit; }
$pid = (int)($body['pipeline_id'] ?? 0);
$companyId = Auth::user()['company_id'] ?? 'nexgen';
$pl = Database::fetch("SELECT pl.* FROM pipelines pl JOIN projects pr ON pr.id = pl.project_id WHERE pl.id=? AND pr.company_id=?", [$pid, $companyId]);
if (!$pl) { http_response_code(404); echo json_encode(['error'=>'not found or unauthorized']); exit; }
$bid = Database::insert("INSERT INTO builds (pipeline_id,project_id,status,commit_hash,commit_message,triggered_by,started_at,gate_status) VALUES (?,?,'running',?,?,?,NOW(),'pending')",
  [$pid, $pl['project_id'], substr(bin2hex(random_bytes(20)),0,40), 'Manual build trigger', Auth::user()['id']]);
AuditLogger::log(Auth::user()['id'],'build_triggered','build',$bid);
PolicyEngine::evaluateBuild($bid);
echo json_encode(['build_id'=>$bid]);
