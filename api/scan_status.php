<?php
require_once __DIR__ . '/../core/Auth.php';
require_once __DIR__ . '/../core/Database.php';
Auth::requireAuth();
header('Content-Type: application/json');
$id = (int)($_GET['id'] ?? 0);
$companyId = Auth::user()['company_id'] ?? 'nexgen';
$s = Database::fetch("SELECT s.id, s.status FROM security_scans s JOIN projects p ON p.id = s.project_id WHERE s.id=? AND p.company_id=?", [$id, $companyId]);
echo json_encode($s ? array_merge($s, ['redirect' => '/cerberus/pages/scans/view.php?id='.$s['id']]) : ['status'=>'not_found']);
