<?php
// pages/pipelines/delete.php
require_once __DIR__ . '/../../core/Auth.php';
require_once __DIR__ . '/../../core/Database.php';
require_once __DIR__ . '/../../core/AuditLogger.php';

Auth::requireAuth();

if ($_SERVER['REQUEST_METHOD'] === 'POST' && Auth::verifyCSRF($_POST['csrf_token'] ?? '')) {
    $id = (int)($_POST['id'] ?? 0);
    $companyId = Auth::user()['company_id'] ?? 'nexgen';
    $pl = Database::fetch("SELECT pl.name FROM pipelines pl JOIN projects p ON p.id = pl.project_id WHERE pl.id = ? AND p.company_id = ?", [$id, $companyId]);
    
    if ($pl) {
        Database::execute("UPDATE pipelines pl JOIN projects p ON p.id = pl.project_id SET pl.is_active = 0 WHERE pl.id = ? AND p.company_id = ?", [$id, $companyId]);
        AuditLogger::log(Auth::user()['id'], 'pipeline_deleted', 'pipeline', $id, ['name' => $pl['name']]);
    }
    
    header('Location: ' . base_url('pages/pipelines/index.php?deleted=1'));
    exit;
}

header('Location: ' . base_url('pages/pipelines/index.php'));
exit;
