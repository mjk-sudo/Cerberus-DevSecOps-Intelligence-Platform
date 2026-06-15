<?php
// pages/projects/delete.php
require_once __DIR__ . '/../../core/Auth.php';
require_once __DIR__ . '/../../core/Database.php';
require_once __DIR__ . '/../../core/AuditLogger.php';

Auth::requireAuth();

if ($_SERVER['REQUEST_METHOD'] === 'POST' && Auth::verifyCSRF($_POST['csrf_token'] ?? '')) {
    $id = (int)($_POST['id'] ?? 0);
    $companyId = Auth::user()['company_id'] ?? 'nexgen';
    $proj = Database::fetch("SELECT name FROM projects WHERE id = ? AND company_id = ?", [$id, $companyId]);
    
    if ($proj) {
        // Soft delete the project
        Database::execute("UPDATE projects SET is_active = 0 WHERE id = ? AND company_id = ?", [$id, $companyId]);
        AuditLogger::log(Auth::user()['id'], 'project_deleted', 'project', $id, ['name' => $proj['name']]);
        
        // Also soft delete associated scans and vulnerabilities if needed? 
        // For now, just the project is enough as other pages filter by project.is_active
    }
    
    header('Location: ' . base_url('pages/projects/index.php?deleted=1'));
    exit;
}

header('Location: ' . base_url('pages/projects/index.php'));
exit;
