<?php
require_once __DIR__ . '/../core/Auth.php';
require_once __DIR__ . '/../core/Database.php';
Auth::requireAuth();
header('Content-Type: application/json');
$companyId = Auth::user()['company_id'] ?? 'nexgen';
$projectsStats = Database::fetch("SELECT COUNT(*) as c, AVG(security_score) as s FROM projects WHERE is_active=1 AND company_id=?", [$companyId]);
$buildStats = Database::fetch("SELECT SUM(IF(b.status='running', 1, 0)) as active, SUM(IF(b.gate_status='blocked', 1, 0)) as blocked FROM builds b JOIN projects p ON p.id=b.project_id WHERE p.company_id=?", [$companyId]);
$vulnStats = Database::fetch("SELECT COUNT(*) as c, SUM(IF(v.severity='critical', 1, 0)) as crit FROM vulnerabilities v JOIN projects p ON p.id=v.project_id WHERE v.status IN('open','confirmed','in_progress') AND p.company_id=?", [$companyId]);
$secretStats = Database::fetch("SELECT COUNT(*) as c FROM secret_findings s JOIN projects p ON p.id=s.project_id WHERE s.status='open' AND p.company_id=?", [$companyId]);

echo json_encode([
  'projects'      => (int)($projectsStats['c'] ?? 0),
  'active_builds' => (int)($buildStats['active'] ?? 0),
  'open_vulns'    => (int)($vulnStats['c'] ?? 0),
  'avg_score'     => round((float)($projectsStats['s'] ?? 0), 1),
  'critical'      => (int)($vulnStats['crit'] ?? 0),
  'blocked'       => (int)($buildStats['blocked'] ?? 0),
  'secrets'       => (int)($secretStats['c'] ?? 0),
  'last_updated'  => date('Y-m-d H:i:s'),
]);
