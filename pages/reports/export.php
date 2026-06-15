<?php
require_once __DIR__ . '/../../core/Auth.php';
require_once __DIR__ . '/../../core/Database.php';
require_once __DIR__ . '/../../core/AuditLogger.php';
Auth::requireAuth();
$type = $_GET['type'] ?? 'vulnerability';
$fmt  = $_GET['fmt']  ?? 'csv';

$companyId = Auth::user()['company_id'] ?? 'nexgen';

if ($type === 'audit') {
    Auth::requireRole('admin');
    $rows = Database::fetchAll("SELECT l.id, l.user_id, l.action, l.resource_type, l.resource_id, l.ip_address, l.severity, l.created_at 
                                FROM audit_logs l 
                                WHERE l.company_id = ? 
                                ORDER BY l.created_at DESC LIMIT 5000", [$companyId]);
    $name = 'audit_log';
} elseif ($type === 'scan_summary') {
    $rows = Database::fetchAll("SELECT s.* FROM security_scans s 
                                JOIN projects p ON p.id = s.project_id 
                                WHERE p.company_id = ? 
                                ORDER BY s.created_at DESC LIMIT 1000", [$companyId]);
    $name = 'scan_summary';
} elseif ($type === 'compliance' || $type === 'custom') {
    $rows = Database::fetchAll("SELECT v.owasp_category, v.severity, COUNT(*) c 
                                FROM vulnerabilities v 
                                JOIN projects p ON p.id = v.project_id 
                                WHERE p.company_id = ? 
                                GROUP BY v.owasp_category, v.severity 
                                ORDER BY v.owasp_category", [$companyId]);
    $name = 'compliance';
} else {
    $rows = Database::fetchAll("SELECT v.id, v.project_id, v.rule_id, v.title, v.severity, v.status, v.owasp_category, v.cwe_id, v.file_path, v.line_start, v.created_at 
                                FROM vulnerabilities v 
                                JOIN projects p ON p.id = v.project_id 
                                WHERE p.company_id = ? 
                                ORDER BY FIELD(v.severity,'critical','high','medium','low','info') LIMIT 5000", [$companyId]);
    $name = 'vulnerabilities';
}
AuditLogger::log(Auth::user()['id'],'report_generated','report',null,['type'=>$type,'format'=>$fmt]);

if ($fmt === 'json') {
    header('Content-Type: application/json');
    header('Content-Disposition: attachment; filename="cerberus_'.$name.'.json"');
    echo json_encode($rows, JSON_PRETTY_PRINT);
    exit;
}
header('Content-Type: text/csv');
header('Content-Disposition: attachment; filename="cerberus_'.$name.'.csv"');
$out = fopen('php://output', 'w');
if ($rows) { fputcsv($out, array_keys($rows[0])); foreach ($rows as $r) fputcsv($out, $r); }
fclose($out);
