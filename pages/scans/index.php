<?php
$page_title = 'Scan Center';
require_once __DIR__ . '/../../core/Auth.php';
require_once __DIR__ . '/../../core/Database.php';
require_once __DIR__ . '/../../includes/components/components.php';
Auth::requireAuth();
require __DIR__ . '/../../includes/layout/header.php';
?>

<?php 
$companyId = Auth::user()['company_id'] ?? 'nexgen';
$scans = Database::fetchAll("SELECT s.*, p.name AS project_name FROM security_scans s JOIN projects p ON p.id=s.project_id WHERE p.company_id=? ORDER BY s.created_at DESC", [$companyId]); 
?>
<div class="page-header"><div><div class="eyebrow">Security</div><h1>Scan Center</h1></div>
<div class="actions"><a class="btn btn-primary" href="<?= base_url('pages/scans/run.php') ?>">Run new scan</a></div></div>
<div class="cerb-card"><table class="cerb-table"><thead><tr><th>Project</th><th>Type</th><th>Score</th><th>Critical</th><th>High</th><th>Total</th><th>Status</th><th>When</th><th></th></tr></thead><tbody>
<?php foreach($scans as $s): ?><tr><td><?= h($s['project_name']) ?></td><td><span class="badge"><?= strtoupper($s['scan_type']) ?></span></td><td><?= number_format((float)$s['score'],1) ?></td><td><?= (int)$s['critical_count'] ?></td><td><?= (int)$s['high_count'] ?></td><td><?= (int)$s['total_count'] ?></td><td><?= status_badge($s['status']) ?></td><td class="text-muted"><?= h($s['created_at']) ?></td><td><a class="btn btn-sm btn-secondary" href="<?= base_url('pages/scans/view.php?id='.$s['id']) ?>">View</a></td></tr><?php endforeach; ?>
</tbody></table></div>

<?php require __DIR__ . '/../../includes/layout/footer.php'; ?>
