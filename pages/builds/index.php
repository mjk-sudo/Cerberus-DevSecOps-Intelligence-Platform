<?php
$page_title = 'Builds';
require_once __DIR__ . '/../../core/Auth.php';
require_once __DIR__ . '/../../core/Database.php';
require_once __DIR__ . '/../../includes/components/components.php';
Auth::requireAuth();
require __DIR__ . '/../../includes/layout/header.php';
?>

<?php 
$companyId = Auth::user()['company_id'] ?? 'nexgen';
$builds = Database::fetchAll("SELECT b.*, p.name AS project_name FROM builds b JOIN projects p ON p.id=b.project_id WHERE p.company_id=? ORDER BY b.created_at DESC LIMIT 100", [$companyId]); 
?>
<div class="page-header"><div><div class="eyebrow">Pipeline</div><h1>Build history</h1></div></div>
<div class="cerb-card"><table class="cerb-table"><thead><tr><th>#</th><th>Project</th><th>Status</th><th>Gate</th><th>Commit</th><th>By</th><th>Duration</th><th>When</th></tr></thead><tbody>
<?php foreach($builds as $b): ?><tr><td><a href="<?= base_url('pages/builds/view.php?id='.$b['id']) ?>">#<?= $b['id'] ?></a></td><td class="text-muted"><?= h($b['project_name']) ?></td><td><?= status_badge($b['status']) ?></td><td><?= status_badge($b['gate_status']) ?></td><td class="mono text-muted"><?= h(substr($b['commit_hash']??'',0,7)) ?></td><td class="text-muted">user#<?= (int)$b['triggered_by'] ?></td><td class="mono"><?= (int)$b['duration_sec'] ?>s</td><td class="text-muted"><?= h($b['created_at']) ?></td></tr><?php endforeach; ?>
</tbody></table></div>

<?php require __DIR__ . '/../../includes/layout/footer.php'; ?>
