<?php
$page_title = 'Pipelines';
require_once __DIR__ . '/../../core/Auth.php';
require_once __DIR__ . '/../../core/Database.php';
require_once __DIR__ . '/../../includes/components/components.php';
Auth::requireAuth();
require __DIR__ . '/../../includes/layout/header.php';
?>

<div class="page-header"><div><div class="eyebrow">Pipeline</div><h1>Pipelines</h1></div><div class="actions"><a class="btn btn-primary" href="<?= base_url('pages/pipelines/builder.php') ?>">New pipeline</a></div></div>
<?php 
$companyId = Auth::user()['company_id'] ?? 'nexgen';
$rows = Database::fetchAll('SELECT pl.*, p.name AS project_name FROM pipelines pl JOIN projects p ON p.id=pl.project_id WHERE pl.is_active = 1 AND p.company_id = ? ORDER BY pl.created_at DESC', [$companyId]); 
?>
<div class="cerb-card"><table class="cerb-table"><thead><tr><th>Pipeline</th><th>Project</th><th>Trigger</th><th>Stages</th><th>Created</th><th></th></tr></thead><tbody>
<?php foreach ($rows as $r): ?>
<tr><td><a href="<?= base_url('pages/pipelines/view.php?id='.$r['id']) ?>"><?= h($r['name']) ?></a></td><td class="text-muted"><?= h($r['project_name']) ?></td><td><span class="badge"><?= h($r['trigger_type']) ?></span></td><td class="text-muted"><?= count(json_decode($r['stages'],true)??[]) ?></td><td class="text-muted"><?= h($r['created_at']) ?></td><td><a class="btn btn-sm btn-secondary" href="<?= base_url('pages/pipelines/builder.php?id='.$r['id']) ?>">Edit</a></td></tr>
<?php endforeach; ?>
<?php if(!$rows) echo '<tr><td colspan="6">' . empty_state('Nothing yet', 'No records to show.') . '</td></tr>'; ?>
</tbody></table></div>

<?php require __DIR__ . '/../../includes/layout/footer.php'; ?>
