<?php
$page_title = 'Policy Engine';
require_once __DIR__ . '/../../core/Auth.php';
require_once __DIR__ . '/../../core/Database.php';
require_once __DIR__ . '/../../includes/components/components.php';
Auth::requireAuth();
require __DIR__ . '/../../includes/layout/header.php';
?>

<?php $pols = Database::fetchAll("SELECT pr.*, p.name AS project_name FROM policy_rules pr LEFT JOIN projects p ON p.id=pr.project_id ORDER BY pr.is_active DESC, pr.created_at DESC"); ?>
<div class="page-header"><div><div class="eyebrow">Security</div><h1>Policy Engine</h1></div>
<div class="actions"><a class="btn btn-primary" href="<?= base_url('pages/policies/create.php') ?>">New policy</a></div></div>
<div class="cerb-card"><table class="cerb-table"><thead><tr><th>Name</th><th>Type</th><th>Scope</th><th>Condition</th><th>Project</th><th>Status</th></tr></thead><tbody>
<?php foreach($pols as $p): ?><tr><td><strong><?= h($p['name']) ?></strong><div class="text-muted" style="font-size:12px"><?= h($p['description']) ?></div></td><td><?= $p['rule_type']==='block'?'<span class="badge badge-critical">BLOCK</span>':'<span class="badge badge-high">WARN</span>' ?></td><td><span class="badge"><?= strtoupper($p['scope']) ?></span></td><td class="mono text-muted"><?= h($p['condition_json']) ?></td><td class="text-muted"><?= h($p['project_name'] ?? 'Global') ?></td><td><?= $p['is_active']?'<span class="badge badge-low">ACTIVE</span>':'<span class="badge">INACTIVE</span>' ?></td></tr><?php endforeach; ?>
</tbody></table></div>

<?php require __DIR__ . '/../../includes/layout/footer.php'; ?>
