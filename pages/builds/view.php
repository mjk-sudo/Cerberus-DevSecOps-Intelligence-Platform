<?php
$page_title = 'Build';
require_once __DIR__ . '/../../core/Auth.php';
require_once __DIR__ . '/../../core/Database.php';
require_once __DIR__ . '/../../includes/components/components.php';
Auth::requireAuth();
require __DIR__ . '/../../includes/layout/header.php';
?>

<?php
$id = (int)($_GET['id'] ?? 0);
$companyId = Auth::user()['company_id'] ?? 'nexgen';
$b = Database::fetch("SELECT b.*, p.name AS project_name FROM builds b JOIN projects p ON p.id=b.project_id WHERE b.id=? AND p.company_id=?",[$id, $companyId]);
if (!$b) { echo '<div class="cerb-card">Not found.</div>'; require __DIR__.'/../../includes/layout/footer.php'; exit; }
$stages = Database::fetchAll("SELECT * FROM build_stages WHERE build_id=? ORDER BY id", [$id]);
$gates = Database::fetchAll("SELECT g.*, pr.name AS policy_name FROM gate_results g JOIN policy_rules pr ON pr.id=g.policy_id WHERE g.build_id=?", [$id]);
?>
<?= breadcrumb([['label'=>'Builds','url'=>base_url('pages/builds/index.php')],['label'=>'#'.$id]]) ?>
<div class="page-header"><div><div class="eyebrow"><?= h($b['project_name']) ?></div><h1>Build #<?= $id ?></h1>
<div class="text-muted mono mt-8"><?= h($b['commit_message']) ?> · <?= h(substr($b['commit_hash'],0,12)) ?></div></div>
<div class="actions"><?= status_badge($b['status']) ?> <?= status_badge($b['gate_status']) ?></div></div>
<?= pipeline_flow(array_map(fn($s)=>['name'=>$s['stage_name'],'status'=>$s['status']],$stages)) ?>
<div class="cerb-card mt-24"><div class="eyebrow">Stage logs</div>
<?php foreach ($stages as $s): ?>
<details style="margin-bottom:8px"><summary style="cursor:pointer;padding:8px"><?= h($s['stage_name']) ?> · <?= status_badge($s['status']) ?> · <span class="text-muted mono"><?= (int)$s['duration_sec'] ?>s</span></summary>
<div class="code-block"><pre><?= h($s['log_output']) ?></pre></div></details>
<?php endforeach; ?>
</div>
<div class="cerb-card mt-24"><div class="eyebrow">Gate policy results</div><table class="cerb-table compact"><thead><tr><th>Policy</th><th>Result</th><th>Reason</th></tr></thead><tbody>
<?php foreach($gates as $g): ?><tr><td><?= h($g['policy_name']) ?></td><td><?= status_badge($g['result']) ?></td><td class="text-muted"><?= h($g['trigger_reason']) ?></td></tr><?php endforeach; ?>
<?php if(!$gates): ?><tr><td colspan="3" class="text-muted">No gates evaluated.</td></tr><?php endif; ?>
</tbody></table></div>

<?php require __DIR__ . '/../../includes/layout/footer.php'; ?>
