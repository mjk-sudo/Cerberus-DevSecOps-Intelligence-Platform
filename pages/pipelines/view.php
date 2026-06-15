<?php
$page_title = 'Pipeline';
require_once __DIR__ . '/../../core/Auth.php';
require_once __DIR__ . '/../../core/Database.php';
require_once __DIR__ . '/../../includes/components/components.php';
Auth::requireAuth();
require __DIR__ . '/../../includes/layout/header.php';
?>

<?php
$id = (int)($_GET['id'] ?? 0);
$companyId = Auth::user()['company_id'] ?? 'nexgen';
$pl = Database::fetch("SELECT pl.*, p.name AS project_name FROM pipelines pl JOIN projects p ON p.id=pl.project_id WHERE pl.id=? AND p.company_id=?", [$id, $companyId]);
if (!$pl) { echo '<div class="cerb-card">Not found or unauthorized.</div>'; require __DIR__.'/../../includes/layout/footer.php'; exit; }
$stages = json_decode($pl['stages'], true) ?? [];
$builds = Database::fetchAll("SELECT * FROM builds WHERE pipeline_id=? ORDER BY created_at DESC LIMIT 10", [$id]);
?>
<div class="page-header"><div><div class="eyebrow">Pipeline · <?= h($pl['project_name']) ?></div><h1><?= h($pl['name']) ?></h1></div>
<div class="actions" style="display:flex; gap:8px; align-items:center;">
  <a class="btn btn-secondary" href="<?= base_url('pages/pipelines/builder.php?id='.$id) ?>">Edit</a>
  <form method="post" action="<?= base_url('pages/pipelines/delete.php') ?>" onsubmit="return confirm('Are you sure you want to delete this pipeline?');">
    <?= Auth::csrfField() ?>
    <input type="hidden" name="id" value="<?= $id ?>">
    <button class="btn btn-ghost" style="color:var(--sev-critical)">Delete</button>
  </form>
</div></div>
<?= pipeline_flow(array_map(fn($s)=>['name'=>$s['name'] ?? $s['type'],'status'=>'pending'], $stages)) ?>
<div class="cerb-card mt-24"><div class="eyebrow">Recent builds</div><table class="cerb-table"><thead><tr><th>#</th><th>Status</th><th>Gate</th><th>Duration</th><th>When</th></tr></thead><tbody>
<?php foreach ($builds as $b): ?><tr><td><a href="<?= base_url('pages/builds/view.php?id='.$b['id']) ?>">#<?= (int)$b['id'] ?></a></td><td><?= status_badge($b['status']) ?></td><td><?= status_badge($b['gate_status']) ?></td><td class="mono"><?= (int)$b['duration_sec'] ?>s</td><td class="text-muted"><?= h($b['created_at']) ?></td></tr><?php endforeach; ?>
</tbody></table></div>

<?php require __DIR__ . '/../../includes/layout/footer.php'; ?>
