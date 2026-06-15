<?php
$page_title = 'Pipeline builder';
require_once __DIR__ . '/../../core/Auth.php';
require_once __DIR__ . '/../../core/Database.php';
require_once __DIR__ . '/../../includes/components/components.php';
Auth::requireAuth();
require __DIR__ . '/../../includes/layout/header.php';
?>

<?php
require_once __DIR__ . '/../../core/AuditLogger.php';
$id = (int)($_GET['id'] ?? 0);
$companyId = Auth::user()['company_id'] ?? 'nexgen';
$pl = $id ? Database::fetch("SELECT pl.* FROM pipelines pl JOIN projects p ON p.id = pl.project_id WHERE pl.id=? AND p.company_id=?", [$id, $companyId]) : null;
if ($id && !$pl) { die("Pipeline not found or unauthorized."); }
$stages = $pl ? (json_decode($pl['stages'],true) ?: []) : [];

if ($_SERVER['REQUEST_METHOD']==='POST' && Auth::verifyCSRF($_POST['csrf_token']??'')) {
  $newStages = json_decode($_POST['stages_json'] ?? '[]', true) ?: [];
  if ($pl) {
    Database::execute("UPDATE pipelines pl JOIN projects p ON p.id = pl.project_id SET pl.name=?, pl.stages=? WHERE pl.id=? AND p.company_id=?", [$_POST['name'],json_encode($newStages),$id, $companyId]);
    AuditLogger::log($current_user['id'],'pipeline_updated','pipeline',$id);
  } else {
    $projectId = (int)$_POST['project_id'];
    $projCheck = Database::fetch("SELECT id FROM projects WHERE id=? AND company_id=?", [$projectId, $companyId]);
    if (!$projCheck) die("Unauthorized project ID.");
    
    $newId = Database::insert("INSERT INTO pipelines (project_id,name,stages,trigger_type,created_by) VALUES (?,?,?,?,?)",
      [$projectId,$_POST['name'],json_encode($newStages),'manual',$current_user['id']]);
    AuditLogger::log($current_user['id'],'pipeline_created','pipeline',$newId);
    header('Location: '.base_url('pages/pipelines/builder.php?id='.$newId)); exit;
  }
  $stages = $newStages;
}
$projects = Database::fetchAll("SELECT id,name FROM projects WHERE is_active=1 AND company_id=?", [$companyId]);
?>
<div class="page-header"><div><div class="eyebrow">Pipeline</div><h1><?= $pl ? 'Edit pipeline' : 'New pipeline' ?></h1></div></div>
<form method="post" id="pipeline-form">
  <?= Auth::csrfField() ?>
  <input type="hidden" id="stages-input" name="stages_json" value="">
  <div class="cerb-card mb-24" style="display:grid;grid-template-columns:2fr 1fr;gap:16px">
    <div class="field"><label>Name</label><input class="input" name="name" value="<?= h($pl['name'] ?? '') ?>" required></div>
    <?php if (!$pl): ?>
    <div class="field"><label>Project</label><select class="select" name="project_id" required><?php foreach($projects as $p): ?><option value="<?= $p['id'] ?>"><?= h($p['name']) ?></option><?php endforeach; ?></select></div>
    <?php endif; ?>
  </div>
  <div style="display:grid;grid-template-columns:240px 1fr;gap:24px">
    <div class="cerb-card stage-palette">
      <div class="eyebrow">Stage palette</div>
      <p class="text-muted" style="font-size:12px">Drag stages onto the canvas →</p>
      <?php foreach (['source','build','test','sast','sca','secrets','dast','deploy'] as $s): ?>
        <div class="stage-chip mb-8" data-stage-type="<?= $s ?>" style="cursor:grab"><span class="dot"></span><?= ucfirst($s) ?></div>
      <?php endforeach; ?>
    </div>
    <div class="cerb-card" id="pipeline-canvas" style="min-height:200px;display:flex;flex-wrap:wrap;align-items:center;gap:12px">
      <?php foreach ($stages as $st): ?>
        <div class="stage-chip" data-stage-type="<?= h($st['type']) ?>"><span class="dot"></span><?= h($st['name'] ?? $st['type']) ?> <button type="button" onclick="this.parentElement.remove()" style="background:none;border:none;color:#8b949e;cursor:pointer">×</button></div>
      <?php endforeach; ?>
      <?php if(!$stages): ?><div class="text-muted">Drop stages here…</div><?php endif; ?>
    </div>
  </div>
  <div class="mt-24"><button class="btn btn-primary">Save pipeline</button></div>
</form>

<?php require __DIR__ . '/../../includes/layout/footer.php'; ?>
