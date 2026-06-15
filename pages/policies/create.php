<?php
$page_title = 'New policy';
require_once __DIR__ . '/../../core/Auth.php';
require_once __DIR__ . '/../../core/Database.php';
require_once __DIR__ . '/../../includes/components/components.php';
Auth::requireAuth();
require __DIR__ . '/../../includes/layout/header.php';
?>

<?php
require_once __DIR__ . '/../../core/AuditLogger.php';
if ($_SERVER['REQUEST_METHOD']==='POST' && Auth::verifyCSRF($_POST['csrf_token']??'')) {
  $cond = ['severity' => $_POST['severity'], 'count' => (int)$_POST['count']];
  $pid = $_POST['project_id'] === 'all' ? null : (int)$_POST['project_id'];
  $newId = Database::insert("INSERT INTO policy_rules (project_id,name,description,rule_type,condition_json,scope,created_by) VALUES (?,?,?,?,?,?,?)",
    [$pid, $_POST['name'], $_POST['description']??'', $_POST['rule_type'], json_encode($cond), $_POST['scope'], $current_user['id']]);
  AuditLogger::log($current_user['id'],'policy_created','policy',$newId,[],'warning');
  header('Location: '.base_url('pages/policies/index.php')); exit;
}
$projects = Database::fetchAll("SELECT id,name FROM projects WHERE is_active=1");
?>
<div class="page-header"><div><div class="eyebrow">Policy</div><h1>New policy rule</h1></div></div>
<div class="cerb-card padded-lg" style="max-width:640px"><form method="post"><?= Auth::csrfField() ?>
<div class="field"><label>Name</label><input class="input" name="name" required></div>
<div class="field"><label>Description</label><textarea class="textarea" name="description"></textarea></div>
<div class="field"><label>Rule type</label><select class="select" name="rule_type"><option value="block">Block — fail the build</option><option value="warn">Warn — annotate the build</option></select></div>
<div class="field"><label>Scope</label><select class="select" name="scope"><?php foreach(['any','sast','sca','secrets','dast'] as $s) echo "<option>$s</option>"; ?></select></div>
<div class="field"><label>If severity</label><select class="select" name="severity"><?php foreach(SEVERITY_LEVELS as $s) echo "<option>$s</option>"; ?></select></div>
<div class="field"><label>Count ≥</label><input class="input" name="count" type="number" value="1" min="1"></div>
<div class="field"><label>Apply to</label><select class="select" name="project_id"><option value="all">All projects (global)</option><?php foreach($projects as $p): ?><option value="<?= $p['id'] ?>"><?= h($p['name']) ?></option><?php endforeach; ?></select></div>
<button class="btn btn-primary">Create policy</button></form></div>

<?php require __DIR__ . '/../../includes/layout/footer.php'; ?>
