<?php
require_once __DIR__ . '/../../core/Auth.php';
require_once __DIR__ . '/../../core/Database.php';
Auth::requireAuth();

$id = (int)($_GET['id'] ?? 0);
$companyId = Auth::user()['company_id'] ?? 'nexgen';
$proj = Database::fetch("SELECT * FROM projects WHERE id=? AND company_id=?", [$id, $companyId]);
if (!$proj) { 
    die("Project not found or unauthorized."); 
}

$current_user = Auth::user();
if ($_SERVER['REQUEST_METHOD']==='POST' && Auth::verifyCSRF($_POST['csrf_token']??'')) {
  Database::execute("UPDATE projects SET name=?,description=?,language=?,risk_level=?,repository_url=? WHERE id=?",
    [$_POST['name'], $_POST['description'], $_POST['language'], $_POST['risk_level'], $_POST['repo'], $id]);
  header('Location: '.base_url('pages/projects/view.php?id='.$id)); 
  exit;
}

$page_title = 'Edit project';
require_once __DIR__ . '/../../includes/components/components.php';
require __DIR__ . '/../../includes/layout/header.php';
?>
<div class="page-header"><div><div class="eyebrow">Project</div><h1>Edit <?= h($proj['name']) ?></h1></div></div>
<div class="cerb-card padded-lg" style="max-width:640px"><form method="post"><?= Auth::csrfField() ?>
<div class="field"><label>Name</label><input class="input" name="name" value="<?= h($proj['name']) ?>"></div>
<div class="field"><label>Description</label><textarea class="textarea" name="description"><?= h($proj['description']) ?></textarea></div>
<div class="field"><label>Language</label><select class="select" name="language"><?php foreach(['java','php','python','javascript','go','cpp','ruby','csharp','rust','mixed'] as $l): ?><option <?= $proj['language']===$l?'selected':'' ?>><?= $l ?></option><?php endforeach; ?></select></div>
<div class="field"><label>Risk</label><select class="select" name="risk_level"><?php foreach(['low','medium','high','critical'] as $r): ?><option <?= $proj['risk_level']===$r?'selected':'' ?>><?= $r ?></option><?php endforeach; ?></select></div>
<div class="field"><label>Repository URL</label><input class="input" name="repo" value="<?= h($proj['repository_url']) ?>"></div>
<button class="btn btn-primary">Save</button></form></div>

<?php require __DIR__ . '/../../includes/layout/footer.php'; ?>
