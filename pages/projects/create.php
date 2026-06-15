<?php
require_once __DIR__ . '/../../core/Auth.php';
require_once __DIR__ . '/../../core/Database.php';
require_once __DIR__ . '/../../core/AuditLogger.php';
Auth::requireAuth();

$current_user = Auth::user();
$err = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
  if (!Auth::verifyCSRF($_POST['csrf_token'] ?? '')) { 
      $err = 'CSRF token invalid.'; 
  } else {
    try {
        $name = trim($_POST['name'] ?? 'Untitled Project'); 
        $slug = strtolower(preg_replace('/[^a-z0-9]+/i','-',$name));
        $desc = $_POST['description'] ?? '';
        $lang = $_POST['language'] ?? 'mixed';
        $risk = $_POST['risk_level'] ?? 'medium';
        $repo = $_POST['repo'] ?? '';
        
        $companyId = $current_user['company_id'] ?? 'nexgen';
        $id = Database::insert(
          "INSERT INTO projects (name,slug,description,language,risk_level,owner_id,repository_url,company_id) VALUES (?,?,?,?,?,?,?,?)",
          [$name, $slug, $desc, $lang, $risk, $current_user['id'], $repo, $companyId]
        );
        
        AuditLogger::log($current_user['id'], 'project_created', 'project', $id);
        header('Location: ' . base_url('pages/projects/view.php?id=' . $id)); 
        exit;
    } catch (Exception $e) {
        $err = 'Error creating project: ' . $e->getMessage();
    }
  }
}

$page_title = 'New project';
require_once __DIR__ . '/../../includes/components/components.php';
require __DIR__ . '/../../includes/layout/header.php';
?>
<div class="page-header"><div><div class="eyebrow">Pipeline / Projects</div><h1>New project</h1></div></div>
<div class="cerb-card padded-lg" style="max-width:640px">
  <?php if($err): ?><div class="login-error"><?= h($err) ?></div><?php endif; ?>
  <form method="post">
    <?= Auth::csrfField() ?>
    <div class="field"><label>Name</label><input class="input" name="name" required></div>
    <div class="field"><label>Description</label><textarea class="textarea" name="description"></textarea></div>
    <div class="field"><label>Language</label><select class="select" name="language"><?php foreach(['java','php','python','javascript','go','cpp','ruby','csharp','rust','mixed'] as $l) echo "<option>$l</option>"; ?></select></div>
    <div class="field"><label>Risk level</label><select class="select" name="risk_level"><?php foreach(['low','medium','high','critical'] as $r) echo "<option>$r</option>"; ?></select></div>
    <div class="field"><label>Repository URL</label><input class="input" name="repo" placeholder="https://git.local/..."></div>
    <button class="btn btn-primary">Create project</button>
  </form>
</div>

<?php require __DIR__ . '/../../includes/layout/footer.php'; ?>
