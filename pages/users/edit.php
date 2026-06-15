<?php
$page_title = 'Edit user';
require_once __DIR__ . '/../../core/Auth.php';
require_once __DIR__ . '/../../core/Database.php';
require_once __DIR__ . '/../../includes/components/components.php';
Auth::requireAuth();
Auth::requireRole('admin');
require __DIR__ . '/../../includes/layout/header.php';
?>

<?php
require_once __DIR__ . '/../../core/AuditLogger.php';
$id = (int)($_GET['id'] ?? 0);
$companyId = Auth::user()['company_id'] ?? 'nexgen';
$u = Database::fetch("SELECT * FROM users WHERE id=? AND company_id=?", [$id, $companyId]);
if (!$u) { echo '<div class="cerb-card">Not found.</div>'; require __DIR__.'/../../includes/layout/footer.php'; exit; }
if ($_SERVER['REQUEST_METHOD']==='POST' && Auth::verifyCSRF($_POST['csrf_token']??'')) {
  $oldRole = $u['role']; $newRole = $_POST['role'];
  Database::execute("UPDATE users SET full_name=?, email=?, role=?, is_active=? WHERE id=?",
    [$_POST['full_name'],$_POST['email'],$newRole,(int)isset($_POST['is_active']),$id]);
  if ($oldRole !== $newRole) AuditLogger::log($current_user['id'],'user_role_changed','user',$id,['old'=>$oldRole,'new'=>$newRole],'critical');
  if (!empty($_POST['new_password'])) {
    $hash = password_hash($_POST['new_password'], PASSWORD_BCRYPT, ['cost'=>12]);
    Database::execute("UPDATE users SET password_hash=? WHERE id=?", [$hash,$id]);
  }
  header('Location: '.base_url('pages/users/index.php')); exit;
}
?>
<div class="page-header"><div><div class="eyebrow">Users</div><h1>Edit <?= h($u['username']) ?></h1></div></div>
<div class="cerb-card padded-lg" style="max-width:640px"><form method="post"><?= Auth::csrfField() ?>
<div class="field"><label>Full name</label><input class="input" name="full_name" value="<?= h($u['full_name']) ?>"></div>
<div class="field"><label>Email</label><input class="input" name="email" value="<?= h($u['email']) ?>"></div>
<div class="field"><label>Role</label><select class="select" name="role"><?php foreach(ROLE_HIERARCHY as $r): ?><option <?= $u['role']===$r?'selected':'' ?>><?= $r ?></option><?php endforeach; ?></select></div>
<div class="field"><label><input type="checkbox" name="is_active" <?= $u['is_active']?'checked':'' ?>> Active</label></div>
<div class="field"><label>Reset password (leave blank to keep)</label><input class="input" name="new_password" type="password"></div>
<button class="btn btn-primary">Save</button></form></div>

<?php require __DIR__ . '/../../includes/layout/footer.php'; ?>
