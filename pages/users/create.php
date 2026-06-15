<?php
$page_title = 'New user';
require_once __DIR__ . '/../../core/Auth.php';
require_once __DIR__ . '/../../core/Database.php';
require_once __DIR__ . '/../../includes/components/components.php';
Auth::requireAuth();
Auth::requireRole('admin');
require __DIR__ . '/../../includes/layout/header.php';
?>

<?php
require_once __DIR__ . '/../../core/AuditLogger.php';
if ($_SERVER['REQUEST_METHOD']==='POST' && Auth::verifyCSRF($_POST['csrf_token']??'')) {
  $hash = password_hash($_POST['password'], PASSWORD_BCRYPT, ['cost'=>12]);
  $companyId = Auth::user()['company_id'] ?? 'nexgen';
  $newId = Database::insert("INSERT INTO users (username,email,password_hash,role,full_name,avatar_initials,company_id) VALUES (?,?,?,?,?,?,?)",
    [$_POST['username'],$_POST['email'],$hash,$_POST['role'],$_POST['full_name'],strtoupper(substr($_POST['full_name'],0,2)),$companyId]);
  AuditLogger::log($current_user['id'],'user_created','user',$newId,[],'warning');
  header('Location: '.base_url('pages/users/index.php')); exit;
}
?>
<div class="page-header"><div><div class="eyebrow">Users</div><h1>New user</h1></div></div>
<div class="cerb-card padded-lg" style="max-width:640px"><form method="post"><?= Auth::csrfField() ?>
<div class="field"><label>Full name</label><input class="input" name="full_name" required></div>
<div class="field"><label>Username</label><input class="input" name="username" required></div>
<div class="field"><label>Email</label><input class="input" name="email" type="email" required></div>
<div class="field"><label>Password</label><input class="input" name="password" type="password" required></div>
<div class="field"><label>Role</label><select class="select" name="role"><?php foreach(ROLE_HIERARCHY as $r) echo "<option>$r</option>"; ?></select></div>
<button class="btn btn-primary">Create user</button></form></div>

<?php require __DIR__ . '/../../includes/layout/footer.php'; ?>
