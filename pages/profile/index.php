<?php
$page_title = 'Profile';
require_once __DIR__ . '/../../core/Auth.php';
require_once __DIR__ . '/../../core/Database.php';
require_once __DIR__ . '/../../includes/components/components.php';
Auth::requireAuth();
require __DIR__ . '/../../includes/layout/header.php';
?>

<?php
$id = (int)$current_user['id'];
$err='';$ok='';
if ($_SERVER['REQUEST_METHOD']==='POST' && Auth::verifyCSRF($_POST['csrf_token']??'')) {
  if (!empty($_POST['new_password'])) {
    $row = Database::fetch("SELECT password_hash FROM users WHERE id=?", [$id]);
    if (!password_verify($_POST['current_password']??'', $row['password_hash'])) { $err='Current password is incorrect.'; }
    elseif (strlen($_POST['new_password']) < 8) { $err='New password must be at least 8 characters.'; }
    else {
      Database::execute("UPDATE users SET password_hash=? WHERE id=?", [password_hash($_POST['new_password'],PASSWORD_BCRYPT,['cost'=>12]),$id]);
      $ok = 'Password updated.';
    }
  }
  Database::execute("UPDATE users SET full_name=?, email=? WHERE id=?", [$_POST['full_name']??'',$_POST['email']??'',$id]);
}
$me = Database::fetch("SELECT * FROM users WHERE id=?", [$id]);
$myVulns = Database::fetchAll("SELECT * FROM vulnerabilities WHERE assigned_to=? AND status NOT IN('fixed','false_positive','wont_fix') ORDER BY FIELD(severity,'critical','high','medium','low','info') LIMIT 10", [$id]);
$myAudit = Database::fetchAll("SELECT * FROM audit_logs WHERE user_id=? ORDER BY created_at DESC LIMIT 10", [$id]);
?>
<div class="page-header"><div><div class="eyebrow">Account</div><h1>Profile</h1></div></div>
<div style="display:grid;grid-template-columns:1fr 2fr;gap:24px">
<div>
<div class="cerb-card text-center"><div class="avatar lg" style="margin:0 auto"><?= h($me['avatar_initials']) ?></div>
<h4 class="mt-16"><?= h($me['full_name']) ?></h4>
<div class="text-muted mono" style="font-size:13px"><?= h($me['username']) ?></div>
<div class="mt-8"><?= role_badge($me['role']) ?></div></div>
</div>
<div>
<div class="cerb-card"><div class="eyebrow">Account</div>
<?php if($err): ?><div class="login-error"><?= h($err) ?></div><?php endif; ?>
<?php if($ok): ?><div class="login-error" style="background:rgba(0,202,142,0.08);border-color:rgba(0,202,142,0.3);color:var(--sev-low)"><?= h($ok) ?></div><?php endif; ?>
<form method="post"><?= Auth::csrfField() ?>
<div class="field"><label>Full name</label><input class="input" name="full_name" value="<?= h($me['full_name']) ?>"></div>
<div class="field"><label>Email</label><input class="input" name="email" type="email" value="<?= h($me['email']) ?>"></div>
<hr style="border:none;border-top:1px solid var(--hairline);margin:24px 0">
<div class="eyebrow">Change password</div>
<div class="field"><label>Current password</label><input class="input" name="current_password" type="password"></div>
<div class="field"><label>New password</label><input class="input" name="new_password" type="password" minlength="8"></div>
<button class="btn btn-primary">Save</button></form></div>
<div class="cerb-card mt-24"><div class="eyebrow">Assigned to me</div>
<table class="cerb-table compact"><tbody>
<?php foreach($myVulns as $v): ?><tr class="row-<?= $v['severity'] ?>"><td><a href="<?= base_url('pages/vulnerabilities/view.php?id='.$v['id']) ?>"><?= h($v['title']) ?></a></td><td><?= severity_badge($v['severity']) ?></td><td><?= status_badge($v['status']) ?></td></tr><?php endforeach; ?>
<?php if(!$myVulns): ?><tr><td class="text-muted">No assignments.</td></tr><?php endif; ?>
</tbody></table></div>
</div>
</div>

<?php require __DIR__ . '/../../includes/layout/footer.php'; ?>
