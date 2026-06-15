<?php
$page_title = 'Notifications';
require_once __DIR__ . '/../../core/Auth.php';
require_once __DIR__ . '/../../core/Database.php';
require_once __DIR__ . '/../../includes/components/components.php';
Auth::requireAuth();
require __DIR__ . '/../../includes/layout/header.php';
?>

<?php
require_once __DIR__ . '/../../core/Notification.php';
if ($_SERVER['REQUEST_METHOD']==='POST' && Auth::verifyCSRF($_POST['csrf_token']??'')) {
  Notification::markAllRead((int)$current_user['id']);
  header('Location: '.base_url('pages/notifications/index.php')); exit;
}
$notes = Database::fetchAll("SELECT * FROM notifications WHERE user_id=? ORDER BY created_at DESC LIMIT 100", [$current_user['id']]);
$icons = ['scan_complete'=>'✓','build_failed'=>'!','vuln_critical'=>'●','policy_blocked'=>'■','assignment'=>'→','system'=>'i'];
?>
<div class="page-header"><div><div class="eyebrow">Platform</div><h1>Notifications</h1></div>
<div class="actions"><form method="post" style="display:inline"><?= Auth::csrfField() ?><button class="btn btn-secondary">Mark all read</button></form></div></div>
<div class="cerb-card" style="padding:0">
<?php foreach($notes as $n): ?>
<div style="padding:16px 24px;border-bottom:1px solid var(--hairline-soft);<?= $n['is_read']?'opacity:.6':'' ?>;display:flex;gap:16px;align-items:flex-start">
<div class="avatar" style="font-size:14px"><?= h($icons[$n['type']] ?? '·') ?></div>
<div style="flex:1"><div style="font-weight:600"><?= h($n['title']) ?></div>
<div class="text-muted" style="font-size:13px"><?= h($n['message']) ?></div>
<?php if($n['related_url']): ?><a href="<?= h($n['related_url']) ?>" style="font-size:12px">View →</a><?php endif; ?></div>
<div class="text-muted mono" style="font-size:11px"><?= h($n['created_at']) ?></div>
</div>
<?php endforeach; ?>
<?php if(!$notes) echo empty_state('All caught up','You have no notifications.'); ?>
</div>

<?php require __DIR__ . '/../../includes/layout/footer.php'; ?>
