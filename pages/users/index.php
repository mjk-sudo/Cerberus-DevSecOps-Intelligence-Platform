<?php
$page_title = 'Users';
require_once __DIR__ . '/../../core/Auth.php';
require_once __DIR__ . '/../../core/Database.php';
require_once __DIR__ . '/../../includes/components/components.php';
Auth::requireAuth();
Auth::requireRole('admin');
require __DIR__ . '/../../includes/layout/header.php';
?>

<?php
$companyId = Auth::user()['company_id'] ?? 'nexgen';
$users = Database::fetchAll("SELECT * FROM users WHERE company_id = ? ORDER BY id", [$companyId]);
?>
<div class="page-header"><div><div class="eyebrow">Platform</div><h1>Users</h1></div>
<div class="actions"><a class="btn btn-primary" href="<?= base_url('pages/users/create.php') ?>">New user</a></div></div>
<div class="cerb-card"><table class="cerb-table"><thead><tr><th></th><th>Name</th><th>Username</th><th>Email</th><th>Role</th><th>Status</th><th>Last login</th><th></th></tr></thead><tbody>
<?php foreach($users as $u): ?><tr><td><div class="avatar"><?= h($u['avatar_initials']) ?></div></td><td><?= h($u['full_name']) ?></td><td class="mono"><?= h($u['username']) ?></td><td class="text-muted"><?= h($u['email']) ?></td><td><?= role_badge($u['role']) ?></td><td><?= $u['is_active']?'<span class="badge badge-low">ACTIVE</span>':'<span class="badge">INACTIVE</span>' ?></td><td class="text-muted"><?= h($u['last_login']) ?></td><td><a class="btn btn-sm btn-secondary" href="<?= base_url('pages/users/edit.php?id='.$u['id']) ?>">Edit</a></td></tr><?php endforeach; ?>
</tbody></table></div>

<?php require __DIR__ . '/../../includes/layout/footer.php'; ?>
