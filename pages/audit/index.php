<?php
$page_title = 'Audit Log';
require_once __DIR__ . '/../../core/Auth.php';
require_once __DIR__ . '/../../core/Database.php';
require_once __DIR__ . '/../../includes/components/components.php';
Auth::requireAuth();
Auth::requireRole('admin');
require __DIR__ . '/../../includes/layout/header.php';
?>

<?php
$f_action = $_GET['action'] ?? ''; $f_sev = $_GET['sev'] ?? '';
$companyId = Auth::user()['company_id'] ?? 'nexgen';
$where = ['u.company_id = ?']; $params = [$companyId];
if ($f_action) { $where[]='a.action=?'; $params[]=$f_action; }
if ($f_sev) { $where[]='a.severity=?'; $params[]=$f_sev; }
$rows = Database::fetchAll("SELECT a.*, u.username FROM audit_logs a JOIN users u ON u.id=a.user_id WHERE ".implode(' AND ',$where)." ORDER BY a.created_at DESC LIMIT 500", $params);
?>
<div class="page-header"><div><div class="eyebrow">Platform</div><h1>Audit Log</h1></div>
<div class="actions"><a class="btn btn-secondary" href="<?= base_url('pages/reports/export.php?type=audit&fmt=csv') ?>">Export CSV</a></div></div>
<form class="filter-bar" method="get">
<div class="field"><label>Action</label><input class="input" name="action" value="<?= h($f_action) ?>"></div>
<div class="field"><label>Severity</label><select class="select" name="sev"><option value="">All</option><option <?= $f_sev==='info'?'selected':'' ?>>info</option><option <?= $f_sev==='warning'?'selected':'' ?>>warning</option><option <?= $f_sev==='critical'?'selected':'' ?>>critical</option></select></div>
<button class="btn btn-secondary">Filter</button>
</form>
<div class="cerb-card"><table class="cerb-table compact"><thead><tr><th>When</th><th>User</th><th>Action</th><th>Resource</th><th>IP</th><th>Severity</th></tr></thead><tbody>
<?php foreach($rows as $r): ?><tr class="row-<?= $r['severity']==='critical'?'critical':($r['severity']==='warning'?'high':'') ?>"><td class="mono text-muted"><?= h($r['created_at']) ?></td><td><?= h($r['username'] ?? '—') ?></td><td class="mono"><?= h($r['action']) ?></td><td class="text-muted mono"><?= h($r['resource_type']) ?>#<?= (int)$r['resource_id'] ?></td><td class="mono text-muted"><?= h($r['ip_address']) ?></td><td><?php $sev=$r['severity']; ?><span class="badge badge-<?= $sev==='critical'?'critical':($sev==='warning'?'high':'info') ?>"><?= strtoupper($sev) ?></span></td></tr><?php endforeach; ?>
</tbody></table></div>

<?php require __DIR__ . '/../../includes/layout/footer.php'; ?>
