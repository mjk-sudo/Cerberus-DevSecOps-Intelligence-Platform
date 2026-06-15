<?php
$page_title = 'Vulnerabilities';
require_once __DIR__ . '/../../core/Auth.php';
require_once __DIR__ . '/../../core/Database.php';
require_once __DIR__ . '/../../includes/components/components.php';
Auth::requireAuth();
require __DIR__ . '/../../includes/layout/header.php';
?>

<?php
$f_sev = $_GET['sev'] ?? ''; $f_status = $_GET['status'] ?? ''; $f_owasp = $_GET['owasp'] ?? '';
$companyId = Auth::user()['company_id'] ?? 'nexgen';
$where = ['p.company_id=?']; $params = [$companyId];
if ($f_sev) { $where[] = 'v.severity=?'; $params[] = $f_sev; }
if ($f_status) { $where[] = 'v.status=?'; $params[] = $f_status; }
if ($f_owasp) { $where[] = 'v.owasp_category=?'; $params[] = $f_owasp; }
$page = max(1,(int)($_GET['page'] ?? 1)); $per = 25; $offset = ($page-1)*$per;
$total = (int) Database::fetch("SELECT COUNT(*) c FROM vulnerabilities v JOIN projects p ON p.id=v.project_id WHERE ".implode(' AND ',$where), $params)['c'];
$rows = Database::fetchAll("SELECT v.*, p.name AS project_name FROM vulnerabilities v JOIN projects p ON p.id=v.project_id WHERE ".implode(' AND ',$where)." ORDER BY FIELD(v.severity,'critical','high','medium','low','info'), v.created_at DESC LIMIT $per OFFSET $offset", $params);
?>
<div class="page-header"><div><div class="eyebrow">Security</div><h1>Vulnerabilities</h1></div>
<div class="actions"><a class="btn btn-secondary" href="<?= base_url('pages/reports/export.php?type=vulns&fmt=csv') ?>">Export CSV</a><a class="btn btn-secondary" href="<?= base_url('pages/reports/export.php?type=vulns&fmt=json') ?>">Export JSON</a></div></div>
<form class="filter-bar" method="get">
<div class="field"><label>Severity</label><select class="select" name="sev"><option value="">All</option><?php foreach(SEVERITY_LEVELS as $s): ?><option <?= $f_sev===$s?'selected':'' ?>><?= $s ?></option><?php endforeach; ?></select></div>
<div class="field"><label>Status</label><select class="select" name="status"><option value="">All</option><?php foreach(VULN_STATUSES as $s): ?><option <?= $f_status===$s?'selected':'' ?>><?= $s ?></option><?php endforeach; ?></select></div>
<div class="field"><label>OWASP</label><select class="select" name="owasp"><option value="">All</option><?php foreach(array_keys(OWASP_CATEGORIES) as $c): ?><option <?= $f_owasp===$c?'selected':'' ?>><?= $c ?></option><?php endforeach; ?></select></div>
<button class="btn btn-secondary">Filter</button>
</form>
<div class="cerb-card"><table class="cerb-table"><thead><tr><th>ID</th><th>Title</th><th>Sev</th><th>Status</th><th>Project</th><th>OWASP</th><th>CWE</th><th>File</th></tr></thead><tbody>
<?php foreach($rows as $v): ?><tr class="row-<?= $v['severity'] ?>"><td class="mono">#<?= $v['id'] ?></td><td><a href="<?= base_url('pages/vulnerabilities/view.php?id='.$v['id']) ?>"><?= h($v['title']) ?></a></td><td><?= severity_badge($v['severity']) ?></td><td><?= status_badge($v['status']) ?></td><td class="text-muted"><?= h($v['project_name']) ?></td><td class="mono"><?= h($v['owasp_category']) ?></td><td class="mono"><?= h($v['cwe_id']) ?></td><td class="mono text-muted"><?= h(basename($v['file_path'])) ?>:<?= (int)$v['line_start'] ?></td></tr><?php endforeach; ?>
</tbody></table>
<div class="text-muted mt-16" style="font-size:13px"><?= number_format($total) ?> findings · page <?= $page ?> of <?= max(1, ceil($total/$per)) ?>
<?php if ($page>1): ?><a class="btn btn-sm btn-ghost" href="?page=<?= $page-1 ?>&sev=<?= h($f_sev) ?>&status=<?= h($f_status) ?>&owasp=<?= h($f_owasp) ?>">Prev</a><?php endif; ?>
<?php if ($offset+$per<$total): ?><a class="btn btn-sm btn-ghost" href="?page=<?= $page+1 ?>&sev=<?= h($f_sev) ?>&status=<?= h($f_status) ?>&owasp=<?= h($f_owasp) ?>">Next</a><?php endif; ?>
</div></div>

<?php require __DIR__ . '/../../includes/layout/footer.php'; ?>
