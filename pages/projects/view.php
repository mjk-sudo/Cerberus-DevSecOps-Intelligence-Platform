<?php
$page_title = 'Project';
require_once __DIR__ . '/../../core/Auth.php';
require_once __DIR__ . '/../../core/Database.php';
require_once __DIR__ . '/../../includes/components/components.php';
Auth::requireAuth();
require __DIR__ . '/../../includes/layout/header.php';
?>

<?php
$id = (int)($_GET['id'] ?? 0);
$companyId = Auth::user()['company_id'] ?? 'nexgen';
$proj = Database::fetch("SELECT * FROM projects WHERE id=? AND company_id=?", [$id, $companyId]);
if (!$proj) { echo '<div class="cerb-card">Project not found.</div>'; require __DIR__ . '/../../includes/layout/footer.php'; exit; }
$tab = $_GET['tab'] ?? 'overview';
$vulns = Database::fetchAll("SELECT * FROM vulnerabilities WHERE project_id=? ORDER BY FIELD(severity,'critical','high','medium','low','info'), created_at DESC LIMIT 50", [$id]);
$pipelines = Database::fetchAll("SELECT * FROM pipelines WHERE project_id=?", [$id]);
$scans = Database::fetchAll("SELECT * FROM security_scans WHERE project_id=? ORDER BY created_at DESC LIMIT 20", [$id]);
$sevCounts = Database::fetch("SELECT SUM(severity='critical') c, SUM(severity='high') h, SUM(severity='medium') m, SUM(severity='low') l, SUM(severity='info') i FROM vulnerabilities WHERE project_id=? AND status IN('open','confirmed','in_progress')", [$id]) ?: [];
?>
<?= breadcrumb([['label'=>'Projects','url'=>base_url('pages/projects/index.php')],['label'=>$proj['name']]]) ?>
<div class="page-header">
  <div>
    <div class="eyebrow"><?= h(strtoupper($proj['language'])) ?> · <?= h(strtoupper($proj['risk_level'])) ?> RISK</div>
    <h1><?= h($proj['name']) ?></h1>
    <div class="text-muted mt-8"><?= h($proj['description']) ?></div>
    <?php if($proj['repository_url']): ?><a class="mono" style="font-size:12px" href="<?= h($proj['repository_url']) ?>"><?= h($proj['repository_url']) ?></a><?php endif; ?>
  </div>
  <div class="actions" style="display:flex; gap:8px; align-items:center;">
    <a class="btn btn-secondary" href="<?= base_url('pages/projects/edit.php?id=' . $id) ?>">Edit</a>
    <form method="post" action="<?= base_url('pages/projects/delete.php') ?>" onsubmit="return confirm('Are you sure you want to delete this project? This will remove it from your active workspace.');">
      <?= Auth::csrfField() ?>
      <input type="hidden" name="id" value="<?= $id ?>">
      <button class="btn btn-ghost" style="color:var(--sev-critical)">Delete</button>
    </form>
  </div>
  <div><?= score_gauge((float)$proj['security_score'], 140) ?></div>
</div>
<nav class="tabs">
  <a class="tab <?= $tab==='overview'?'active':'' ?>" href="?id=<?= $id ?>&tab=overview">Overview</a>
  <a class="tab <?= $tab==='pipelines'?'active':'' ?>" href="?id=<?= $id ?>&tab=pipelines">Pipelines</a>
  <a class="tab <?= $tab==='scans'?'active':'' ?>" href="?id=<?= $id ?>&tab=scans">Scans</a>
  <a class="tab <?= $tab==='vulns'?'active':'' ?>" href="?id=<?= $id ?>&tab=vulns">Vulnerabilities</a>
</nav>
<?php if ($tab==='overview'): ?>
  <div class="cerb-card chart-card" style="height:280px"><div class="eyebrow">Severity breakdown</div><canvas id="sev"></canvas></div>
  <script>document.addEventListener('DOMContentLoaded',()=>renderSeverityChart('sev',{critical:<?= (int)($sevCounts['c']??0) ?>,high:<?= (int)($sevCounts['h']??0) ?>,medium:<?= (int)($sevCounts['m']??0) ?>,low:<?= (int)($sevCounts['l']??0) ?>,info:<?= (int)($sevCounts['i']??0) ?>}));</script>
  <div class="cerb-card mt-24"><div class="eyebrow">Top open critical findings</div><table class="cerb-table"><thead><tr><th>Title</th><th>Severity</th><th>File</th><th>CWE</th></tr></thead><tbody>
    <?php foreach (array_slice($vulns,0,5) as $v): ?><tr class="row-critical"><td><a href="<?= base_url('pages/vulnerabilities/view.php?id='.$v['id']) ?>"><?= h($v['title']) ?></a></td><td><?= severity_badge($v['severity']) ?></td><td class="mono text-muted"><?= h($v['file_path']) ?>:<?= (int)$v['line_start'] ?></td><td class="mono"><?= h($v['cwe_id']) ?></td></tr><?php endforeach; ?>
  </tbody></table></div>
<?php elseif ($tab==='pipelines'): ?>
  <div class="cerb-card"><table class="cerb-table"><thead><tr><th>Name</th><th>Trigger</th><th>Stages</th><th></th></tr></thead><tbody>
    <?php foreach ($pipelines as $p): ?><tr><td><?= h($p['name']) ?></td><td class="text-muted"><?= h($p['trigger_type']) ?></td><td class="text-muted"><?= count(json_decode($p['stages'],true) ?? []) ?> stages</td><td><a class="btn btn-sm btn-secondary" href="<?= base_url('pages/pipelines/view.php?id='.$p['id']) ?>">View</a></td></tr><?php endforeach; ?>
  </tbody></table></div>
<?php elseif ($tab==='scans'): ?>
  <div class="cerb-card"><table class="cerb-table"><thead><tr><th>Type</th><th>Score</th><th>Critical</th><th>High</th><th>Total</th><th>Date</th><th></th></tr></thead><tbody>
    <?php foreach ($scans as $s): ?><tr><td><span class="badge"><?= strtoupper($s['scan_type']) ?></span></td><td><?= number_format((float)$s['score'],1) ?></td><td><?= (int)$s['critical_count'] ?></td><td><?= (int)$s['high_count'] ?></td><td><?= (int)$s['total_count'] ?></td><td class="text-muted"><?= h($s['created_at']) ?></td><td><a class="btn btn-sm btn-secondary" href="<?= base_url('pages/scans/view.php?id='.$s['id']) ?>">View</a></td></tr><?php endforeach; ?>
  </tbody></table></div>
<?php else: ?>
  <div class="cerb-card"><table class="cerb-table"><thead><tr><th>Title</th><th>Sev</th><th>Status</th><th>OWASP</th><th>CWE</th><th>File</th></tr></thead><tbody>
    <?php foreach ($vulns as $v): ?><tr class="row-<?= $v['severity'] ?>"><td><a href="<?= base_url('pages/vulnerabilities/view.php?id='.$v['id']) ?>"><?= h($v['title']) ?></a></td><td><?= severity_badge($v['severity']) ?></td><td><?= status_badge($v['status']) ?></td><td class="mono"><?= h($v['owasp_category']) ?></td><td class="mono"><?= h($v['cwe_id']) ?></td><td class="mono text-muted"><?= h(basename($v['file_path'])) ?></td></tr><?php endforeach; ?>
  </tbody></table></div>
<?php endif; ?>

<?php require __DIR__ . '/../../includes/layout/footer.php'; ?>
