<?php
$page_title = 'Scan';
require_once __DIR__ . '/../../core/Auth.php';
require_once __DIR__ . '/../../core/Database.php';
require_once __DIR__ . '/../../core/ReportGenerator.php';
require_once __DIR__ . '/../../includes/components/components.php';
Auth::requireAuth();
require __DIR__ . '/../../includes/layout/header.php';
?>

<?php
$id = (int)($_GET['id'] ?? 0);
$companyId = Auth::user()['company_id'] ?? 'nexgen';
$s = Database::fetch("SELECT s.*, p.name AS project_name FROM security_scans s JOIN projects p ON p.id=s.project_id WHERE s.id=? AND p.company_id=?", [$id, $companyId]);
if (!$s) { echo '<div class="cerb-card">Not found.</div>'; require __DIR__.'/../../includes/layout/footer.php'; exit; }
$tab = $_GET['tab'] ?? 'sast';
$vulns = Database::fetchAll("SELECT * FROM vulnerabilities WHERE scan_id=? ORDER BY FIELD(severity,'critical','high','medium','low','info')", [$id]);
$deps = Database::fetchAll("SELECT * FROM dependencies WHERE scan_id=?", [$id]);
$secrets = Database::fetchAll("SELECT * FROM secret_findings WHERE scan_id=?", [$id]);
?>
<div class="page-header"><div><div class="eyebrow"><?= h($s['project_name']) ?> · <?= strtoupper($s['scan_type']) ?></div><h1>Scan #<?= $id ?></h1></div>
<div><?= score_gauge((float)$s['score'], 120) ?></div></div>
<div class="stat-grid" style="grid-template-columns:repeat(5,1fr)">
<?php foreach (['critical','high','medium','low','info'] as $sv): ?>
<div class="stat-card"><div class="stat-label"><?= ucfirst($sv) ?></div><div class="stat-value"><?= (int)$s[$sv.'_count'] ?></div></div>
<?php endforeach; ?>
</div>
<nav class="tabs mt-24">
<a class="tab <?= $tab==='sast'?'active':'' ?>" href="?id=<?= $id ?>&tab=sast">Security findings</a>
<a class="tab <?= $tab==='sca'?'active':'' ?>" href="?id=<?= $id ?>&tab=sca">SCA results</a>
<a class="tab <?= $tab==='secrets'?'active':'' ?>" href="?id=<?= $id ?>&tab=secrets">Secrets</a>
<a class="tab <?= $tab==='meta'?'active':'' ?>" href="?id=<?= $id ?>&tab=meta">Metadata</a>
<a class="tab <?= $tab==='narrative'?'active':'' ?>" href="?id=<?= $id ?>&tab=narrative">Formal Report</a>
</nav>
<?php if($tab==='sast'): ?>
<div class="cerb-card"><table class="cerb-table"><thead><tr><th>Rule</th><th>Title</th><th>Sev</th><th>OWASP</th><th>CWE</th><th>File</th></tr></thead><tbody>
<?php foreach($vulns as $v): ?><tr class="row-<?= $v['severity'] ?>"><td class="mono"><?= h($v['rule_id']) ?></td><td><a href="<?= base_url('pages/vulnerabilities/view.php?id='.$v['id']) ?>"><?= h($v['title']) ?></a></td><td><?= severity_badge($v['severity']) ?></td><td class="mono"><?= h($v['owasp_category']) ?></td><td class="mono"><?= h($v['cwe_id']) ?></td><td class="mono text-muted"><?= h($v['file_path']) ?>:<?= (int)$v['line_start'] ?></td></tr><?php endforeach; ?>
</tbody></table></div>
<?php elseif($tab==='sca'): ?>
<div class="cerb-card"><table class="cerb-table"><thead><tr><th>Package</th><th>Current</th><th>Safe</th><th>Risk</th><th>CVEs</th><th>CVSS</th><th>License</th></tr></thead><tbody>
<?php foreach($deps as $d): ?><tr><td class="mono"><?= h($d['package_name']) ?></td><td class="mono"><?= h($d['current_version']) ?></td><td class="mono"><?= h($d['safe_version']) ?></td><td><?= $d['risk_level']==='none' ? '<span class="badge">SAFE</span>' : severity_badge($d['risk_level']) ?></td><td class="mono text-muted"><?= h(implode(', ', json_decode($d['cve_ids'],true)?:[])) ?></td><td><?= h($d['cvss_score']) ?></td><td class="text-muted"><?= h($d['license']) ?></td></tr><?php endforeach; ?>
</tbody></table></div>
<?php elseif($tab==='secrets'): ?>
<div class="cerb-card"><table class="cerb-table"><thead><tr><th>Type</th><th>Masked</th><th>File</th><th>Line</th><th>Entropy</th><th>Status</th></tr></thead><tbody>
<?php foreach($secrets as $sec): ?><tr><td><span class="badge"><?= strtoupper($sec['secret_type']) ?></span></td><td class="mono"><?= h($sec['masked_value']) ?></td><td class="mono text-muted"><?= h($sec['file_path']) ?></td><td><?= (int)$sec['line_number'] ?></td><td><?= h($sec['entropy']) ?></td><td><?= status_badge($sec['status']) ?></td></tr><?php endforeach; ?>
</tbody></table></div>
<?php elseif($tab==='meta'): ?>
<div class="cerb-card">
<p><strong>Files scanned:</strong> <?= (int)$s['files_scanned'] ?></p>
<p><strong>Lines scanned:</strong> <?= number_format((int)$s['lines_scanned']) ?></p>
<p><strong>Duration:</strong> <?= (int)$s['scan_duration_ms'] ?> ms</p>
<p><strong>Started:</strong> <?= h($s['started_at']) ?></p>
<p><strong>Completed:</strong> <?= h($s['completed_at']) ?></p>
<details><summary class="eyebrow" style="cursor:pointer">Raw report JSON</summary><div class="code-block"><pre><?= h(json_encode(json_decode($s['raw_report'],true), JSON_PRETTY_PRINT)) ?></pre></div></details>
</div>
<?php elseif($tab==='narrative'): ?>
<div class="cerb-card" style="padding:24px;">
    <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:16px;">
        <div class="eyebrow">Formal Security Narrative</div>
        <a class="btn btn-primary btn-sm" href="<?= base_url('pages/advisor/report.php?project=' . $s['project_id']) ?>">Full Assessment Report</a>
    </div>
    <div style="line-height:1.8; font-size:15px;">
        <?= h(ReportGenerator::narrateScan($id, $companyId)) ?>
    </div>
</div>
<?php endif; ?>

<?php require __DIR__ . '/../../includes/layout/footer.php'; ?>
