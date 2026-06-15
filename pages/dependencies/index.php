<?php
$page_title = 'Dependencies';
require_once __DIR__ . '/../../core/Auth.php';
require_once __DIR__ . '/../../core/Database.php';
require_once __DIR__ . '/../../includes/components/components.php';
Auth::requireAuth();
require __DIR__ . '/../../includes/layout/header.php';
?>

<?php 
$companyId = Auth::user()['company_id'] ?? 'nexgen';
$deps = Database::fetchAll("SELECT d.*, p.name AS project_name FROM dependencies d JOIN projects p ON p.id=d.project_id WHERE p.company_id = ? ORDER BY d.is_vulnerable DESC, FIELD(d.risk_level,'critical','high','medium','low','none')", [$companyId]); 
?>
<div class="page-header"><div><div class="eyebrow">Security</div><h1>Dependencies (SCA)</h1></div></div>
<div class="cerb-card"><table class="cerb-table"><thead><tr><th>Package</th><th>Ecosystem</th><th>Current</th><th>Safe</th><th>Risk</th><th>CVEs</th><th>CVSS</th><th>License</th><th>Project</th></tr></thead><tbody>
<?php foreach($deps as $d): ?><tr class="row-<?= $d['risk_level']==='none'?'low':$d['risk_level'] ?>"><td class="mono"><?= h($d['package_name']) ?></td><td><span class="badge"><?= strtoupper($d['ecosystem']) ?></span></td><td class="mono"><?= h($d['current_version']) ?></td><td class="mono"><?= h($d['safe_version']) ?></td><td><?= $d['risk_level']==='none'?'<span class="badge">SAFE</span>':severity_badge($d['risk_level']) ?></td><td class="mono text-muted"><?php foreach(json_decode($d['cve_ids'],true)?:[] as $cve): ?><a href="https://nvd.nist.gov/vuln/detail/<?= h($cve) ?>" target="_blank" rel="noopener"><?= h($cve) ?></a> <?php endforeach; ?></td><td><?= h($d['cvss_score']) ?></td><td class="text-muted"><?= h($d['license']) ?></td><td class="text-muted"><?= h($d['project_name']) ?></td></tr><?php endforeach; ?>
</tbody></table></div>

<?php require __DIR__ . '/../../includes/layout/footer.php'; ?>
