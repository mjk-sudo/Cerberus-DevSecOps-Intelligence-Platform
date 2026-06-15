<?php
$page_title = 'Reports';
require_once __DIR__ . '/../../core/Auth.php';
require_once __DIR__ . '/../../core/Database.php';
require_once __DIR__ . '/../../includes/components/components.php';
Auth::requireAuth();
require __DIR__ . '/../../includes/layout/header.php';
?>

<?php 
$companyId = Auth::user()['company_id'] ?? 'nexgen';
$reports = Database::fetchAll("SELECT r.*, u.username FROM reports r LEFT JOIN users u ON u.id=r.generated_by WHERE u.company_id=? ORDER BY r.created_at DESC LIMIT 30", [$companyId]); 
?>
<div class="page-header"><div><div class="eyebrow">Platform</div><h1>Reports center</h1></div></div>
<div class="proj-grid">
<?php foreach (['vulnerability'=>'Vulnerability report','scan_summary'=>'Scan summary','compliance'=>'OWASP compliance','audit'=>'Audit trail','custom'=>'Dependency risk'] as $t=>$label): ?>
<div class="cerb-card"><div class="eyebrow"><?= $t ?></div><h4><?= h($label) ?></h4>
<p class="text-muted">Generate a downloadable report scoped to your filters.</p>
<div style="display:flex;gap:8px"><a class="btn btn-secondary btn-sm" href="<?= base_url('pages/reports/export.php?type='.$t.'&fmt=csv') ?>">CSV</a><a class="btn btn-secondary btn-sm" href="<?= base_url('pages/reports/export.php?type='.$t.'&fmt=json') ?>">JSON</a></div></div>
<?php endforeach; ?>
</div>

<!-- Formal Security Assessment Report -->
<?php $rptProjects = Database::fetchAll("SELECT id, name, security_score FROM projects WHERE is_active=1 AND company_id=? ORDER BY name", [$companyId]); ?>
<div class="cerb-card mt-32">
    <div class="eyebrow">Security Intelligence</div>
    <h4>Formal Security Assessment</h4>
    <p class="text-muted">Generate a comprehensive security report in formal English with executive summary, vulnerability narratives, and a remediation roadmap.</p>
    <form method="get" action="<?= base_url('pages/advisor/report.php') ?>" style="display:flex; gap:8px; margin-top:12px; align-items:center;">
        <select class="select" name="project" style="min-width:200px;">
            <?php foreach ($rptProjects as $rp): ?>
                <option value="<?= $rp['id'] ?>"><?= h($rp['name']) ?> (<?= $rp['security_score'] ?>)</option>
            <?php endforeach; ?>
        </select>
        <button class="btn btn-primary btn-sm" type="submit">Generate Report</button>
    </form>
</div>
<div class="cerb-card mt-32"><div class="eyebrow">Recent reports</div><table class="cerb-table compact"><thead><tr><th>Name</th><th>Type</th><th>Format</th><th>By</th><th>When</th></tr></thead><tbody>
<?php foreach($reports as $r): ?><tr><td><?= h($r['name']) ?></td><td><?= h($r['report_type']) ?></td><td><?= strtoupper(h($r['format'])) ?></td><td class="text-muted"><?= h($r['username']) ?></td><td class="text-muted"><?= h($r['created_at']) ?></td></tr><?php endforeach; ?>
</tbody></table></div>

<?php require __DIR__ . '/../../includes/layout/footer.php'; ?>
