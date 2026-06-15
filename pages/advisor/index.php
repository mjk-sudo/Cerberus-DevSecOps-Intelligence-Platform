<?php
// pages/advisor/index.php — AI Security Advisor Dashboard
$page_title = 'Security Advisor';
require_once __DIR__ . '/../../core/Auth.php';
require_once __DIR__ . '/../../core/Database.php';
require_once __DIR__ . '/../../core/SecurityAdvisor.php';
require_once __DIR__ . '/../../core/RiskPrioritizer.php';
require_once __DIR__ . '/../../includes/components/components.php';
Auth::requireAuth();

$companyId = Auth::user()['company_id'] ?? 'nexgen';
$projects = Database::fetchAll("SELECT id, name, security_score, risk_level FROM projects WHERE is_active=1 AND company_id=? ORDER BY security_score ASC", [$companyId]);
$selectedProject = (int)($_GET['project'] ?? ($projects[0]['id'] ?? 0));
$advisory = $selectedProject ? SecurityAdvisor::analyzeProject($selectedProject, $companyId) : null;
$heatmap = RiskPrioritizer::globalHeatMap($companyId, 25);

require __DIR__ . '/../../includes/layout/header.php';
?>

<div class="page-header">
    <div>
        <div class="eyebrow">Intelligence</div>
        <h1>Security Advisor</h1>
    </div>
    <div>
        <form method="get" style="display:flex; gap:8px; align-items:center;">
            <select class="select" name="project" onchange="this.form.submit()" style="min-width:200px;">
                <?php foreach ($projects as $p): ?>
                    <option value="<?= $p['id'] ?>" <?= $selectedProject === (int)$p['id'] ? 'selected' : '' ?>><?= h($p['name']) ?> (<?= $p['security_score'] ?>)</option>
                <?php endforeach; ?>
            </select>
        </form>
    </div>
</div>

<?php if ($advisory && !isset($advisory['error'])): ?>

<!-- Posture Overview -->
<div class="bento" style="margin-bottom: 24px;">
    <div class="cerb-card span-3" style="text-align:center;">
        <div class="eyebrow">Posture Grade</div>
        <div style="font-size:72px; font-weight:700; line-height:1; margin:16px 0; color: <?php
            $g = $advisory['posture_grade'];
            echo $g === 'A' ? 'var(--sev-ok)' : ($g === 'B' ? '#F59E0B' : ($g === 'C' ? 'var(--sev-medium)' : 'var(--sev-critical)'));
        ?>;">
            <?= h($advisory['posture_grade']) ?>
        </div>
        <div class="text-muted"><?= h($advisory['posture_analysis'][0] ?? '') ?></div>
    </div>

    <div class="cerb-card span-3">
        <div class="eyebrow">Risk Summary</div>
        <div style="display:grid; grid-template-columns: 1fr 1fr; gap:16px; margin-top:16px;">
            <div>
                <div class="text-muted" style="font-size:12px;">Total Open</div>
                <div style="font-size:28px; font-weight:700;"><?= $advisory['risk_summary']['total'] ?? 0 ?></div>
            </div>
            <div>
                <div class="text-muted" style="font-size:12px;">Critical Priority</div>
                <div style="font-size:28px; font-weight:700; color:var(--sev-critical);"><?= $advisory['risk_summary']['critical_count'] ?? 0 ?></div>
            </div>
            <div>
                <div class="text-muted" style="font-size:12px;">Avg Risk Score</div>
                <div style="font-size:28px; font-weight:700;"><?= $advisory['risk_summary']['avg_risk'] ?? 0 ?></div>
            </div>
            <div>
                <div class="text-muted" style="font-size:12px;">Max Risk Score</div>
                <div style="font-size:28px; font-weight:700; color:var(--sev-high);"><?= $advisory['risk_summary']['max_risk'] ?? 0 ?></div>
            </div>
        </div>
    </div>

    <div class="cerb-card span-6">
        <div class="eyebrow">Executive Summary</div>
        <p style="margin-top:12px; line-height:1.7;"><?= h($advisory['executive_summary'] ?? 'Analysis in progress...') ?></p>
        <div style="margin-top:16px; display:flex; gap:8px;">
            <a class="btn btn-primary btn-sm" href="<?= base_url('pages/advisor/report.php?project=' . $selectedProject) ?>">Generate Full Report</a>
            <a class="btn btn-secondary btn-sm" href="<?= base_url('pages/advisor/risk-map.php?project=' . $selectedProject) ?>">View Risk Map</a>
        </div>
    </div>
</div>

<!-- Posture Analysis Details -->
<div class="cerb-card" style="margin-bottom: 24px;">
    <div class="eyebrow">Posture Analysis</div>
    <?php foreach ($advisory['posture_analysis'] ?? [] as $analysis): ?>
        <p style="margin: 8px 0; padding: 12px; background: var(--surface-1); border-radius: 6px; border-left: 3px solid var(--accent-violet);">
            <?= h($analysis) ?>
        </p>
    <?php endforeach; ?>
</div>

<!-- Vulnerability Patterns -->
<?php $patterns = $advisory['vulnerability_patterns'] ?? []; ?>
<div class="bento" style="margin-bottom: 24px;">
    <div class="cerb-card span-4">
        <div class="eyebrow">Top CWE Categories</div>
        <table class="cerb-table compact" style="margin-top:12px;">
            <thead><tr><th>CWE</th><th>Count</th></tr></thead>
            <tbody>
            <?php foreach ($patterns['top_cwes'] ?? [] as $cwe => $count): ?>
                <tr><td><code><?= h($cwe) ?></code></td><td><?= $count ?></td></tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
    <div class="cerb-card span-4">
        <div class="eyebrow">Hotspot Files</div>
        <table class="cerb-table compact" style="margin-top:12px;">
            <thead><tr><th>File</th><th>Findings</th></tr></thead>
            <tbody>
            <?php foreach ($patterns['hotspot_files'] ?? [] as $file => $count): ?>
                <tr><td><code title="<?= h($file) ?>"><?= h(basename($file)) ?></code></td><td><?= $count ?></td></tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
    <div class="cerb-card span-4">
        <div class="eyebrow">OWASP Categories</div>
        <table class="cerb-table compact" style="margin-top:12px;">
            <thead><tr><th>Category</th><th>Count</th></tr></thead>
            <tbody>
            <?php foreach ($patterns['top_owasp'] ?? [] as $cat => $count): ?>
                <tr><td><?= h($cat) ?></td><td><?= $count ?></td></tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
</div>

<!-- Remediation Roadmap -->
<?php $roadmap = $advisory['remediation_roadmap'] ?? []; ?>
<?php if (!empty($roadmap)): ?>
<div class="cerb-card" style="margin-bottom: 24px;">
    <div class="eyebrow">Remediation Roadmap</div>
    <?php foreach ($roadmap as $phase): ?>
        <div style="margin-top: 16px; padding: 16px; background: var(--surface-1); border-radius: 8px;">
            <h4 style="margin:0;">Phase <?= $phase['phase'] ?>: <?= h($phase['name']) ?> <span class="text-muted" style="font-weight:400; font-size:13px;">— <?= h($phase['timeline']) ?></span></h4>
            <ul style="margin: 8px 0 0; padding-left: 20px;">
                <?php foreach ($phase['items'] ?? [] as $item): ?>
                    <li style="margin: 4px 0;">
                        <?php if (is_string($item)): ?>
                            <?= h($item) ?>
                        <?php else: ?>
                            <strong><?= h($item['title'] ?? '') ?></strong>
                            <span class="text-muted" style="font-size:12px;"> (Risk: <?= $item['risk_score'] ?? 'N/A' ?>)</span>
                            — <?= h($item['action'] ?? '') ?>
                        <?php endif; ?>
                    </li>
                <?php endforeach; ?>
            </ul>
        </div>
    <?php endforeach; ?>
</div>
<?php endif; ?>

<?php endif; ?>

<!-- Global Risk Heatmap -->
<div class="cerb-card">
    <div class="eyebrow">Global Risk Heatmap — Top 25</div>
    <table class="cerb-table compact" style="margin-top:12px;">
        <thead>
            <tr><th>Risk</th><th>Priority</th><th>Title</th><th>Project</th><th>File</th><th>CWE</th><th>Severity</th></tr>
        </thead>
        <tbody>
        <?php foreach ($heatmap as $v): ?>
            <tr>
                <td><strong style="color: <?= $v['risk_score'] >= 75 ? 'var(--sev-critical)' : ($v['risk_score'] >= 55 ? 'var(--sev-high)' : ($v['risk_score'] >= 35 ? 'var(--sev-medium)' : 'var(--ink-muted)')) ?>;"><?= $v['risk_score'] ?></strong></td>
                <td><span class="badge sev-<?= h($v['priority']) ?>"><?= strtoupper(h($v['priority'])) ?></span></td>
                <td><?= h($v['title']) ?></td>
                <td class="text-muted"><?= h($v['project_name'] ?? '') ?></td>
                <td><code title="<?= h($v['file_path'] ?? '') ?>"><?= h(basename($v['file_path'] ?? '')) ?></code></td>
                <td><code><?= h($v['cwe_id'] ?? '') ?></code></td>
                <td><span class="badge sev-<?= h($v['severity']) ?>"><?= strtoupper(h($v['severity'])) ?></span></td>
            </tr>
        <?php endforeach; ?>
        </tbody>
    </table>
</div>

<?php require __DIR__ . '/../../includes/layout/footer.php'; ?>
