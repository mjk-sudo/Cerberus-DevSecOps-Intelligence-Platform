<?php
// pages/advisor/risk-map.php — Risk Prioritization Map
$page_title = 'Risk Map';
require_once __DIR__ . '/../../core/Auth.php';
require_once __DIR__ . '/../../core/Database.php';
require_once __DIR__ . '/../../core/RiskPrioritizer.php';
require_once __DIR__ . '/../../core/SecurityAdvisor.php';
require_once __DIR__ . '/../../includes/components/components.php';
Auth::requireAuth();

$companyId = Auth::user()['company_id'] ?? 'nexgen';
$projectId = (int)($_GET['project'] ?? 0);
$projects = Database::fetchAll("SELECT id, name, security_score FROM projects WHERE is_active=1 AND company_id=? ORDER BY name", [$companyId]);
if (!$projectId && !empty($projects)) $projectId = (int)$projects[0]['id'];

$prioritized = $projectId ? RiskPrioritizer::prioritizeProject($projectId, $companyId) : [];
$summary = $projectId ? RiskPrioritizer::projectRiskSummary($projectId, $companyId) : [];

require __DIR__ . '/../../includes/layout/header.php';
?>

<div class="page-header">
    <div>
        <div class="eyebrow">Risk Intelligence</div>
        <h1>Risk Prioritization Map</h1>
    </div>
    <div>
        <form method="get" style="display:flex; gap:8px; align-items:center;">
            <select class="select" name="project" onchange="this.form.submit()" style="min-width:200px;">
                <?php foreach ($projects as $p): ?>
                    <option value="<?= $p['id'] ?>" <?= $projectId === (int)$p['id'] ? 'selected' : '' ?>><?= h($p['name']) ?></option>
                <?php endforeach; ?>
            </select>
        </form>
    </div>
</div>

<!-- Summary Cards -->
<div class="bento" style="margin-bottom: 24px;">
    <div class="cerb-card span-3">
        <div class="eyebrow">Total Open</div>
        <div style="font-size:36px; font-weight:700; margin-top:8px;"><?= $summary['total'] ?? 0 ?></div>
    </div>
    <div class="cerb-card span-3">
        <div class="eyebrow">Average Risk</div>
        <div style="font-size:36px; font-weight:700; margin-top:8px;"><?= $summary['avg_risk'] ?? 0 ?><span class="text-muted" style="font-size:16px;">/100</span></div>
    </div>
    <div class="cerb-card span-3">
        <div class="eyebrow">Max Risk</div>
        <div style="font-size:36px; font-weight:700; margin-top:8px; color:var(--sev-high);"><?= $summary['max_risk'] ?? 0 ?></div>
    </div>
    <div class="cerb-card span-3">
        <div class="eyebrow">Critical Priority</div>
        <div style="font-size:36px; font-weight:700; margin-top:8px; color:var(--sev-critical);"><?= $summary['critical_count'] ?? 0 ?></div>
    </div>
</div>

<!-- Prioritized Vulnerability Table -->
<div class="cerb-card">
    <div class="eyebrow">Vulnerabilities — Sorted by Composite Risk Score</div>
    <table class="cerb-table compact" style="margin-top:16px;">
        <thead>
            <tr>
                <th>Risk Score</th>
                <th>Priority</th>
                <th>Title</th>
                <th>Severity</th>
                <th>CWE</th>
                <th>File</th>
                <th>Status</th>
                <th style="font-size:11px;">Sev.</th>
                <th style="font-size:11px;">Exploit.</th>
                <th style="font-size:11px;">Asset</th>
                <th style="font-size:11px;">Age</th>
                <th style="font-size:11px;">Fix</th>
            </tr>
        </thead>
        <tbody>
        <?php foreach ($prioritized as $v): ?>
            <?php $factors = $v['factors'] ?? []; ?>
            <tr>
                <td>
                    <strong style="color: <?php
                        echo $v['risk_score'] >= 75 ? 'var(--sev-critical)' :
                            ($v['risk_score'] >= 55 ? 'var(--sev-high)' :
                            ($v['risk_score'] >= 35 ? 'var(--sev-medium)' : 'var(--ink-muted)'));
                    ?>;"><?= $v['risk_score'] ?></strong>
                </td>
                <td><span class="badge sev-<?= h($v['priority']) ?>"><?= strtoupper(h($v['priority'])) ?></span></td>
                <td>
                    <a href="<?= base_url('pages/vulnerabilities/view.php?id=' . $v['id']) ?>" style="color:var(--ink);">
                        <?= h($v['title']) ?>
                    </a>
                </td>
                <td><span class="badge sev-<?= h($v['severity']) ?>"><?= strtoupper(h($v['severity'])) ?></span></td>
                <td><code><?= h($v['cwe_id'] ?? '') ?></code></td>
                <td><code title="<?= h($v['file_path'] ?? '') ?>"><?= h(basename($v['file_path'] ?? '')) ?></code></td>
                <td class="text-muted"><?= h(str_replace('_', ' ', $v['status'] ?? '')) ?></td>
                <td class="text-muted" style="font-size:11px;"><?= $factors['severity'] ?? '-' ?></td>
                <td class="text-muted" style="font-size:11px;"><?= $factors['exploitability'] ?? '-' ?></td>
                <td class="text-muted" style="font-size:11px;"><?= $factors['asset_critical'] ?? '-' ?></td>
                <td class="text-muted" style="font-size:11px;"><?= $factors['exposure_age'] ?? '-' ?></td>
                <td class="text-muted" style="font-size:11px;"><?= $factors['fix_complexity'] ?? '-' ?></td>
            </tr>
        <?php endforeach; ?>
        <?php if (empty($prioritized)): ?>
            <tr><td colspan="12" class="text-muted" style="text-align:center; padding:32px;">No open vulnerabilities found for this project.</td></tr>
        <?php endif; ?>
        </tbody>
    </table>
</div>

<?php require __DIR__ . '/../../includes/layout/footer.php'; ?>
