<?php
// pages/advisor/anomalies.php — Pipeline Anomaly Detection Dashboard
$page_title = 'Anomaly Detection';
require_once __DIR__ . '/../../core/Auth.php';
require_once __DIR__ . '/../../core/Database.php';
require_once __DIR__ . '/../../core/AnomalyDetector.php';
require_once __DIR__ . '/../../includes/components/components.php';
Auth::requireAuth();

$projects = Database::fetchAll("SELECT id, name FROM projects WHERE is_active=1 ORDER BY name");
$selectedProject = (int)($_GET['project'] ?? 0);

$buildId = (int)($_GET['build'] ?? 0);

// Single build analysis
$buildAnalysis = null;
if ($buildId) {
    $buildAnalysis = AnomalyDetector::analyzeBuild($buildId);
}

// Project-level anomaly scan
$projectAnomalies = [];
if ($selectedProject) {
    $projectAnomalies = AnomalyDetector::scanProject($selectedProject);
}

require __DIR__ . '/../../includes/layout/header.php';
?>

<div class="page-header">
    <div>
        <div class="eyebrow">ML Intelligence</div>
        <h1>Pipeline Anomaly Detection</h1>
    </div>
    <div style="display:flex; gap:8px; align-items:center;">
        <form method="get" style="display:flex; gap:8px; align-items:center;">
            <select class="select" name="project" onchange="this.form.submit()" style="min-width:200px;">
                <option value="">All Projects</option>
                <?php foreach ($projects as $p): ?>
                    <option value="<?= $p['id'] ?>" <?= $selectedProject === (int)$p['id'] ? 'selected' : '' ?>><?= h($p['name']) ?></option>
                <?php endforeach; ?>
            </select>
        </form>
        <form method="get" style="display:flex; gap:8px; align-items:center;">
            <input class="input" name="build" placeholder="Build ID..." value="<?= $buildId ?: '' ?>" style="width:120px;">
            <button class="btn btn-secondary btn-sm" type="submit">Analyze</button>
        </form>
    </div>
</div>

<?php if ($buildAnalysis): ?>
<!-- Single Build Analysis -->
<div class="cerb-card" style="margin-bottom: 24px;">
    <div class="eyebrow">Build #<?= $buildAnalysis['build_id'] ?? $buildId ?> Analysis</div>

    <div class="bento" style="margin-top: 16px;">
        <div class="cerb-card span-4" style="text-align:center;">
            <div class="text-muted" style="font-size:12px;">Anomaly Score</div>
            <div style="font-size:48px; font-weight:700; color: <?php
                $as = $buildAnalysis['anomaly_score'] ?? 0;
                echo $as >= 0.8 ? 'var(--sev-critical)' : ($as >= 0.6 ? 'var(--sev-high)' : ($as >= 0.3 ? 'var(--sev-medium)' : 'var(--sev-ok)'));
            ?>;">
                <?= ($buildAnalysis['anomaly_pct'] ?? 0) ?>%
            </div>
        </div>
        <div class="cerb-card span-4" style="text-align:center;">
            <div class="text-muted" style="font-size:12px;">Verdict</div>
            <div style="font-size:24px; font-weight:600; margin-top:8px;">
                <?php
                $verdict = $buildAnalysis['verdict'] ?? 'unknown';
                $vColors = ['normal'=>'var(--sev-ok)', 'minor_deviation'=>'#F59E0B', 'anomalous'=>'var(--sev-critical)', 'insufficient_data'=>'var(--ink-muted)'];
                ?>
                <span style="color: <?= $vColors[$verdict] ?? 'var(--ink)' ?>;">
                    <?= strtoupper(str_replace('_', ' ', $verdict)) ?>
                </span>
            </div>
        </div>
        <div class="cerb-card span-4" style="text-align:center;">
            <div class="text-muted" style="font-size:12px;">Anomalies Found</div>
            <div style="font-size:48px; font-weight:700;"><?= count($buildAnalysis['anomalies'] ?? []) ?></div>
        </div>
    </div>

    <?php if (!empty($buildAnalysis['anomalies'])): ?>
        <div style="margin-top:16px;">
            <?php foreach ($buildAnalysis['anomalies'] as $a): ?>
                <div style="padding:12px; margin:8px 0; background:var(--surface-1); border-radius:8px; border-left:3px solid <?=
                    ($a['severity'] ?? '') === 'high' ? 'var(--sev-critical)' : (($a['severity'] ?? '') === 'medium' ? 'var(--sev-medium)' : 'var(--sev-ok)')
                ?>;">
                    <div style="display:flex; justify-content:space-between; align-items:center;">
                        <strong><?= h(ucfirst(str_replace('_', ' ', $a['type'] ?? ''))) ?></strong>
                        <span class="badge sev-<?= h($a['severity'] ?? 'low') ?>"><?= strtoupper(h($a['severity'] ?? 'low')) ?></span>
                    </div>
                    <p class="text-muted" style="margin: 4px 0 0; font-size:13px;"><?= h($a['description'] ?? '') ?></p>
                </div>
            <?php endforeach; ?>
        </div>
    <?php elseif (isset($buildAnalysis['message'])): ?>
        <p class="text-muted" style="margin-top:16px;"><?= h($buildAnalysis['message']) ?></p>
    <?php endif; ?>
</div>
<?php endif; ?>

<!-- Project Anomalies List -->
<?php if ($selectedProject && !empty($projectAnomalies)): ?>
<div class="cerb-card">
    <div class="eyebrow">Anomalous Builds for Selected Project</div>
    <table class="cerb-table compact" style="margin-top:16px;">
        <thead>
            <tr><th>Build</th><th>Score</th><th>Verdict</th><th>Anomalies</th><th>Details</th></tr>
        </thead>
        <tbody>
        <?php foreach ($projectAnomalies as $pa): ?>
            <tr>
                <td><a href="?build=<?= $pa['build_id'] ?? 0 ?>">#<?= $pa['build_id'] ?? 'N/A' ?></a></td>
                <td>
                    <strong style="color: <?= ($pa['anomaly_score'] ?? 0) >= 0.6 ? 'var(--sev-critical)' : 'var(--sev-medium)' ?>;">
                        <?= ($pa['anomaly_pct'] ?? 0) ?>%
                    </strong>
                </td>
                <td><?= strtoupper(str_replace('_', ' ', $pa['verdict'] ?? '')) ?></td>
                <td><?= count($pa['anomalies'] ?? []) ?></td>
                <td class="text-muted" style="font-size:12px;">
                    <?php
                    $types = array_unique(array_column($pa['anomalies'] ?? [], 'type'));
                    echo h(implode(', ', $types));
                    ?>
                </td>
            </tr>
        <?php endforeach; ?>
        </tbody>
    </table>
</div>
<?php elseif ($selectedProject): ?>
<div class="cerb-card">
    <div class="eyebrow">Anomaly Scan Results</div>
    <p class="text-muted" style="padding:24px; text-align:center;">No anomalies detected in recent builds for this project. All pipeline behaviors are within normal parameters.</p>
</div>
<?php else: ?>
<div class="cerb-card">
    <div class="eyebrow">Getting Started</div>
    <p class="text-muted" style="padding:24px; text-align:center;">Select a project to scan for pipeline behavioral anomalies, or enter a specific build ID for detailed analysis.</p>
</div>
<?php endif; ?>

<?php require __DIR__ . '/../../includes/layout/footer.php'; ?>
