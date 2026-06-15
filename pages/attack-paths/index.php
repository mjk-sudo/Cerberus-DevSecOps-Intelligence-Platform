<?php
$page_title = 'Attack Path Prediction';
require_once __DIR__ . '/../../core/Auth.php';
require_once __DIR__ . '/../../core/Database.php';
require_once __DIR__ . '/../../core/AttackPathPredictor.php';
require_once __DIR__ . '/../../includes/components/components.php';

Auth::requireAuth();

$companyId = Auth::user()['company_id'] ?? 'nexgen';
$projects = Database::fetchAll("SELECT id, name FROM projects WHERE is_active=1 AND company_id=? ORDER BY name", [$companyId]);
$selectedProjectId = (int)($_GET['project_id'] ?? ($projects[0]['id'] ?? 0));

$paths = [];
if ($selectedProjectId > 0) {
    $paths = AttackPathPredictor::buildAttackGraph($selectedProjectId, $companyId);
}

require __DIR__ . '/../../includes/layout/header.php';
?>
<link rel="stylesheet" href="<?= base_url('assets/css/advanced-features.css') ?>">
<script src="<?= base_url('assets/js/attack-paths.js?v=' . time()) ?>"></script>

<?= breadcrumb([
    ['label' => 'Intelligence', 'url' => '#'],
    ['label' => 'Attack Path Prediction']
]) ?>

<div class="page-header">
    <div>
        <div class="eyebrow">Threat Forecasting</div>
        <h1>Attack Path Prediction</h1>
    </div>
    <div class="actions">
        <form method="get" class="flex gap-12" style="align-items:center;">
            <select name="project_id" class="select" onchange="this.form.submit()" style="width:250px;">
                <option value="">Select Project...</option>
                <?php foreach ($projects as $p): ?>
                    <option value="<?= $p['id'] ?>" <?= $p['id'] === $selectedProjectId ? 'selected' : '' ?>><?= h($p['name']) ?></option>
                <?php endforeach; ?>
            </select>
        </form>
    </div>
</div>

<div class="bento">
    <div class="cerb-card span-8">
        <div class="eyebrow">Predicted Exploit Chains</div>
        <div id="paths-container" style="margin-top:24px;"></div>
        
        <script>
            document.addEventListener('DOMContentLoaded', () => {
                const pathsData = <?= json_encode($paths) ?>;
                const visualizer = new AttackPathVisualizer('paths-container');
                visualizer.renderPaths(pathsData);
            });
        </script>
    </div>
    
    <div class="span-4">
        <div class="cerb-card mb-24">
            <div class="eyebrow">Risk Summary</div>
            <div class="stat-grid" style="grid-template-columns:1fr;gap:16px;margin:16px 0 0 0;">
                <div class="stat-card" style="padding:16px;">
                    <div class="stat-label">Total Paths</div>
                    <div class="stat-value"><?= count($paths) ?></div>
                </div>
                <div class="stat-card accent-critical" style="padding:16px;">
                    <div class="stat-label">High Confidence Paths</div>
                    <div class="stat-value"><?= count(array_filter($paths, fn($p) => $p['confidence'] >= 80)) ?></div>
                </div>
            </div>
        </div>
        
        <div class="cerb-card">
            <div class="eyebrow">MITRE ATT&CK Tactics Detected</div>
            <div style="margin-top:16px;display:flex;flex-wrap:wrap;gap:8px;">
                <?php
                $tactics = [];
                foreach ($paths as $p) {
                    foreach ($p['mitre'] as $m) {
                        $tactics[$m['tactic']] = true;
                    }
                }
                foreach (array_keys($tactics) as $tactic):
                ?>
                    <span class="badge badge-info"><?= h($tactic) ?></span>
                <?php endforeach; ?>
                <?php if (empty($tactics)): ?>
                    <div class="text-muted" style="font-size:13px">No tactics mapped yet.</div>
                <?php endif; ?>
            </div>
        </div>
    </div>
</div>

<?php require __DIR__ . '/../../includes/layout/footer.php'; ?>
