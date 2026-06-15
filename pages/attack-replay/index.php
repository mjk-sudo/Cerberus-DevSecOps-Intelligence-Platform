<?php
$page_title = 'Attack Replay Simulator';
require_once __DIR__ . '/../../core/Auth.php';
require_once __DIR__ . '/../../core/Database.php';
require_once __DIR__ . '/../../core/AttackSimulator.php';
require_once __DIR__ . '/../../includes/components/components.php';

Auth::requireAuth();

// Pre-load a specific simulation if ID provided
$vulnId = (int)($_GET['vulnerability_id'] ?? 0);
$companyId = Auth::user()['company_id'] ?? 'nexgen';
$simulation = null;
$vuln = null;

if ($vulnId > 0) {
    try {
        $vuln = Database::fetch("SELECT v.*, p.name AS project_name FROM vulnerabilities v JOIN projects p ON p.id = v.project_id WHERE v.id = ? AND p.company_id = ?", [$vulnId, $companyId]);
        if ($vuln) {
            $simulation = AttackSimulator::generateAttackFlow($vulnId, $companyId);
        }
    } catch (Exception $e) {
        $error = $e->getMessage();
    }
}

$recentSims = AttackSimulator::getRecent($companyId, 10);

require __DIR__ . '/../../includes/layout/header.php';
?>
<link rel="stylesheet" href="<?= base_url('assets/css/advanced-features.css') ?>">
<script src="<?= base_url('assets/js/attack-replay.js') ?>"></script>

<?= breadcrumb([
    ['label' => 'Security', 'url' => '#'],
    ['label' => 'Attack Replay Simulator']
]) ?>

<div class="page-header">
    <div>
        <div class="eyebrow">Interactive Exploit Visualization</div>
        <h1>Attack Replay Simulator</h1>
    </div>
</div>

<div class="bento">
    <!-- Left Column: Visualization -->
    <div class="cerb-card span-8">
        <?php if ($simulation && $vuln): ?>
            <div class="flex-between mb-24">
                <div>
                    <div class="eyebrow"><?= h($vuln['cwe_id']) ?> · <?= h($vuln['project_name']) ?></div>
                    <h3><?= h($vuln['title']) ?></h3>
                </div>
                <a href="<?= base_url('pages/vulnerabilities/view.php?id=' . $vuln['id']) ?>" class="btn btn-secondary btn-sm">View Root Cause</a>
            </div>
            
            <div id="attack-graph" class="attack-graph-container mb-24" style="background:var(--canvas)"></div>
            
            <div class="bento" style="gap:16px;">
                <div class="cerb-card span-12" style="background:var(--surface-2)">
                    <div class="eyebrow">Proof of Concept Code</div>
                    <div class="code-block"><pre><code><?= h($simulation['simulation_code']) ?></code></pre></div>
                </div>
            </div>
            
            <script>
                document.addEventListener('DOMContentLoaded', () => {
                    const simData = <?= json_encode($simulation) ?>;
                    const visualizer = new AttackFlowVisualizer('attack-graph');
                    visualizer.renderFlow(simData);
                });
            </script>
        <?php else: ?>
            <div class="empty">
                <svg width="64" height="64" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M14.5 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7.5L14.5 2z"></path><polyline points="14 2 14 8 20 8"></polyline><line x1="16" y1="13" x2="8" y2="13"></line><line x1="16" y1="17" x2="8" y2="17"></line><line x1="10" y1="9" x2="8" y2="9"></line></svg>
                <h4>Select a Vulnerability</h4>
                <p>Choose a vulnerability from the list to view its attack simulation.</p>
            </div>
        <?php endif; ?>
    </div>

    <!-- Right Column: Recent Simulations & Mitigation -->
    <div class="span-4">
        <?php if ($simulation): ?>
            <div class="cerb-card mb-24">
                <div class="eyebrow">Required Mitigations</div>
                <div style="display:flex;flex-direction:column;gap:12px;margin-top:16px;">
                    <?php foreach ($simulation['mitigation_steps'] as $step): ?>
                        <div style="padding:12px;background:var(--surface-2);border-radius:var(--radius-md);border-left:3px solid <?= $step['priority'] === 'critical' ? 'var(--sev-critical)' : 'var(--sev-high)' ?>">
                            <div style="font-size:13px;font-weight:500;"><?= h($step['step']) ?></div>
                        </div>
                    <?php endforeach; ?>
                </div>
            </div>
        <?php endif; ?>

        <div class="cerb-card">
            <div class="eyebrow">Recent Simulations</div>
            <div style="display:flex;flex-direction:column;gap:12px;margin-top:16px;">
                <?php foreach ($recentSims as $sim): ?>
                    <a href="?vulnerability_id=<?= $sim['vulnerability_id'] ?>" style="display:block;padding:12px;background:var(--surface-2);border-radius:var(--radius-md);border:1px solid var(--hairline);text-decoration:none;">
                        <div class="flex-between">
                            <span style="font-size:13px;font-weight:600;color:var(--ink)"><?= h($sim['cwe_id']) ?></span>
                            <?= severity_badge($sim['severity']) ?>
                        </div>
                        <div style="font-size:12px;color:var(--ink-muted);margin-top:6px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">
                            <?= h($sim['vuln_title']) ?>
                        </div>
                    </a>
                <?php endforeach; ?>
                <?php if (empty($recentSims)): ?>
                    <div class="text-muted" style="font-size:13px">No simulations generated yet.</div>
                <?php endif; ?>
            </div>
        </div>
    </div>
</div>

<?php require __DIR__ . '/../../includes/layout/footer.php'; ?>
