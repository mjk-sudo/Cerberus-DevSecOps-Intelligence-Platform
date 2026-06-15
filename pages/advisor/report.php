<?php
// pages/advisor/report.php — Formal English Security Report View
$page_title = 'Security Report';
require_once __DIR__ . '/../../core/Auth.php';
require_once __DIR__ . '/../../core/Database.php';
require_once __DIR__ . '/../../core/ReportGenerator.php';
require_once __DIR__ . '/../../includes/components/components.php';
Auth::requireAuth();

$projectId = (int)($_GET['project'] ?? 0);
$userId = Auth::user()['id'] ?? null;

if (!$projectId) {
    header('Location: ' . base_url('pages/advisor/index.php'));
    exit;
}

$companyId = Auth::user()['company_id'] ?? 'nexgen';
$result = ReportGenerator::generateProjectReport($projectId, $userId, $companyId);

require __DIR__ . '/../../includes/layout/header.php';
?>

<div class="page-header">
    <div>
        <div class="eyebrow">Security Intelligence</div>
        <h1>Formal Assessment Report</h1>
    </div>
    <div style="display:flex; gap:8px;">
        <a class="btn btn-secondary btn-sm" href="<?= base_url('pages/advisor/index.php?project=' . $projectId) ?>">← Back to Advisor</a>
        <button class="btn btn-primary btn-sm" onclick="window.print()">Print / Export PDF</button>
    </div>
</div>

<?php if (isset($result['error'])): ?>
    <div class="cerb-card">
        <p style="color: var(--sev-critical);"><?= h($result['error']) ?></p>
    </div>
<?php else: ?>
    <div class="cerb-card" style="padding: 32px;">
        <?= $result['html'] ?>
    </div>
<?php endif; ?>

<?php require __DIR__ . '/../../includes/layout/footer.php'; ?>
