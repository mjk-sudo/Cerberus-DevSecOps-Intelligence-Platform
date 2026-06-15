<?php
$page_title = 'Vulnerability';
require_once __DIR__ . '/../../core/Auth.php';
require_once __DIR__ . '/../../core/Database.php';
require_once __DIR__ . '/../../core/AutoRemediator.php';
require_once __DIR__ . '/../../includes/components/components.php';
Auth::requireAuth();
require __DIR__ . '/../../includes/layout/header.php';
?>

<?php
require_once __DIR__ . '/../../core/AuditLogger.php';
$id = (int)($_GET['id'] ?? 0);
$companyId = Auth::user()['company_id'] ?? 'nexgen';

$v = Database::fetch("SELECT v.*, p.name AS project_name FROM vulnerabilities v JOIN projects p ON p.id=v.project_id WHERE v.id=? AND p.company_id=?", [$id, $companyId]);
if (!$v) { echo '<div class="cerb-card">Not found.</div>'; require __DIR__.'/../../includes/layout/footer.php'; exit; }

if ($_SERVER['REQUEST_METHOD']==='POST' && Auth::verifyCSRF($_POST['csrf_token']??'')) {
  $newStatus = $_POST['status'] ?? null;
  if (in_array($newStatus, VULN_STATUSES, true)) {
    Database::execute("UPDATE vulnerabilities SET status=?, fixed_at=IF(?='fixed',NOW(),fixed_at) WHERE id=?", [$newStatus, $newStatus, $id]);
    AuditLogger::log($current_user['id'],'vuln_status_changed','vulnerability',$id,['status'=>$newStatus]);
  }
  header('Location: '.base_url('pages/vulnerabilities/view.php?id='.$id)); exit;
}

$aiPatch = AutoRemediator::generatePatch($id, $companyId);
?>
<?= breadcrumb([['label'=>'Vulnerabilities','url'=>base_url('pages/vulnerabilities/index.php')],['label'=>'#'.$id]]) ?>
<div class="page-header"><div><div class="eyebrow"><?= h($v['rule_id']) ?> · <?= h($v['project_name']) ?></div><h1><?= h($v['title']) ?></h1>
<div class="mt-8"><?= severity_badge($v['severity']) ?> <?= status_badge($v['status']) ?></div></div></div>
<div class="stepper">
<?php foreach (['open','confirmed','in_progress','fixed'] as $st): ?>
<div class="step <?= $v['status']===$st?'active':'' ?>"><?= str_replace('_',' ',$st) ?></div>
<?php endforeach; ?>
</div>
<div style="display:grid;grid-template-columns:2fr 1fr;gap:24px">
<div>
<div class="cerb-card mb-24"><div class="eyebrow">Details</div>
<p><strong>OWASP:</strong> <?= h($v['owasp_category']) ?> · <strong>CWE:</strong> <?= h($v['cwe_id']) ?></p>
<p><strong>Location:</strong> <span class="mono"><?= h($v['file_path']) ?>:<?= (int)$v['line_start'] ?></span></p>
<p class="text-muted"><?= h($v['description']) ?></p></div>
<div class="cerb-card mb-24"><div class="eyebrow">Vulnerable code</div>
<div class="code-block"><pre><div class="code-line vuln"><span class="ln"><?= (int)$v['line_start'] ?></span><span class="src"><?= h($v['code_snippet']) ?></span></div></pre></div></div>

<?php if ($aiPatch): ?>
<div class="cerb-card mb-24" style="border-color: var(--p-waypoint);">
    <div class="eyebrow" style="color: var(--p-waypoint); display: flex; align-items: center; gap: 8px;">
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 2v20M17 5H9.5a3.5 3.5 0 0 0 0 7h5a3.5 3.5 0 0 1 0 7H6"/></svg>
        AI Auto-Remediation Patch (<?= $aiPatch['confidence'] ?>% Confidence)
    </div>
    <p class="text-muted" style="font-size: 13px;">The SecureAIAssistant has generated a context-aware patch to remediate this vulnerability.</p>
    <div class="code-block" style="background: rgba(20, 184, 199, 0.05);">
        <pre style="color: var(--p-waypoint);"><?= h($aiPatch['diff']) ?></pre>
    </div>
    <div class="mt-16" style="display: flex; gap: 12px;">
        <button class="btn btn-secondary btn-sm" onclick="alert('Patch downloaded. Apply using: git apply patch.diff')">Download Patch</button>
        <button class="btn btn-secondary btn-sm" onclick="navigator.clipboard.writeText(`<?= str_replace('`', '\`', h($aiPatch['diff'])) ?>`);alert('Patch copied to clipboard')">Copy to Clipboard</button>
    </div>
</div>
<?php endif; ?>

<div class="cerb-card"><div class="eyebrow">Remediation Advice</div><p><?= h($v['remediation']) ?></p></div>
</div>
<div>
<div class="cerb-card"><div class="eyebrow">Update status</div>
<form method="post"><?= Auth::csrfField() ?>
<div class="field"><label>Status</label><select class="select" name="status"><?php foreach(VULN_STATUSES as $s): ?><option <?= $v['status']===$s?'selected':'' ?>><?= $s ?></option><?php endforeach; ?></select></div>
<button class="btn btn-primary btn-block">Save</button></form></div>
</div>
</div>

<?php require __DIR__ . '/../../includes/layout/footer.php'; ?>
