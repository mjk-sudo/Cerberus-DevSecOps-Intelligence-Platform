<?php
$page_title = 'Secrets';
require_once __DIR__ . '/../../core/Auth.php';
require_once __DIR__ . '/../../core/Database.php';
require_once __DIR__ . '/../../includes/components/components.php';
Auth::requireAuth();
require __DIR__ . '/../../includes/layout/header.php';
?>

<?php
require_once __DIR__ . '/../../core/AuditLogger.php';
$companyId = Auth::user()['company_id'] ?? 'nexgen';
$current_user = Auth::user();

if ($_SERVER['REQUEST_METHOD']==='POST' && Auth::verifyCSRF($_POST['csrf_token']??'')) {
  // Verify the secret belongs to the user's company before allowing revocation
  $secretId = (int)$_POST['id'];
  $secretCheck = Database::fetch("SELECT s.id FROM secret_findings s JOIN projects p ON p.id = s.project_id WHERE s.id = ? AND p.company_id = ?", [$secretId, $companyId]);
  
  if ($secretCheck) {
    Database::execute("UPDATE secret_findings SET status=? WHERE id=?", [$_POST['status'], $secretId]);
    AuditLogger::log($current_user['id'],'secret_revoked','secret',$secretId,[],'warning');
  }
}
$secrets = Database::fetchAll("SELECT s.*, p.name AS project_name FROM secret_findings s JOIN projects p ON p.id=s.project_id WHERE p.company_id = ? ORDER BY s.status='open' DESC, s.created_at DESC", [$companyId]);
?>
<div class="page-header"><div><div class="eyebrow">Security</div><h1>Secret findings</h1></div></div>
<div class="cerb-card mb-24" style="border-left:3px solid var(--sev-high)"><div class="eyebrow" style="color:var(--sev-high)">⚠ Active secret detection</div><p>These are actively detected secrets. Revoke immediately at the source. CERBERUS only ever stores masked values.</p></div>
<div class="cerb-card"><table class="cerb-table"><thead><tr><th>Type</th><th>Masked value</th><th>File</th><th>Line</th><th>Entropy</th><th>Project</th><th>Status</th><th></th></tr></thead><tbody>
<?php foreach($secrets as $s): ?><tr><td><span class="badge"><?= strtoupper(str_replace('_',' ',$s['secret_type'])) ?></span></td><td class="mono"><?= h($s['masked_value']) ?></td><td class="mono text-muted"><?= h($s['file_path']) ?></td><td><?= (int)$s['line_number'] ?></td><td class="mono"><?= h($s['entropy']) ?></td><td class="text-muted"><?= h($s['project_name']) ?></td><td><?= status_badge($s['status']) ?></td><td><?php if($s['status']==='open'): ?><form method="post" style="display:inline"><?= Auth::csrfField() ?><input type="hidden" name="id" value="<?= $s['id'] ?>"><input type="hidden" name="status" value="revoked"><button class="btn btn-sm btn-danger">Mark revoked</button></form><?php endif; ?></td></tr><?php endforeach; ?>
</tbody></table></div>

<?php require __DIR__ . '/../../includes/layout/footer.php'; ?>
