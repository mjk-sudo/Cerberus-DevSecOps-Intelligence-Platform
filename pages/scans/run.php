<?php
ini_set('display_errors', '1');
ini_set('display_startup_errors', '1');
error_reporting(E_ALL);

$page_title = 'Run scan';
require_once __DIR__ . '/../../core/Auth.php';
require_once __DIR__ . '/../../core/Database.php';
require_once __DIR__ . '/../../includes/components/components.php';
Auth::requireAuth();
$error_msg = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST' && Auth::verifyCSRF($_POST['csrf_token'] ?? '')) {
    require_once __DIR__ . '/../../core/Scanner.php';
    require_once __DIR__ . '/../../core/AuditLogger.php';
    
    $pid = (int)$_POST['project_id'];
    $formType = $_POST['form_type'] ?? 'code';
    $userId = Auth::user()['id'] ?? null;
    $companyId = Auth::user()['company_id'] ?? 'nexgen';
    $proj = Database::fetch("SELECT name, repository_url, language FROM projects WHERE id=? AND company_id=?", [$pid, $companyId]);

    if (!$proj) {
        $error_msg = 'Project not found.';
    } else {
        if ($formType === 'code') {
            $type = $_POST['type'] ?? 'sast';
            if (empty($proj['repository_url'])) {
                $error_msg = 'Project does not have a repository URL configured for code analysis.';
            } else {
                $sourcePath = $proj['repository_url'];
                $lang = !empty($proj['language']) ? $proj['language'] : 'java';
                AuditLogger::log($userId, 'scan_triggered', 'project', $pid, ['type' => $type]);
                
                if ($type === 'sast') $scan = Scanner::runSAST($pid, $sourcePath, $lang, $userId);
                elseif ($type === 'sca') $scan = Scanner::runSCA($pid, $sourcePath, $userId);
                elseif ($type === 'secrets') $scan = Scanner::detectSecrets($pid, $sourcePath, $userId);
                else { // Full Code Scan
                    $scan = Scanner::runSAST($pid, $sourcePath, $lang, $userId);
                    Scanner::runSCA($pid, $sourcePath, $userId);
                    Scanner::detectSecrets($pid, $sourcePath, $userId);
                }
            }
        } else { // DAST Scan
            $targetUrl = $_POST['target_url'] ?? $proj['repository_url'];
            if (empty($targetUrl) || !filter_var($targetUrl, FILTER_VALIDATE_URL)) {
                $error_msg = 'A valid Target URL is required for DAST scanning.';
            } else {
                AuditLogger::log($userId, 'scan_triggered', 'project', $pid, ['type' => 'dast', 'url' => $targetUrl]);
                $scan = Scanner::runDAST($pid, $targetUrl, $userId);
            }
        }
    }

    if (!empty($error_msg)) {
        // Handled below
    } elseif (isset($scan['error'])) {
        $error_msg = $scan['error'];
    } else {
        header('Location: ' . base_url('pages/scans/view.php?id=' . $scan['id']));
        exit;
    }
}

require __DIR__ . '/../../includes/layout/header.php';

try {
    $companyId = Auth::user()['company_id'] ?? 'nexgen';
    $projects = Database::fetchAll("SELECT id, name, repository_url FROM projects WHERE is_active=1 AND company_id=?", [$companyId]);
} catch (Throwable $e) {
    die('<div style="color:red;padding:20px;background:#111;">Fatal Error: ' . h($e->getMessage()) . '</div>');
}
$preselect = (int)($_GET['project'] ?? 0);
?>

<div class="page-header">
    <div>
        <div class="eyebrow">Security Center</div>
        <h1>Run New Scan</h1>
    </div>
</div>

<?php if (!empty($error_msg)): ?>
    <div style="background:rgba(224,56,117,0.1); border:1px solid rgba(224,56,117,0.3); color:var(--sev-critical); padding:16px; border-radius:8px; margin-bottom:24px;">
        <strong>Scan Failed:</strong> <?= h($error_msg) ?>
    </div>
<?php endif; ?>

<div class="bento">
    <!-- Card 1: Code Security -->
    <div class="cerb-card span-6">
        <div class="eyebrow">Static Analysis</div>
        <h3>Codebase Security</h3>
        <p class="text-muted" style="font-size: 14px; margin-bottom: 24px;">Analyze source code, dependencies, and secrets stored in the repository.</p>
        
        <form method="post">
            <?= Auth::csrfField() ?>
            <input type="hidden" name="form_type" value="code">
            
            <div class="field">
                <label>Select Project</label>
                <select class="select" name="project_id" required>
                    <?php foreach ($projects as $p): ?>
                        <option value="<?= $p['id'] ?>" <?= $preselect === (int)$p['id'] ? 'selected' : '' ?>><?= h($p['name']) ?></option>
                    <?php endforeach; ?>
                </select>
            </div>
            
            <div class="field">
                <label>Scan Strategy</label>
                <select class="select" name="type">
                    <option value="sast">SAST · Static Application Security Testing</option>
                    <option value="sca">SCA · Software Composition Analysis</option>
                    <option value="secrets">Secret Detection · Keys & Tokens</option>
                    <option value="full">Comprehensive Code Scan (All Above)</option>
                </select>
            </div>
            
            <div style="margin-top: 32px;">
                <button class="btn btn-primary btn-block">Start Code Scan</button>
            </div>
        </form>
    </div>

    <!-- Card 2: DAST Security -->
    <div class="cerb-card span-6">
        <div class="eyebrow">Dynamic Analysis</div>
        <h3>Active App Security (DAST)</h3>
        <p class="text-muted" style="font-size: 14px; margin-bottom: 24px;">Test the running application for misconfigured headers and web vulnerabilities.</p>
        
        <form method="post">
            <?= Auth::csrfField() ?>
            <input type="hidden" name="form_type" value="dast">
            
            <div class="field">
                <label>Select Project</label>
                <select class="select" name="project_id" id="dast_project_id" required onchange="updateDastUrl()">
                    <?php foreach ($projects as $p): ?>
                        <option value="<?= $p['id'] ?>" data-url="<?= h($p['repository_url']) ?>" <?= $preselect === (int)$p['id'] ? 'selected' : '' ?>><?= h($p['name']) ?></option>
                    <?php endforeach; ?>
                </select>
            </div>
            
            <div class="field">
                <label>Target URL</label>
                <input type="url" class="input" name="target_url" id="target_url" placeholder="https://example.com" required>
                <small class="text-subtle" style="display: block; margin-top: 4px;">Enter the live URL of the application to be scanned.</small>
            </div>
            
            <div style="margin-top: 32px;">
                <button class="btn btn-secondary btn-block" style="border-color: var(--accent-blue); color: var(--accent-blue);">Start DAST Scan</button>
            </div>
        </form>
    </div>
</div>

<script>
function updateDastUrl() {
    const select = document.getElementById('dast_project_id');
    const input = document.getElementById('target_url');
    const selected = select.options[select.selectedIndex];
    const url = selected.getAttribute('data-url');
    
    // Only pre-fill if it looks like a web URL
    if (url && (url.startsWith('http://') || url.startsWith('https://'))) {
        input.value = url;
    } else {
        input.value = '';
    }
}
document.addEventListener('DOMContentLoaded', updateDastUrl);
</script>

<?php require __DIR__ . '/../../includes/layout/footer.php'; ?>
