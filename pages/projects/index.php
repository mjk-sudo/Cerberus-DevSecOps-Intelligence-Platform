<?php
$page_title = 'Projects';
require_once __DIR__ . '/../../core/Auth.php';
require_once __DIR__ . '/../../core/Database.php';
require_once __DIR__ . '/../../includes/components/components.php';
Auth::requireAuth();
require __DIR__ . '/../../includes/layout/header.php';
?>

<?php
// Ensure projects table supports multi-tenancy
try { Database::execute("ALTER TABLE projects ADD COLUMN company_id VARCHAR(100) DEFAULT 'nexgen'"); } catch (Exception $e) {}

$q = trim($_GET['q'] ?? '');
$lang = $_GET['lang'] ?? '';
$risk = $_GET['risk'] ?? '';
$companyId = Auth::user()['company_id'] ?? 'nexgen';

$where = ['is_active=1', 'company_id = ?']; 
$params = [$companyId];

if ($q) { $where[] = '(name LIKE ? OR description LIKE ?)'; $params[] = "%$q%"; $params[] = "%$q%"; }
if ($lang) { $where[] = 'language = ?'; $params[] = $lang; }
if ($risk) { $where[] = 'risk_level = ?'; $params[] = $risk; }
$projects = Database::fetchAll("SELECT * FROM projects WHERE " . implode(' AND ', $where) . " ORDER BY created_at DESC", $params);
?>
<div class="page-header">
  <div><div class="eyebrow">Pipeline</div><h1>Projects</h1></div>
  <div class="actions"><a class="btn btn-primary" href="<?= base_url('pages/projects/create.php') ?>">New project</a></div>
</div>
<form class="filter-bar" method="get">
  <div class="field"><label>Search</label><input class="input" name="q" value="<?= h($q) ?>" placeholder="Project name or description"></div>
  <div class="field"><label>Language</label><select class="select" name="lang"><option value="">All</option><?php foreach(['java','php','python','javascript','go','mixed'] as $l): ?><option <?= $lang===$l?'selected':'' ?>><?= $l ?></option><?php endforeach; ?></select></div>
  <div class="field"><label>Risk</label><select class="select" name="risk"><option value="">All</option><?php foreach(['critical','high','medium','low'] as $r): ?><option <?= $risk===$r?'selected':'' ?>><?= $r ?></option><?php endforeach; ?></select></div>
  <button class="btn btn-secondary">Filter</button>
</form>
<div class="proj-grid">
<?php foreach ($projects as $p): ?>
  <div class="proj-card">
    <h4><a href="<?= base_url('pages/projects/view.php?id=' . $p['id']) ?>" style="color:inherit;text-decoration:none"><?= h($p['name']) ?></a></h4>
    <div class="text-muted" style="font-size:13px"><?= h(mb_strimwidth($p['description'] ?? '', 0, 90, '…')) ?></div>
    <div class="meta">
      <span class="badge"><?= h(strtoupper($p['language'])) ?></span>
      <span class="badge badge-<?= $p['risk_level']==='critical'?'critical':($p['risk_level']==='high'?'high':($p['risk_level']==='medium'?'medium':'low')) ?>"><?= h(strtoupper($p['risk_level'])) ?></span>
    </div>
    <div class="score-row mt-16"><?= score_gauge((float)$p['security_score'], 80) ?>
      <div class="text-muted" style="font-size:12px;line-height:1.6">
        Score <?= number_format((float)$p['security_score'],1) ?>/100<br>
        <a href="<?= base_url('pages/scans/run.php?project=' . $p['id']) ?>">Scan now →</a>
      </div>
    </div>
  </div>
<?php endforeach; ?>
<?php if (!$projects) echo empty_state('No projects', 'Create your first project to get started.', 'New project', base_url('pages/projects/create.php')); ?>
</div>

<?php require __DIR__ . '/../../includes/layout/footer.php'; ?>
