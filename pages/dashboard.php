<?php
// pages/dashboard.php — display errors temporarily
ini_set('display_errors', '1');
ini_set('display_startup_errors', '1');
error_reporting(E_ALL);

$page_title = 'Dashboard';
require_once __DIR__ . '/../core/Auth.php';
require_once __DIR__ . '/../core/Database.php';
require_once __DIR__ . '/../core/ThreatCorrelationEngine.php';
require_once __DIR__ . '/../core/AttackPathPredictor.php';
require_once __DIR__ . '/../core/FalsePositiveReducer.php';
require_once __DIR__ . '/../includes/components/components.php';
Auth::requireAuth();

$companyId = Auth::user()['company_id'] ?? 'nexgen';

$stats = [
  'projects' => Database::fetch("SELECT COUNT(*) c FROM projects WHERE is_active=1 AND company_id=?", [$companyId])['c'] ?? 0,
  'active_builds' => Database::fetch("SELECT COUNT(*) c FROM builds b JOIN projects p ON p.id=b.project_id WHERE b.status='running' AND p.company_id=?", [$companyId])['c'] ?? 0,
  'open_vulns' => Database::fetch("SELECT COUNT(*) c FROM vulnerabilities v JOIN projects p ON p.id=v.project_id WHERE v.status IN('open','confirmed','in_progress') AND p.company_id=?", [$companyId])['c'] ?? 0,
  'avg_score' => round((float)(Database::fetch("SELECT AVG(security_score) s FROM projects WHERE is_active=1 AND company_id=?", [$companyId])['s'] ?? 0), 1),
  'critical' => Database::fetch("SELECT COUNT(*) c FROM vulnerabilities v JOIN projects p ON p.id=v.project_id WHERE v.severity='critical' AND v.status IN('open','confirmed','in_progress') AND p.company_id=?", [$companyId])['c'] ?? 0,
  'blocked' => Database::fetch("SELECT COUNT(*) c FROM builds b JOIN projects p ON p.id=b.project_id WHERE b.gate_status='blocked' AND p.company_id=?", [$companyId])['c'] ?? 0,
  'secrets' => Database::fetch("SELECT COUNT(*) c FROM secret_findings s JOIN projects p ON p.id=s.project_id WHERE s.status='open' AND p.company_id=?", [$companyId])['c'] ?? 0,
  'active_incidents' => count(ThreatCorrelationEngine::getActiveIncidents($companyId, 100)),
  'fp_confidence' => FalsePositiveReducer::getAverageConfidence($companyId),
];
$severityCounts = Database::fetch("SELECT
    SUM(v.severity='critical') critical, SUM(v.severity='high') high,
    SUM(v.severity='medium') medium, SUM(v.severity='low') low, SUM(v.severity='info') info
  FROM vulnerabilities v JOIN projects p ON p.id=v.project_id WHERE v.status IN('open','confirmed','in_progress') AND p.company_id=?", [$companyId]) ?: [];

$recent_builds = Database::fetchAll("SELECT b.*, p.name AS project_name FROM builds b JOIN projects p ON p.id=b.project_id WHERE p.company_id=? ORDER BY b.created_at DESC LIMIT 10", [$companyId]);
$recent_critical = Database::fetchAll("SELECT v.*, p.name AS project_name FROM vulnerabilities v JOIN projects p ON p.id=v.project_id WHERE v.severity='critical' AND v.status IN('open','confirmed') AND p.company_id=? ORDER BY v.created_at DESC LIMIT 5", [$companyId]);

// 30-day build trend
$trend = Database::fetchAll("SELECT DATE(b.created_at) d, SUM(b.status='passed') passed, SUM(b.status='failed' OR b.status='blocked') failed FROM builds b JOIN projects p ON p.id=b.project_id WHERE b.created_at >= DATE_SUB(NOW(), INTERVAL 30 DAY) AND p.company_id=? GROUP BY DATE(b.created_at) ORDER BY d", [$companyId]);

// OWASP coverage
$owasp = Database::fetchAll("SELECT v.owasp_category cat, COUNT(*) c, MAX(v.severity='critical') has_crit, MAX(v.severity='high') has_high FROM vulnerabilities v JOIN projects p ON p.id=v.project_id WHERE v.owasp_category IS NOT NULL AND p.company_id=? GROUP BY v.owasp_category", [$companyId]);
$owaspMap = [];
foreach ($owasp as $r) $owaspMap[$r['cat']] = $r;

// Advanced Features Data
$activeIncidents = ThreatCorrelationEngine::getActiveIncidents($companyId, 5);
$topPaths = AttackPathPredictor::getTopPaths($companyId, 5);

require __DIR__ . '/../includes/layout/header.php';
?>
<div class="page-header">
  <div>
    <div class="eyebrow">Overview</div>
    <h1>Security Posture <span id="live-indicator" class="pulse-dot" style="display:inline-block; margin-left: 10px;" title="Live Monitoring Active"></span><small id="last-updated-text" style="font-size: 14px; font-weight: normal; color: var(--ink-muted); margin-left: 10px;"></small></h1>
  </div>
</div>

<div class="stat-grid">
  <div class="stat-card"><div class="stat-label">Total Projects</div><div class="stat-value" id="stat-projects"><?= $stats['projects'] ?></div></div>
  <div class="stat-card"><div class="stat-label">Active Builds</div><div class="stat-value flex gap-12" style="align-items:center" id="stat-builds"><?= $stats['active_builds'] ?></div></div>
  <div class="stat-card"><div class="stat-label">Open Vulnerabilities</div><div class="stat-value" id="stat-vulns"><?= number_format($stats['open_vulns']) ?></div></div>
  <div class="stat-card"><div class="stat-label">Avg Security Score</div><div class="stat-value" id="stat-score"><?= $stats['avg_score'] ?><span style="font-size:18px;color:var(--ink-muted)">/100</span></div></div>
</div>

<div class="stat-grid" style="grid-template-columns:repeat(3,1fr)">
  <div class="stat-card accent-critical"><div class="stat-label">Critical Vulnerabilities</div><div class="stat-value" id="stat-critical"><?= $stats['critical'] ?></div></div>
  <div class="stat-card"><div class="stat-label">Blocked Pipelines</div><div class="stat-value" id="stat-blocked"><?= $stats['blocked'] ?></div></div>
  <div class="stat-card accent-warning"><div class="stat-label">Secrets Detected</div><div class="stat-value" id="stat-secrets"><?= $stats['secrets'] ?></div></div>
</div>

<div class="stat-grid" style="grid-template-columns:repeat(2,1fr); margin-top:16px;">
  <div class="stat-card <?= $stats['active_incidents'] > 0 ? 'accent-critical' : '' ?>"><div class="stat-label">Active Threat Incidents</div><div class="stat-value" id="stat-incidents"><?= $stats['active_incidents'] ?></div></div>
  <div class="stat-card"><div class="stat-label">AI Analysis Confidence</div><div class="stat-value" id="stat-confidence"><?= $stats['fp_confidence'] ?>%</div></div>
</div>

<div class="bento mt-32">
  <div class="cerb-card span-8 chart-card">
    <div class="eyebrow">Build trend</div>
    <h4>Pass / Fail over 30 days</h4>
    <canvas id="buildTrend"></canvas>
  </div>
  <div class="cerb-card span-4 chart-card">
    <div class="eyebrow">Severity</div>
    <h4>Open findings</h4>
    <canvas id="severity"></canvas>
  </div>
</div>

<div class="dash-section">
  <div class="section-head"><div><div class="eyebrow">OWASP Top 10 (2021)</div><h3>Coverage</h3></div></div>
  <div class="owasp-grid">
    <?php foreach (OWASP_CATEGORIES as $code => $name):
      $r = $owaspMap[$code] ?? null;
      $cls = !$r ? 'clean' : ((int)$r['has_crit'] ? 'has-critical' : ((int)$r['has_high'] ? 'has-high' : ''));
    ?>
      <div class="owasp-cell <?= $cls ?>">
        <div class="code"><?= h($code) ?></div>
        <div class="name"><?= h($name) ?></div>
        <div class="count"><?= $r ? (int)$r['c'] . ' findings' : 'Clean' ?></div>
      </div>
    <?php endforeach; ?>
  </div>
</div>

<div class="bento mt-32">
  <div class="cerb-card span-6">
    <div class="eyebrow">Recent</div>
    <h4>Latest builds</h4>
    <table class="cerb-table compact recent-builds">
      <thead><tr><th>Project</th><th>Status</th><th>Gate</th><th>Commit</th><th>When</th></tr></thead>
      <tbody>
        <?php foreach ($recent_builds as $b): ?>
          <tr>
            <td><a href="<?= base_url('pages/projects/view.php?id=' . $b['project_id']) ?>"><?= h($b['project_name']) ?></a></td>
            <td><?= status_badge($b['status']) ?></td>
            <td><?= status_badge($b['gate_status']) ?></td>
            <td class="commit"><?= h(substr($b['commit_hash'] ?? '', 0, 7)) ?></td>
            <td class="text-muted"><?= h($b['created_at']) ?></td>
          </tr>
        <?php endforeach; ?>
      </tbody>
    </table>
  </div>
  <div class="cerb-card span-6">
    <div class="eyebrow">Critical</div>
    <h4>Recent critical findings</h4>
    <table class="cerb-table compact">
      <thead><tr><th>Title</th><th>CWE</th><th>Project</th><th>File</th></tr></thead>
      <tbody>
        <?php foreach ($recent_critical as $v): ?>
          <tr class="row-critical">
            <td><a href="<?= base_url('pages/vulnerabilities/view.php?id=' . $v['id']) ?>"><?= h($v['title']) ?></a></td>
            <td class="mono"><?= h($v['cwe_id']) ?></td>
            <td class="text-muted"><?= h($v['project_name']) ?></td>
            <td class="mono text-muted"><?= h(basename($v['file_path'] ?? '')) ?></td>
          </tr>
        <?php endforeach; ?>
      </tbody>
    </table>
  </div>
</div>

<div class="bento mt-32">
  <div class="cerb-card span-6">
    <div class="flex-between">
      <div>
        <div class="eyebrow">Threat Intelligence</div>
        <h4>Active Threat Incidents</h4>
      </div>
      <a href="<?= base_url('pages/threat-incidents/index.php') ?>" class="btn btn-secondary btn-sm">View All</a>
    </div>
    <table class="cerb-table compact mt-16">
      <thead><tr><th>Incident</th><th>Severity</th><th>Confidence</th></tr></thead>
      <tbody>
        <?php foreach ($activeIncidents as $inc): ?>
          <tr>
            <td><a href="<?= base_url('pages/threat-incidents/index.php?id='.$inc['id']) ?>" style="font-weight:600;"><?= h($inc['incident_type']) ?></a><br><small class="text-muted"><?= h($inc['project_name']) ?></small></td>
            <td><?= severity_badge($inc['severity']) ?></td>
            <td><?= $inc['confidence_score'] ?>%</td>
          </tr>
        <?php endforeach; ?>
        <?php if (empty($activeIncidents)): ?>
          <tr><td colspan="3" class="text-muted text-center" style="padding:24px;">No active incidents.</td></tr>
        <?php endif; ?>
      </tbody>
    </table>
  </div>
  
  <div class="cerb-card span-6">
    <div class="flex-between">
      <div>
        <div class="eyebrow">Attack Surface</div>
        <h4>Top Predicted Attack Paths</h4>
      </div>
      <a href="<?= base_url('pages/attack-paths/index.php') ?>" class="btn btn-secondary btn-sm">Analyze Paths</a>
    </div>
    <div style="display:flex;flex-direction:column;gap:12px;margin-top:16px;">
      <?php foreach ($topPaths as $path): ?>
        <a href="<?= base_url('pages/attack-paths/index.php?project_id='.$path['project_id']) ?>" style="display:block;padding:12px;background:var(--surface-2);border-radius:var(--radius-md);border:1px solid var(--hairline);text-decoration:none;">
          <div class="flex-between">
            <span style="font-size:13px;font-weight:600;color:var(--ink)"><?= h($path['vuln_title']) ?></span>
            <span class="badge badge-info" style="font-size:11px"><?= $path['confidence'] ?>% Confidence</span>
          </div>
          <div style="font-size:12px;color:var(--ink-muted);margin-top:6px;">
            Target: <?= h($path['project_name']) ?>
          </div>
        </a>
      <?php endforeach; ?>
      <?php if (empty($topPaths)): ?>
          <div class="text-muted text-center" style="padding:24px;">No attack paths predicted.</div>
      <?php endif; ?>
    </div>
  </div>
</div>

<script>
document.addEventListener('DOMContentLoaded', () => {
  renderBuildTrendChart('buildTrend', {
    labels: <?= json_encode(array_column($trend, 'd')) ?>,
    passed: <?= json_encode(array_map('intval', array_column($trend, 'passed'))) ?>,
    failed: <?= json_encode(array_map('intval', array_column($trend, 'failed'))) ?>
  });
  renderSeverityChart('severity', {
    critical: <?= (int)($severityCounts['critical'] ?? 0) ?>, high: <?= (int)($severityCounts['high'] ?? 0) ?>,
    medium: <?= (int)($severityCounts['medium'] ?? 0) ?>, low: <?= (int)($severityCounts['low'] ?? 0) ?>,
    info: <?= (int)($severityCounts['info'] ?? 0) ?>
  });
  setInterval(async () => {
    try {
      let res = await fetch('<?= base_url('api/dashboard_stats.php') ?>');
      let data = await res.json();
      document.getElementById('stat-projects').innerText = data.projects;
      document.getElementById('stat-builds').innerText = data.active_builds;
      document.getElementById('stat-vulns').innerText = data.open_vulns;
      document.getElementById('stat-score').innerHTML = data.avg_score + '<span style="font-size:18px;color:var(--ink-muted)">/100</span>';
      document.getElementById('stat-critical').innerText = data.critical;
      document.getElementById('stat-blocked').innerText = data.blocked;
      document.getElementById('stat-secrets').innerText = data.secrets;
      let lu = document.getElementById('last-updated-text');
      if (lu) lu.innerText = 'Last updated: ' + data.last_updated;
    } catch (e) { console.error('Polling error', e); }
  }, 30000);
});
</script>
<?php require __DIR__ . '/../includes/layout/footer.php'; ?>
