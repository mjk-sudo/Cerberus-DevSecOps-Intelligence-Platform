<?php
// includes/layout/sidebar.php
$role = $current_user['role'] ?? 'viewer';
$is_admin = $role === 'admin';
$cur = $_SERVER['SCRIPT_NAME'] ?? '';
function nav_active($needle) { global $cur; return str_contains($cur, $needle) ? 'active' : ''; }
?>
<aside class="sidebar">
  <div class="brand">
    <div class="brand-mark"><?php readfile(__DIR__ . '/../../assets/img/cerberus-logo.svg'); ?></div>
    <div class="brand-text">CERBERUS</div>
  </div>
  <nav>
    <a class="nav-item <?= nav_active('dashboard') ?>" href="<?= base_url('pages/dashboard.php') ?>">Dashboard</a>

    <div class="nav-group-label">Pipeline</div>
    <a class="nav-item <?= nav_active('/projects/') ?>" href="<?= base_url('pages/projects/index.php') ?>">Projects</a>
    <a class="nav-item <?= nav_active('/pipelines/') ?>" href="<?= base_url('pages/pipelines/index.php') ?>">Pipelines</a>
    <a class="nav-item <?= nav_active('/builds/') ?>" href="<?= base_url('pages/builds/index.php') ?>">Builds</a>

    <div class="nav-group-label">Security</div>
    <a class="nav-item <?= nav_active('/scans/') ?>" href="<?= base_url('pages/scans/index.php') ?>">Scan Center</a>
    <a class="nav-item <?= nav_active('/vulnerabilities/') ?>" href="<?= base_url('pages/vulnerabilities/index.php') ?>">Vulnerabilities</a>
    <a class="nav-item <?= nav_active('/dependencies/') ?>" href="<?= base_url('pages/dependencies/index.php') ?>">Dependencies</a>
    <a class="nav-item <?= nav_active('/secrets/') ?>" href="<?= base_url('pages/secrets/index.php') ?>">Secrets</a>
    <a class="nav-item <?= nav_active('/policies/') ?>" href="<?= base_url('pages/policies/index.php') ?>">Policy Engine</a>
    <a class="nav-item <?= nav_active('/attack-replay/') ?>" href="<?= base_url('pages/attack-replay/index.php') ?>">Attack Replay</a>

    <div class="nav-group-label">Intelligence</div>
    <a class="nav-item <?= nav_active('/advisor/index') ?>" href="<?= base_url('pages/advisor/index.php') ?>">Security Advisor</a>
    <a class="nav-item <?= nav_active('/ai-assistant/') ?>" href="<?= base_url('pages/ai-assistant/index.php') ?>">Cerberus AI</a>
    <a class="nav-item <?= nav_active('/advisor/risk') ?>" href="<?= base_url('pages/advisor/risk-map.php') ?>">Risk Map</a>
    <a class="nav-item <?= nav_active('/advisor/anomal') ?>" href="<?= base_url('pages/advisor/anomalies.php') ?>">Anomaly Detection</a>
    <a class="nav-item <?= nav_active('/attack-paths/') ?>" href="<?= base_url('pages/attack-paths/index.php') ?>">Attack Paths</a>
    <a class="nav-item <?= nav_active('/threat-incidents/') ?>" href="<?= base_url('pages/threat-incidents/index.php') ?>">Threat Incidents</a>

    <div class="nav-group-label">Platform</div>
    <a class="nav-item <?= nav_active('/reports/') ?>" href="<?= base_url('pages/reports/index.php') ?>">Reports</a>
    <a class="nav-item <?= nav_active('/api-docs/') ?>" href="<?= base_url('pages/api-docs/index.php') ?>">API Documentation</a>
    <a class="nav-item <?= nav_active('/notifications/') ?>" href="<?= base_url('pages/notifications/index.php') ?>">Notifications</a>
    <?php if ($is_admin): ?>
      <a class="nav-item <?= nav_active('/audit/') ?>" href="<?= base_url('pages/audit/index.php') ?>">Audit Log</a>
      <a class="nav-item <?= nav_active('/users/') ?>" href="<?= base_url('pages/users/index.php') ?>">Users</a>
    <?php endif; ?>
  </nav>
  <div class="sidebar-footer">
    <div class="user-chip">
      <div class="avatar"><?= h($current_user['avatar_initials'] ?? '?') ?></div>
      <div>
        <div style="font-size:13px;font-weight:600"><?= h($current_user['username']) ?></div>
        <div style="font-size:11px;color:var(--ink-subtle)"><?= h(str_replace('_', ' ', $current_user['role'])) ?></div>
      </div>
    </div>
    <div style="display:flex;gap:8px;margin-top:12px">
      <a class="btn btn-ghost btn-sm" style="flex:1" href="<?= base_url('pages/profile/index.php') ?>">Profile</a>
      <a class="btn btn-secondary btn-sm" style="flex:1" href="<?= base_url('logout.php') ?>">Logout</a>
    </div>
  </div>
</aside>
<div class="sidebar-overlay" id="sidebar-overlay"></div>
