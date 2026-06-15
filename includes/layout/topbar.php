<?php
// includes/layout/topbar.php
require_once __DIR__ . '/../../core/Notification.php';
$unread = Notification::unreadCount((int)$current_user['id']);
?>
<header class="topbar">
  <button class="sidebar-toggle" id="sidebar-toggle" aria-label="Open navigation menu">
    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><line x1="3" y1="6" x2="21" y2="6"></line><line x1="3" y1="12" x2="21" y2="12"></line><line x1="3" y1="18" x2="21" y2="18"></line></svg>
  </button>
  <div class="topbar-title"><?= h($page_title ?? 'Dashboard') ?></div>
  <div class="topbar-spacer"></div>
  <div class="topbar-clock" id="topbar-clock">--:--:--</div>
  <button class="theme-toggle" id="theme-toggle" title="Toggle light/dark theme" aria-label="Toggle theme">
    <span id="theme-icon-sun" style="display:flex;align-items:center;justify-content:center">
      <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="5"></circle><line x1="12" y1="1" x2="12" y2="3"></line><line x1="12" y1="21" x2="12" y2="23"></line><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"></line><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"></line><line x1="1" y1="12" x2="3" y2="12"></line><line x1="21" y1="12" x2="23" y2="12"></line><line x1="4.22" y1="19.78" x2="5.64" y2="18.36"></line><line x1="18.36" y1="5.64" x2="19.78" y2="4.22"></line></svg>
    </span>
    <span id="theme-icon-moon" style="display:none;align-items:center;justify-content:center">
      <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"></path></svg>
    </span>
  </button>
  <a href="<?= base_url('pages/notifications/index.php') ?>" class="topbar-bell" title="Notifications">
    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9M13.73 21a2 2 0 0 1-3.46 0"/></svg>
    <?php if ($unread > 0): ?><span class="bell-count"><?= $unread > 99 ? '99+' : $unread ?></span><?php endif; ?>
  </a>
  <div class="avatar" title="<?= h($current_user['full_name']) ?>"><?= h($current_user['avatar_initials']) ?></div>
</header>
<script>
(function(){
  var t = localStorage.getItem('cerberus-theme') || 'dark';
  document.documentElement.setAttribute('data-theme', t);
  applyIcon(t);

  document.getElementById('theme-toggle').addEventListener('click', function(){
    t = (t === 'dark') ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', t);
    localStorage.setItem('cerberus-theme', t);
    applyIcon(t);
    // Re-render score gauges with correct track color for new theme
    document.querySelectorAll('[data-score]').forEach(function(el){ el.innerHTML = ''; });
    if (typeof renderGauges === 'function') renderGauges();
    else { var evt = new Event('DOMContentLoaded'); document.dispatchEvent(evt); }
  });

  function applyIcon(theme) {
    var sun = document.getElementById('theme-icon-sun');
    var moon = document.getElementById('theme-icon-moon');
    if (theme === 'dark') {
      sun.style.display = 'flex';
      moon.style.display = 'none';
    } else {
      sun.style.display = 'none';
      moon.style.display = 'flex';
    }
  }
  // Mobile sidebar drawer toggle
  var sidebarToggle = document.getElementById('sidebar-toggle');
  var sidebar = document.querySelector('.sidebar');
  var sidebarOverlay = document.getElementById('sidebar-overlay');
  if (sidebarToggle && sidebar) {
    sidebarToggle.addEventListener('click', function() {
      sidebar.classList.toggle('open');
      if (sidebarOverlay) sidebarOverlay.classList.toggle('active');
      document.body.style.overflow = sidebar.classList.contains('open') ? 'hidden' : '';
    });
    if (sidebarOverlay) {
      sidebarOverlay.addEventListener('click', function() {
        sidebar.classList.remove('open');
        sidebarOverlay.classList.remove('active');
        document.body.style.overflow = '';
      });
    }
    sidebar.querySelectorAll('.nav-item').forEach(function(link) {
      link.addEventListener('click', function() {
        if (window.innerWidth <= 768) {
          sidebar.classList.remove('open');
          if (sidebarOverlay) sidebarOverlay.classList.remove('active');
          document.body.style.overflow = '';
        }
      });
    });
  }
})();
</script>
