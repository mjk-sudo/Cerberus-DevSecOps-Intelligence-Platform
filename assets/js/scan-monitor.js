// scan-monitor.js — polls scan status and updates progress UI
(function () {
  document.addEventListener('DOMContentLoaded', () => {
    const monitor = document.getElementById('scan-monitor');
    if (!monitor) return;
    const scanId = monitor.dataset.scanId;
    const fill = monitor.querySelector('.cerb-progress .fill');
    const status = monitor.querySelector('.scan-status');
    const counter = monitor.querySelector('.scan-counter');

    let progress = 0;
    const tick = async () => {
      try {
        const res = await fetch('/cerberus/api/scan_status.php?id=' + encodeURIComponent(scanId));
        const data = await res.json();
        if (data.status === 'completed') {
          fill.style.width = '100%';
          status.textContent = 'Completed';
          if (data.redirect) setTimeout(() => location.href = data.redirect, 600);
          return;
        }
        progress = Math.min(95, progress + Math.random() * 12);
        fill.style.width = progress + '%';
        if (counter) counter.textContent = `Scanning files… ${Math.floor(progress)}%`;
        setTimeout(tick, 1200);
      } catch (e) { setTimeout(tick, 2000); }
    };
    tick();
  });
})();
