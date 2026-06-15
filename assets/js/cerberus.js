// cerberus.js — core helpers
(function () {
  'use strict';

  window.toggleSidebar = function () {
    document.querySelector('.sidebar')?.classList.toggle('open');
  };

  window.showToast = function (message, type = 'success', duration = 4000) {
    let c = document.querySelector('.toast-container');
    if (!c) { c = document.createElement('div'); c.className = 'toast-container'; document.body.appendChild(c); }
    const t = document.createElement('div');
    t.className = 'toast ' + type;
    t.textContent = message;
    c.appendChild(t);
    setTimeout(() => { t.style.opacity = '0'; t.style.transform = 'translateX(20px)'; setTimeout(() => t.remove(), 220); }, duration);
  };

  window.cerberusConfirm = function (message, onConfirm) {
    if (window.confirm(message)) onConfirm();
  };

  window.cerberusAjax = async function (url, method = 'GET', data = null) {
    const opts = { method, headers: { 'X-Requested-With': 'XMLHttpRequest' } };
    if (data) {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(data);
    }
    const r = await fetch(url, opts);
    return r.json();
  };

  window.copyToClipboard = function (text) {
    navigator.clipboard.writeText(text).then(() => showToast('Copied to clipboard', 'success', 2000));
  };

  window.formatNumber = function (n) {
    return Number(n).toLocaleString();
  };

  window.formatDuration = function (sec) {
    sec = Number(sec) || 0;
    const h = Math.floor(sec / 3600);
    const m = Math.floor((sec % 3600) / 60);
    const s = sec % 60;
    return (h ? h + 'h ' : '') + (m || h ? m + 'm ' : '') + s + 's';
  };

  window.startAutoRefresh = function (intervalMs, callback) {
    setInterval(callback, intervalMs);
  };

  window.updateClock = function () {
    const el = document.getElementById('topbar-clock');
    if (el) {
      const d = new Date();
      el.textContent = d.toLocaleTimeString('en-US', { hour12: false });
    }
  };
  setInterval(window.updateClock, 1000);
  document.addEventListener('DOMContentLoaded', window.updateClock);

  // Render score gauges marked with [data-score]
  window.renderGauges = function() {
    document.querySelectorAll('[data-score]').forEach(el => {
      if (el.querySelector('svg')) return;
      const score = Math.max(0, Math.min(100, parseFloat(el.dataset.score) || 0));
      const size = parseInt(el.dataset.size || '120', 10);
      const r = (size - 16) / 2;
      const c = 2 * Math.PI * r;
      const offset = c * (1 - score / 100);
      const color = score >= 75 ? '#00CA8E' : score >= 50 ? '#F59E0B' : '#E03875';
      const isLight = document.documentElement.getAttribute('data-theme') === 'light';
      const trackColor = isLight ? '#dfe2ec' : '#21262d';
      el.innerHTML = `<svg width="${size}" height="${size}" viewBox="0 0 ${size} ${size}" style="display:block;flex-shrink:0">
          <circle cx="${size/2}" cy="${size/2}" r="${r}" fill="none" stroke="${trackColor}" stroke-width="8"/>
          <circle cx="${size/2}" cy="${size/2}" r="${r}" fill="none" stroke="${color}" stroke-width="8"
                  stroke-dasharray="${c}" stroke-dashoffset="${offset}" stroke-linecap="round"
                  transform="rotate(-90 ${size/2} ${size/2})"/>
        </svg>
        <div class="score-text"><div class="score-num" style="color:${color}">${Math.round(score)}</div><div class="score-label">Score</div></div>`;
    });
  }
  document.addEventListener('DOMContentLoaded', window.renderGauges);
})();
