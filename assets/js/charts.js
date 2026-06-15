// charts.js — Chart.js dark-theme renderers (HashiCorp palette)
(function () {
  if (typeof Chart === 'undefined') return;
  const isLight = document.documentElement.getAttribute('data-theme') === 'light';
  Chart.defaults.color = isLight ? '#55527a' : '#b2b6bd';
  Chart.defaults.borderColor = isLight ? 'rgba(124,58,237,0.08)' : 'rgba(178,182,189,0.10)';
  Chart.defaults.font.family = 'Inter, system-ui, sans-serif';

  const C = { red:'#E03875', amber:'#F59E0B', blue:'#5e8eff', green:'#00CA8E', grey:'#656a76', purple:'#844FBA', teal:'#14B8C7', yellow:'#FFCF25', coral:'#F24C53' };

  window.renderBuildTrendChart = function (id, data) {
    const el = document.getElementById(id); if (!el) return;
    new Chart(el, {
      type: 'line',
      data: { labels: data.labels, datasets: [
        { label: 'Passed', data: data.passed, borderColor: C.green, backgroundColor: 'rgba(0,202,142,0.08)', fill: true, tension: 0.3 },
        { label: 'Failed', data: data.failed, borderColor: C.red,   backgroundColor: 'rgba(224,56,117,0.08)', fill: true, tension: 0.3 },
      ]},
      options: { responsive: true, maintainAspectRatio: false,
        plugins: { legend: { position: 'bottom', labels: { boxWidth: 8, boxHeight: 8 } } },
        scales: { x: { grid: { color: 'rgba(178,182,189,0.06)' } }, y: { grid: { color: 'rgba(178,182,189,0.06)' }, beginAtZero: true } } }
    });
  };

  window.renderSeverityChart = function (id, data) {
    const el = document.getElementById(id); if (!el) return;
    new Chart(el, {
      type: 'doughnut',
      data: { labels: ['Critical','High','Medium','Low','Info'],
              datasets: [{ data: [data.critical, data.high, data.medium, data.low, data.info],
                           backgroundColor: [C.red, C.amber, C.blue, C.green, C.grey],
                           borderColor: document.documentElement.getAttribute('data-theme') === 'light' ? '#ffffff' : '#0d1117',
                           borderWidth: 3 }] },
      options: { responsive: true, maintainAspectRatio: false, cutout: '65%',
                 plugins: { legend: { position: 'bottom', labels: { boxWidth: 8, boxHeight: 8 } } } }
    });
  };

  window.renderOwaspChart = function (id, data) {
    const el = document.getElementById(id); if (!el) return;
    new Chart(el, {
      type: 'bar',
      data: { labels: data.labels, datasets: [{ label: 'Findings', data: data.values, backgroundColor: C.purple }] },
      options: { responsive: true, maintainAspectRatio: false, indexAxis: 'y',
                 plugins: { legend: { display: false } },
                 scales: { x: { beginAtZero: true, grid: { color: 'rgba(178,182,189,0.06)' } }, y: { grid: { display: false } } } }
    });
  };

  window.renderScanActivityChart = function (id, data) {
    const el = document.getElementById(id); if (!el) return;
    new Chart(el, {
      type: 'bar',
      data: { labels: data.labels, datasets: [
        { label: 'SAST', data: data.sast, backgroundColor: C.purple },
        { label: 'SCA', data: data.sca, backgroundColor: C.yellow },
        { label: 'Secrets', data: data.secrets, backgroundColor: C.coral },
        { label: 'DAST', data: data.dast, backgroundColor: C.teal },
      ]},
      options: { responsive: true, maintainAspectRatio: false,
                 plugins: { legend: { position: 'bottom', labels: { boxWidth: 8, boxHeight: 8 } } },
                 scales: { x: { stacked: true, grid: { display: false } }, y: { stacked: true, beginAtZero: true, grid: { color: 'rgba(178,182,189,0.06)' } } } }
    });
  };
})();
