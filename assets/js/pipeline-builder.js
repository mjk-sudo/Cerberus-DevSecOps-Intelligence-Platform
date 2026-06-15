// pipeline-builder.js — minimal drag-to-reorder stage builder
(function () {
  document.addEventListener('DOMContentLoaded', () => {
    const canvas = document.getElementById('pipeline-canvas');
    if (!canvas) return;
    let dragged = null;

    document.querySelectorAll('.stage-palette [data-stage-type]').forEach(p => {
      p.draggable = true;
      p.addEventListener('dragstart', e => { dragged = { type: p.dataset.stageType, name: p.textContent.trim() }; });
    });

    canvas.addEventListener('dragover', e => e.preventDefault());
    canvas.addEventListener('drop', e => {
      e.preventDefault();
      if (!dragged) return;
      const chip = document.createElement('div');
      chip.className = 'stage-chip';
      chip.dataset.stageType = dragged.type;
      chip.innerHTML = `<span class="dot"></span> ${dragged.name} <button type="button" onclick="this.parentElement.remove()" style="background:none;border:none;color:#8b949e;cursor:pointer">×</button>`;
      canvas.appendChild(chip);
    });

    const form = document.getElementById('pipeline-form');
    if (form) form.addEventListener('submit', e => {
      const stages = Array.from(canvas.querySelectorAll('[data-stage-type]')).map(c => ({ type: c.dataset.stageType, name: c.firstChild.nextSibling?.textContent?.trim() || c.dataset.stageType }));
      document.getElementById('stages-input').value = JSON.stringify(stages);
    });
  });
})();
