// assets/js/attack-paths.js
class AttackPathVisualizer {
    constructor(containerId) {
        this.containerId = containerId;
        this.container = document.getElementById(containerId);
    }
    
    renderPaths(paths) {
        if (!this.container) return;
        this.container.innerHTML = '';
        
        if (!paths || paths.length === 0) {
            this.container.innerHTML = `<div class="empty"><h4>No Attack Paths Found</h4><p>No valid exploit chains predicted.</p></div>`;
            return;
        }
        
        paths.forEach((path, idx) => {
            const card = document.createElement('div');
            card.className = 'cerb-card mb-24';
            
            let stepsHtml = '';
            path.chain.forEach((step, i) => {
                const arrow = i > 0 ? ' <span style="color:var(--ink-muted)">→</span> ' : '';
                stepsHtml += `${arrow}<span class="badge badge-info">${step.stage}</span>`;
            });
            
            card.innerHTML = `
                <div class="flex-between mb-16">
                    <div>
                        <div class="eyebrow">Path #${idx+1}</div>
                        <h4>${path.vuln_title || 'Initial Compromise'}</h4>
                    </div>
                    <div class="text-right">
                        <div class="confidence-badge confidence-high">
                            <span class="score">${path.confidence}%</span>
                            <span class="label text-muted" style="margin-left:6px;font-size:11px">Confidence</span>
                        </div>
                    </div>
                </div>
                <div class="mb-16" style="padding:16px;background:var(--surface-2);border-radius:var(--radius-md);border:1px solid var(--hairline)">
                    <div class="eyebrow">Exploit Chain</div>
                    <div class="flex" style="flex-wrap:wrap;gap:8px;align-items:center;">
                        ${stepsHtml}
                    </div>
                </div>
                <div class="flex-between">
                    <div class="text-muted" style="font-size:13px">
                        <strong>Impact:</strong> ${path.impact.label}
                    </div>
                    <a href="../vulnerabilities/view.php?id=${path.vuln_id}" class="btn btn-secondary btn-sm">View Root Cause</a>
                </div>
            `;
            
            this.container.appendChild(card);
        });
    }
}
