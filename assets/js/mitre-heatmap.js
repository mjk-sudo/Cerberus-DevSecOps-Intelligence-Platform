// assets/js/mitre-heatmap.js
class MitreHeatmap {
    constructor(containerId) {
        this.container = document.getElementById(containerId);
    }
    
    render(heatmapData) {
        if (!this.container) return;
        
        let html = '<div class="mitre-grid">';
        for (const [tactic, data] of Object.entries(heatmapData)) {
            const isActive = data.count > 0;
            const activeClass = isActive ? `active-${data.max_severity}` : '';
            
            html += `
                <div class="mitre-cell ${activeClass}">
                    <div class="eyebrow" style="margin:0;color:${isActive?'var(--ink)':'var(--ink-muted)'}">${data.id}</div>
                    <div style="font-size:13px;font-weight:600;margin-top:4px">${tactic}</div>
                    <div class="count" style="color:${isActive?'var(--ink)':'var(--ink-subtle)'}">${data.count}</div>
                </div>
            `;
        }
        html += '</div>';
        
        this.container.innerHTML = html;
    }
}
