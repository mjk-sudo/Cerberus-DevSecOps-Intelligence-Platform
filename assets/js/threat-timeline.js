// assets/js/threat-timeline.js
class ThreatTimelineVisualizer {
    constructor(containerId) {
        this.container = document.getElementById(containerId);
    }
    
    renderIncident(incidentData) {
        if (!this.container || !incidentData || !incidentData.timeline_visualization) return;
        
        this.container.innerHTML = '<div class="threat-timeline"></div>';
        const timeline = this.container.querySelector('.threat-timeline');
        
        incidentData.timeline_visualization.forEach(event => {
            const el = document.createElement('div');
            el.className = `timeline-event ${event.severity}`;
            
            let dataStr = '';
            if (event.data) {
                const parts = [];
                if (event.data.file) parts.push(`File: ${event.data.file}`);
                if (event.data.cwe) parts.push(`CWE: ${event.data.cwe}`);
                if (event.data.title) parts.push(`Title: ${event.data.title}`);
                dataStr = parts.join(' | ');
            }
            
            el.innerHTML = `
                <div class="timeline-icon">${event.icon}</div>
                <div class="timeline-content">
                    <div class="timeline-header">
                        <strong>${event.label}</strong>
                        <span class="text-muted" style="font-size:12px">${event.timestamp}</span>
                    </div>
                    ${dataStr ? `<div class="mono text-muted mt-8" style="font-size:12px">${dataStr}</div>` : ''}
                </div>
            `;
            timeline.appendChild(el);
        });
    }
}
