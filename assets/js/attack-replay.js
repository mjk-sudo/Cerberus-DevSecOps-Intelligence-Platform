// assets/js/attack-replay.js
class AttackFlowVisualizer {
    constructor(containerId) {
        this.containerId = containerId;
        this.container = document.getElementById(containerId);
    }
    
    renderFlow(attackData) {
        if (!this.container) return;
        
        this.container.innerHTML = '';
        
        // Simple DOM-based visualization (fallback if D3 not used fully)
        const wrapper = document.createElement('div');
        wrapper.className = 'attack-flow-wrapper';
        wrapper.style.padding = '24px';
        
        const steps = attackData.attack_flow;
        
        steps.forEach((step, i) => {
            const stepEl = document.createElement('div');
            stepEl.className = 'cerb-card mb-16';
            stepEl.style.position = 'relative';
            
            if (i < steps.length - 1) {
                stepEl.innerHTML += `<div style="position:absolute;bottom:-16px;left:50%;width:2px;height:16px;background:var(--sev-medium);z-index:1;"></div>`;
            }
            
            stepEl.innerHTML += `
                <div class="flex-between">
                    <div>
                        <div class="eyebrow">Step ${i+1}: ${step.stage}</div>
                        <h4>${step.action}</h4>
                        <p class="text-muted mt-8">${step.technical}</p>
                    </div>
                </div>
            `;
            wrapper.appendChild(stepEl);
        });
        
        this.container.appendChild(wrapper);
    }
}
