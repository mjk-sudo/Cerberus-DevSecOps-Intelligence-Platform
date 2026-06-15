// assets/js/ai-assistant.js
class AIAssistant {
    constructor(containerId) {
        this.container = document.getElementById(containerId);
        if (!this.container) return;
        
        this.messagesContainer = this.container.querySelector('.chat-messages');
        this.input = this.container.querySelector('#userQuestion');
        this.sendBtn = this.container.querySelector('#sendBtn');
        
        this.context = {};
        this.csrfToken = window.csrfToken || '';
        
        this.setupListeners();
        this.addMessage("Hi! I'm Cerberus AI. I can explain vulnerabilities, suggest fixes, or summarize scans. What would you like to know?", false);
    }
    
    setContext(context) {
        this.context = {...this.context, ...context};
    }
    
    setupListeners() {
        if (this.sendBtn && this.input) {
            this.sendBtn.addEventListener('click', () => this.handleSend());
            this.input.addEventListener('keypress', (e) => {
                if (e.key === 'Enter') this.handleSend();
            });
        }
        
        const actions = this.container.querySelectorAll('[data-action]');
        actions.forEach(btn => {
            btn.addEventListener('click', (e) => {
                const action = e.target.dataset.action;
                this.performAction(action);
            });
        });
    }
    
    async handleSend() {
        const text = this.input.value.trim();
        if (!text) return;
        
        this.input.value = '';
        this.addMessage(text, true);
        
        await this.askQuestion(text);
    }
    
    async performAction(action) {
        let text = '';
        switch(action) {
            case 'summarize-scan': text = 'Summarize the latest scan results'; break;
            case 'prioritize-risks': text = 'What should I fix first?'; break;
            case 'explain-vuln': text = 'Explain a vulnerability'; break;
        }
        
        this.addMessage(text, true);
        await this.submitRequest({ action: action, context: this.context });
    }
    
    async askQuestion(question) {
        await this.submitRequest({ question: question, context: this.context });
    }
    
    async submitRequest(payload) {
        this.showTyping();
        payload.csrf_token = this.csrfToken;
        try {
            const baseUrl = window.cerberusBaseUrl || '';
            const response = await fetch(`${baseUrl}/api/ai_assistant.php`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });
            const data = await response.json();
            this.removeTyping();
            
            if (data.error) {
                this.addMessage('Error: ' + data.error, false);
            } else {
                this.addMessage(data.response, false);
            }
        } catch (e) {
            this.removeTyping();
            this.addMessage('Connection failed. Please try again.', false);
        }
    }
    
    showTyping() {
        const el = document.createElement('div');
        el.className = 'chat-message typing-indicator';
        el.innerHTML = `
            <div class="message-avatar">🤖</div>
            <div class="message-bubble" style="color:var(--ink-muted)">Thinking...</div>
        `;
        this.messagesContainer.appendChild(el);
        this.scrollToBottom();
    }
    
    removeTyping() {
        const el = this.messagesContainer.querySelector('.typing-indicator');
        if (el) el.remove();
    }
    
    addMessage(text, isUser) {
        const el = document.createElement('div');
        el.className = `chat-message ${isUser ? 'message-user' : ''}`;
        
        // Very basic markdown parsing
        let formatted = text
            .replace(/\*\*(.*?)\*\*/g, '<strong>$1</strong>')
            .replace(/\*(.*?)\*/g, '<em>$1</em>')
            .replace(/`(.*?)`/g, '<code>$1</code>');
            
        // Handle code blocks
        formatted = formatted.replace(/```(?:[\w]+)?\n([\s\S]*?)```/g, '<pre><code>$1</code></pre>');
        
        // Handle line breaks
        formatted = formatted.replace(/\n/g, '<br>');
        
        el.innerHTML = `
            <div class="message-avatar">${isUser ? '👤' : '🤖'}</div>
            <div class="message-bubble markdown-body">${formatted}</div>
        `;
        
        this.messagesContainer.appendChild(el);
        this.scrollToBottom();
    }
    
    scrollToBottom() {
        this.messagesContainer.scrollTop = this.messagesContainer.scrollHeight;
    }
}
