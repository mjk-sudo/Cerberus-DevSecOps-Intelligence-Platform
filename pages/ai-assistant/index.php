<?php
$page_title = 'Security Assistant';
require_once __DIR__ . '/../../core/Auth.php';
require_once __DIR__ . '/../../core/Database.php';
require_once __DIR__ . '/../../includes/components/components.php';

Auth::requireAuth();

// Pre-load context if provided
$context = [
    'vuln_id' => (int)($_GET['vuln_id'] ?? 0),
    'project_id' => (int)($_GET['project_id'] ?? 0),
    'scan_id' => (int)($_GET['scan_id'] ?? 0)
];

require __DIR__ . '/../../includes/layout/header.php';
?>
<link rel="stylesheet" href="<?= base_url('assets/css/advanced-features.css') ?>">
<script src="<?= base_url('assets/js/ai-assistant.js?v=' . time()) ?>"></script>

<?= breadcrumb([
    ['label' => 'Intelligence', 'url' => '#'],
    ['label' => 'Security Assistant']
]) ?>

<div class="page-header">
    <div>
        <div class="eyebrow">AI-Powered Guidance</div>
        <h1>Security Assistant</h1>
    </div>
</div>

<div class="bento">
    <div class="cerb-card span-8" style="padding:0; overflow:hidden;">
        <div class="ai-assistant-chat" id="main-assistant">
            <div class="chat-header">
                <h3>🤖 Cerberus AI</h3>
                <p>Ask me anything about your security findings, remediation steps, or general AppSec concepts.</p>
            </div>
            
            <div class="chat-messages"></div>
            
            <div class="quick-actions">
                <button data-action="summarize-scan">Summarize latest scan</button>
                <button data-action="prioritize-risks">What should I fix first?</button>
                <button data-action="explain-vuln">Explain a vulnerability</button>
            </div>
            
            <div class="chat-input">
                <input type="text" id="userQuestion" placeholder="Ask about security... (e.g. 'What is CWE-89?')">
                <button id="sendBtn">Send</button>
            </div>
        </div>
        
        <script>
            window.cerberusBaseUrl = '<?= rtrim(base_url(), '/') ?>';
            window.csrfToken = '<?= Auth::generateCSRF() ?>';
            document.addEventListener('DOMContentLoaded', () => {
                const assistant = new AIAssistant('main-assistant');
                assistant.setContext(<?= json_encode($context) ?>);
                
                // If a specific vuln ID was passed, auto-trigger explanation
                <?php if ($context['vuln_id'] > 0): ?>
                setTimeout(() => {
                    assistant.performAction('explain-vuln');
                }, 500);
                <?php endif; ?>
            });
        </script>
    </div>
    
    <div class="span-4">
        <div class="cerb-card mb-24">
            <div class="eyebrow">Capabilities</div>
            <ul style="padding-left:20px; line-height:1.6; margin-top:16px;">
                <li><strong>Explain Vulnerabilities</strong><br><span class="text-muted" style="font-size:13px">Get plain-English explanations of any finding.</span></li>
                <li class="mt-8"><strong>Suggest Fixes</strong><br><span class="text-muted" style="font-size:13px">See before/after code examples for remediation.</span></li>
                <li class="mt-8"><strong>Summarize Scans</strong><br><span class="text-muted" style="font-size:13px">Get an executive summary of your latest security scan.</span></li>
                <li class="mt-8"><strong>Prioritize Risks</strong><br><span class="text-muted" style="font-size:13px">Let AI tell you which vulnerabilities to fix first based on exploitability and context.</span></li>
            </ul>
        </div>
        
        <div class="cerb-card">
            <div class="eyebrow">Privacy & Security</div>
            <p class="text-muted mt-16" style="font-size:13px; line-height:1.6;">
                <strong>Local Processing:</strong> Cerberus AI runs entirely on your infrastructure. No source code or vulnerability data is ever sent to external APIs or third-party services.
            </p>
        </div>
    </div>
</div>

<?php require __DIR__ . '/../../includes/layout/footer.php'; ?>
