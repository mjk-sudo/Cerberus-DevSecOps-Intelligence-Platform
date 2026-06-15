<?php
$page_title = 'API Documentation';
require_once __DIR__ . '/../../core/Auth.php';
require_once __DIR__ . '/../../core/Database.php';
Auth::requireAuth();

$user = Auth::user();

// Auto-migrate: Dynamically ensure the api_key column exists
try {
    Database::execute("ALTER TABLE users ADD COLUMN api_key VARCHAR(100) DEFAULT NULL");
} catch (Exception $e) {
    // Column already exists, ignore safely
}

// Fetch API Key
$userData = Database::fetch("SELECT api_key FROM users WHERE id = ?", [$user['id']]);
$apiKey = $userData['api_key'] ?? '';

// Self-healing: If user does not have an API key, generate one securely on the fly
if (empty($apiKey)) {
    $apiKey = 'cerb_' . bin2hex(random_bytes(20));
    try {
        Database::execute("UPDATE users SET api_key = ? WHERE id = ?", [$apiKey, $user['id']]);
    } catch (Exception $e) {
        $apiKey = 'Error auto-generating key: ' . $e->getMessage();
    }
}

require __DIR__ . '/../../includes/layout/header.php';
?>

<div class="page-header">
    <div>
        <div class="eyebrow">Integration</div>
        <h1>API Documentation</h1>
    </div>
</div>

<div class="cerb-card mb-24">
    <h2>Authentication</h2>
    <p>All API requests to the CI/CD pipeline endpoints must include an API key in the headers. Your personal API key is shown below. Keep this secret!</p>
    <div class="code-block" style="margin-top: 16px;">
        <pre><code>X-Cerberus-Key: <?= h($apiKey) ?></code></pre>
    </div>
</div>

<div class="cerb-card mb-24">
    <h2>1. Trigger a Security Scan</h2>
    <p>Starts a new security scan for a specific project. You can run SAST, DAST, SCA, Secrets, or a Full scan.</p>
    <div class="code-block">
        <pre><code>POST /api/ci_pipeline.php?action=scan

Headers:
  X-Cerberus-Key: your_api_key

Parameters (Form Data or Query String):
  project_id  (int)     - Required. The ID of your Cerberus project.
  scan_type   (string)  - Required. 'sast', 'sca', 'dast', 'secrets', or 'full'.
  source_path (string)  - Required for SAST/SCA/Secrets. Path to the source code on the CI runner.
  target_url  (string)  - Required for DAST. The URL of the deployed application.</code></pre>
    </div>
</div>

<div class="cerb-card mb-24">
    <h2>2. Evaluate Security Gate (CI/CD Blocking)</h2>
    <p>Evaluates the current security posture of a project against defined thresholds. If the project fails the gate, the API returns a <strong>422 Unprocessable Entity</strong> HTTP code, which automatically fails standard CI/CD pipeline steps.</p>
    <div class="code-block">
        <pre><code>GET /api/ci_pipeline.php?action=gate

Headers:
  X-Cerberus-Key: your_api_key

Parameters:
  project_id   (int)   - Required. The ID of your Cerberus project.
  min_score    (float) - Optional. Minimum Cerberus Index score required to pass (default: 70).
  max_critical (int)   - Optional. Maximum allowed critical vulnerabilities (default: 0).
  max_high     (int)   - Optional. Maximum allowed high vulnerabilities (default: 3).

Example Response (Failure):
{
  "action": "gate",
  "passed": false,
  "exit_code": 1,
  "project": "Example App",
  "score": 65.5,
  "reasons": [
    "Security score 65.5 is below minimum threshold 70."
  ],
  "verdict": "GATE FAILED — Pipeline should be blocked."
}</code></pre>
    </div>
</div>

<div class="cerb-card mb-24">
    <h2>3. Export Executive PDF Report</h2>
    <p>Generates a comprehensive, print-ready HTML page containing the Cerberus Index, Scan Coverage, and the Formal Security Narrative. This can be saved as a PDF using browser print tools or Headless Chrome (Puppeteer) in your pipeline.</p>
    <div class="code-block">
        <pre><code>GET /api/export_report.php?project_id={id}

Note: Currently requires standard session cookie authentication. 
Future updates will support API Key auth for automated PDF generation via headless browsers.</code></pre>
    </div>
</div>

<div class="cerb-card mb-24">
    <h2>Example: GitHub Actions Integration</h2>
    <p>You can drop the template below into <code>.github/workflows/cerberus-scan.yml</code>. Ensure you set the <code>CERBERUS_URL</code> and <code>CERBERUS_API_KEY</code> repository secrets.</p>
    <div class="code-block">
        <pre><code>name: Cerberus Security Gate

on:
  push:
    branches: [ main ]

jobs:
  cerberus-scan:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout Code
        uses: actions/checkout@v4

      - name: Trigger Full Scan
        run: |
          curl -s -X POST \
            "${{ secrets.CERBERUS_URL }}/api/ci_pipeline.php?action=scan" \
            -H "X-Cerberus-Key: ${{ secrets.CERBERUS_API_KEY }}" \
            -d "project_id=1" \
            -d "scan_type=full" \
            -d "source_path=${{ github.workspace }}"

      - name: Evaluate Security Gate
        run: |
          curl -s -f \
            "${{ secrets.CERBERUS_URL }}/api/ci_pipeline.php?action=gate&project_id=1&min_score=75" \
            -H "X-Cerberus-Key: ${{ secrets.CERBERUS_API_KEY }}"</code></pre>
    </div>
</div>

<?php require __DIR__ . '/../../includes/layout/footer.php'; ?>
