<?php
// api/export_report.php — Executive PDF Report Export (HTML-to-PDF via browser print).
// Generates a self-contained, print-optimized HTML page that can be saved as PDF
// via the browser's built-in "Print to PDF" or via automated tools (wkhtmltopdf/Puppeteer).

require_once __DIR__ . '/../core/Database.php';
require_once __DIR__ . '/../core/Auth.php';
require_once __DIR__ . '/../core/ReportGenerator.php';
require_once __DIR__ . '/../core/IntelligenceEngine.php';
require_once __DIR__ . '/../core/FalsePositiveReducer.php';
require_once __DIR__ . '/../config/constants.php';

// Auth check
session_start();
if (!Auth::check()) {
    http_response_code(401);
    die('Unauthorized');
}

$projectId = (int)($_GET['project_id'] ?? 0);
if (!$projectId) {
    http_response_code(400);
    die('Missing project_id');
}

$companyId = Auth::user()['company_id'] ?? 'nexgen';

$project = Database::fetch("SELECT * FROM projects WHERE id = ? AND company_id = ?", [$projectId, $companyId]);
if (!$project) {
    http_response_code(404);
    die('Project not found or unauthorized');
}

// Generate intelligence data
$intelligence = IntelligenceEngine::getProjectHealth($projectId);
$reportData = ReportGenerator::generateProjectReport($projectId, $_SESSION['user_id'] ?? null, $companyId);
$avgConfidence = FalsePositiveReducer::getAverageConfidence();

$projectName = htmlspecialchars($project['name']);
$date = date('F j, Y');
$time = date('g:i A');
$score = (float)($project['security_score'] ?? 0);
$cerberusIndex = $intelligence['cerberus_index'] ?? $score;
$status = $intelligence['status'] ?? 'N/A';
$reportHtml = $reportData['html'] ?? '<p>Report generation failed.</p>';

// Vulnerability summary
$vulns = Database::fetchAll(
    "SELECT v.severity, COUNT(*) as cnt FROM vulnerabilities v
     JOIN projects p ON p.id = v.project_id
     WHERE v.project_id = ? AND v.status IN ('open','confirmed','in_progress') AND p.company_id = ?
     GROUP BY v.severity",
    [$projectId, $companyId]
);
$sevCounts = ['critical' => 0, 'high' => 0, 'medium' => 0, 'low' => 0, 'info' => 0];
foreach ($vulns as $v) {
    $sevCounts[$v['severity']] = (int)$v['cnt'];
}
$totalVulns = array_sum($sevCounts);

// Scan coverage
$coverage = $intelligence['scan_coverage'] ?? ['sast' => false, 'dast' => false, 'sca' => false, 'secrets' => false];

// Output self-contained print-ready HTML
header('Content-Type: text/html; charset=utf-8');
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Cerberus Security Report — <?= $projectName ?></title>
    <style>
        @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap');
        
        :root {
            --ink: #1a1a2e;
            --ink-muted: #6b7280;
            --surface-1: #f8f9fa;
            --hairline: #e5e7eb;
            --accent: #6366f1;
            --sev-critical: #dc2626;
            --sev-high: #ea580c;
            --sev-medium: #d97706;
            --sev-low: #2563eb;
            --sev-info: #64748b;
        }

        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: 'Inter', -apple-system, sans-serif;
            color: var(--ink);
            line-height: 1.7;
            background: #fff;
            padding: 40px 60px;
            max-width: 900px;
            margin: 0 auto;
        }

        @media print {
            body { padding: 20px 30px; }
            .no-print { display: none !important; }
            .page-break { page-break-before: always; }
        }

        .report-header {
            text-align: center;
            border-bottom: 3px solid var(--accent);
            padding-bottom: 30px;
            margin-bottom: 40px;
        }
        .report-header .brand {
            font-size: 12px;
            letter-spacing: 4px;
            text-transform: uppercase;
            color: var(--accent);
            font-weight: 600;
        }
        .report-header h1 {
            font-size: 32px;
            margin: 12px 0 6px;
            color: var(--ink);
        }
        .report-header .meta {
            color: var(--ink-muted);
            font-size: 13px;
        }

        .score-grid {
            display: grid;
            grid-template-columns: repeat(4, 1fr);
            gap: 16px;
            margin: 30px 0;
        }
        .score-card {
            background: var(--surface-1);
            border: 1px solid var(--hairline);
            border-radius: 8px;
            padding: 16px;
            text-align: center;
        }
        .score-card .label {
            font-size: 11px;
            text-transform: uppercase;
            letter-spacing: 1px;
            color: var(--ink-muted);
        }
        .score-card .value {
            font-size: 28px;
            font-weight: 700;
            margin: 4px 0;
        }

        .severity-bar {
            display: flex;
            gap: 8px;
            margin: 20px 0;
        }
        .sev-badge {
            padding: 6px 14px;
            border-radius: 6px;
            font-size: 12px;
            font-weight: 600;
            color: #fff;
        }
        .sev-badge.critical { background: var(--sev-critical); }
        .sev-badge.high { background: var(--sev-high); }
        .sev-badge.medium { background: var(--sev-medium); }
        .sev-badge.low { background: var(--sev-low); }
        .sev-badge.info { background: var(--sev-info); }

        .coverage-grid {
            display: grid;
            grid-template-columns: repeat(4, 1fr);
            gap: 12px;
            margin: 20px 0;
        }
        .cov-item {
            padding: 10px;
            border-radius: 6px;
            text-align: center;
            font-size: 12px;
            font-weight: 600;
            text-transform: uppercase;
        }
        .cov-active { background: #dcfce7; color: #166534; border: 1px solid #86efac; }
        .cov-missing { background: #fef2f2; color: #991b1b; border: 1px solid #fca5a5; }

        h2 {
            font-size: 18px;
            border-bottom: 1px solid var(--hairline);
            padding-bottom: 8px;
            margin: 32px 0 16px;
            color: var(--ink);
        }

        .print-btn {
            position: fixed;
            top: 20px;
            right: 20px;
            background: var(--accent);
            color: #fff;
            border: none;
            padding: 12px 24px;
            border-radius: 8px;
            font-size: 14px;
            font-weight: 600;
            cursor: pointer;
            z-index: 1000;
            box-shadow: 0 4px 12px rgba(99,102,241,0.3);
        }
        .print-btn:hover { opacity: 0.9; }

        table { width: 100%; border-collapse: collapse; margin: 16px 0; }
        th, td { padding: 8px 12px; text-align: left; border-bottom: 1px solid var(--hairline); font-size: 13px; }
        th { font-weight: 600; background: var(--surface-1); }

        .footer {
            text-align: center;
            margin-top: 40px;
            padding-top: 20px;
            border-top: 2px solid var(--hairline);
            color: var(--ink-muted);
            font-size: 11px;
        }
    </style>
</head>
<body>

<button class="print-btn no-print" onclick="window.print()">📄 Export as PDF</button>

<div class="report-header">
    <div class="brand">Cerberus DevSecOps Platform</div>
    <h1>Security Assessment Report</h1>
    <div class="meta">
        <strong><?= $projectName ?></strong> — Generated on <?= $date ?> at <?= $time ?>
    </div>
</div>

<h2>Executive Dashboard</h2>
<div class="score-grid">
    <div class="score-card">
        <div class="label">Cerberus Index</div>
        <div class="value" style="color: <?= $cerberusIndex >= 75 ? '#16a34a' : ($cerberusIndex >= 50 ? '#d97706' : '#dc2626') ?>"><?= number_format($cerberusIndex, 1) ?></div>
        <div class="label"><?= $status ?></div>
    </div>
    <div class="score-card">
        <div class="label">Security Score</div>
        <div class="value"><?= number_format($score, 1) ?></div>
        <div class="label">out of 100</div>
    </div>
    <div class="score-card">
        <div class="label">Total Findings</div>
        <div class="value"><?= $totalVulns ?></div>
        <div class="label">open vulnerabilities</div>
    </div>
    <div class="score-card">
        <div class="label">AI Confidence</div>
        <div class="value"><?= number_format($avgConfidence, 1) ?>%</div>
        <div class="label">avg accuracy</div>
    </div>
</div>

<h2>Severity Distribution</h2>
<div class="severity-bar">
    <span class="sev-badge critical">Critical: <?= $sevCounts['critical'] ?></span>
    <span class="sev-badge high">High: <?= $sevCounts['high'] ?></span>
    <span class="sev-badge medium">Medium: <?= $sevCounts['medium'] ?></span>
    <span class="sev-badge low">Low: <?= $sevCounts['low'] ?></span>
    <span class="sev-badge info">Info: <?= $sevCounts['info'] ?></span>
</div>

<h2>Scan Coverage</h2>
<div class="coverage-grid">
    <div class="cov-item <?= $coverage['sast'] ? 'cov-active' : 'cov-missing' ?>">SAST <?= $coverage['sast'] ? '✓' : '✗' ?></div>
    <div class="cov-item <?= $coverage['dast'] ? 'cov-active' : 'cov-missing' ?>">DAST <?= $coverage['dast'] ? '✓' : '✗' ?></div>
    <div class="cov-item <?= $coverage['sca'] ? 'cov-active' : 'cov-missing' ?>">SCA <?= $coverage['sca'] ? '✓' : '✗' ?></div>
    <div class="cov-item <?= $coverage['secrets'] ? 'cov-active' : 'cov-missing' ?>">Secrets <?= $coverage['secrets'] ? '✓' : '✗' ?></div>
</div>

<div class="page-break"></div>

<!-- Full detailed report from ReportGenerator -->
<?= $reportHtml ?>

<div class="footer">
    <p><strong>CERBERUS</strong> DevSecOps Platform — Automated Security Assessment</p>
    <p>Classification: CONFIDENTIAL — <?= $date ?></p>
    <p>Report ID: <?= $reportData['report_id'] ?? 'N/A' ?> | Engine: v2.0 CerberusPrime</p>
</div>

</body>
</html>
