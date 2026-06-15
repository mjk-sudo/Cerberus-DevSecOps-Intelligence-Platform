<?php
// core/ReportGenerator.php — Formal English language report generation.
// Produces human-readable security assessment reports in structured prose,
// suitable for executive review and compliance documentation.

require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/RiskPrioritizer.php';
require_once __DIR__ . '/SecurityAdvisor.php';
require_once __DIR__ . '/AuditLogger.php';
require_once __DIR__ . '/../config/constants.php';

class ReportGenerator {

    /**
     * Generate a comprehensive formal English security report for a project.
     * Returns HTML-formatted report text suitable for viewing and PDF export.
     */
    public static function generateProjectReport(int $projectId, ?int $userId = null, ?string $companyId = null): array {
        $proj = Database::fetch("SELECT * FROM projects WHERE id = ? AND company_id = ?", [$projectId, $companyId ?? Auth::user()['company_id']]);
        if (!$proj) return ['error' => 'Project not found.'];

        $advisory = SecurityAdvisor::analyzeProject($projectId);
        $prioritized = RiskPrioritizer::prioritizeProject($projectId);
        $trend = SecurityAdvisor::trendAnalysis($projectId);

        // Vulnerability breakdown
        $vulns = Database::fetchAll(
            "SELECT v.*, s.scan_type
             FROM vulnerabilities v
             LEFT JOIN security_scans s ON s.id = v.scan_id
             WHERE v.project_id = ? AND v.status IN ('open','confirmed','in_progress')
             ORDER BY FIELD(v.severity,'critical','high','medium','low','info'), v.created_at DESC",
            [$projectId]
        );

        // Dependency risks
        $deps = Database::fetchAll(
            "SELECT * FROM dependencies WHERE project_id = ? AND is_vulnerable = 1",
            [$projectId]
        );

        // Secret findings
        $secrets = Database::fetchAll(
            "SELECT * FROM secret_findings WHERE project_id = ? AND status = 'open'",
            [$projectId]
        );

        // Latest scans
        $scans = Database::fetchAll(
            "SELECT * FROM security_scans WHERE project_id = ? ORDER BY completed_at DESC LIMIT 5",
            [$projectId]
        );

        // Build the report sections
        $report = self::buildReport($proj, $advisory, $prioritized, $vulns, $deps, $secrets, $scans, $trend);

        // Record the report generation
        $reportId = Database::insert(
            "INSERT INTO reports (project_id, report_type, name, format, filters, generated_by)
             VALUES (?, 'vulnerability', ?, 'html', ?, ?)",
            [
                $projectId,
                'Security Assessment — ' . $proj['name'] . ' — ' . date('Y-m-d'),
                json_encode(['type' => 'comprehensive', 'project_id' => $projectId]),
                $userId,
            ]
        );

        AuditLogger::log($userId, 'report_generated', 'report', $reportId, [
            'type'    => 'comprehensive_assessment',
            'project' => $proj['name'],
        ]);

        return [
            'report_id' => $reportId,
            'html'      => $report,
            'project'   => $proj,
            'generated' => date('Y-m-d H:i:s'),
        ];
    }

    /**
     * Generate a formal narrative for a single scan result.
     */
    public static function narrateScan(int $scanId, ?string $companyId = null): string {
        $sql = "SELECT s.*, p.name AS project_name
             FROM security_scans s
             JOIN projects p ON p.id = s.project_id
             WHERE s.id = ?";
        $params = [$scanId];
        
        if ($companyId !== null) {
            $sql .= " AND p.company_id = ?";
            $params[] = $companyId;
        }
        
        $scan = Database::fetch($sql, $params);
        if (!$scan) return 'Scan not found.';

        $vulns = Database::fetchAll(
            "SELECT * FROM vulnerabilities WHERE scan_id = ? ORDER BY FIELD(severity,'critical','high','medium','low','info')",
            [$scanId]
        );

        $deps = Database::fetchAll(
            "SELECT * FROM dependencies WHERE scan_id = ? AND is_vulnerable = 1",
            [$scanId]
        );

        $secrets = Database::fetchAll(
            "SELECT * FROM secret_findings WHERE scan_id = ?",
            [$scanId]
        );

        return self::buildScanNarrative($scan, $vulns, $deps, $secrets);
    }

    // =========================================================================
    // Report builder
    // =========================================================================

    private static function buildReport(
        array $proj, array $advisory, array $prioritized,
        array $vulns, array $deps, array $secrets, array $scans, array $trend
    ): string {
        $name = h($proj['name']);
        $date = date('F j, Y');
        $time = date('g:i A');
        $grade = h($advisory['posture_grade'] ?? 'N/A');
        $score = (float)($proj['security_score'] ?? 0);
        $totalVulns = count($vulns);

        $html = <<<HTML
<div class="report-document" style="font-family: var(--font-body); color: var(--ink); line-height: 1.6;">
    <style>
        .report-document {
            font-size: 14px;
        }
        .report-header {
            text-align: center;
            padding: 40px 20px;
            border-bottom: 1px solid var(--hairline-strong);
            margin-bottom: 32px;
            background: linear-gradient(180deg, var(--surface-2) 0%, transparent 100%);
            border-radius: var(--radius-lg);
        }
        .report-header h1 {
            font-size: 32px;
            margin: 0 0 12px;
            font-weight: 800;
            letter-spacing: -1px;
            color: var(--ink);
        }
        .report-meta-text {
            color: var(--ink-muted);
            margin: 4px 0;
            font-size: 13.5px;
        }
        .report-score-box {
            display: inline-flex;
            align-items: center;
            gap: 16px;
            margin-top: 16px;
            padding: 8px 20px;
            background: var(--surface-1);
            border: 1px solid var(--hairline);
            border-radius: var(--radius-pill);
        }
        .report-section {
            margin-bottom: 48px;
        }
        .report-section h2 {
            font-size: 18px;
            font-weight: 700;
            letter-spacing: -0.5px;
            border-bottom: 1px solid var(--hairline-strong);
            padding-bottom: 10px;
            margin-bottom: 20px;
            color: var(--accent-blue);
            display: flex;
            align-items: center;
            gap: 8px;
        }
        .report-section p {
            margin: 0 0 16px;
            color: var(--ink-muted);
            line-height: 1.7;
            text-align: justify;
        }
        .report-callout {
            background: var(--surface-1);
            border-left: 4px solid var(--accent-blue);
            padding: 16px 20px;
            border-radius: 0 var(--radius-md) var(--radius-md) 0;
            margin-bottom: 24px;
        }
        .report-table {
            width: 100%;
            border-collapse: collapse;
            margin: 20px 0;
            font-size: 13px;
        }
        .report-table th {
            background: var(--surface-2);
            color: var(--ink);
            font-weight: 600;
            font-size: 11px;
            text-transform: uppercase;
            letter-spacing: 0.5px;
            padding: 12px 14px;
            border-bottom: 1px solid var(--hairline-strong);
            text-align: left;
        }
        .report-table td {
            padding: 12px 14px;
            border-bottom: 1px solid var(--hairline-soft);
            color: var(--ink-muted);
            vertical-align: middle;
        }
        .report-table tr:hover td {
            color: var(--ink);
            background: rgba(255, 255, 255, 0.01);
        }
        .roadmap-phase-card {
            background: var(--surface-1);
            border: 1px solid var(--hairline);
            border-radius: var(--radius-lg);
            padding: 24px;
            margin-bottom: 20px;
        }
        .roadmap-phase-card h3 {
            font-size: 15px;
            font-weight: 600;
            margin: 0 0 12px;
            color: var(--ink);
            display: flex;
            justify-content: space-between;
            align-items: center;
        }
        .roadmap-items-list {
            margin: 0;
            padding-left: 20px;
            color: var(--ink-muted);
        }
        .roadmap-items-list li {
            margin-bottom: 10px;
            line-height: 1.6;
        }
        .grade-badge {
            background: rgba(94, 142, 255, 0.1);
            color: var(--accent-blue);
            padding: 2px 10px;
            border-radius: var(--radius-pill);
            font-weight: 700;
            border: 1px solid rgba(94, 142, 255, 0.2);
        }
        .score-badge {
            background: rgba(0, 202, 142, 0.1);
            color: var(--sev-low);
            padding: 2px 10px;
            border-radius: var(--radius-pill);
            font-weight: 700;
            border: 1px solid rgba(0, 202, 142, 0.2);
        }
    </style>

    <div class="report-header">
        <div class="eyebrow" style="margin-bottom: 8px; color: var(--accent-blue);">CERBERUS SECURITY ASSESSMENT</div>
        <h1>{$name}</h1>
        <div class="report-meta-text">Comprehensive Security Report &bull; Generated on {$date} at {$time}</div>
        <div class="report-score-box">
            <div class="report-meta-text">Posture Grade: <span class="grade-badge">{$grade}</span></div>
            <div style="width: 1px; height: 16px; background: var(--hairline-strong);"></div>
            <div class="report-meta-text">Security Score: <span class="score-badge">{$score}/100</span></div>
        </div>
    </div>

    <div style="padding: 10px 0;">
HTML;

        // --- 1. Executive Summary ---
        $execSummary = h($advisory['executive_summary'] ?? 'No summary available.');
        $html .= <<<HTML
        <div class="report-section">
            <h2>1. Executive Summary</h2>
            <div class="report-callout">
                <p style="margin: 0; color: var(--ink); font-weight: 500; text-align: left;">{$execSummary}</p>
            </div>
        </div>
HTML;

        // --- 2. Security Posture Analysis ---
        $html .= <<<HTML
        <div class="report-section">
            <h2>2. Security Posture Analysis</h2>
HTML;
        foreach ($advisory['posture_analysis'] ?? [] as $analysis) {
            $html .= '            <p>' . h($analysis) . '</p>';
        }
        $html .= '        </div>';

        // --- 3. Trend Analysis ---
        if (($trend['trend'] ?? '') !== 'insufficient_data') {
            $html .= <<<HTML
        <div class="report-section">
            <h2>3. Security Trend Analysis</h2>
HTML;
            foreach ($trend['messages'] ?? [] as $msg) {
                $html .= '            <p>' . h($msg) . '</p>';
            }
            $html .= '        </div>';
        }

        // --- 4. Vulnerability Findings ---
        $html .= <<<HTML
        <div class="report-section">
            <h2>4. Vulnerability Findings Summary</h2>
HTML;

        if ($totalVulns === 0) {
            $html .= '            <p>No open vulnerabilities were detected during the assessment period.</p>';
        } else {
            $html .= "            <p>A total of <strong>{$totalVulns}</strong> open vulnerabilities were identified, ordered by risk priority.</p>";

            $sevGroups = ['critical' => [], 'high' => [], 'medium' => [], 'low' => [], 'info' => []];
            foreach ($prioritized as $v) {
                $sev = $v['severity'] ?? 'info';
                $sevGroups[$sev][] = $v;
            }

            foreach ($sevGroups as $sev => $items) {
                if (empty($items)) continue;
                $sevLabel = strtoupper($sev);
                $count = count($items);
                $maxDisplay = 10;
                $html .= "            <h3 style='margin: 24px 0 10px 0; font-size: 14px; font-weight: 700; color: var(--sev-{$sev});'>{$sevLabel} Severity ({$count})</h3>";
                $html .= '            <table class="report-table"><thead><tr><th style="width: 30%;">Finding</th><th style="width: 25%;">File Path</th><th style="width: 10%;">Line</th><th style="width: 12%;">CWE ID</th><th style="width: 15%;">OWASP Top 10</th><th style="width: 8%;">Risk</th></tr></thead><tbody>';

                $displayed = array_slice($items, 0, $maxDisplay);
                foreach ($displayed as $v) {
                    $title = h($v['title'] ?? 'Untitled');
                    $file  = h(basename($v['file_path'] ?? 'unknown'));
                    $line  = (int)($v['line_start'] ?? 0);
                    $cwe   = h($v['cwe_id'] ?? '-');
                    $owCat = h($v['owasp_category'] ?? '-');
                    $risk  = $v['risk_score'] ?? 0;
                    $html .= "<tr><td><strong>{$title}</strong></td><td class='mono'>{$file}</td><td>{$line}</td><td class='mono'>{$cwe}</td><td>{$owCat}</td><td>{$risk}</td></tr>";
                }
                $html .= '            </tbody></table>';

                if ($count > $maxDisplay) {
                    $remaining = $count - $maxDisplay;
                    $html .= "            <p style='color: var(--ink-subtle); font-size: 12px; margin-top: 8px;'>&hellip; and {$remaining} more {$sevLabel} findings. Export the full dataset for complete details.</p>";
                }
            }
        }
        $html .= '        </div>';

        // --- 5. Dependency Analysis ---
        if (!empty($deps)) {
            $html .= <<<HTML
        <div class="report-section">
            <h2>5. Vulnerable Dependencies</h2>
HTML;
            $depCount = count($deps);
            $html .= "            <p>The SCA scan identified <strong>{$depCount}</strong> vulnerable third-party dependencies.</p>";
            $html .= '            <table class="report-table"><thead><tr><th style="width: 30%;">Package</th><th style="width: 15%;">Version</th><th style="width: 15%;">Safe Version</th><th style="width: 15%;">Risk Level</th><th style="width: 25%;">CVE Identifiers</th></tr></thead><tbody>';

            foreach (array_slice($deps, 0, 20) as $d) {
                $pkg   = h($d['package_name']);
                $ver   = h($d['current_version']);
                $safe  = h($d['safe_version']);
                $risk  = h($d['risk_level']);
                $cves  = json_decode($d['cve_ids'] ?? '[]', true);
                $cveStr = !empty($cves) ? implode(', ', array_slice($cves, 0, 3)) : '-';
                $html .= "<tr><td><strong>{$pkg}</strong></td><td class='mono'>{$ver}</td><td class='mono'>{$safe}</td><td>{$risk}</td><td class='mono'>{$cveStr}</td></tr>";
            }
            $html .= '            </tbody></table>';
            if ($depCount > 20) {
                $html .= "            <p style='color: var(--ink-subtle); font-size: 12px; margin-top: 8px;'>&hellip; and " . ($depCount - 20) . " more. Export the full dataset for complete details.</p>";
            }
            $html .= '        </div>';
        }

        // --- 6. Secret Findings ---
        if (!empty($secrets)) {
            $html .= <<<HTML
        <div class="report-section">
            <h2>6. Exposed Secrets</h2>
HTML;
            $secCount = count($secrets);
            $html .= "            <p>The secret detection engine identified <strong>{$secCount}</strong> potential secrets or credentials in the codebase. All should be removed and rotated immediately.</p>";
            $html .= '            <table class="report-table"><thead><tr><th style="width: 25%;">Type</th><th style="width: 45%;">File Path</th><th style="width: 10%;">Line</th><th style="width: 20%;">Masked Value</th></tr></thead><tbody>';

            foreach (array_slice($secrets, 0, 15) as $s) {
                $type   = h(str_replace('_', ' ', $s['secret_type']));
                $file   = h($s['file_path']);
                $line   = (int)$s['line_number'];
                $masked = h($s['masked_value']);
                $html .= "<tr><td>{$type}</td><td class='mono'>{$file}</td><td>{$line}</td><td class='mono'>{$masked}</td></tr>";
            }
            $html .= '            </tbody></table>';
            if ($secCount > 15) {
                $html .= "            <p style='color: var(--ink-subtle); font-size: 12px; margin-top: 8px;'>&hellip; and " . ($secCount - 15) . " more. Export the full dataset for complete details.</p>";
            }
            $html .= '        </div>';
        }

        // --- 7. Remediation Roadmap ---
        $roadmap = $advisory['remediation_roadmap'] ?? [];
        if (!empty($roadmap)) {
            $html .= <<<HTML
        <div class="report-section">
            <h2>7. Remediation Roadmap</h2>
            <p>The following phased approach is recommended to systematically reduce the security risk exposure of this project.</p>
HTML;

            foreach ($roadmap as $phase) {
                $pName = h($phase['name']);
                $pTimeline = h($phase['timeline']);
                $html .= <<<HTML
            <div class="roadmap-phase-card">
                <h3>Phase {$phase['phase']}: {$pName} <span style="font-size: 12px; color: var(--accent-blue); font-weight: 500;">Timeline: {$pTimeline}</span></h3>
HTML;

                if (isset($phase['items']) && is_array($phase['items'])) {
                    $html .= '                <ul class="roadmap-items-list">';
                    foreach ($phase['items'] as $item) {
                        if (is_string($item)) {
                            $html .= '                    <li>' . h($item) . '</li>';
                        } elseif (is_array($item)) {
                            $title = h($item['title'] ?? 'Untitled');
                            $action = h($item['action'] ?? '');
                            $html .= "                    <li><strong>{$title}</strong>: {$action}</li>";
                        }
                    }
                    $html .= '                </ul>';
                }
                $html .= '            </div>';
            }
            $html .= '        </div>';
        }

        // --- 8. Scan History ---
        if (!empty($scans)) {
            $html .= <<<HTML
        <div class="report-section">
            <h2>8. Recent Scan History</h2>
            <table class="report-table"><thead><tr><th style="width: 15%;">Scan ID</th><th style="width: 20%;">Type</th><th style="width: 20%;">Status</th><th style="width: 15%;">Score</th><th style="width: 15%;">Findings</th><th style="width: 15%;">Date</th></tr></thead><tbody>
HTML;
            foreach ($scans as $s) {
                $html .= '            <tr>'
                    . '<td>#' . h($s['id']) . '</td>'
                    . '<td>' . strtoupper(h($s['scan_type'])) . '</td>'
                    . '<td>' . h($s['status']) . '</td>'
                    . '<td>' . h($s['score']) . '</td>'
                    . '<td>' . h($s['total_count']) . '</td>'
                    . '<td>' . h($s['completed_at'] ?? $s['created_at']) . '</td>'
                    . '</tr>';
            }
            $html .= '            </tbody></table>';
            $html .= '        </div>';
        }

        // --- Footer ---
        $html .= <<<HTML
    </div>
    <div style="text-align: center; padding: 32px 0 16px 0; border-top: 1px solid var(--hairline-strong); color: var(--ink-subtle); font-size: 12px; margin-top: 48px;">
        <p style="margin: 0 0 6px 0;">This report was automatically generated by <strong>CERBERUS</strong> DevSecOps Platform v1.0.0.</p>
        <p style="margin: 0 0 6px 0;">All findings are based on automated analysis and should be validated by a qualified security engineer before production remediation.</p>
        <p style="margin: 0;">Classification: INTERNAL &bull; {$date}</p>
    </div>
</div>
HTML;

        return $html;
    }

    /**
     * Convert a single vulnerability into a formal narrative paragraph.
     */
    private static function vulnToNarrative(array $v, array $proj): string {
        $title = h($v['title'] ?? 'Untitled Finding');
        $ruleId = h($v['rule_id'] ?? 'N/A');
        $sev = strtoupper(h($v['severity'] ?? 'info'));
        $file = h(basename($v['file_path'] ?? 'unknown'));
        $fullPath = h($v['file_path'] ?? 'unknown');
        $line = (int)($v['line_start'] ?? 0);
        $cwe = h($v['cwe_id'] ?? 'N/A');
        $owasp = h($v['owasp_category'] ?? 'N/A');
        $owaspName = OWASP_CATEGORIES[$v['owasp_category'] ?? ''] ?? '';
        $status = h(str_replace('_', ' ', $v['status'] ?? 'open'));
        $remediation = h($v['remediation'] ?? 'No specific remediation guidance available.');
        $snippet = h($v['code_snippet'] ?? '');
        $riskScore = $v['risk_score'] ?? 0;
        $projName = h($proj['name'] ?? 'the project');

        $lineRef = $line > 0 ? " at line {$line}" : '';
        $owaspRef = $owaspName ? " ({$owaspName})" : '';

        $narrative = "<div style='background: var(--surface-1); border: 1px solid var(--hairline); border-radius: 8px; padding: 16px; margin: 12px 0;'>";
        $narrative .= "<p><strong>{$title}</strong> [{$ruleId}] — <span style='color: var(--sev-" . strtolower($v['severity'] ?? 'info') . ");'>{$sev}</span> | Risk Score: {$riskScore}/100</p>";

        $narrative .= "<p>A {$sev}-severity instance of <strong>{$title}</strong> was detected in {$projName} within the file <code>{$fullPath}</code>{$lineRef}. ";
        $narrative .= "This finding is classified under {$cwe} and maps to OWASP Top 10 category {$owasp}{$owaspRef}. ";
        $narrative .= "The current status of this finding is <em>{$status}</em>.</p>";

        if ($snippet) {
            $narrative .= "<p>The affected code segment is: <code style='background: var(--canvas); padding: 4px 8px; border-radius: 4px;'>{$snippet}</code></p>";
        }

        $narrative .= "<p><strong>Recommendation:</strong> {$remediation}</p>";
        $narrative .= "</div>";

        return $narrative;
    }

    /**
     * Build a narrative for a single scan result.
     */
    private static function buildScanNarrative(array $scan, array $vulns, array $deps, array $secrets): string {
        $project = h($scan['project_name']);
        $type = strtoupper(h($scan['scan_type']));
        $score = (float)$scan['score'];
        $total = (int)$scan['total_count'];
        $critical = (int)$scan['critical_count'];
        $high = (int)$scan['high_count'];
        $medium = (int)$scan['medium_count'];
        $low = (int)$scan['low_count'];
        $files = (int)$scan['files_scanned'];
        $lines = number_format((int)$scan['lines_scanned']);
        $date = h($scan['completed_at'] ?? $scan['created_at']);

        $text = "A {$type} security scan was performed on the {$project} project on {$date}. ";
        $text .= "The scan analyzed {$files} files encompassing {$lines} lines of code and completed with a security score of {$score} out of 100. ";

        if ($total === 0) {
            $text .= "No security findings were detected during this scan. The analyzed code meets the configured security policy standards. ";
        } else {
            $text .= "A total of {$total} security findings were identified, comprising {$critical} critical, {$high} high, {$medium} medium, and {$low} low severity issues. ";
        }

        // Detail critical/high findings
        $urgentFindings = array_filter($vulns, fn($v) => in_array($v['severity'], ['critical', 'high']));
        foreach ($urgentFindings as $v) {
            $title = $v['title'];
            $file = basename($v['file_path'] ?? 'unknown');
            $line = (int)($v['line_start'] ?? 0);
            $lineRef = $line > 0 ? " at line {$line}" : '';
            $cwe = $v['cwe_id'] ?? '';
            $sev = strtoupper($v['severity']);

            $text .= "{$sev}: {$title} was identified in {$file}{$lineRef}";
            if ($cwe) $text .= " ({$cwe})";
            $text .= ". ";
        }

        // Dependencies
        if (!empty($deps)) {
            $depCount = count($deps);
            $text .= "Additionally, {$depCount} vulnerable third-party dependencies were identified that should be upgraded to their latest secure versions. ";
        }

        // Secrets
        if (!empty($secrets)) {
            $secCount = count($secrets);
            $text .= "{$secCount} embedded secrets or credentials were detected in the codebase. These should be removed from source control and rotated immediately. ";
        }

        if ($score >= 80) {
            $text .= "Overall, the project demonstrates a strong security posture. Continued monitoring is recommended.";
        } elseif ($score >= 50) {
            $text .= "The project requires attention to address the identified vulnerabilities before production deployment.";
        } else {
            $text .= "The project is in a critical security state. Immediate remediation of the identified vulnerabilities is strongly recommended before any production deployment.";
        }

        return $text;
    }
}
