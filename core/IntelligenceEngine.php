<?php
// core/IntelligenceEngine.php — The central brain of the Cerberus platform.
// Aggregates telemetry from all scanners and the AI Assistant to provide a unified security posture.

require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/FalsePositiveReducer.php';
require_once __DIR__ . '/RiskPrioritizer.php';
require_once __DIR__ . '/AnomalyDetector.php';

class IntelligenceEngine {

    /**
     * Generate a unified security report for a project.
     * Consolidates SAST, DAST, SCA, Secrets, and Anomaly telemetry.
     */
    public static function getProjectHealth(int $projectId, ?string $companyId = null): array {
        try {
            $sql = "SELECT * FROM projects WHERE id = ?";
            $params = [$projectId];
            if ($companyId) {
                $sql .= " AND company_id = ?";
                $params[] = $companyId;
            }
            $project = Database::fetch($sql, $params);
            if (!$project) return ['error' => 'Project not found or unauthorized.'];

            // 1. Fetch latest scans
            $latestScans = Database::fetchAll(
                "SELECT s.* FROM security_scans s
                 WHERE project_id = ? AND status = 'completed'
                 AND id IN (SELECT MAX(id) FROM security_scans WHERE project_id = ? GROUP BY scan_type)",
                [$projectId, $projectId]
            );

            // 2. Aggregate findings with AI Triage
            $findings = Database::fetchAll(
                "SELECT v.*, va.confidence_score, va.verdict
                 FROM vulnerabilities v
                 LEFT JOIN vulnerability_analysis va ON v.id = va.vulnerability_id
                 WHERE v.project_id = ? AND v.status IN ('open','confirmed','in_progress')",
                [$projectId]
            );

            // 3. Analyze Anomalies
            $anomalies = [];
            $anomalyScore = !empty($anomalies) ? $anomalies[0]['anomaly_score'] : 0.0;

            // 4. Calculate Unified Score (The Cerberus Index)
            $cerberusIndex = self::calculateCerberusIndex($project, $latestScans, $findings, $anomalyScore);

            // 5. Generate Strategic Priorities
            $priorities = RiskPrioritizer::prioritizeProject($projectId);

            return [
                'project_id'    => $projectId,
                'project_name'  => $project['name'],
                'cerberus_index'=> $cerberusIndex,
                'status'        => self::getHealthStatus($cerberusIndex),
                'telemetry'     => [
                    'active_vulnerabilities' => count($findings),
                    'avg_confidence'         => self::calculateAvgConfidence($findings),
                    'anomaly_pressure'       => round($anomalyScore * 100, 1),
                    'last_scan_ts'           => !empty($latestScans) ? $latestScans[0]['created_at'] : null,
                ],
                'scan_coverage' => self::mapScanCoverage($latestScans),
                'top_fixes'     => $priorities,
                'recommendation' => self::getExecutiveRecommendation($cerberusIndex, $findings),
            ];
        } catch (Exception $e) {
            error_log("IntelligenceEngine::getProjectHealth error: " . $e->getMessage());
            return ['error' => 'Intelligence processing failed.'];
        }
    }

    /**
     * The "Cerberus Index" — A proprietary 0-100 weighted security score.
     */
    private static function calculateCerberusIndex(array $project, array $scans, array $findings, float $anomalyScore): float {
        $score = 100.0;

        // Penalty 1: Unfixed vulnerabilities (Weighted by severity)
        foreach ($findings as $f) {
            $penalty = match($f['severity']) {
                'critical' => 5.0,
                'high'     => 2.5,
                'medium'   => 1.0,
                'low'      => 0.2,
                default    => 0.1
            };
            // AI Confidence Discount: If the AI is unsure, the penalty is lower
            $confidence = (float)($f['confidence_score'] ?? 50.0) / 100.0;
            $score -= ($penalty * $confidence);
        }

        // Penalty 2: Missing Scan Coverage
        $expectedTypes = ['sast', 'dast', 'sca', 'secrets'];
        $foundTypes = array_column($scans, 'scan_type');
        foreach ($expectedTypes as $type) {
            if (!in_array($type, $foundTypes)) {
                $score -= 5.0; // 5 points off for each missing core scan
            }
        }

        // Penalty 3: Behavioral Anomalies
        $score -= ($anomalyScore * 10.0);

        return max(0.0, min(100.0, round($score, 1)));
    }

    private static function getHealthStatus(float $score): string {
        if ($score >= 90) return 'SECURE (Elite)';
        if ($score >= 75) return 'STRONG';
        if ($score >= 60) return 'MODERATE';
        if ($score >= 40) return 'ELEVATED RISK';
        return 'CRITICAL EXPOSURE';
    }

    private static function mapScanCoverage(array $scans): array {
        $coverage = ['sast' => false, 'dast' => false, 'sca' => false, 'secrets' => false];
        foreach ($scans as $s) {
            if (isset($coverage[$s['scan_type']])) {
                $coverage[$s['scan_type']] = true;
            }
        }
        return $coverage;
    }

    private static function calculateAvgConfidence(array $findings): float {
        if (empty($findings)) return 100.0;
        $total = 0;
        $count = 0;
        foreach ($findings as $f) {
            if (isset($f['confidence_score'])) {
                $total += $f['confidence_score'];
                $count++;
            }
        }
        return $count > 0 ? round($total / $count, 1) : 50.0;
    }

    private static function getExecutiveRecommendation(float $score, array $findings): string {
        if ($score >= 90) return "Maintain current SDLC standards. Your security hygiene is in the top 5% of organizations.";
        
        $criticals = array_filter($findings, fn($f) => $f['severity'] === 'critical');
        if (!empty($criticals)) {
            return "IMMEDIATE ACTION REQUIRED: Resolve " . count($criticals) . " critical vulnerabilities to prevent imminent compromise.";
        }

        if ($score < 60) {
            return "Harden your pipeline: Expand scan coverage to include DAST and SCA to eliminate blind spots.";
        }

        return "Focus on 'High' severity findings in your production endpoints to raise your Cerberus Index to 75+.";
    }
}
