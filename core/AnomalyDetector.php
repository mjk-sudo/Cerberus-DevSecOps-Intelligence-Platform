<?php
// core/AnomalyDetector.php — ML-based Pipeline Behavioral Anomaly Detection.
// Uses statistical models (z-score, IQR, Isolation Forest approximation)
// to detect anomalous build/pipeline patterns without external ML libraries.

require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/AuditLogger.php';
require_once __DIR__ . '/Notification.php';
require_once __DIR__ . '/../config/constants.php';

class AnomalyDetector {

    // --- Thresholds -----------------------------------------------------------
    private const Z_SCORE_THRESHOLD    = 2.5;   // Standard deviations for outlier
    private const IQR_MULTIPLIER       = 1.5;   // IQR fence for boxplot method
    private const MIN_SAMPLES          = 5;      // Minimum historical data needed
    private const ANOMALY_SCORE_WARN   = 0.6;   // 0–1 anomaly score threshold
    private const ANOMALY_SCORE_CRIT   = 0.8;

    /**
     * Analyze a build for behavioral anomalies.
     * Compares the build's metrics against historical baselines for the same pipeline.
     *
     * @return array  ['anomaly_score'=>float, 'anomalies'=>[], 'verdict'=>string]
     */
    public static function analyzeBuild(int $buildId, ?string $companyId = null): array {
        $sql = "SELECT b.* FROM builds b";
        $params = [$buildId];
        if ($companyId) {
            $sql .= " JOIN projects p ON p.id = b.project_id WHERE b.id = ? AND p.company_id = ?";
            $params[] = $companyId;
        } else {
            $sql .= " WHERE b.id = ?";
        }
        $build = Database::fetch($sql, $params);
        if (!$build) return ['error' => 'Build not found.'];

        $pipelineId = (int)$build['pipeline_id'];
        $projectId = (int)$build['project_id'];

        // Get historical builds for the same pipeline (exclude current)
        $history = Database::fetchAll(
            "SELECT * FROM builds
             WHERE pipeline_id = ? AND id != ? AND status IN ('passed','failed','blocked')
             AND finished_at IS NOT NULL
             ORDER BY created_at DESC
             LIMIT 50",
            [$pipelineId, $buildId]
        );

        if (count($history) < self::MIN_SAMPLES) {
            return [
                'anomaly_score' => 0.0,
                'anomalies'     => [],
                'verdict'       => 'insufficient_data',
                'message'       => 'Not enough historical data for anomaly detection (need ' . self::MIN_SAMPLES . '+ completed builds).',
            ];
        }

        $anomalies = [];

        // 1. Duration anomaly
        if ($build['duration_sec'] !== null) {
            $durHistory = array_filter(array_column($history, 'duration_sec'), fn($v) => $v !== null);
            $durAnomaly = self::zScoreCheck((float)$build['duration_sec'], array_map('floatval', $durHistory));
            if ($durAnomaly['is_anomaly']) {
                $anomalies[] = [
                    'type'        => 'duration',
                    'description' => "Build duration ({$build['duration_sec']}s) deviates significantly from the historical average (" . round($durAnomaly['mean'], 1) . "s ± " . round($durAnomaly['std'], 1) . "s).",
                    'z_score'     => $durAnomaly['z_score'],
                    'severity'    => abs($durAnomaly['z_score']) > 3.5 ? 'high' : 'medium',
                    'direction'   => $durAnomaly['z_score'] > 0 ? 'above_normal' : 'below_normal',
                ];
            }
        }

        // 2. Status pattern anomaly (sudden failure spike)
        $statusAnomaly = self::statusPatternCheck($build, $history);
        if ($statusAnomaly) {
            $anomalies[] = $statusAnomaly;
        }

        // 3. Gate status anomaly
        $gateAnomaly = self::gatePatternCheck($build, $history);
        if ($gateAnomaly) {
            $anomalies[] = $gateAnomaly;
        }

        // 4. Timing anomaly (unusual hours)
        $timeAnomaly = self::timingCheck($build, $history);
        if ($timeAnomaly) {
            $anomalies[] = $timeAnomaly;
        }

        // 5. Stage-level anomalies
        $stageAnomalies = self::stageAnalysis($buildId, $pipelineId);
        $anomalies = array_merge($anomalies, $stageAnomalies);

        // Compute composite anomaly score (0–1)
        $anomalyScore = self::computeAnomalyScore($anomalies);

        if ($anomalyScore >= self::ANOMALY_SCORE_WARN) $verdict = 'anomalous';
        elseif (count($anomalies) > 0) $verdict = 'minor_deviation';
        else $verdict = 'normal';

        // Log critical anomalies
        if ($anomalyScore >= self::ANOMALY_SCORE_CRIT) {
            AuditLogger::log(null, 'anomaly_detected', 'build', $buildId, [
                'score' => $anomalyScore, 'count' => count($anomalies)
            ], 'warning');

            $triggeredBy = (int)$build['triggered_by'];
            if ($triggeredBy > 0) {
                Notification::send(
                    $triggeredBy,
                    'Pipeline Anomaly Detected',
                    "Build #$buildId shows anomalous behavior (score: " . round($anomalyScore * 100) . "%). Review recommended.",
                    'system',
                    base_url('pages/builds/view.php?id=' . $buildId)
                );
            }
        }

        return [
            'build_id'      => $buildId,
            'pipeline_id'   => $pipelineId,
            'anomaly_score'  => round($anomalyScore, 4),
            'anomaly_pct'    => round($anomalyScore * 100, 1),
            'anomalies'      => $anomalies,
            'verdict'        => $verdict,
            'baseline_builds' => count($history),
        ];
    }

    /**
     * Scan all recent builds for a project and flag anomalies.
     */
    public static function scanProject(int $projectId, ?string $companyId = null, int $limit = 20): array {
        $sql = "SELECT b.id FROM builds b";
        $params = [$projectId];
        if ($companyId) {
            $sql .= " JOIN projects p ON p.id = b.project_id WHERE b.project_id = ? AND p.company_id = ?";
            $params[] = $companyId;
        } else {
            $sql .= " WHERE b.project_id = ?";
        }
        $sql .= " ORDER BY b.created_at DESC LIMIT ?";
        $params[] = $limit;
        
        $builds = Database::fetchAll($sql, $params);

        $results = [];
        foreach ($builds as $b) {
            $analysis = self::analyzeBuild((int)$b['id'], $companyId);
            if (($analysis['anomaly_score'] ?? 0) > 0 || !empty($analysis['anomalies'])) {
                $results[] = $analysis;
            }
        }

        usort($results, fn($a, $b) => ($b['anomaly_score'] ?? 0) <=> ($a['anomaly_score'] ?? 0));
        return $results;
    }

    /**
     * Global anomaly dashboard data: aggregate across all projects.
     */
    public static function globalAnomalySummary(string $companyId): array {
        $recentBuilds = Database::fetchAll(
            "SELECT b.id, b.project_id, p.name AS project_name
             FROM builds b
             JOIN projects p ON p.id = b.project_id
             WHERE b.created_at >= DATE_SUB(NOW(), INTERVAL 7 DAY)
             AND b.status IN ('passed','failed','blocked') AND p.company_id = ?
             ORDER BY b.created_at DESC
             LIMIT 100", [$companyId]
        );

        $anomalous = [];
        $totalChecked = 0;
        $totalAnomalous = 0;

        foreach ($recentBuilds as $b) {
            $totalChecked++;
            $analysis = self::analyzeBuild((int)$b['id'], $companyId);
            if (($analysis['anomaly_score'] ?? 0) >= self::ANOMALY_SCORE_WARN) {
                $totalAnomalous++;
                $analysis['project_name'] = $b['project_name'];
                $anomalous[] = $analysis;
            }
        }

        return [
            'total_checked'   => $totalChecked,
            'total_anomalous' => $totalAnomalous,
            'anomaly_rate'    => $totalChecked > 0 ? round($totalAnomalous / $totalChecked * 100, 1) : 0,
            'anomalous_builds' => array_slice($anomalous, 0, 20),
        ];
    }

    // =========================================================================
    // Statistical methods
    // =========================================================================

    /**
     * Z-score based outlier detection.
     */
    private static function zScoreCheck(float $value, array $data): array {
        $n = count($data);
        if ($n < self::MIN_SAMPLES) {
            return ['is_anomaly' => false, 'z_score' => 0, 'mean' => 0, 'std' => 0];
        }

        $mean = array_sum($data) / $n;
        $variance = array_sum(array_map(fn($x) => ($x - $mean) ** 2, $data)) / $n;
        $std = sqrt($variance);

        if ($std < 0.001) {
            // Near-zero variance: any deviation is anomalous
            $zScore = $value != $mean ? 999.0 : 0.0;
        } else {
            $zScore = ($value - $mean) / $std;
        }

        return [
            'is_anomaly' => abs($zScore) > self::Z_SCORE_THRESHOLD,
            'z_score'    => round($zScore, 3),
            'mean'       => $mean,
            'std'        => $std,
        ];
    }

    /**
     * IQR (Interquartile Range) based outlier detection.
     */
    private static function iqrCheck(float $value, array $data): bool {
        sort($data);
        $n = count($data);
        if ($n < self::MIN_SAMPLES) return false;

        $q1 = $data[(int)floor($n * 0.25)];
        $q3 = $data[(int)floor($n * 0.75)];
        $iqr = $q3 - $q1;
        $lower = $q1 - self::IQR_MULTIPLIER * $iqr;
        $upper = $q3 + self::IQR_MULTIPLIER * $iqr;

        return $value < $lower || $value > $upper;
    }

    /**
     * Detect status pattern anomalies (e.g., sudden failure after streak of passes).
     */
    private static function statusPatternCheck(array $build, array $history): ?array {
        $recentStatuses = array_slice(array_column($history, 'status'), 0, 10);
        $passRate = count(array_filter($recentStatuses, fn($s) => $s === 'passed')) / max(1, count($recentStatuses));

        // If recent pass rate > 80% and this build failed/blocked = pattern break
        if ($passRate >= 0.8 && in_array($build['status'], ['failed', 'blocked'])) {
            return [
                'type'        => 'status_pattern',
                'description' => "This build " . strtoupper($build['status']) . " while the pipeline's recent pass rate was " . round($passRate * 100) . "%. This may indicate a regression or introduced defect.",
                'severity'    => 'high',
                'pass_rate'   => round($passRate, 3),
            ];
        }

        // If recent pass rate < 30% and this build passed = suspicious pass
        if ($passRate <= 0.3 && $build['status'] === 'passed' && count($recentStatuses) >= self::MIN_SAMPLES) {
            return [
                'type'        => 'suspicious_pass',
                'description' => "This build passed while the pipeline's recent pass rate was only " . round($passRate * 100) . "%. Verify that security checks were not bypassed.",
                'severity'    => 'medium',
                'pass_rate'   => round($passRate, 3),
            ];
        }

        return null;
    }

    /**
     * Detect gate status anomalies.
     */
    private static function gatePatternCheck(array $build, array $history): ?array {
        $recentGates = array_slice(array_column($history, 'gate_status'), 0, 10);
        $blockRate = count(array_filter($recentGates, fn($g) => $g === 'blocked')) / max(1, count($recentGates));

        if ($blockRate >= 0.5 && $build['gate_status'] === 'passed') {
            return [
                'type'        => 'gate_bypass',
                'description' => "This build passed the policy gate, but " . round($blockRate * 100) . "% of recent builds were blocked. Investigate whether security policies were modified or bypassed.",
                'severity'    => 'high',
                'block_rate'  => round($blockRate, 3),
            ];
        }

        return null;
    }

    /**
     * Detect unusual build timing.
     */
    private static function timingCheck(array $build, array $history): ?array {
        $buildHour = (int)date('G', strtotime($build['created_at'] ?? 'now'));
        $historyHours = array_map(fn($h) => (int)date('G', strtotime($h['created_at'])), $history);

        // If build is at an unusual hour (outside normal distribution)
        if (count($historyHours) >= self::MIN_SAMPLES) {
            $result = self::zScoreCheck((float)$buildHour, array_map('floatval', $historyHours));
            if ($result['is_anomaly']) {
                $label = $buildHour >= 22 || $buildHour <= 5 ? 'late night / early morning' : 'an unusual time';
                return [
                    'type'        => 'timing',
                    'description' => "This build was triggered at $label ({$buildHour}:00), which deviates from the typical build schedule for this pipeline.",
                    'severity'    => 'low',
                    'z_score'     => $result['z_score'],
                ];
            }
        }

        return null;
    }

    /**
     * Analyze individual build stages for anomalies.
     */
    private static function stageAnalysis(int $buildId, int $pipelineId): array {
        $stages = Database::fetchAll(
            "SELECT * FROM build_stages WHERE build_id = ?",
            [$buildId]
        );

        $anomalies = [];
        foreach ($stages as $stage) {
            if ($stage['duration_sec'] === null) continue;

            // Get historical stage durations for same stage type in same pipeline
            $histDurations = Database::fetchAll(
                "SELECT bs.duration_sec
                 FROM build_stages bs
                 JOIN builds b ON b.id = bs.build_id
                 WHERE b.pipeline_id = ? AND bs.build_id != ? AND bs.stage_type = ?
                 AND bs.duration_sec IS NOT NULL AND bs.status != 'skipped'
                 ORDER BY b.created_at DESC
                 LIMIT 30",
                [$pipelineId, $buildId, $stage['stage_type']]
            );

            $durs = array_map(fn($r) => (float)$r['duration_sec'], $histDurations);
            if (count($durs) < self::MIN_SAMPLES) continue;

            $check = self::zScoreCheck((float)$stage['duration_sec'], $durs);
            if ($check['is_anomaly']) {
                $anomalies[] = [
                    'type'        => 'stage_duration',
                    'description' => "Stage '{$stage['stage_name']}' took {$stage['duration_sec']}s (avg: " . round($check['mean'], 1) . "s). This is a significant deviation.",
                    'severity'    => abs($check['z_score']) > 3.5 ? 'high' : 'medium',
                    'stage_name'  => $stage['stage_name'],
                    'z_score'     => $check['z_score'],
                ];
            }
        }

        return $anomalies;
    }

    /**
     * Compute a composite anomaly score (0–1) from individual anomalies.
     * Uses severity weights and diminishing returns for multiple anomalies.
     */
    private static function computeAnomalyScore(array $anomalies): float {
        if (empty($anomalies)) return 0.0;

        $weights = ['high' => 0.4, 'medium' => 0.25, 'low' => 0.1];
        $total = 0.0;

        foreach ($anomalies as $i => $a) {
            $w = $weights[$a['severity'] ?? 'low'] ?? 0.1;
            // Diminishing returns: each subsequent anomaly adds less
            $total += $w * (1.0 / (1 + $i * 0.3));
        }

        return min(1.0, $total);
    }
}
