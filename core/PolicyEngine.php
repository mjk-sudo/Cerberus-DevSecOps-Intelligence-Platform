<?php
// core/PolicyEngine.php — evaluates active policy rules against build/scan results.

require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/AuditLogger.php';
require_once __DIR__ . '/Notification.php';
require_once __DIR__ . '/../config/auth.php';

class PolicyEngine {

    /** Evaluate every active policy for the build's project. Returns 'passed', 'warning', or 'blocked'. */
    public static function evaluateBuild(int $buildId): string {
        $build = Database::fetch("SELECT * FROM builds WHERE id = ?", [$buildId]);
        if (!$build) return 'passed';
        $projectId = (int) $build['project_id'];

        // Aggregate scan summary for this build (or the project's most recent if build has no scan).
        $summary = self::summaryForProjectScan($projectId, $buildId);

        $policies = Database::fetchAll(
            "SELECT * FROM policy_rules WHERE is_active = 1 AND (project_id = ? OR project_id IS NULL)",
            [$projectId]
        );

        $finalResult = 'passed';
        foreach ($policies as $p) {
            $r = self::evaluatePolicy($p, $summary);
            if ($r !== 'passed') {
                Database::execute(
                    "INSERT INTO gate_results (build_id, policy_id, result, trigger_reason) VALUES (?, ?, ?, ?)",
                    [$buildId, $p['id'], $r, 'Policy "' . $p['name'] . '" matched on summary.']
                );
            } else {
                Database::execute(
                    "INSERT INTO gate_results (build_id, policy_id, result, trigger_reason) VALUES (?, ?, 'passed', 'Within policy threshold.')",
                    [$buildId, $p['id']]
                );
            }
            if ($r === 'blocked') $finalResult = 'blocked';
            elseif ($r === 'warned' && $finalResult !== 'blocked') $finalResult = 'warning';
        }

        Database::execute("UPDATE builds SET gate_status = ? WHERE id = ?", [$finalResult, $buildId]);
        if ($finalResult === 'blocked') {
            AuditLogger::log(null, 'build_blocked', 'build', $buildId, ['result' => $finalResult], 'critical');
            Notification::send((int)$build['triggered_by'], 'Build blocked', 'A policy gate blocked build #' . $buildId, 'policy_blocked', base_url('pages/builds/view.php?id=' . $buildId));
        }
        return $finalResult;
    }

    /** Evaluate one policy against a scan summary. Returns 'passed', 'warned', 'blocked'. */
    public static function evaluatePolicy(array $policy, array $summary): string {
        $cond = json_decode($policy['condition_json'] ?? '[]', true) ?: [];
        $sev = $cond['severity'] ?? null;
        $needed = (int) ($cond['count'] ?? 1);

        $actual = $sev ? (int)($summary[$sev . '_count'] ?? 0) : (int)($summary['total_count'] ?? 0);
        $matched = $actual >= $needed;
        if (!$matched) return 'passed';
        return $policy['rule_type'] === 'block' ? 'blocked' : 'warned';
    }

    private static function summaryForProjectScan(int $projectId, int $buildId): array {
        $row = Database::fetch(
            "SELECT critical_count, high_count, medium_count, low_count, info_count, total_count
             FROM security_scans
             WHERE project_id = ?
             ORDER BY created_at DESC LIMIT 1",
            [$projectId]
        );
        return $row ?: ['critical_count'=>0,'high_count'=>0,'medium_count'=>0,'low_count'=>0,'info_count'=>0,'total_count'=>0];
    }
}
