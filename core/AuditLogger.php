<?php
// core/AuditLogger.php — INSERT-only audit log writer.

require_once __DIR__ . '/Database.php';

class AuditLogger {
    public static function log(
        ?int $userId,
        string $action,
        ?string $resourceType = null,
        ?int $resourceId = null,
        array $details = [],
        string $severity = 'info'
    ): void {
        try {
            $companyId = $_SESSION['user']['company_id'] ?? 'nexgen';
            Database::execute(
                "INSERT INTO audit_logs (user_id, action, resource_type, resource_id, details, ip_address, user_agent, severity, company_id)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    $userId,
                    $action,
                    $resourceType,
                    $resourceId,
                    json_encode($details, JSON_UNESCAPED_SLASHES),
                    $_SERVER['REMOTE_ADDR'] ?? null,
                    substr($_SERVER['HTTP_USER_AGENT'] ?? '', 0, 500),
                    in_array($severity, ['info','warning','critical'], true) ? $severity : 'info',
                    $companyId
                ]
            );
        } catch (Throwable $e) {
            // Never let audit failures break the request.
            error_log('[AUDIT] write failed: ' . $e->getMessage());
        }
    }
}
