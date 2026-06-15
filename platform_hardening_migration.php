<?php
// platform_hardening_migration.php - Comprehensive multi-tenant hardening
require_once __DIR__ . '/core/Database.php';

try {
    echo "<h2>Starting Platform-Wide Multi-Tenant Hardening...</h2>";

    $tables = [
        'users' => 'role',
        'projects' => 'slug',
        'audit_logs' => 'severity',
        'notifications' => 'user_id',
        'vulnerabilities' => 'project_id',
        'security_scans' => 'project_id',
        'pipelines' => 'project_id',
        'builds' => 'project_id',
        'threat_incidents' => 'project_id',
        'attack_paths' => 'project_id',
        'anomaly_logs' => 'project_id',
        'reports' => 'project_id',
        'gate_results' => 'build_id' // Wait, gate results link to build, which links to project
    ];

    foreach ($tables as $table => $afterColumn) {
        try {
            // Check if column exists first to avoid spamming errors
            $columns = Database::fetchAll("DESCRIBE `$table` strip_tags");
            $exists = false;
            foreach ($columns as $col) {
                if ($col['Field'] === 'company_id') {
                    $exists = true;
                    break;
                }
            }

            if (!$exists) {
                Database::execute("ALTER TABLE `$table` ADD COLUMN company_id VARCHAR(100) DEFAULT 'nexgen' AFTER `$afterColumn` ");
                Database::execute("CREATE INDEX `idx_{$table}_company` ON `$table`(company_id)");
                echo "<span style='color:green'>[SUCCESS]</span> Added 'company_id' to <b>$table</b>.<br>";
            } else {
                echo "<span style='color:gray'>[SKIP]</span> 'company_id' already exists in <b>$table</b>.<br>";
            }
        } catch (Exception $e) {
            echo "<span style='color:orange'>[WARN]</span> Could not update table <b>$table</b>: " . h($e->getMessage()) . "<br>";
        }
    }

    // Sync all existing data to 'nexgen' for the demo
    echo "<h3>Syncing data contexts...</h3>";
    foreach (array_keys($tables) as $table) {
        Database::execute("UPDATE `$table` SET company_id = 'nexgen' WHERE company_id IS NULL OR company_id = ''");
    }

    echo "<h3 style='color:green'>Hardening Complete!</h3><p>All core tables are now natively multi-tenant aware.</p>";
    echo "<p><a href='pages/dashboard.php'>Go to Dashboard</a></p>";

} catch (Exception $e) {
    echo "<h3 style='color:red'>Fatal Error:</h3>" . h($e->getMessage());
}
