<?php
// migrate.php - Temporary script to run full database schema bootstrap
require_once __DIR__ . '/core/Database.php';

// Prevent timeout for large seed execution
set_time_limit(300);

try {
    $db = Database::pdo();
    
    echo "<div style='font-family:monospace; background:#000; color:#fff; padding:24px;'>";
    echo "<h3>🛡️ Cerberus Database Bootstrap</h3>";
    echo "Starting full database bootstrap...<br><br>";
    
    // 1. Disable Foreign Key Checks to allow table re-ordering
    $db->exec("SET FOREIGN_KEY_CHECKS = 0;");
    
    $files = [
        'database/schema.sql' => "Core tables schema",
        'database/seed.sql' => "Threat rules and threat intelligence seed data",
        'database/migration_advanced_features.sql' => "Pipeline and advanced features extension",
        'database/migration_v2_advanced_features.sql' => "Analytics and ML advisor extension",
        'database/fix_missing_columns.sql' => "Final schema integrity column fixes"
    ];
    
    foreach ($files as $filePath => $description) {
        $fullPath = __DIR__ . '/' . $filePath;
        if (!file_exists($fullPath)) {
            echo "⚠️ Skip optional file (not found): {$filePath}<br>\n";
            continue;
        }
        
        echo "⏳ Loading {$description} ({$filePath})...<br>";
        $sql = file_get_contents($fullPath);
        if ($sql === false) {
            throw new Exception("Could not read file: {$filePath}");
        }
        
        $db->exec($sql);
        echo "✅ Successfully executed {$filePath}<br><br>";
    }
    
    // 2. Re-enable Foreign Key Checks
    $db->exec("SET FOREIGN_KEY_CHECKS = 1;");
    
    echo "<br><b style='color:#4ade80;'>🎉 Database Bootstrap Completed Successfully! Your cloud database is ready.</b>";
    echo "</div>";
} catch (Exception $e) {
    // Make sure we re-enable foreign keys if we error out
    try {
        Database::pdo()->exec("SET FOREIGN_KEY_CHECKS = 1;");
    } catch (Exception $ex) {}
    
    echo "<br><span style='color:#f87171;'><b>❌ Migration failed:</b> " . htmlspecialchars($e->getMessage()) . "</span></div>";
}
