<?php
// scripts/migrate_api_keys.php — Adds api_key column to users table for CI/CD integration.
// Run this once: php scripts/migrate_api_keys.php

require_once __DIR__ . '/../core/Database.php';

echo "Cerberus CI/CD Migration — Adding API key support...\n";

try {
    // Check if column already exists
    $cols = Database::fetchAll("SHOW COLUMNS FROM users LIKE 'api_key'");
    if (empty($cols)) {
        Database::execute("ALTER TABLE users ADD COLUMN api_key VARCHAR(64) NULL UNIQUE AFTER password_hash");
        echo "✓ Added 'api_key' column to users table.\n";
    } else {
        echo "· 'api_key' column already exists.\n";
    }

    // Generate API keys for existing users who don't have one
    $users = Database::fetchAll("SELECT id, username FROM users WHERE api_key IS NULL");
    foreach ($users as $u) {
        $key = 'cerb_' . bin2hex(random_bytes(24));
        Database::execute("UPDATE users SET api_key = ? WHERE id = ?", [$key, $u['id']]);
        echo "  → Generated API key for user '{$u['username']}': {$key}\n";
    }

    echo "\n✓ Migration complete. Users can now authenticate via X-Cerberus-Key header.\n";
} catch (Exception $e) {
    echo "✗ Migration failed: " . $e->getMessage() . "\n";
    exit(1);
}
