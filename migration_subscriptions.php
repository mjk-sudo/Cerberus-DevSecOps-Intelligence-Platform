<?php
require_once __DIR__ . '/core/Database.php';

try {
    Database::execute("ALTER TABLE payments ADD COLUMN company_slug VARCHAR(100) NULL");
    Database::execute("ALTER TABLE payments ADD COLUMN expires_at DATETIME NULL");
    echo "Migration successful.\n";
} catch (Exception $e) {
    echo "Migration failed or already applied: " . $e->getMessage() . "\n";
}
