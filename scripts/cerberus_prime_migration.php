<?php
// scripts/cerberus_prime_migration.php — Comprehensive migration for all Cerberus Prime features.
// Adds API keys, vulnerability analysis tables, and feedback systems.

require_once __DIR__ . '/../core/Database.php';

echo "🔱 Cerberus Prime — Global Migration Suite\n";
echo "───────────────────────────────────────────\n";

try {
    // 1. API Keys for CI/CD
    $cols = Database::fetchAll("SHOW COLUMNS FROM users LIKE 'api_key'");
    if (empty($cols)) {
        Database::execute("ALTER TABLE users ADD COLUMN api_key VARCHAR(64) NULL UNIQUE AFTER password_hash");
        echo "✓ Added 'api_key' column to users.\n";
    }

    // 2. Vulnerability Analysis Table (FalsePositiveReducer)
    Database::execute("CREATE TABLE IF NOT EXISTS vulnerability_analysis (
        id INT PRIMARY KEY AUTO_INCREMENT,
        vulnerability_id INT UNIQUE NOT NULL,
        confidence_score DECIMAL(5,2) NOT NULL,
        false_positive_probability DECIMAL(5,2) NOT NULL,
        analysis_factors JSON,
        automated_verification JSON,
        user_feedback ENUM('pending', 'confirmed', 'false_positive') DEFAULT 'pending',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
        FOREIGN KEY (vulnerability_id) REFERENCES vulnerabilities(id) ON DELETE CASCADE
    ) ENGINE=InnoDB");
    echo "✓ Table 'vulnerability_analysis' is ready.\n";

    // 3. False Positive Feedback Table
    Database::execute("CREATE TABLE IF NOT EXISTS false_positive_feedback (
        id INT PRIMARY KEY AUTO_INCREMENT,
        vulnerability_id INT NOT NULL,
        user_id INT NOT NULL,
        is_false_positive BOOLEAN NOT NULL,
        reason TEXT,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (vulnerability_id) REFERENCES vulnerabilities(id) ON DELETE CASCADE,
        FOREIGN KEY (user_id) REFERENCES users(id)
    ) ENGINE=InnoDB");
    echo "✓ Table 'false_positive_feedback' is ready.\n";

    // 4. Generate initial API keys
    $users = Database::fetchAll("SELECT id, username FROM users WHERE api_key IS NULL");
    foreach ($users as $u) {
        $key = 'cerb_' . bin2hex(random_bytes(24));
        Database::execute("UPDATE users SET api_key = ? WHERE id = ?", [$key, $u['id']]);
        echo "  → API Key generated for '{$u['username']}': {$key}\n";
    }

    echo "───────────────────────────────────────────\n";
    echo "🔱 Cerberus Prime migration completed successfully.\n";

} catch (Exception $e) {
    echo "✗ Migration Error: " . $e->getMessage() . "\n";
    exit(1);
}
