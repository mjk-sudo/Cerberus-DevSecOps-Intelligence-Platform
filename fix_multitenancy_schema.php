<?php
// fix_multitenancy_schema.php - Migration script to add missing company_id columns
require_once __DIR__ . '/core/Database.php';

try {
    echo "Starting Multi-Tenancy Schema Migration...<br>";

    // 1. Add company_id to users table
    try {
        Database::execute("ALTER TABLE users ADD COLUMN company_id VARCHAR(50) DEFAULT 'nexgen' AFTER role");
        echo "[SUCCESS] Added 'company_id' to 'users' table.<br>";
    } catch (Exception $e) {
        echo "[INFO] 'company_id' might already exist in 'users' or: " . $e->getMessage() . "<br>";
    }

    // 2. Add company_id to projects table
    try {
        Database::execute("ALTER TABLE projects ADD COLUMN company_id VARCHAR(50) DEFAULT 'nexgen' AFTER slug");
        echo "[SUCCESS] Added 'company_id' to 'projects' table.<br>";
    } catch (Exception $e) {
        echo "[INFO] 'company_id' might already exist in 'projects' or: " . $e->getMessage() . "<br>";
    }

    // 3. Add payments table (Missing table causing 500 in hq/payments.php)
    try {
        Database::execute("
            CREATE TABLE IF NOT EXISTS payments (
                id INT PRIMARY KEY AUTO_INCREMENT,
                company_name VARCHAR(100) NOT NULL,
                admin_email VARCHAR(100) NOT NULL,
                plan_type VARCHAR(50) NOT NULL,
                amount DECIMAL(10,2) NOT NULL,
                payment_method VARCHAR(50) NOT NULL,
                transaction_id VARCHAR(100) UNIQUE,
                status ENUM('pending', 'approved', 'rejected') DEFAULT 'pending',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
        ");
        echo "[SUCCESS] Created 'payments' table.<br>";
    } catch (Exception $e) {
        echo "[ERROR] Failed to create 'payments' table: " . $e->getMessage() . "<br>";
    }

    // 4. Update existing users to have 'nexgen' company_id (just in case default didn't stick)
    Database::execute("UPDATE users SET company_id = 'nexgen' WHERE company_id IS NULL OR company_id = ''");
    Database::execute("UPDATE projects SET company_id = 'nexgen' WHERE company_id IS NULL OR company_id = ''");
    
    echo "<h3>Migration Complete!</h3><p>You should now be able to log in using 'nexgen' as the company workspace.</p>";
    echo "<p><a href='login.php'>Return to Login</a></p>";

} catch (Exception $e) {
    echo "<h3>Fatal Error during migration:</h3>" . $e->getMessage();
}
