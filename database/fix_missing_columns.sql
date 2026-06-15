-- ============================================================================
-- CERBERUS: Fix all missing columns for live deployment
-- Run this ONCE in phpMyAdmin on the live database
-- ============================================================================

-- Add company_id to projects table (used by dashboard, all pages)
ALTER TABLE projects ADD COLUMN company_id VARCHAR(50) DEFAULT 'nexgen' AFTER is_active;

-- Create payments table (used by Auth.php subscription check)
CREATE TABLE IF NOT EXISTS payments (
    id INT PRIMARY KEY AUTO_INCREMENT,
    company_slug VARCHAR(50) NOT NULL,
    plan VARCHAR(50) DEFAULT 'professional',
    amount DECIMAL(10,2) DEFAULT 0.00,
    status ENUM('pending','approved','rejected','expired') DEFAULT 'pending',
    expires_at DATETIME,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_payments_company (company_slug, status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
