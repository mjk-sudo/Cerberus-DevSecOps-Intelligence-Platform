-- CERBERUS Schema Migration: Advanced Security Features
-- Adds tables for risk prioritization, anomaly detection, and enhanced reporting.

-- USE cerberus_db;

-- Anomaly detection log
CREATE TABLE IF NOT EXISTS anomaly_logs (
    id INT AUTO_INCREMENT PRIMARY KEY,
    build_id INT NULL,
    project_id INT NULL,
    anomaly_score DECIMAL(5,4) NOT NULL DEFAULT 0,
    verdict ENUM('normal','minor_deviation','anomalous','insufficient_data') NOT NULL DEFAULT 'normal',
    anomaly_count INT NOT NULL DEFAULT 0,
    details JSON NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_anomaly_project (project_id),
    INDEX idx_anomaly_build (build_id),
    INDEX idx_anomaly_score (anomaly_score),
    FOREIGN KEY (build_id) REFERENCES builds(id) ON DELETE SET NULL,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Risk priority cache (optional: to avoid recalculating on every page load)
CREATE TABLE IF NOT EXISTS risk_scores (
    id INT AUTO_INCREMENT PRIMARY KEY,
    vulnerability_id INT NOT NULL,
    project_id INT NOT NULL,
    risk_score DECIMAL(6,2) NOT NULL DEFAULT 0,
    priority ENUM('critical','high','medium','low','info') NOT NULL DEFAULT 'info',
    factors JSON NULL,
    calculated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uq_risk_vuln (vulnerability_id),
    INDEX idx_risk_project (project_id),
    INDEX idx_risk_score (risk_score),
    FOREIGN KEY (vulnerability_id) REFERENCES vulnerabilities(id) ON DELETE CASCADE,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
