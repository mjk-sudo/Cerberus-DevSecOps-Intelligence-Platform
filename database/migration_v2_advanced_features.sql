-- ============================================================================
-- CERBERUS v2 Migration: Advanced Security Features
-- Adds tables for Attack Replay, Attack Path Prediction, False Positive
-- Reduction, Threat Correlation Engine, and AI Assistant.
-- Run AFTER schema.sql and seed.sql. Does NOT alter any existing tables.
-- ============================================================================

-- USE cerberus_db;

-- =========================================================================
-- Feature 1: Attack Replay Simulator
-- =========================================================================
CREATE TABLE IF NOT EXISTS attack_simulations (
    id INT PRIMARY KEY AUTO_INCREMENT,
    vulnerability_id INT NOT NULL,
    attack_flow JSON NOT NULL COMMENT 'Array of attack steps with technical details',
    affected_components JSON NOT NULL COMMENT 'List of components in the attack chain',
    simulation_code TEXT COMMENT 'Sanitized PoC code for display',
    mitigation_steps JSON NOT NULL COMMENT 'Step-by-step remediation',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (vulnerability_id) REFERENCES vulnerabilities(id) ON DELETE CASCADE,
    INDEX idx_vuln_simulation (vulnerability_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- =========================================================================
-- Feature 2: Attack Path Prediction Engine
-- =========================================================================
CREATE TABLE IF NOT EXISTS attack_paths (
    id INT PRIMARY KEY AUTO_INCREMENT,
    project_id INT NOT NULL,
    initial_vulnerability_id INT NOT NULL,
    attack_chain JSON NOT NULL COMMENT 'Predicted sequence of exploitation steps',
    confidence_score DECIMAL(5,2) NOT NULL COMMENT 'Prediction confidence 0-100',
    impact_assessment JSON NOT NULL COMMENT 'Business impact analysis',
    mitre_tactics JSON COMMENT 'MITRE ATT&CK tactics used',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
    FOREIGN KEY (initial_vulnerability_id) REFERENCES vulnerabilities(id) ON DELETE CASCADE,
    INDEX idx_project_paths (project_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- =========================================================================
-- Feature 3: Smart False Positive Reduction
-- =========================================================================
CREATE TABLE IF NOT EXISTS vulnerability_analysis (
    id INT PRIMARY KEY AUTO_INCREMENT,
    vulnerability_id INT NOT NULL,
    confidence_score DECIMAL(5,2) NOT NULL COMMENT 'Confidence 0-100',
    false_positive_probability DECIMAL(5,2) COMMENT 'Likelihood this is FP',
    analysis_factors JSON NOT NULL COMMENT 'Factors affecting confidence',
    similar_findings_merged INT DEFAULT 0 COMMENT 'Count of duplicates merged',
    user_feedback ENUM('confirmed','false_positive','unclear') DEFAULT NULL,
    automated_verification JSON COMMENT 'Results of automated checks',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (vulnerability_id) REFERENCES vulnerabilities(id) ON DELETE CASCADE,
    UNIQUE KEY unique_vuln_analysis (vulnerability_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS false_positive_feedback (
    id INT PRIMARY KEY AUTO_INCREMENT,
    vulnerability_id INT NOT NULL,
    user_id INT NOT NULL,
    is_false_positive BOOLEAN NOT NULL,
    reason TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (vulnerability_id) REFERENCES vulnerabilities(id),
    FOREIGN KEY (user_id) REFERENCES users(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- =========================================================================
-- Feature 4: Autonomous Threat Correlation Engine
-- =========================================================================
CREATE TABLE IF NOT EXISTS security_events (
    id INT PRIMARY KEY AUTO_INCREMENT,
    event_type ENUM('scan_finding','build_failure','auth_attempt','file_access','code_change','deployment') NOT NULL,
    project_id INT,
    severity ENUM('critical','high','medium','low','info') NOT NULL,
    event_data JSON NOT NULL COMMENT 'Event-specific payload',
    timestamp DATETIME NOT NULL,
    source VARCHAR(100) COMMENT 'Event source (sast, sca, audit_log, etc)',
    user_id INT,
    FOREIGN KEY (project_id) REFERENCES projects(id),
    FOREIGN KEY (user_id) REFERENCES users(id),
    INDEX idx_se_timestamp (timestamp),
    INDEX idx_se_project_time (project_id, timestamp)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS threat_incidents (
    id INT PRIMARY KEY AUTO_INCREMENT,
    project_id INT NOT NULL,
    incident_type VARCHAR(100) NOT NULL COMMENT 'e.g. ransomware, data_exfiltration',
    severity ENUM('critical','high','medium','low') NOT NULL,
    confidence_score DECIMAL(5,2) NOT NULL,
    event_chain JSON NOT NULL COMMENT 'Correlated events in chronological order',
    mitre_tactics JSON COMMENT 'MITRE ATT&CK tactics detected',
    timeline_visualization JSON COMMENT 'Timeline data for frontend',
    status ENUM('active','investigating','resolved','false_alarm') DEFAULT 'active',
    first_seen DATETIME NOT NULL,
    last_updated DATETIME NOT NULL,
    assigned_to INT,
    FOREIGN KEY (project_id) REFERENCES projects(id),
    FOREIGN KEY (assigned_to) REFERENCES users(id),
    INDEX idx_ti_status_severity (status, severity)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS event_correlation_rules (
    id INT PRIMARY KEY AUTO_INCREMENT,
    rule_name VARCHAR(100) NOT NULL,
    event_pattern JSON NOT NULL COMMENT 'Pattern matching criteria',
    time_window_minutes INT NOT NULL COMMENT 'Max time between correlated events',
    confidence_threshold DECIMAL(5,2) DEFAULT 70.00,
    mitre_tactics JSON,
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- =========================================================================
-- Feature 5: Secure AI Assistant
-- =========================================================================
CREATE TABLE IF NOT EXISTS ai_analysis_cache (
    id INT PRIMARY KEY AUTO_INCREMENT,
    query_hash VARCHAR(64) UNIQUE NOT NULL COMMENT 'SHA256 of query',
    query_type ENUM('explain_vuln','suggest_fix','summarize_scan','prioritize_risks') NOT NULL,
    context_data JSON NOT NULL,
    response_text TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    access_count INT DEFAULT 0,
    last_accessed TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_aic_query_hash (query_hash),
    INDEX idx_aic_last_accessed (last_accessed)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- =========================================================================
-- Seed: Default Correlation Rules
-- =========================================================================
INSERT IGNORE INTO event_correlation_rules (rule_name, event_pattern, time_window_minutes, confidence_threshold, mitre_tactics) VALUES
('Ransomware Attack Chain',
 '{"pattern":[{"type":"scan_finding","severity":["critical","high"],"cwe":["CWE-78","CWE-94"]},{"type":"code_change","suspicious":true},{"type":"file_access","pattern":"mass_encryption"},{"type":"deployment","unauthorized":true}]}',
 120, 75.00,
 '["Initial Access","Execution","Impact"]'),
('Data Exfiltration Chain',
 '{"pattern":[{"type":"scan_finding","cwe":"CWE-89"},{"type":"auth_attempt","result":"success","privilege_level":"elevated"},{"type":"file_access","sensitive":true,"volume":"high"},{"type":"deployment","outbound_traffic":"suspicious"}]}',
 180, 80.00,
 '["Initial Access","Privilege Escalation","Collection","Exfiltration"]'),
('Persistence Mechanism',
 '{"pattern":[{"type":"scan_finding","cwe":"CWE-798"},{"type":"code_change","file":"auth|admin|config"},{"type":"auth_attempt","backdoor":true}]}',
 240, 70.00,
 '["Persistence","Defense Evasion"]'),
('Supply Chain Compromise',
 '{"pattern":[{"type":"scan_finding","source":"sca","severity":"critical"},{"type":"code_change","dependency":"modified"},{"type":"build_failure","suspicious":true}]}',
 60, 85.00,
 '["Initial Access","Execution"]');

-- =========================================================================
-- Done! All new tables added without modifying existing schema.
-- =========================================================================
