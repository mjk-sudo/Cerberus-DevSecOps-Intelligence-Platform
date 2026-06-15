-- ============================================================================
-- CERBERUS schema.sql — 14 tables, full FK + indexes, MySQL 8.0 / utf8mb4
-- ============================================================================

-- Database is pre-created by the InfinityFree hosting dashboard.
-- Tables will be imported directly inside your selected database.

-- 1. Users -------------------------------------------------------------------
CREATE TABLE users (
    id INT PRIMARY KEY AUTO_INCREMENT,
    username VARCHAR(50) UNIQUE NOT NULL,
    email VARCHAR(100) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    role ENUM('admin','security_engineer','developer','viewer') NOT NULL DEFAULT 'developer',
    company_id VARCHAR(50) DEFAULT 'nexgen',
    full_name VARCHAR(100),
    avatar_initials CHAR(2),
    is_active BOOLEAN DEFAULT TRUE,
    last_login DATETIME,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB;

-- 2. Projects ----------------------------------------------------------------
CREATE TABLE projects (
    id INT PRIMARY KEY AUTO_INCREMENT,
    name VARCHAR(100) NOT NULL,
    slug VARCHAR(100) UNIQUE NOT NULL,
    description TEXT,
    language ENUM('java','php','python','javascript','go','mixed') DEFAULT 'java',
    risk_level ENUM('critical','high','medium','low') DEFAULT 'medium',
    owner_id INT NOT NULL,
    repository_url VARCHAR(255),
    security_score DECIMAL(5,2) DEFAULT 100.00,
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (owner_id) REFERENCES users(id)
) ENGINE=InnoDB;

-- 3. Pipelines ---------------------------------------------------------------
CREATE TABLE pipelines (
    id INT PRIMARY KEY AUTO_INCREMENT,
    project_id INT NOT NULL,
    name VARCHAR(100) NOT NULL,
    stages JSON NOT NULL,
    trigger_type ENUM('manual','webhook','schedule') DEFAULT 'manual',
    trigger_config JSON,
    is_active BOOLEAN DEFAULT TRUE,
    created_by INT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
    FOREIGN KEY (created_by) REFERENCES users(id)
) ENGINE=InnoDB;

-- 4. Builds ------------------------------------------------------------------
CREATE TABLE builds (
    id INT PRIMARY KEY AUTO_INCREMENT,
    pipeline_id INT NOT NULL,
    project_id INT NOT NULL,
    status ENUM('queued','running','passed','failed','blocked','cancelled') DEFAULT 'queued',
    commit_hash VARCHAR(40),
    commit_message VARCHAR(255),
    triggered_by INT NOT NULL,
    started_at DATETIME,
    finished_at DATETIME,
    duration_sec INT,
    gate_status ENUM('passed','blocked','warning','pending') DEFAULT 'pending',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (pipeline_id) REFERENCES pipelines(id),
    FOREIGN KEY (project_id) REFERENCES projects(id),
    FOREIGN KEY (triggered_by) REFERENCES users(id)
) ENGINE=InnoDB;

-- 5. Build Stages ------------------------------------------------------------
CREATE TABLE build_stages (
    id INT PRIMARY KEY AUTO_INCREMENT,
    build_id INT NOT NULL,
    stage_name VARCHAR(50) NOT NULL,
    stage_type ENUM('source','build','test','sast','sca','secrets','dast','deploy') NOT NULL,
    status ENUM('pending','running','passed','failed','skipped') DEFAULT 'pending',
    started_at DATETIME,
    finished_at DATETIME,
    duration_sec INT,
    log_output LONGTEXT,
    FOREIGN KEY (build_id) REFERENCES builds(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- 6. Security Scans ----------------------------------------------------------
CREATE TABLE security_scans (
    id INT PRIMARY KEY AUTO_INCREMENT,
    project_id INT NOT NULL,
    build_id INT,
    scan_type ENUM('sast','sca','dast','secrets','full') NOT NULL,
    status ENUM('queued','running','completed','failed') DEFAULT 'queued',
    score DECIMAL(5,2),
    critical_count INT DEFAULT 0,
    high_count INT DEFAULT 0,
    medium_count INT DEFAULT 0,
    low_count INT DEFAULT 0,
    info_count INT DEFAULT 0,
    total_count INT DEFAULT 0,
    files_scanned INT DEFAULT 0,
    lines_scanned INT DEFAULT 0,
    scan_duration_ms INT,
    raw_report JSON,
    triggered_by INT,
    started_at DATETIME,
    completed_at DATETIME,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (project_id) REFERENCES projects(id),
    FOREIGN KEY (build_id) REFERENCES builds(id),
    FOREIGN KEY (triggered_by) REFERENCES users(id)
) ENGINE=InnoDB;

-- 7. Vulnerabilities ---------------------------------------------------------
CREATE TABLE vulnerabilities (
    id INT PRIMARY KEY AUTO_INCREMENT,
    project_id INT NOT NULL,
    scan_id INT NOT NULL,
    rule_id VARCHAR(20) NOT NULL,
    title VARCHAR(255) NOT NULL,
    description TEXT,
    severity ENUM('critical','high','medium','low','info') NOT NULL,
    status ENUM('open','confirmed','in_progress','fixed','false_positive','wont_fix') DEFAULT 'open',
    owasp_category VARCHAR(10),
    cwe_id VARCHAR(10),
    file_path VARCHAR(500),
    line_start INT,
    line_end INT,
    code_snippet TEXT,
    remediation TEXT,
    assigned_to INT,
    confirmed_by INT,
    fixed_at DATETIME,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (project_id) REFERENCES projects(id),
    FOREIGN KEY (scan_id) REFERENCES security_scans(id),
    FOREIGN KEY (assigned_to) REFERENCES users(id),
    FOREIGN KEY (confirmed_by) REFERENCES users(id)
) ENGINE=InnoDB;

-- 8. Dependencies (SCA) ------------------------------------------------------
CREATE TABLE dependencies (
    id INT PRIMARY KEY AUTO_INCREMENT,
    project_id INT NOT NULL,
    scan_id INT NOT NULL,
    package_name VARCHAR(255) NOT NULL,
    current_version VARCHAR(50),
    safe_version VARCHAR(50),
    ecosystem ENUM('maven','npm','pip','composer','go') DEFAULT 'maven',
    is_vulnerable BOOLEAN DEFAULT FALSE,
    risk_level ENUM('critical','high','medium','low','none') DEFAULT 'none',
    cve_ids JSON,
    cvss_score DECIMAL(3,1),
    description TEXT,
    license VARCHAR(100),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (project_id) REFERENCES projects(id),
    FOREIGN KEY (scan_id) REFERENCES security_scans(id)
) ENGINE=InnoDB;

-- 9. Secret Findings ---------------------------------------------------------
CREATE TABLE secret_findings (
    id INT PRIMARY KEY AUTO_INCREMENT,
    project_id INT NOT NULL,
    scan_id INT NOT NULL,
    secret_type ENUM('aws_key','api_key','private_key','password','token','database_url','generic_secret') NOT NULL,
    masked_value VARCHAR(100),
    entropy DECIMAL(4,2),
    file_path VARCHAR(500),
    line_number INT,
    status ENUM('open','revoked','false_positive') DEFAULT 'open',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (project_id) REFERENCES projects(id),
    FOREIGN KEY (scan_id) REFERENCES security_scans(id)
) ENGINE=InnoDB;

-- 10. Policy Rules -----------------------------------------------------------
CREATE TABLE policy_rules (
    id INT PRIMARY KEY AUTO_INCREMENT,
    project_id INT,
    name VARCHAR(100) NOT NULL,
    description TEXT,
    rule_type ENUM('block','warn') NOT NULL,
    condition_json JSON NOT NULL,
    scope ENUM('sast','sca','secrets','dast','any') DEFAULT 'any',
    is_active BOOLEAN DEFAULT TRUE,
    created_by INT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (project_id) REFERENCES projects(id),
    FOREIGN KEY (created_by) REFERENCES users(id)
) ENGINE=InnoDB;

-- 11. Audit Logs (immutable) -------------------------------------------------
CREATE TABLE audit_logs (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    user_id INT,
    action VARCHAR(100) NOT NULL,
    resource_type VARCHAR(50),
    resource_id INT,
    details JSON,
    ip_address VARCHAR(45),
    user_agent VARCHAR(500),
    severity ENUM('info','warning','critical') DEFAULT 'info',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
) ENGINE=InnoDB;

-- 12. Notifications ----------------------------------------------------------
CREATE TABLE notifications (
    id INT PRIMARY KEY AUTO_INCREMENT,
    user_id INT NOT NULL,
    title VARCHAR(255) NOT NULL,
    message TEXT,
    type ENUM('scan_complete','build_failed','vuln_critical','policy_blocked','assignment','system') DEFAULT 'system',
    is_read BOOLEAN DEFAULT FALSE,
    related_url VARCHAR(255),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
) ENGINE=InnoDB;

-- 13. Reports ----------------------------------------------------------------
CREATE TABLE reports (
    id INT PRIMARY KEY AUTO_INCREMENT,
    project_id INT,
    report_type ENUM('vulnerability','scan_summary','compliance','audit','custom') NOT NULL,
    name VARCHAR(100) NOT NULL,
    format ENUM('json','csv','html') NOT NULL,
    filters JSON,
    file_path VARCHAR(500),
    generated_by INT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (project_id) REFERENCES projects(id),
    FOREIGN KEY (generated_by) REFERENCES users(id)
) ENGINE=InnoDB;

-- 14. Pipeline Gate Results --------------------------------------------------
CREATE TABLE gate_results (
    id INT PRIMARY KEY AUTO_INCREMENT,
    build_id INT NOT NULL,
    policy_id INT NOT NULL,
    result ENUM('passed','blocked','warned') NOT NULL,
    trigger_reason VARCHAR(255),
    evaluated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (build_id) REFERENCES builds(id),
    FOREIGN KEY (policy_id) REFERENCES policy_rules(id)
) ENGINE=InnoDB;

-- Indexes --------------------------------------------------------------------
CREATE INDEX idx_vuln_project ON vulnerabilities(project_id, severity, status);
CREATE INDEX idx_vuln_scan ON vulnerabilities(scan_id);
CREATE INDEX idx_builds_pipeline ON builds(pipeline_id, status);
CREATE INDEX idx_audit_user ON audit_logs(user_id, created_at);
CREATE INDEX idx_audit_action ON audit_logs(action, created_at);
CREATE INDEX idx_scans_project ON security_scans(project_id, created_at);
CREATE INDEX idx_notif_user ON notifications(user_id, is_read);
