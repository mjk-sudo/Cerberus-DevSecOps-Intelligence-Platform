<?php
require_once __DIR__ . '/core/Database.php';

try {
    // 1. Run the migration script
    $sqlContent = file_get_contents(__DIR__ . '/database/migration_v2_advanced_features.sql');
    if (!$sqlContent) {
        throw new Exception("Could not read migration file.");
    }
    
    // Split queries by semicolon and execute
    $queries = explode(';', $sqlContent);
    foreach ($queries as $query) {
        $query = trim($query);
        if (!empty($query)) {
            Database::execute($query);
        }
    }
    echo "Migration completed successfully.<br>";

    // 2. Insert sample data if empty so the UI doesn't look empty
    // Check if we have projects and vulnerabilities
    $project = Database::fetch("SELECT id FROM projects LIMIT 1");
    if (!$project) {
        // Create a dummy project
        $projectId = Database::insert("INSERT INTO projects (name, description, repo_url, language) VALUES ('Test Web App', 'Sample project', 'https://github.com/test/webapp', 'PHP')");
    } else {
        $projectId = $project['id'];
    }

    $vuln = Database::fetch("SELECT id FROM vulnerabilities WHERE project_id = ? LIMIT 1", [$projectId]);
    if (!$vuln) {
        // Create dummy vulns
        $vulnId1 = Database::insert("INSERT INTO vulnerabilities (project_id, scanner_type, title, description, severity, cwe_id, file_path, line_start, code_snippet) VALUES (?, 'sast', 'SQL Injection', 'Unsanitized input', 'critical', 'CWE-89', 'login.php', 15, 'SELECT * FROM users WHERE username = \$_POST[user]')", [$projectId]);
        $vulnId2 = Database::insert("INSERT INTO vulnerabilities (project_id, scanner_type, title, description, severity, cwe_id, file_path, line_start, code_snippet) VALUES (?, 'sast', 'Cross-Site Scripting', 'XSS', 'high', 'CWE-79', 'profile.php', 20, 'echo \$_GET[id]')", [$projectId]);
    } else {
        $vulnId1 = $vuln['id'];
        $vulnId2 = Database::fetch("SELECT id FROM vulnerabilities WHERE id != ? LIMIT 1", [$vulnId1])['id'] ?? $vulnId1;
    }

    // Insert Attack Simulations
    $simCount = Database::fetch("SELECT COUNT(*) c FROM attack_simulations")['c'];
    if ($simCount == 0) {
        require_once __DIR__ . '/core/AttackSimulator.php';
        AttackSimulator::generateAttackFlow($vulnId1);
        if ($vulnId1 != $vulnId2) AttackSimulator::generateAttackFlow($vulnId2);
        echo "Generated Attack Simulations.<br>";
    }

    // Insert Attack Paths
    $pathCount = Database::fetch("SELECT COUNT(*) c FROM attack_paths")['c'];
    if ($pathCount == 0) {
        require_once __DIR__ . '/core/AttackPathPredictor.php';
        AttackPathPredictor::predictPaths($vulnId1, $projectId);
        if ($vulnId1 != $vulnId2) AttackPathPredictor::predictPaths($vulnId2, $projectId);
        echo "Generated Attack Paths.<br>";
    }

    // Insert FP Reduction data
    $fpCount = Database::fetch("SELECT COUNT(*) c FROM vulnerability_analysis")['c'];
    if ($fpCount == 0) {
        require_once __DIR__ . '/core/FalsePositiveReducer.php';
        FalsePositiveReducer::analyzeVulnerability($vulnId1);
        if ($vulnId1 != $vulnId2) FalsePositiveReducer::analyzeVulnerability($vulnId2);
        echo "Generated FP Analysis.<br>";
    }

    // Insert Threat Correlation incidents
    $tiCount = Database::fetch("SELECT COUNT(*) c FROM threat_incidents")['c'];
    if ($tiCount == 0) {
        require_once __DIR__ . '/core/ThreatCorrelationEngine.php';
        $event1 = ['project_id' => $projectId, 'event_type' => 'scan_finding', 'severity' => 'critical', 'event_data' => ['cwe' => 'CWE-89'], 'timestamp' => date('Y-m-d H:i:s', strtotime('-2 hours'))];
        $event2 = ['project_id' => $projectId, 'event_type' => 'auth_attempt', 'severity' => 'high', 'event_data' => ['result' => 'success'], 'timestamp' => date('Y-m-d H:i:s', strtotime('-1 hour'))];
        $event3 = ['project_id' => $projectId, 'event_type' => 'file_access', 'severity' => 'high', 'event_data' => ['volume' => 'high'], 'timestamp' => date('Y-m-d H:i:s', strtotime('-30 minutes'))];
        
        ThreatCorrelationEngine::ingestEvent($event1);
        ThreatCorrelationEngine::ingestEvent($event2);
        ThreatCorrelationEngine::ingestEvent($event3);
        
        ThreatCorrelationEngine::correlateEvents($projectId, 1440);
        echo "Generated Threat Incidents.<br>";
    }

    echo "<h3>Setup Complete!</h3><p>The advanced security features database schema and sample data have been initialized. Please go back to the <a href='pages/dashboard.php'>Dashboard</a> to see them in action.</p>";

} catch (Exception $e) {
    echo "<h3>Error:</h3>" . $e->getMessage();
}
