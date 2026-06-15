<?php
// tests/test_ai.php — Verifies AI Assistant functions.

ini_set('display_errors', 1);
error_reporting(E_ALL);

require_once __DIR__ . '/../core/Database.php';
require_once __DIR__ . '/../core/SecureAIAssistant.php';

try {
    echo "Testing SecureAIAssistant connection with a simple prompt...\n";
    $res = SecureAIAssistant::answerQuestion('hi', []);
    echo "SUCCESS: " . htmlspecialchars($res) . "\n";
} catch (Throwable $e) {
    echo "ERROR: " . $e->getMessage() . "\n";
}
