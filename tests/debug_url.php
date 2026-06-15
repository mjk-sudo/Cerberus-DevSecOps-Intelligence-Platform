<?php
// tests/debug_url.php — Diagnostic script for verifying routing and base URL configurations.

require_once __DIR__ . '/../config/auth.php';

echo "DOCUMENT_ROOT: " . ($_SERVER['DOCUMENT_ROOT'] ?? 'N/A') . "\n";
echo "APP_ROOT: " . str_replace('\\', '/', realpath(__DIR__ . '/../')) . "\n";
echo "BASE_URL('test'): " . base_url('test') . "\n";
