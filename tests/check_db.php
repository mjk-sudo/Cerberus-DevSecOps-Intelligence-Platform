<?php
// tests/check_db.php — Diagnostic script for checking database connection

$cfg = require __DIR__ . '/../config/database.php';

echo "Attempting connection to DB at {$cfg['host']}:{$cfg['port']}...\n";

$conn = new mysqli($cfg['host'], $cfg['username'], $cfg['password'], $cfg['database'], $cfg['port']);
if ($conn->connect_error) {
    die("Connection failed: " . $conn->connect_error . "\n");
}

echo "Connected successfully! Host info: " . $conn->host_info . "\n";

$result = $conn->query("SELECT COUNT(*) as c FROM users");
if ($result) {
    $row = $result->fetch_assoc();
    echo "Total registered users: " . $row['c'] . "\n";
} else {
    echo "Query failed: " . $conn->error . "\n";
}
$conn->close();
