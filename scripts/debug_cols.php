<?php
require_once __DIR__ . '/../core/Database.php';
$cols = Database::fetchAll("SHOW COLUMNS FROM users");
echo json_encode($cols, JSON_PRETTY_PRINT);
