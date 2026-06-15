<?php
// config/database.php — DB connection constants. Supports environment variables & fallbacks.

$host = getenv('DB_HOST') ?: $_ENV['DB_HOST'] ?? null;
$port = getenv('DB_PORT') ?: $_ENV['DB_PORT'] ?? null;
$dbname = getenv('DB_NAME') ?: $_ENV['DB_NAME'] ?? null;
$user = getenv('DB_USER') ?: $_ENV['DB_USER'] ?? null;
$pass = getenv('DB_PASS') ?: $_ENV['DB_PASS'] ?? null;

// If environment variables are defined (e.g. Hugging Face Space), use them!
if ($host && $dbname && $user) {
    return [
        'host'     => $host,
        'port'     => (int)$port ?: 3306,
        'database' => $dbname,
        'username' => $user,
        'password' => $pass !== null ? $pass : '',
        'charset'  => 'utf8mb4',
        'ssl'      => true,
    ];
}

$isLocal = (strtoupper(substr(PHP_OS, 0, 3)) === 'WIN') 
    || (isset($_SERVER['HTTP_HOST']) && ($_SERVER['HTTP_HOST'] === 'localhost' || $_SERVER['HTTP_HOST'] === '127.0.0.1'));

if ($isLocal) {
    return [
        'host'     => '127.0.0.1',
        'port'     => 3306,
        'database' => 'cerberus_db',
        'username' => 'root',
        'password' => '', // Standard XAMPP default password is empty
        'charset'  => 'utf8mb4',
    ];
}

// Fallback Production (Your brand new Aiven Cloud Database)
return [
    'host'     => getenv('DB_HOST') ?: 'cerberus-service1-secgensecurity.f.aivencloud.com',
    'port'     => (int)getenv('DB_PORT') ?: 21532,
    'database' => getenv('DB_NAME') ?: 'defaultdb',
    'username' => getenv('DB_USER') ?: 'avnadmin',
    'password' => getenv('DB_PASS') ?: '', // DO NOT hardcode production credentials. Set DB_PASS in your environment or .env file.
    'charset'  => 'utf8mb4',
    'ssl'      => true,
];
