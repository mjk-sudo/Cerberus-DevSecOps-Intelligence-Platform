<?php
// tests/check_syntax.php — Checks for syntax errors in your application PHP files.

$baseDir = dirname(__DIR__);
$files = array_merge(
    glob($baseDir . '/core/*.php'),
    glob($baseDir . '/api/*.php'),
    glob($baseDir . '/pages/*/*.php'),
    glob($baseDir . '/pages/*.php')
);

$output = [];

// Try to use system php, fallback to standard XAMPP Windows path if available
$phpExec = 'php';
if (strtoupper(substr(PHP_OS, 0, 3)) === 'WIN' && file_exists('E:\\xampp\\php\\php.exe')) {
    $phpExec = 'E:\\xampp\\php\\php.exe';
}

echo "Running syntax check on " . count($files) . " PHP files using '$phpExec'...\n";

foreach ($files as $file) {
    exec(escapeshellarg($phpExec) . " -l " . escapeshellarg($file) . " 2>&1", $out, $ret);
    if ($ret !== 0) {
        $output[] = implode("\n", $out);
    }
    $out = [];
}

if (empty($output)) {
    echo "All syntax OK.\n";
} else {
    echo "Syntax errors found:\n\n" . implode("\n\n", $output) . "\n";
}
