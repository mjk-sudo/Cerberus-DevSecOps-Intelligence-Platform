<?php
// tests/test_scan.php — Verifies the Java SAST scanner invocation.

$jar = realpath(__DIR__ . '/../scanner/CerberusScanner.jar');
$tmpOut = tempnam(sys_get_temp_dir(), 'cerb_') . '.json';
$sourcePath = dirname(__DIR__);
$lang = 'all';

echo "Jar Path: " . $jar . "\n";
echo "Tmp Out: " . $tmpOut . "\n";

$cmd = 'java -jar ' . escapeshellarg($jar)
     . ' --path '   . escapeshellarg($sourcePath)
     . ' --lang '   . escapeshellarg($lang)
     . ' --output ' . escapeshellarg($tmpOut)
     . ' 2>&1';

echo "Command: " . $cmd . "\n";

$exitCode = 0; $output = [];
exec($cmd, $output, $exitCode);

echo "Exit Code: " . $exitCode . "\n";
echo "Output: \n" . implode("\n", $output) . "\n";

if (is_file($tmpOut)) {
    echo "JSON created successfully!\n";
    $raw = file_get_contents($tmpOut);
    echo "Raw: " . $raw . "\n";
    @unlink($tmpOut);
} else {
    echo "tmpOut file was not created!\n";
}
