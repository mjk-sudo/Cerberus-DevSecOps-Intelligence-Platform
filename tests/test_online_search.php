<?php
// tests/test_online_search.php — Diagnostics for online threat search API integration.

error_reporting(E_ALL);
ini_set('display_errors', 1);

echo "=== Cerberus AI Online Search Diagnostic ===\n\n";

// 1. Check cURL
echo "1. cURL extension: " . (function_exists('curl_init') ? 'LOADED ✓' : 'MISSING ✗') . "\n";
echo "   cURL version: " . (function_exists('curl_version') ? curl_version()['version'] : 'N/A') . "\n";
echo "   SSL version: " . (function_exists('curl_version') ? curl_version()['ssl_version'] : 'N/A') . "\n\n";

// 2. Test Wikipedia API
echo "2. Testing Wikipedia API...\n";
$wikiUrl = "https://en.wikipedia.org/api/rest_v1/page/summary/Log4Shell";
echo "   URL: $wikiUrl\n";

$ch = curl_init();
curl_setopt_array($ch, [
    CURLOPT_URL            => $wikiUrl,
    CURLOPT_RETURNTRANSFER => true,
    CURLOPT_TIMEOUT        => 10,
    CURLOPT_CONNECTTIMEOUT => 5,
    CURLOPT_FOLLOWLOCATION => true,
    CURLOPT_SSL_VERIFYPEER => false,
    CURLOPT_SSL_VERIFYHOST => 0,
    CURLOPT_USERAGENT      => 'CerberusAI/1.0 Security Intelligence Agent',
    CURLOPT_HTTPHEADER     => ['Accept: application/json'],
]);
$response = curl_exec($ch);
$httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
$error = curl_error($ch);
$errno = curl_errno($ch);
curl_close($ch);

echo "   HTTP Code: $httpCode\n";
echo "   cURL Error: " . ($error ?: 'None') . "\n";
echo "   cURL Errno: $errno\n";
echo "   Response length: " . strlen($response ?: '') . " bytes\n";

if ($response && $httpCode === 200) {
    $data = json_decode($response, true);
    echo "   Title: " . ($data['title'] ?? 'N/A') . "\n";
    echo "   Extract: " . substr($data['extract'] ?? 'N/A', 0, 200) . "...\n";
    echo "   ✓ Wikipedia API WORKING\n";
} else {
    echo "   ✗ Wikipedia API FAILED\n";
    if ($response) {
        echo "   Response preview: " . substr($response, 0, 300) . "\n";
    }
}

// 3. Test DuckDuckGo API
echo "\n3. Testing DuckDuckGo API...\n";
$ddgUrl = "https://api.duckduckgo.com/?q=Log4Shell+cybersecurity&format=json&no_html=1&skip_disambig=1";
echo "   URL: $ddgUrl\n";

$ch = curl_init();
curl_setopt_array($ch, [
    CURLOPT_URL            => $ddgUrl,
    CURLOPT_RETURNTRANSFER => true,
    CURLOPT_TIMEOUT        => 10,
    CURLOPT_CONNECTTIMEOUT => 5,
    CURLOPT_FOLLOWLOCATION => true,
    CURLOPT_SSL_VERIFYPEER => false,
    CURLOPT_SSL_VERIFYHOST => 0,
    CURLOPT_USERAGENT      => 'CerberusAI/1.0 Security Intelligence Agent',
    CURLOPT_HTTPHEADER     => ['Accept: application/json'],
]);
$response = curl_exec($ch);
$httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
$error = curl_error($ch);
curl_close($ch);

echo "   HTTP Code: $httpCode\n";
echo "   cURL Error: " . ($error ?: 'None') . "\n";
echo "   Response length: " . strlen($response ?: '') . " bytes\n";

if ($response && $httpCode === 200) {
    $data = json_decode($response, true);
    echo "   AbstractText: " . substr($data['AbstractText'] ?? 'empty', 0, 200) . "\n";
    echo "   Answer: " . ($data['Answer'] ?? 'empty') . "\n";
    echo "   ✓ DuckDuckGo API WORKING\n";
} else {
    echo "   ✗ DuckDuckGo API FAILED\n";
}

echo "\n=== Diagnostic Complete ===\n";
