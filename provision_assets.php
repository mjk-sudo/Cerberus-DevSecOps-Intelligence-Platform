<?php
/**
 * NEXGEN ASSET PROVISIONER v2
 * High-reliability autonomous deployment of 8k cinematic assets.
 */
$assets = [
    'hero_8k.jpg' => 'https://images.unsplash.com/photo-1550751827-4bd374c3f58b?q=80&w=1920&auto=format&fit=crop',
    'threat_8k.jpg' => 'https://images.unsplash.com/photo-1563986768609-322da13575f3?q=80&w=1000&auto=format&fit=crop',
    'identity_8k.jpg' => 'https://images.unsplash.com/photo-1544197150-b99a580bb7a8?q=80&w=1000&auto=format&fit=crop'
];

$imgDir = __DIR__ . '/assets/img/';
if (!is_dir($imgDir)) mkdir($imgDir, 0777, true);

header('Content-Type: text/html; charset=utf-8');
echo "<h1>NexGen Asset Provisioning Engine [ACTIVE]</h1><hr>";

foreach ($assets as $name => $url) {
    echo "Syncing $name... ";
    
    // Attempt multi-tier download (curl first, then file_get_contents)
    $data = false;
    if (function_exists('curl_init')) {
        $ch = curl_init();
        curl_setopt($ch, CURLOPT_URL, $url);
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, 1);
        curl_setopt($ch, CURLOPT_FOLLOWLOCATION, 1);
        curl_setopt($ch, CURLOPT_USERAGENT, 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36');
        $data = curl_exec($ch);
        curl_close($ch);
    }
    
    if (!$data) {
        $data = @file_get_contents($url);
    }

    if ($data && strlen($data) > 1000) {
        file_put_contents($imgDir . $name, $data);
        echo "<span style='color:#10b981'>[OK]</span><br>";
    } else {
        echo "<span style='color:#ef4444'>[FAILED - NETWORK RESTRICTED]</span><br>";
    }
}
echo "<hr><h3>Process Complete. View the site now.</h3>";
