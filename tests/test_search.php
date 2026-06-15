<?php
// tests/test_search.php — Simple test for Wikipedia search API parsing.

function curlFetchDebug($url) {
    $ch = curl_init();
    curl_setopt_array($ch, [
        CURLOPT_URL            => $url,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT        => 5,
        CURLOPT_SSL_VERIFYPEER => false,
        CURLOPT_SSL_VERIFYHOST => 0,
        CURLOPT_USERAGENT      => 'CerberusAI/1.0',
    ]);
    $res = curl_exec($ch);
    curl_close($ch);
    return $res;
}

$topic = "overflow";
$searchUrl = "https://en.wikipedia.org/w/api.php?action=query&list=search&srsearch=" . urlencode($topic . " security computing") . "&utf8=&format=json";
$res = curlFetchDebug($searchUrl);
$data = json_decode($res, true);

echo "Wikipedia Search Results for '$topic security computing':\n";
if (!empty($data['query']['search'])) {
    $firstTitle = $data['query']['search'][0]['title'];
    echo "First result title: $firstTitle\n";
    
    // Now fetch summary for this title
    $wikiUrl = "https://en.wikipedia.org/api/rest_v1/page/summary/" . urlencode(str_replace(' ', '_', $firstTitle));
    $wikiData = curlFetchDebug($wikiUrl);
    $wiki = json_decode($wikiData, true);
    echo "Extract: " . substr($wiki['extract'] ?? 'none', 0, 100) . "...\n";
} else {
    echo "No search results.\n";
}
