<?php
require_once __DIR__ . '/../core/Auth.php';
require_once __DIR__ . '/../core/Database.php';
require_once __DIR__ . '/../core/Scanner.php';

// API Key for watcher script (in a real app, this would be in config or DB)
$watcherToken = $_POST['token'] ?? $_SERVER['HTTP_X_API_TOKEN'] ?? '';
$isLocal = in_array($_SERVER['REMOTE_ADDR'] ?? '', ['127.0.0.1', '::1'], true);

if (!$isLocal && $watcherToken !== 'cerberus_watcher_secret') {
    Auth::requireAuth(); // Fallback to session auth for web UI triggers
}

header('Content-Type: application/json');

$file = $_POST['file'] ?? '';
if (empty($file) || !is_file($file)) {
    http_response_code(400);
    echo json_encode(['error' => 'Invalid or missing file path']);
    exit;
}

// Lookup project ID by matching file path to project roots or repo names
$companyId = Auth::user()['company_id'] ?? 'nexgen';
$projects = Database::fetchAll("SELECT id, repository_url FROM projects WHERE is_active=1 AND company_id=?", [$companyId]);
foreach ($projects as $p) {
    if (empty($p['repository_url'])) continue;
    $repo = str_replace('\\', '/', $p['repository_url']);
    $normFile = str_replace('\\', '/', $file);
    
    // Check direct path match
    if (strpos($normFile, $repo) === 0) {
        $projectId = (int)$p['id'];
        break;
    }
    
    // Check GitHub repo name match (e.g., https://github.com/user/repo_name -> repo_name)
    if (strpos($repo, 'http') === 0) {
        $parts = explode('/', rtrim($repo, '/'));
        $repoName = end($parts);
        $repoName = preg_replace('/\.git$/', '', $repoName); // Remove .git if present
        if (!empty($repoName) && strpos($normFile, '/' . $repoName . '/') !== false) {
            $projectId = (int)$p['id'];
            break;
        }
    }
}

if (!$projectId) {
    http_response_code(403);
    echo json_encode(['error' => 'Path traversal blocked: File does not belong to any active project repository.']);
    exit;
}
$userId = Auth::user()['id'] ?? null;

// Run SAST
$sastResult = Scanner::runSAST($projectId, $file, 'all', $userId);

// Run Secrets Detection
$secretsResult = Scanner::detectSecrets($projectId, $file, $userId);

echo json_encode([
    'status' => 'success',
    'file' => $file,
    'sast' => $sastResult,
    'secrets' => $secretsResult
]);
