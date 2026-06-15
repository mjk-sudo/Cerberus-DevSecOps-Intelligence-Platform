<?php
// config/auth.php — session hardening + bootstrap. Included by every page.

if (session_status() === PHP_SESSION_NONE) {
    ini_set('session.cookie_httponly', '1');
    ini_set('session.cookie_samesite', 'Strict'); // Hardened from Lax
    ini_set('session.use_strict_mode', '1');
    ini_set('session.use_only_cookies', '1');
    // Enforce Secure flag if connection is HTTPS
    if (isset($_SERVER['HTTPS']) && $_SERVER['HTTPS'] === 'on') {
        ini_set('session.cookie_secure', '1');
    }
    session_name('CERBERUS_SID');
    session_start();
}

// CSRF token bootstrap
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

// h() — output escaper (htmlspecialchars shorthand, used everywhere)
if (!function_exists('h')) {
    function h($v): string {
        return htmlspecialchars((string)($v ?? ''), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }
}

// base_url() — resolves relative paths from /cerberus root
if (!function_exists('base_url')) {
    function base_url(string $path = ''): string {
        $docRoot = str_replace('\\', '/', $_SERVER['DOCUMENT_ROOT']);
        $appRoot = str_replace('\\', '/', realpath(__DIR__ . '/../'));
        
        // Windows path case-insensitivity fix
        if (strncasecmp($appRoot, $docRoot, strlen($docRoot)) === 0) {
            $base = substr($appRoot, strlen($docRoot));
        } else {
            $base = $appRoot;
        }

        if (empty($base)) $base = '/';
        return rtrim($base, '/') . ($path ? '/' . ltrim($path, '/') : '');
    }
}
