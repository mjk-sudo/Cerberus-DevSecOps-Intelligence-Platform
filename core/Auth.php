<?php
// core/Auth.php — login, RBAC, CSRF.

require_once __DIR__ . '/../config/auth.php';
require_once __DIR__ . '/../config/constants.php';
require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/AuditLogger.php';

class Auth {

    public static function login(string $username, string $password, string $company = ''): bool {
        // Basic Anti-Brute-Force Rate Limiting
        $throttleKey = 'login_attempts_' . md5($_SERVER['REMOTE_ADDR'] ?? '0.0.0.0');
        $attempts = $_SESSION[$throttleKey] ?? 0;
        $lastAttempt = $_SESSION[$throttleKey.'_time'] ?? 0;

        if ($attempts >= 5 && (time() - $lastAttempt) < 60) {
            error_log("Cerberus Auth: Rate limit exceeded for IP " . ($_SERVER['REMOTE_ADDR'] ?? 'unknown'));
            sleep(2); // Mitigate timing attacks and slow down brute-force
            return false;
        }

        if (time() - $lastAttempt >= 60) {
            $attempts = 0; // Reset after 60s cooldown
        }

        $user = Database::fetch(
            "SELECT * FROM users WHERE username = ? AND is_active = 1" . ($company ? " AND company_id = ?" : "") . " LIMIT 1",
            $company ? [$username, $company] : [$username]
        );
        if (!$user || !password_verify($password, $user['password_hash'])) {
            $_SESSION[$throttleKey] = $attempts + 1;
            $_SESSION[$throttleKey.'_time'] = time();
            AuditLogger::log(null, 'login_failed', 'user', null, ['username' => $username], 'warning');
            return false;
        }
        
        // --- SUBSCRIPTION CHECK ---
        if (!in_array($user['company_id'], ['secgen', 'nexgen', 'hq', ''])) {
            $sub = Database::fetch("SELECT expires_at FROM payments WHERE company_slug = ? AND status = 'approved' ORDER BY id DESC LIMIT 1", [$user['company_id']]);
            if ($sub && !empty($sub['expires_at']) && strtotime($sub['expires_at']) < time()) {
                AuditLogger::log(null, 'login_failed_expired', 'user', null, ['username' => $username], 'warning');
                $_SESSION['login_error'] = "Your organization's subscription has expired. Please contact support to renew.";
                return false;
            }
        }
        // --------------------------
        
        // Reset attempts on success
        unset($_SESSION[$throttleKey], $_SESSION[$throttleKey.'_time']);
        // Regenerate session ID on successful auth (prevents fixation)
        session_regenerate_id(true);
        $_SESSION['user'] = [
            'id'              => (int) $user['id'],
            'username'        => $user['username'],
            'email'           => $user['email'],
            'role'            => $user['role'],
            'full_name'       => $user['full_name'],
            'avatar_initials' => $user['avatar_initials'],
            'company_id'      => $user['company_id'] ?? 'nexgen',
        ];
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
        Database::execute("UPDATE users SET last_login = NOW() WHERE id = ?", [$user['id']]);
        AuditLogger::log((int)$user['id'], 'login', 'user', (int)$user['id'], ['username' => $username]);
        return true;
    }

    public static function logout(): void {
        $u = self::user();
        if ($u) AuditLogger::log($u['id'], 'logout', 'user', $u['id']);
        $_SESSION = [];
        if (ini_get('session.use_cookies')) {
            $p = session_get_cookie_params();
            setcookie(session_name(), '', time() - 42000, $p['path'], $p['domain'], $p['secure'], $p['httponly']);
        }
        session_destroy();
    }

    public static function check(): bool {
        return !empty($_SESSION['user']) && !empty($_SESSION['user']['id']);
    }

    public static function user(): ?array {
        return $_SESSION['user'] ?? null;
    }

    public static function requireAuth(): void {
        if (!self::check()) {
            header('Location: ' . base_url('login.php'));
            exit;
        }
    }

    /** Block access unless user has at least one of the given roles. */
    public static function requireRole(string|array $roles): void {
        self::requireAuth();
        $allowed = is_array($roles) ? $roles : [$roles];
        if (!in_array(self::user()['role'], $allowed, true)) {
            http_response_code(403);
            echo '<div style="font-family:Inter,sans-serif;background:#000;color:#e6edf3;min-height:100vh;display:flex;align-items:center;justify-content:center;flex-direction:column">'
                . '<h1 style="font-size:80px;margin:0;letter-spacing:-2.5px">403</h1>'
                . '<p style="color:#8b949e;margin-top:8px">Insufficient privileges for this resource.</p>'
                . '<a href="' . base_url('pages/dashboard.php') . '" style="margin-top:24px;color:#fff;text-decoration:none;border:1px solid #fff;padding:10px 18px;border-radius:8px">Return to dashboard</a>'
                . '</div>';
            exit;
        }
    }

    /** Hierarchical role check (role-or-higher). */
    public static function hasRole(string $role): bool {
        if (!self::check()) return false;
        $h = ROLE_HIERARCHY;
        $cur = array_search(self::user()['role'], $h, true);
        $req = array_search($role, $h, true);
        return $cur !== false && $req !== false && $cur <= $req;
    }

    /** Strict Super-Admin check for HQ/System-level management. */
    public static function requireSuperAdmin(): void {
        self::requireAuth();
        $u = self::user();
        // Only the master 'admin' of the 'nexgen' master workspace can access HQ
        if ($u['role'] !== 'admin' || ($u['company_id'] !== 'nexgen' && $u['company_id'] !== 'hq')) {
            http_response_code(403);
            die('<div style="font-family:sans-serif;text-align:center;padding:100px;background:#0f172a;color:#fff;min-height:100vh;">'
                . '<h1 style="font-size:64px;margin:0;">ACCESS DENIED</h1>'
                . '<p style="color:#94a3b8;font-size:18px;">Only the Platform Super-Administrator can access the HQ Control Center.</p>'
                . '<a href="'.base_url('pages/dashboard.php').'" style="color:#38bdf8;text-decoration:none;border:1px solid #38bdf8;padding:8px 16px;border-radius:6px;display:inline-block;margin-top:24px;">Return to Dashboard</a>'
                . '</div>');
        }
    }

    public static function generateCSRF(): string {
        if (empty($_SESSION['csrf_token'])) {
            $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
        }
        return $_SESSION['csrf_token'];
    }

    public static function verifyCSRF(?string $token): bool {
        return !empty($token)
            && !empty($_SESSION['csrf_token'])
            && hash_equals($_SESSION['csrf_token'], $token);
    }

    /** Convenience for forms: <?= Auth::csrfField() ?> */
    public static function csrfField(): string {
        return '<input type="hidden" name="csrf_token" value="' . htmlspecialchars(self::generateCSRF(), ENT_QUOTES) . '">';
    }
}
