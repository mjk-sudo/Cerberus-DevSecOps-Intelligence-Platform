<?php
// login.php — user authentication
ini_set('display_errors', '1');
ini_set('display_startup_errors', '1');
error_reporting(E_ALL);

require_once __DIR__ . '/core/Auth.php';

if (Auth::check()) { header('Location: ' . base_url('pages/dashboard.php')); exit; }

$error = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!Auth::verifyCSRF($_POST['csrf_token'] ?? '')) {
        $error = 'Security token invalid. Refresh the page and try again.';
    } else {
        $c = trim($_POST['company'] ?? '');
        $u = trim($_POST['username'] ?? '');
        $p = $_POST['password'] ?? '';
        
        // Mocking company validation for the demo platform
        if (empty($c)) {
            $error = 'Company Workspace ID is required.';
        } elseif (Auth::login($u, $p, $c)) { 
            header('Location: ' . base_url('pages/dashboard.php')); 
            exit; 
        } else {
            $error = $_SESSION['login_error'] ?? 'Invalid credentials or company workspace.';
            unset($_SESSION['login_error']);
        }
    }
}
?><!DOCTYPE html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sign in · SECGEN SECURITY</title>
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap" rel="stylesheet">
<link rel="stylesheet" href="<?= base_url('assets/css/framework.css') ?>">
<link rel="stylesheet" href="<?= base_url('assets/css/cerberus.css') ?>">
<style>
  .login-page { background: var(--bg-dark); overflow: hidden; position: relative; }
  .login-card { 
    background: var(--bg-card) !important; 
    border: 1px solid var(--border-subtle) !important; 
    backdrop-filter: blur(24px); 
    box-shadow: 0 40px 100px rgba(0,0,0,0.5);
    position: relative; z-index: 10;
  }
  .login-title { background: linear-gradient(135deg, #fff, #8b8b9a); -webkit-background-clip: text; -webkit-text-fill-color: transparent; }
  .field label { color: var(--text-muted) !important; }
  .input { background: rgba(0,0,0,0.3) !important; border-color: var(--border-subtle) !important; }
  .input:focus { border-color: var(--accent-primary) !important; }
  .btn-primary { cursor: pointer !important; }
  @media (max-width: 520px) {
    .login-card { padding: 28px 20px !important; border-radius: 16px !important; margin: 0 12px; }
    .login-title { font-size: 32px !important; }
    .login-version { font-size: 10px; }
  }
</style>
</head><body class="login-page">
    <div class="hero-video-container">
        <div class="hero-overlay"></div>
    </div>
    <div class="hero-bg"></div>
<div class="login-card<?= $error ? ' shake' : '' ?>">
  <div class="login-mark" style="color:#fff;width:64px;height:64px;margin:0 auto 24px"><?php if(file_exists(__DIR__ . '/assets/img/cerberus-logo.svg')) readfile(__DIR__ . '/assets/img/cerberus-logo.svg'); ?></div>
  <div class="eyebrow text-center" style="display:block;text-align:center"><?= APP_TAGLINE ?></div>
  <h1 class="login-title slide-in">SECGEN</h1>
  <?php if ($error): ?><div class="login-error"><?= h($error) ?></div><?php endif; ?>
  <form method="post" autocomplete="off">
    <?= Auth::csrfField() ?>
    <div class="field"><label>Company Workspace</label><input class="input" name="company" placeholder="e.g. acme-corp" required autofocus></div>
    <div class="field"><label>Username</label><input class="input" name="username" required></div>
    <div class="field"><label>Password</label><input class="input" name="password" type="password" required></div>
    <button class="btn btn-primary btn-block" type="submit">Sign in to Workspace</button>
  </form>
  <div class="login-version">v<?= APP_VERSION ?> · SECURE AUTHENTICATION · ISO-27001 ALIGNED</div>
</div>
<script src="<?= base_url('assets/js/framework.js') ?>"></script>
</body></html>
