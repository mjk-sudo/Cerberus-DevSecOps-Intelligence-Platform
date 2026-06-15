<?php
// includes/layout/header.php — opens HTML, mounts CSS/fonts. Expects $page_title.
require_once __DIR__ . '/../../core/Auth.php';
Auth::requireAuth();
$current_user = Auth::user();
?><!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title><?= h($page_title ?? 'CERBERUS') ?> · CERBERUS</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet">
<link rel="stylesheet" href="<?= base_url('assets/css/cerberus.css?v=' . time()) ?>">
<link rel="stylesheet" href="<?= base_url('assets/css/animations.css') ?>">
<link rel="stylesheet" href="<?= base_url('assets/css/dashboard.css') ?>">
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js"></script>
<script>
// Apply saved theme immediately to prevent flash
(function(){var t=localStorage.getItem('cerberus-theme');if(t)document.documentElement.setAttribute('data-theme',t);})();
</script>
</head>
<body>
<div class="app">
<?php require __DIR__ . '/sidebar.php'; ?>
<?php require __DIR__ . '/topbar.php'; ?>
<main class="main">
