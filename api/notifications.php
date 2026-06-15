<?php
require_once __DIR__ . '/../core/Auth.php';
require_once __DIR__ . '/../core/Notification.php';
Auth::requireAuth();
header('Content-Type: application/json');
echo json_encode(['unread' => Notification::unreadCount((int)Auth::user()['id'])]);
