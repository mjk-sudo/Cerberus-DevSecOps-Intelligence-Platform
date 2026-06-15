<?php
// core/Notification.php — typed notification creation.

require_once __DIR__ . '/Database.php';

class Notification {
    public static function send(int $userId, string $title, string $message, string $type = 'system', ?string $url = null): int {
        return Database::insert(
            "INSERT INTO notifications (user_id, title, message, type, related_url) VALUES (?, ?, ?, ?, ?)",
            [$userId, $title, $message, $type, $url]
        );
    }

    public static function broadcast(array $userIds, string $title, string $message, string $type = 'system', ?string $url = null): void {
        foreach ($userIds as $uid) self::send((int)$uid, $title, $message, $type, $url);
    }

    public static function unreadCount(int $userId): int {
        $row = Database::fetch("SELECT COUNT(*) AS c FROM notifications WHERE user_id = ? AND is_read = 0", [$userId]);
        return (int) ($row['c'] ?? 0);
    }

    public static function markAllRead(int $userId): int {
        return Database::execute("UPDATE notifications SET is_read = 1 WHERE user_id = ?", [$userId]);
    }
}
