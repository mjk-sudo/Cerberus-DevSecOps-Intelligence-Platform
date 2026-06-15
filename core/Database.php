<?php
// core/Database.php — PDO singleton wrapper.

class Database {
    private static ?PDO $pdo = null;

    public static function pdo(): PDO {
        if (self::$pdo === null) {
            $cfg = require __DIR__ . '/../config/database.php';
            $dsn = "mysql:host={$cfg['host']};port={$cfg['port']};dbname={$cfg['database']};charset={$cfg['charset']}";
            try {
                $options = [
                    PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
                    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                    PDO::ATTR_EMULATE_PREPARES   => false,
                    PDO::ATTR_PERSISTENT         => false,
                ];
                
                // Automatically enable SSL/TLS for Aiven Cloud or custom SSL configs
                if (!empty($cfg['ssl']) || (isset($cfg['host']) && strpos($cfg['host'], 'aivencloud.com') !== false)) {
                    $options[PDO::MYSQL_ATTR_SSL_VERIFY_SERVER_CERT] = false;
                }

                self::$pdo = new PDO($dsn, $cfg['username'], $cfg['password'], $options);
            } catch (PDOException $e) {
                error_log('Cerberus DB Error: ' . $e->getMessage()); // Log securely
                http_response_code(500);
                die('<pre style="font-family:monospace;color:#ff5c5c;background:#000;padding:24px">'
                    . 'Error 500: Database Service Unavailable.'
                    . "\n\nThe incident has been logged. Please contact the system administrator.</pre>");
            }
        }
        return self::$pdo;
    }

    private static function checkConnection(): void {
        try {
            if (self::$pdo !== null) {
                self::$pdo->query('SELECT 1');
            }
        } catch (PDOException $e) {
            // Connection is dead, clear it so the next self::pdo() call opens a fresh one
            self::$pdo = null;
        }
    }

    public static function fetch(string $sql, array $params = []): ?array {
        self::checkConnection();
        try {
            $st = self::pdo()->prepare($sql);
            $st->execute($params);
            $r = $st->fetch();
            return $r === false ? null : $r;
        } catch (PDOException $e) {
            // Retry once on connection failure
            if (self::isConnectionError($e)) {
                self::$pdo = null;
                $st = self::pdo()->prepare($sql);
                $st->execute($params);
                $r = $st->fetch();
                return $r === false ? null : $r;
            }
            throw $e;
        }
    }

    public static function fetchAll(string $sql, array $params = []): array {
        self::checkConnection();
        try {
            $st = self::pdo()->prepare($sql);
            $st->execute($params);
            return $st->fetchAll();
        } catch (PDOException $e) {
            if (self::isConnectionError($e)) {
                self::$pdo = null;
                $st = self::pdo()->prepare($sql);
                $st->execute($params);
                return $st->fetchAll();
            }
            throw $e;
        }
    }

    public static function execute(string $sql, array $params = []): int {
        self::checkConnection();
        try {
            $st = self::pdo()->prepare($sql);
            $st->execute($params);
            return $st->rowCount();
        } catch (PDOException $e) {
            if (self::isConnectionError($e)) {
                self::$pdo = null;
                $st = self::pdo()->prepare($sql);
                $st->execute($params);
                return $st->rowCount();
            }
            throw $e;
        }
    }

    public static function insert(string $sql, array $params = []): int {
        self::checkConnection();
        try {
            $st = self::pdo()->prepare($sql);
            $st->execute($params);
            return (int) self::pdo()->lastInsertId();
        } catch (PDOException $e) {
            if (self::isConnectionError($e)) {
                self::$pdo = null;
                $st = self::pdo()->prepare($sql);
                $st->execute($params);
                return (int) self::pdo()->lastInsertId();
            }
            throw $e;
        }
    }

    private static function isConnectionError(PDOException $e): bool {
        $errCode = $e->errorInfo[1] ?? 0;
        return $errCode === 2006 || $errCode === 2013 
            || strpos($e->getMessage(), 'gone away') !== false 
            || strpos($e->getMessage(), 'Lost connection') !== false;
    }
}
