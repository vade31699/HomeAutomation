<?php
declare(strict_types=1);

require_once __DIR__ . DIRECTORY_SEPARATOR . '..' . DIRECTORY_SEPARATOR . 'db.php';

$schemaFile = __DIR__ . DIRECTORY_SEPARATOR . 'schema.sql';
$sql = file_get_contents($schemaFile);
if ($sql === false) {
    fwrite(STDERR, "Failed to read schema.sql\n");
    exit(1);
}

function ha_column_exists(PDO $pdo, string $table, string $column): bool
{
    $stmt = $pdo->prepare(
        'SELECT COUNT(*) FROM information_schema.columns
         WHERE table_schema = DATABASE() AND table_name = :table AND column_name = :column'
    );
    $stmt->execute(['table' => $table, 'column' => $column]);
    return (int) $stmt->fetchColumn() > 0;
}

try {
    $pdo = ha_db();
    $pdo->exec($sql);

    // Migrate existing device_codes tables that predate the ESP32 API columns.
    if (!ha_column_exists($pdo, 'device_codes', 'api_key')) {
        $pdo->exec('ALTER TABLE device_codes ADD COLUMN api_key VARCHAR(64) NULL DEFAULT NULL');
        echo "Added device_codes.api_key\n";
    }
    if (!ha_column_exists($pdo, 'device_codes', 'last_seen')) {
        $pdo->exec('ALTER TABLE device_codes ADD COLUMN last_seen DATETIME NULL DEFAULT NULL');
        echo "Added device_codes.last_seen\n";
    }
    if (!ha_column_exists($pdo, 'device_codes', 'wifi_ssid')) {
        $pdo->exec('ALTER TABLE device_codes ADD COLUMN wifi_ssid VARCHAR(64) NULL DEFAULT NULL');
        echo "Added device_codes.wifi_ssid\n";
    }
    if (!ha_column_exists($pdo, 'device_codes', 'ip_address')) {
        $pdo->exec('ALTER TABLE device_codes ADD COLUMN ip_address VARCHAR(45) NULL DEFAULT NULL');
        echo "Added device_codes.ip_address\n";
    }
    if (!ha_column_exists($pdo, 'device_codes', 'wifi_rssi')) {
        $pdo->exec('ALTER TABLE device_codes ADD COLUMN wifi_rssi SMALLINT NULL DEFAULT NULL');
        echo "Added device_codes.wifi_rssi\n";
    }
    if (!ha_column_exists($pdo, 'device_codes', 'wifi_enabled')) {
        $pdo->exec('ALTER TABLE device_codes ADD COLUMN wifi_enabled TINYINT(1) NOT NULL DEFAULT 1');
        echo "Added device_codes.wifi_enabled\n";
    }
    if (!ha_column_exists($pdo, 'device_codes', 'wifi_mode')) {
        $pdo->exec('ALTER TABLE device_codes ADD COLUMN wifi_mode VARCHAR(16) NULL DEFAULT NULL');
        echo "Added device_codes.wifi_mode\n";
    }
    if (!ha_column_exists($pdo, 'device_codes', 'status_at')) {
        $pdo->exec('ALTER TABLE device_codes ADD COLUMN status_at DATETIME NULL DEFAULT NULL');
        echo "Added device_codes.status_at\n";
    }
    if (!ha_column_exists($pdo, 'device_timers', 'timezone')) {
        $pdo->exec("ALTER TABLE device_timers ADD COLUMN timezone VARCHAR(64) NOT NULL DEFAULT 'Asia/Manila'");
        echo "Added device_timers.timezone\n";
    }
    if (!ha_column_exists($pdo, 'users', 'two_factor_enabled')) {
        $pdo->exec('ALTER TABLE users ADD COLUMN two_factor_enabled TINYINT(1) NOT NULL DEFAULT 0');
        echo "Added users.two_factor_enabled\n";
    }
    if (!ha_column_exists($pdo, 'users', 'two_factor_method')) {
        $pdo->exec("ALTER TABLE users ADD COLUMN two_factor_method VARCHAR(10) NULL DEFAULT NULL");
        echo "Added users.two_factor_method\n";
    }

    // Give every device code without a key a random secret the ESP32 can use.
    $backfilled = $pdo->exec("UPDATE device_codes SET api_key = REPLACE(UUID(), '-', '') WHERE api_key IS NULL OR api_key = ''");
    if ($backfilled !== false && $backfilled > 0) {
        echo "Backfilled api_key for {$backfilled} device code(s)\n";
    }

    echo "Database initialized successfully.\n";
} catch (Throwable $e) {
    fwrite(STDERR, 'Database init failed: ' . $e->getMessage() . "\n");
    exit(1);
}
