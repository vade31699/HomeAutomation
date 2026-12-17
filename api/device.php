<?php
declare(strict_types=1);

require_once __DIR__ . DIRECTORY_SEPARATOR . '..' . DIRECTORY_SEPARATOR . 'db.php';
require_once __DIR__ . DIRECTORY_SEPARATOR . '..' . DIRECTORY_SEPARATOR . 'timers.php';

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');

function ha_device_respond(array $payload, int $status = 200): void
{
    http_response_code($status);
    echo json_encode($payload, JSON_UNESCAPED_SLASHES);
    exit;
}

function ha_device_clean_code(string $value): string
{
    return strtoupper((string) preg_replace('/[^A-Za-z0-9]/', '', $value));
}

$method = strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'));
if ($method !== 'GET' && $method !== 'POST') {
    ha_device_respond(['ok' => false, 'error' => 'method_not_allowed'], 405);
}

$code = '';
$key = '';

if (isset($_GET['code']) && is_string($_GET['code'])) {
    $code = $_GET['code'];
}
if (isset($_GET['key']) && is_string($_GET['key'])) {
    $key = $_GET['key'];
}

if ($method === 'POST') {
    $raw = file_get_contents('php://input');
    $body = is_string($raw) && $raw !== '' ? json_decode($raw, true) : null;
    if (is_array($body)) {
        if ($code === '' && isset($body['code']) && is_string($body['code'])) {
            $code = $body['code'];
        }
        if ($key === '' && isset($body['key']) && is_string($body['key'])) {
            $key = $body['key'];
        }
    }
    if ($code === '' && isset($_POST['code']) && is_string($_POST['code'])) {
        $code = $_POST['code'];
    }
    if ($key === '' && isset($_POST['key']) && is_string($_POST['key'])) {
        $key = $_POST['key'];
    }
}

$code = ha_device_clean_code($code);
$key = trim($key);

if ($code === '' || $key === '') {
    ha_device_respond(['ok' => false, 'error' => 'missing_credentials'], 400);
}

try {
    $pdo = ha_db();
} catch (Throwable $e) {
    error_log('[device-api:db] ' . $e->getMessage());
    ha_device_respond(['ok' => false, 'error' => 'service_unavailable'], 500);
}

try {
    $stmt = $pdo->prepare('SELECT id, user_id, channels, api_key FROM device_codes WHERE code = :code LIMIT 1');
    $stmt->execute(['code' => $code]);
    $codeRow = $stmt->fetch();
} catch (Throwable $e) {
    error_log('[device-api:lookup] ' . $e->getMessage());
    ha_device_respond(['ok' => false, 'error' => 'service_unavailable'], 500);
}

if (!$codeRow) {
    ha_device_respond(['ok' => false, 'error' => 'unknown_code'], 404);
}

$storedKey = (string) ($codeRow['api_key'] ?? '');
if ($storedKey === '' || !hash_equals($storedKey, $key)) {
    ha_device_respond(['ok' => false, 'error' => 'invalid_key'], 401);
}

$userId = (int) ($codeRow['user_id'] ?? 0);
if ($userId <= 0) {
    ha_device_respond(['ok' => false, 'error' => 'not_claimed'], 409);
}

try {
    ha_apply_due_timers($pdo, $userId);
} catch (Throwable $e) {
    error_log('[device-api:apply-timers] ' . $e->getMessage());
}

if ($method === 'POST') {
    $body = isset($body) && is_array($body) ? $body : [];
    $actionRaw = $body['action'] ?? ($_POST['action'] ?? '');
    $action = is_string($actionRaw) ? strtolower(trim($actionRaw)) : '';

    if ($action === 'status') {
        $enabledRaw = $body['wifi_enabled'] ?? ($_POST['wifi_enabled'] ?? 1);
        $wifiEnabled = ($enabledRaw === false || $enabledRaw === 0 || $enabledRaw === '0' || $enabledRaw === 'false' || $enabledRaw === 'off' || $enabledRaw === '')
            ? 0
            : 1;

        $wifiSsidRaw = $body['wifi_ssid'] ?? ($_POST['wifi_ssid'] ?? '');
        $wifiSsid = is_string($wifiSsidRaw) ? substr(trim($wifiSsidRaw), 0, 64) : '';
        $wifiSsid = $wifiSsid !== '' ? $wifiSsid : null;

        $ipRaw = $body['ip_address'] ?? ($_POST['ip_address'] ?? '');
        $ipAddress = is_string($ipRaw) ? trim($ipRaw) : '';
        $ipAddress = $ipAddress !== '' && filter_var($ipAddress, FILTER_VALIDATE_IP) ? $ipAddress : null;

        $rssiRaw = $body['wifi_rssi'] ?? ($_POST['wifi_rssi'] ?? null);
        $wifiRssi = null;
        if (is_numeric($rssiRaw)) {
            $rssiValue = (int) $rssiRaw;
            if ($rssiValue <= 0 && $rssiValue >= -127) {
                $wifiRssi = $rssiValue;
            }
        }

        $modeRaw = $body['wifi_mode'] ?? ($_POST['wifi_mode'] ?? '');
        $wifiMode = is_string($modeRaw) ? strtolower(substr(trim($modeRaw), 0, 16)) : '';
        $wifiMode = $wifiMode !== '' ? $wifiMode : null;

        try {
            $stmt = $pdo->prepare(
                'UPDATE device_codes
                 SET wifi_ssid = :wifi_ssid, ip_address = :ip_address, wifi_rssi = :wifi_rssi,
                     wifi_enabled = :wifi_enabled, wifi_mode = :wifi_mode,
                     status_at = NOW(), last_seen = NOW()
                 WHERE id = :id'
            );
            $stmt->execute([
                'wifi_ssid' => $wifiSsid,
                'ip_address' => $ipAddress,
                'wifi_rssi' => $wifiRssi,
                'wifi_enabled' => $wifiEnabled,
                'wifi_mode' => $wifiMode,
                'id' => (int) $codeRow['id'],
            ]);
        } catch (Throwable $e) {
            error_log('[device-api:status] ' . $e->getMessage());
            ha_device_respond(['ok' => false, 'error' => 'service_unavailable'], 500);
        }

        ha_device_respond([
            'ok' => true,
            'code' => $code,
            'server_time' => date('c'),
        ]);
    }

    if ($action === 'ack') {
        $commandIdRaw = $body['command_id'] ?? ($_POST['command_id'] ?? null);
        $commandId = is_numeric($commandIdRaw) ? (int) $commandIdRaw : 0;
        if ($commandId <= 0) {
            ha_device_respond(['ok' => false, 'error' => 'invalid_command'], 400);
        }

        $okRaw = $body['ok'] ?? ($_POST['ok'] ?? true);
        $commandOk = !($okRaw === false || $okRaw === 0 || $okRaw === '0' || $okRaw === 'false' || $okRaw === 'failed');
        $status = $commandOk ? 'done' : 'failed';

        $resultRaw = $body['result'] ?? ($_POST['result'] ?? '');
        $result = is_string($resultRaw) ? substr(trim($resultRaw), 0, 255) : '';
        $result = $result !== '' ? $result : null;

        try {
            $stmt = $pdo->prepare(
                'UPDATE device_commands
                 SET status = :status, result = :result, completed_at = NOW()
                 WHERE id = :id AND device_code_id = :device_code_id AND status IN ("pending", "delivered")'
            );
            $stmt->execute([
                'status' => $status,
                'result' => $result,
                'id' => $commandId,
                'device_code_id' => (int) $codeRow['id'],
            ]);
            $affected = $stmt->rowCount();

            $touch = $pdo->prepare('UPDATE device_codes SET last_seen = NOW() WHERE id = :id');
            $touch->execute(['id' => (int) $codeRow['id']]);
        } catch (Throwable $e) {
            error_log('[device-api:ack] ' . $e->getMessage());
            ha_device_respond(['ok' => false, 'error' => 'service_unavailable'], 500);
        }

        ha_device_respond([
            'ok' => true,
            'code' => $code,
            'command_id' => $commandId,
            'status' => $status,
            'updated' => $affected > 0,
        ]);
    }

    $channelRaw = $body['channel'] ?? ($_POST['channel'] ?? null);
    $isOnRaw = $body['is_on'] ?? ($_POST['is_on'] ?? null);
    $source = $body['source'] ?? ($_POST['source'] ?? 'physical');

    $channel = is_numeric($channelRaw) ? (int) $channelRaw : 0;
    $isOn = null;
    if ($isOnRaw === 0 || $isOnRaw === 1 || $isOnRaw === '0' || $isOnRaw === '1') {
        $isOn = (int) $isOnRaw;
    }

    if ($channel < 1 || $channel > (int) $codeRow['channels'] || $isOn === null) {
        ha_device_respond(['ok' => false, 'error' => 'invalid_state'], 400);
    }

    $source = is_string($source) ? substr($source, 0, 32) : 'physical';

    try {
        $pdo->beginTransaction();

        $deviceStmt = $pdo->prepare('SELECT id, channel, name FROM devices WHERE user_id = :user_id AND channel = :channel LIMIT 1');
        $deviceStmt->execute(['user_id' => $userId, 'channel' => $channel]);
        $deviceRow = $deviceStmt->fetch();

        if (!$deviceRow) {
            $pdo->rollBack();
            ha_device_respond(['ok' => false, 'error' => 'unknown_channel'], 404);
        }

        $updateStmt = $pdo->prepare('UPDATE devices SET is_on = :is_on WHERE id = :id AND user_id = :user_id');
        $updateStmt->execute([
            'is_on' => $isOn,
            'id' => (int) $deviceRow['id'],
            'user_id' => $userId,
        ]);

        $touch = $pdo->prepare('UPDATE device_codes SET last_seen = NOW() WHERE id = :id');
        $touch->execute(['id' => (int) $codeRow['id']]);

        $pdo->commit();
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        error_log('[device-api:state] ' . $e->getMessage());
        ha_device_respond(['ok' => false, 'error' => 'service_unavailable'], 500);
    }

    ha_device_respond([
        'ok' => true,
        'code' => $code,
        'source' => $source,
        'device' => [
            'id' => (int) $deviceRow['id'],
            'channel' => (int) $deviceRow['channel'],
            'name' => (string) $deviceRow['name'],
            'is_on' => $isOn,
        ],
    ]);
}

$commands = [];
try {
    $touch = $pdo->prepare('UPDATE device_codes SET last_seen = NOW() WHERE id = :id');
    $touch->execute(['id' => (int) $codeRow['id']]);

    $stmt = $pdo->prepare('SELECT channel, name, is_on FROM devices WHERE user_id = :user_id ORDER BY channel ASC');
    $stmt->execute(['user_id' => $userId]);
    $rows = $stmt->fetchAll();

    if (isset($_GET['poll']) && $_GET['poll'] === '1') {
        $expire = $pdo->prepare(
            'UPDATE device_commands
             SET status = "expired", completed_at = NOW()
             WHERE device_code_id = :device_code_id AND status = "pending"
               AND expires_at IS NOT NULL AND expires_at < NOW()'
        );
        $expire->execute(['device_code_id' => (int) $codeRow['id']]);

        $commandStmt = $pdo->prepare(
            'SELECT id, command, payload FROM device_commands
             WHERE device_code_id = :device_code_id AND status = "pending"
               AND (expires_at IS NULL OR expires_at > NOW())
             ORDER BY id ASC LIMIT 5'
        );
        $commandStmt->execute(['device_code_id' => (int) $codeRow['id']]);
        foreach ($commandStmt->fetchAll() as $commandRow) {
            $payload = null;
            if (is_string($commandRow['payload']) && $commandRow['payload'] !== '') {
                $decoded = json_decode($commandRow['payload'], true);
                $payload = is_array($decoded) ? $decoded : $commandRow['payload'];
            }
            $commands[] = [
                'id' => (int) $commandRow['id'],
                'command' => (string) $commandRow['command'],
                'payload' => $payload,
            ];
        }
    }
} catch (Throwable $e) {
    error_log('[device-api:devices] ' . $e->getMessage());
    ha_device_respond(['ok' => false, 'error' => 'service_unavailable'], 500);
}

$devices = [];
foreach ($rows as $row) {
    $devices[] = [
        'channel' => (int) $row['channel'],
        'name' => (string) $row['name'],
        'is_on' => (int) $row['is_on'] === 1 ? 1 : 0,
    ];
}

ha_device_respond([
    'ok' => true,
    'code' => $code,
    'channels' => (int) $codeRow['channels'],
    'now' => date('c'),
    'devices' => $devices,
    'commands' => $commands,
]);
