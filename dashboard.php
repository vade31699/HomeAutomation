<?php
declare(strict_types=1);

if (session_status() !== PHP_SESSION_ACTIVE) {
    session_start();
}

require_once __DIR__ . DIRECTORY_SEPARATOR . 'db.php';
require_once __DIR__ . DIRECTORY_SEPARATOR . 'timers.php';
require_once __DIR__ . DIRECTORY_SEPARATOR . 'support.php';

if (!isset($_SESSION['user']) || !is_array($_SESSION['user'])) {
    header('Location: login.php');
    exit;
}

function ha_escape(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function ha_dashboard_device_online(PDO $pdo, int $userId): bool
{
    $stmt = $pdo->prepare('SELECT TIMESTAMPDIFF(SECOND, last_seen, NOW()) AS age_seconds, wifi_enabled, wifi_mode FROM device_codes WHERE user_id = :user_id ORDER BY id ASC LIMIT 1');
    $stmt->execute(['user_id' => $userId]);
    $row = $stmt->fetch();
    if (!$row || $row['age_seconds'] === null) return false;
    $age = (int) $row['age_seconds'];
    return $age >= 0 && $age <= 15 && (int) $row['wifi_enabled'] === 1 && ($row['wifi_mode'] === null || $row['wifi_mode'] !== 'ap');
}

function ha_mark_device_offline(PDO $pdo, int $deviceCodeId, ?bool $wifiEnabled = null): void
{
    $sql = 'UPDATE device_codes SET last_seen = NULL';
    $params = ['id' => $deviceCodeId];
    if ($wifiEnabled !== null) {
        $sql .= ', wifi_enabled = :wifi_enabled';
        $params['wifi_enabled'] = $wifiEnabled ? 1 : 0;
    }
    $sql .= ' WHERE id = :id';
    $stmt = $pdo->prepare($sql);
    $stmt->execute($params);
}

function ha_queue_device_command(PDO $pdo, int $deviceCodeId, string $command, array $payload = [], int $ttlSeconds = 120): int
{
    $ttl = max(30, min(600, $ttlSeconds));
    $stmt = $pdo->prepare(
        'INSERT INTO device_commands (device_code_id, command, payload, expires_at)
         VALUES (:device_code_id, :command, :payload, DATE_ADD(NOW(), INTERVAL ' . $ttl . ' SECOND))'
    );
    $stmt->execute([
        'device_code_id' => $deviceCodeId,
        'command' => substr($command, 0, 32),
        'payload' => $payload ? json_encode($payload, JSON_UNESCAPED_SLASHES) : null,
    ]);
    return (int) $pdo->lastInsertId();
}

$userId = (int) ($_SESSION['user']['id'] ?? 0);
$name = trim((string) ($_SESSION['user']['name'] ?? 'User'));
$firstName = $name !== '' ? explode(' ', $name)[0] : 'User';
$email = (string) ($_SESSION['user']['email'] ?? '');
$initial = strtoupper(substr($firstName, 0, 1));
$hour = (int) date('G');
$greeting = $hour < 12 ? 'Good morning' : ($hour < 18 ? 'Good afternoon' : 'Good evening');

if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

$errors = [];
$deviceName = '';
$maxChannels = 8;
$deviceCode = null;

try {
    $pdo = ha_db();
} catch (Throwable $e) {
    error_log('[dashboard] ' . $e->getMessage());
    $pdo = null;
    $errors[] = 'Database connection failed.';
}


$supportUnread = 0;
if ($pdo instanceof PDO) {
    ha_support_ensure_schema($pdo);
    try {
        $supportUnread = ha_support_user_unread_count($pdo, $userId);
    } catch (Throwable $e) {
        error_log('[dashboard:support-unread] ' . $e->getMessage());
    }
}

$deviceOnline = false;
if ($pdo instanceof PDO) {
    try {
        $codeStmt = $pdo->prepare("SELECT id, code, channels, api_key, last_seen, DATE_FORMAT(last_seen, '%b %e, %H:%i') AS last_seen_display, TIMESTAMPDIFF(SECOND, last_seen, NOW()) AS last_seen_age, wifi_ssid, ip_address, wifi_rssi, wifi_enabled, wifi_mode, status_at, TIMESTAMPDIFF(SECOND, status_at, NOW()) AS status_age FROM device_codes WHERE user_id = :user_id LIMIT 1");
        $codeStmt->execute(['user_id' => $userId]);
        $loadedCode = $codeStmt->fetch();
        if ($loadedCode) {
            $lastSeen = $loadedCode['last_seen'];
            $lastSeenAge = $loadedCode['last_seen_age'] !== null ? (int) $loadedCode['last_seen_age'] : null;
            $deviceOnline = $lastSeen !== null && $lastSeenAge !== null && $lastSeenAge >= 0 && $lastSeenAge <= 15
                && (int) ($loadedCode['wifi_enabled'] ?? 1) === 1
                && ($loadedCode['wifi_mode'] === null || $loadedCode['wifi_mode'] !== 'ap');
            $deviceCode = [
                'code' => (string) $loadedCode['code'],
                'channels' => max(1, (int) $loadedCode['channels']),
                'api_key' => (string) ($loadedCode['api_key'] ?? ''),
                'last_seen' => $lastSeen,
                'last_seen_display' => $loadedCode['last_seen_display'] !== null ? (string) $loadedCode['last_seen_display'] : null,
                'wifi_ssid' => $loadedCode['wifi_ssid'] !== null ? (string) $loadedCode['wifi_ssid'] : null,
                'ip_address' => $loadedCode['ip_address'] !== null ? (string) $loadedCode['ip_address'] : null,
                'wifi_rssi' => $loadedCode['wifi_rssi'] !== null ? (int) $loadedCode['wifi_rssi'] : null,
                'wifi_enabled' => (int) ($loadedCode['wifi_enabled'] ?? 1) === 1,
                'wifi_mode' => $loadedCode['wifi_mode'] !== null ? (string) $loadedCode['wifi_mode'] : null,
                'status_at' => $loadedCode['status_at'],
                'status_age' => $loadedCode['status_age'] !== null ? (int) $loadedCode['status_age'] : null,
            ];
            $maxChannels = $deviceCode['channels'];
        }
    } catch (Throwable $e) {
        error_log('[dashboard:device-code] ' . $e->getMessage());
    }

}

$usedChannels = [];
if ($pdo instanceof PDO) {
    try {
        $chStmt = $pdo->prepare('SELECT channel FROM devices WHERE user_id = :user_id');
        $chStmt->execute(['user_id' => $userId]);
        foreach ($chStmt->fetchAll(PDO::FETCH_COLUMN) as $ch) {
            $usedChannels[] = (int) $ch;
        }
    } catch (Throwable $e) {
        error_log('[dashboard:channels] ' . $e->getMessage());
    }
}
$nextChannel = null;
for ($i = 1; $i <= $maxChannels; $i++) {
    if (!in_array($i, $usedChannels, true)) {
        $nextChannel = $i;
        break;
    }
}

if ($pdo instanceof PDO && ($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
    $submittedToken = isset($_POST['csrf_token']) && is_string($_POST['csrf_token']) ? $_POST['csrf_token'] : '';
    $isAjax = isset($_POST['ajax']) && $_POST['ajax'] === '1';
    if (!hash_equals($_SESSION['csrf_token'], $submittedToken)) {
        if ($isAjax) {
            header('Content-Type: application/json', true, 403);
            echo json_encode(['ok' => false, 'error' => 'session']);
            exit;
        }
        $errors[] = 'Your session expired. Please try again.';
    } else {
        // Drop the session lock early: PHP's file session handler is exclusive, so overlapping
        // AJAX calls (scene click, 30s timer poll, device toggle) would otherwise queue up.
        if ($isAjax) {
            session_write_close();
        }
        $action = isset($_POST['action']) && is_string($_POST['action']) ? $_POST['action'] : '';
        $controlActions = ['add_device', 'toggle_device', 'delete_device', 'run_quick_action', 'wifi_save', 'wifi_off', 'wifi_setup'];
        $deviceOnlineNow = $pdo instanceof PDO && ha_dashboard_device_online($pdo, $userId);
        if (in_array($action, $controlActions, true) && !$deviceOnlineNow) {
            if ($isAjax) {
                header('Content-Type: application/json', true, 409);
                echo json_encode(['ok' => false, 'error' => 'device_offline']);
                exit;
            }
            $errors[] = 'System is offline. Controls are unavailable until the ESP32 is online.';
        } elseif ($action === 'add_device') {
            $deviceName = isset($_POST['device_name']) && is_string($_POST['device_name']) ? trim($_POST['device_name']) : '';
            $channel = isset($_POST['channel']) && ctype_digit((string) $_POST['channel']) ? (int) $_POST['channel'] : 0;
            if ($channel < 1 || $channel > $maxChannels) {
                $errors[] = 'Invalid channel selected.';
            } elseif (in_array($channel, $usedChannels, true)) {
                $errors[] = 'Channel ' . $channel . ' is already in use.';
            } elseif ($deviceName === '') {
                $errors[] = 'Enter a device name.';
            } elseif (mb_strlen($deviceName) > 120) {
                $errors[] = 'Device name is too long.';
            } else {
                try {
                    $stmt = $pdo->prepare('INSERT INTO devices (user_id, channel, name) VALUES (:user_id, :channel, :name)');
                    $stmt->execute(['user_id' => $userId, 'channel' => $channel, 'name' => $deviceName]);
                    header('Location: dashboard.php');
                    exit;
                } catch (Throwable $e) {
                    error_log('[dashboard:add] ' . $e->getMessage());
                    $errors[] = 'Could not add device right now.';
                }
            }
        } elseif ($action === 'wifi_save') {
            if ($deviceCode === null) {
                $errors[] = 'No relay board is linked to this account.';
            } else {
                $wifiSsid = isset($_POST['wifi_ssid']) && is_string($_POST['wifi_ssid']) ? trim($_POST['wifi_ssid']) : '';
                $wifiPassword = isset($_POST['wifi_password']) && is_string($_POST['wifi_password']) ? $_POST['wifi_password'] : '';
                if ($wifiSsid === '' || strlen($wifiSsid) > 32) {
                    $errors[] = 'Enter a WiFi network name (1-32 characters).';
                } elseif ($wifiPassword !== '' && strlen($wifiPassword) < 8) {
                    $errors[] = 'WiFi password must be at least 8 characters, or leave it blank for an open network.';
                } elseif (strlen($wifiPassword) > 63) {
                    $errors[] = 'WiFi password is too long.';
                } else {
                    try {
                        ha_queue_device_command($pdo, (int) $loadedCode['id'], 'set_wifi', [
                            'ssid' => $wifiSsid,
                            'password' => $wifiPassword,
                        ]);
                        ha_mark_device_offline($pdo, (int) $loadedCode['id'], true);
                        header('Location: dashboard.php?wifi=queued');
                        exit;
                    } catch (Throwable $e) {
                        error_log('[dashboard:wifi-save] ' . $e->getMessage());
                        $errors[] = 'Could not queue the WiFi command right now.';
                    }
                }
            }
        } elseif ($action === 'wifi_off') {
            if ($deviceCode === null) {
                $errors[] = 'No relay board is linked to this account.';
            } else {
                try {
                    ha_queue_device_command($pdo, (int) $loadedCode['id'], 'wifi_off');
                    ha_mark_device_offline($pdo, (int) $loadedCode['id'], false);
                    header('Location: dashboard.php?wifi=off');
                    exit;
                } catch (Throwable $e) {
                    error_log('[dashboard:wifi-off] ' . $e->getMessage());
                    $errors[] = 'Could not queue the WiFi-off command right now.';
                }
            }
        } elseif ($action === 'wifi_setup') {
            if ($deviceCode === null) {
                $errors[] = 'No relay board is linked to this account.';
            } else {
                try {
                    ha_queue_device_command($pdo, (int) $loadedCode['id'], 'wifi_setup');
                    ha_mark_device_offline($pdo, (int) $loadedCode['id'], false);
                    header('Location: dashboard.php?wifi=setup');
                    exit;
                } catch (Throwable $e) {
                    error_log('[dashboard:wifi-setup] ' . $e->getMessage());
                    $errors[] = 'Could not queue setup mode right now.';
                }
            }
        } elseif ($action === 'toggle_device') {
            $deviceId = isset($_POST['device_id']) && ctype_digit((string) $_POST['device_id']) ? (int) $_POST['device_id'] : 0;
            $isOn = null;
            if ($deviceId > 0) {
                try {
                    if (isset($_POST['set_on']) && ($_POST['set_on'] === '0' || $_POST['set_on'] === '1')) {
                        $setOn = (int) $_POST['set_on'];
                        $stmt = $pdo->prepare('UPDATE devices SET is_on = :is_on WHERE id = :id AND user_id = :user_id');
                        $stmt->execute(['is_on' => $setOn, 'id' => $deviceId, 'user_id' => $userId]);
                    } else {
                        $stmt = $pdo->prepare('UPDATE devices SET is_on = 1 - is_on WHERE id = :id AND user_id = :user_id');
                        $stmt->execute(['id' => $deviceId, 'user_id' => $userId]);
                    }
                    $q = $pdo->prepare('SELECT is_on FROM devices WHERE id = :id AND user_id = :user_id');
                    $q->execute(['id' => $deviceId, 'user_id' => $userId]);
                    $isOn = $q->fetchColumn();
                } catch (Throwable $e) {
                    error_log('[dashboard:toggle] ' . $e->getMessage());
                }
            }
            if ($isAjax) {
                header('Content-Type: application/json');
                echo json_encode(['ok' => $isOn !== false && $isOn !== null, 'is_on' => (int) $isOn]);
                exit;
            }
            header('Location: dashboard.php');
            exit;
        } elseif ($action === 'delete_device') {
            $deviceId = isset($_POST['device_id']) && ctype_digit((string) $_POST['device_id']) ? (int) $_POST['device_id'] : 0;
            if ($deviceId > 0) {
                try {
                    $stmt = $pdo->prepare('DELETE FROM devices WHERE id = :id AND user_id = :user_id');
                    $stmt->execute(['id' => $deviceId, 'user_id' => $userId]);
                } catch (Throwable $e) {
                    error_log('[dashboard:delete] ' . $e->getMessage());
                }
            }
            header('Location: dashboard.php');
            exit;
        } elseif ($action === 'run_quick_action') {
            $qaId = isset($_POST['quick_action_id']) && ctype_digit((string) $_POST['quick_action_id']) ? (int) $_POST['quick_action_id'] : 0;
            $result = ['ok' => false, 'error' => 'invalid'];
            if ($qaId > 0) {
                try {
                    $stmt = $pdo->prepare('SELECT id FROM quick_actions WHERE id = :id AND user_id = :user_id LIMIT 1');
                    $stmt->execute(['id' => $qaId, 'user_id' => $userId]);
                    if (!$stmt->fetch()) {
                        $result['error'] = 'not_found';
                    } else {
                        $stmt = $pdo->prepare('SELECT qad.device_id, qad.target_state FROM quick_action_devices qad INNER JOIN devices d ON d.id = qad.device_id AND d.user_id = :user_id WHERE qad.quick_action_id = :qa_id');
                        $stmt->execute(['user_id' => $userId, 'qa_id' => $qaId]);
                        $actions = $stmt->fetchAll();
                        $updatedMap = [];
                        if ($actions) {
                            $cases = [];
                            $deviceIds = [];
                            foreach ($actions as $a) {
                                $did = (int) $a['device_id'];
                                $state = (int) $a['target_state'] === 1 ? 1 : 0;
                                $cases[] = sprintf('WHEN %d THEN %d', $did, $state);
                                $deviceIds[] = $did;
                                $updatedMap[$did] = ['id' => $did, 'is_on' => $state];
                            }
                            $stmt = $pdo->prepare('UPDATE devices SET is_on = CASE id ' . implode(' ', $cases) . ' END WHERE user_id = :user_id AND id IN (' . implode(',', $deviceIds) . ')');
                            $stmt->execute(['user_id' => $userId]);
                        }
                        foreach (ha_apply_due_timers($pdo, $userId) as $chg) {
                            $updatedMap[(int) $chg['id']] = ['id' => (int) $chg['id'], 'is_on' => (int) $chg['is_on']];
                        }
                        $result = ['ok' => true, 'devices' => array_values($updatedMap)];
                    }
                } catch (Throwable $e) {
                    if ($pdo->inTransaction()) $pdo->rollBack();
                    error_log('[dashboard:run-quick-action] ' . $e->getMessage());
                    $result = ['ok' => false, 'error' => 'server'];
                }
            }
            if ($isAjax) {
                header('Content-Type: application/json', true, $result['ok'] ? 200 : 400);
                echo json_encode($result);
                exit;
            }
            header('Location: dashboard.php');
            exit;
        } elseif ($action === 'poll_timers') {
            $result = ['ok' => true, 'devices' => [], 'online' => false, 'last_seen' => null, 'last_seen_display' => null, 'wifi' => null];
            try {
                $presenceStmt = $pdo->prepare("SELECT last_seen, DATE_FORMAT(last_seen, '%b %e, %H:%i') AS last_seen_display, TIMESTAMPDIFF(SECOND, last_seen, NOW()) AS last_seen_age, wifi_ssid, ip_address, wifi_rssi, wifi_enabled, wifi_mode, status_at, TIMESTAMPDIFF(SECOND, status_at, NOW()) AS status_age FROM device_codes WHERE user_id = :user_id ORDER BY id ASC LIMIT 1");
                $presenceStmt->execute(['user_id' => $userId]);
                $presence = $presenceStmt->fetch();
                $lastSeen = $presence && $presence['last_seen'] !== null ? (string) $presence['last_seen'] : null;
                $lastSeenAge = $presence && $presence['last_seen_age'] !== null ? (int) $presence['last_seen_age'] : null;
                $pollOnline = $lastSeen !== null && $lastSeenAge !== null && $lastSeenAge >= 0 && $lastSeenAge <= 15
                    && (int) ($presence['wifi_enabled'] ?? 1) === 1
                    && ($presence['wifi_mode'] === null || $presence['wifi_mode'] !== 'ap');
                $result['online'] = $pollOnline;
                $result['last_seen'] = $lastSeen;
                $result['last_seen_display'] = $presence && $presence['last_seen_display'] !== null ? (string) $presence['last_seen_display'] : null;
                $result['wifi'] = $presence ? [
                    'ssid' => $presence['wifi_ssid'] !== null ? (string) $presence['wifi_ssid'] : null,
                    'ip' => $presence['ip_address'] !== null ? (string) $presence['ip_address'] : null,
                    'rssi' => $presence['wifi_rssi'] !== null ? (int) $presence['wifi_rssi'] : null,
                    'enabled' => (int) ($presence['wifi_enabled'] ?? 1) === 1,
                    'mode' => $presence['wifi_mode'] !== null ? (string) $presence['wifi_mode'] : null,
                    'status_age' => $presence['status_age'] !== null ? (int) $presence['status_age'] : null,
                ] : null;

                if ($pollOnline) {
                    ha_apply_due_timers($pdo, $userId);
                }

                $deviceStmt = $pdo->prepare('SELECT id, channel, name, is_on FROM devices WHERE user_id = :user_id ORDER BY channel ASC, id ASC');
                $deviceStmt->execute(['user_id' => $userId]);
                $result['devices'] = array_map(static function (array $row): array {
                    return [
                        'id' => (int) $row['id'],
                        'channel' => (int) $row['channel'],
                        'name' => (string) $row['name'],
                        'is_on' => (int) $row['is_on'] === 1 ? 1 : 0,
                    ];
                }, $deviceStmt->fetchAll());
            } catch (Throwable $e) {
                error_log('[dashboard:poll-timers] ' . $e->getMessage());
                $result = ['ok' => false, 'error' => 'server'];
            }
            if ($isAjax) {
                header('Content-Type: application/json', true, $result['ok'] ? 200 : 500);
                echo json_encode($result);
                exit;
            }
            header('Location: dashboard.php');
            exit;
        }
    }
}

$devices = [];
$quickActions = [];
$quickActionCounts = [];
$quickActionTargets = [];
if ($pdo instanceof PDO) {
    if ($deviceOnline) {
        try {
            ha_apply_due_timers($pdo, $userId);
        } catch (Throwable $e) {
            error_log('[dashboard:apply-timers] ' . $e->getMessage());
        }
    }
    try {
        $stmt = $pdo->prepare('SELECT id, channel, name, is_on, created_at FROM devices WHERE user_id = :user_id ORDER BY channel ASC, id ASC');
        $stmt->execute(['user_id' => $userId]);
        $devices = $stmt->fetchAll();
    } catch (Throwable $e) {
        error_log('[dashboard:list] ' . $e->getMessage());
        $errors[] = 'Could not load devices.';
    }
    try {
        $stmt = $pdo->prepare('SELECT id, name, icon FROM quick_actions WHERE user_id = :user_id ORDER BY sort_order ASC, id ASC');
        $stmt->execute(['user_id' => $userId]);
        $quickActions = $stmt->fetchAll();
        $qaIds = array_map(static fn($qa) => (int) $qa['id'], $quickActions);
        if ($qaIds) {
            $ph = implode(',', array_fill(0, count($qaIds), '?'));
            $stmt = $pdo->prepare('SELECT qad.quick_action_id, qad.device_id, qad.target_state FROM quick_action_devices qad INNER JOIN devices d ON d.id = qad.device_id AND d.user_id = ? WHERE qad.quick_action_id IN (' . $ph . ')');
            $stmt->execute(array_merge([$userId], $qaIds));
            foreach ($stmt->fetchAll() as $row) {
                $quickActionTargets[(int) $row['quick_action_id']][(int) $row['device_id']] = (int) $row['target_state'] === 1 ? 1 : 0;
            }
            foreach ($quickActionTargets as $targetActionId => $targetStates) {
                $quickActionCounts[(int) $targetActionId] = count($targetStates);
            }
        }
    } catch (Throwable $e) {
        error_log('[dashboard:quick-actions] ' . $e->getMessage());
    }
}

$totalDevices = count($devices);
$activeDevices = 0;
foreach ($devices as $d) {
    if ((int) $d['is_on'] === 1) {
        $activeDevices++;
    }
}

$errorMessage = $errors ? ha_escape($errors[0]) : '';
$csrfToken = ha_escape((string) $_SESSION['csrf_token']);
$escapedDeviceName = ha_escape($deviceName);

$wifiNotice = isset($_GET['wifi']) && is_string($_GET['wifi']) ? $_GET['wifi'] : '';
$wifiNoticeMessages = [
    'queued' => 'WiFi command queued. The board will reconnect within a few seconds.',
    'off' => 'WiFi-off command queued. The board will restart into setup AP mode.',
    'setup' => 'Setup-mode command queued. If the board goes offline, join its setup AP.',
];
$wifiNoticeMessage = $wifiNoticeMessages[$wifiNotice] ?? '';

$wifiStatusLabel = 'Not linked';
$wifiStatusClass = 'admin-pill--off';
if ($deviceCode !== null) {
    if (!$deviceCode['wifi_enabled']) {
        $wifiStatusLabel = 'Off';
    } elseif ($deviceCode['wifi_mode'] === 'ap') {
        $wifiStatusLabel = 'Setup AP';
    } elseif ($deviceOnline && $deviceCode['wifi_mode'] === 'sta') {
        $wifiStatusLabel = 'Connected';
        $wifiStatusClass = 'admin-pill--ok';
    } elseif ($deviceOnline) {
        $wifiStatusLabel = 'Online';
        $wifiStatusClass = 'admin-pill--ok';
    } else {
        $wifiStatusLabel = 'Unknown';
    }
}
$wifiSsidDisplay = $deviceCode !== null && $deviceCode['wifi_ssid'] !== null && $deviceCode['wifi_ssid'] !== '' ? $deviceCode['wifi_ssid'] : 'Not reported';
$wifiIpDisplay = $deviceCode !== null && $deviceCode['ip_address'] !== null && $deviceCode['ip_address'] !== '' ? $deviceCode['ip_address'] : 'Not reported';
$wifiRssiDisplay = $deviceCode !== null && $deviceCode['wifi_rssi'] !== null ? $deviceCode['wifi_rssi'] . ' dBm' : 'Not reported';
$setupApSsid = $deviceCode !== null ? 'HomeAutomation-' . $deviceCode['code'] : 'HomeAutomation-<code>';
$setupApPassword = 'homeautomation';
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="theme-color" content="#071120">
    <title>Dashboard · Home Automation</title>
    <link rel="stylesheet" href="style.css">
</head>
<body class="dashboard-page">
    <div class="page-loader" id="page-loader" aria-hidden="true">
        <div class="page-loader__content">
            <span class="page-loader__mark"><svg viewBox="0 0 24 24" fill="none"><path d="M3.5 10.8 12 3.5l8.5 7.3v8.1a1.6 1.6 0 0 1-1.6 1.6H5.1a1.6 1.6 0 0 1-1.6-1.6v-8.1Z" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/><path d="M9.2 20.5v-6.2h5.6v6.2" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/></svg></span>
            <span class="page-loader__name">Home<span>Automation</span></span>
            <span class="page-loader__spinner" aria-hidden="true"></span>
            <span class="page-loader__label">Loading</span>
        </div>
    </div>
    <div class="ambient ambient--one" aria-hidden="true"></div>
    <div class="ambient ambient--two" aria-hidden="true"></div>

    <div class="dash-shell">
        <header class="dash-topbar">
            <div class="dash-topbar__bar">
                <a class="dash-brand" href="dashboard.php" aria-label="Go to dashboard">
                    <span class="brand__mark" aria-hidden="true">
                        <svg viewBox="0 0 24 24" fill="none"><path d="M3.5 10.8 12 3.5l8.5 7.3v8.1a1.6 1.6 0 0 1-1.6 1.6H5.1a1.6 1.6 0 0 1-1.6-1.6v-8.1Z" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/><path d="M9.2 20.5v-6.2h5.6v6.2" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/></svg>
                    </span>
                    <span class="brand__name">Home<span>Automation</span></span>
                </a>
                <button class="dash-menu-btn" type="button" aria-label="Open menu" aria-expanded="false" aria-controls="dash-nav">
                    <span class="dash-avatar-status <?= $deviceOnline ? 'is-online' : 'is-offline' ?>" role="img" aria-label="<?= $deviceOnline ? 'Device online' : 'Device offline' ?>" data-status="<?= $deviceOnline ? 'Device online' : 'Device offline' ?>">
                        <span class="dash-menu-btn__avatar" aria-hidden="true"><?= ha_escape($initial) ?></span>
                        <span class="dash-avatar-status__dot" aria-hidden="true"></span>
                    </span>
                    <svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M4 7h16M4 12h16M4 17h16" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>
                </button>
                <nav class="dash-nav" id="dash-nav" aria-label="Main menu">
                    <div class="dash-nav__head">
                        <span class="dash-avatar-status dash-avatar-status--lg <?= $deviceOnline ? 'is-online' : 'is-offline' ?>" role="img" aria-label="<?= $deviceOnline ? 'Device online' : 'Device offline' ?>" data-status="<?= $deviceOnline ? 'Device online' : 'Device offline' ?>">
                            <span class="dash-user__avatar" aria-hidden="true"><?= ha_escape($initial) ?></span>
                            <span class="dash-avatar-status__dot" aria-hidden="true"></span>
                        </span>
                        <div class="dash-nav__user">
                            <strong><?= ha_escape($name) ?></strong>
                            <span><?= ha_escape($email) ?></span>
                        </div>
                    </div>
                    <a class="dash-nav__link" href="dashboard.php">Dashboard</a>
                    <a class="dash-nav__link" href="account.php?view=profile">Account profile</a>
                    <a class="dash-nav__link" href="account.php?view=quick-actions">Quick actions</a>
                    <a class="dash-nav__link" href="account.php?view=messages">Messages<?php if ($supportUnread > 0): ?><span class="dash-nav__badge"><?= (int) $supportUnread ?></span><?php endif; ?></a>
                    <button class="dash-nav__link dash-nav__link--btn" type="button" data-settings-toggle aria-expanded="false" aria-controls="dash-nav-settings">
                        <span>Settings</span>
                        <svg class="dash-nav__caret" viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="m6 9 6 6 6-6" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg>
                    </button>
                    <div class="dash-nav__sub" id="dash-nav-settings">
                        <a class="dash-nav__link dash-nav__link--sub" href="account.php?view=messages">Messages &amp; support</a>
                        <a class="dash-nav__link dash-nav__link--sub" href="account.php?view=email">Change email</a>
                        <a class="dash-nav__link dash-nav__link--sub" href="account.php?view=password">Change password</a>
                        <a class="dash-nav__link dash-nav__link--sub" href="account.php?view=2fa">2-Factor Authentication</a>
                    </div>
                    <div class="dash-nav__divider"></div>
                    <a class="dash-nav__link dash-nav__link--danger" href="login.php?logout=1">Sign out</a>
                </nav>
            </div>
        </header>

        <main class="dash-main">
            <section class="dash-hero">
                <div>
                    <p class="eyebrow">Dashboard</p>
                    <h1><?= ha_escape($greeting) ?>, <?= ha_escape($firstName) ?>.</h1>
                    <p class="dash-hero__sub">Manage your devices and control your home from here.</p>
                </div>
                <div class="dash-hero__status">
                    <span class="dash-relay"><?= $deviceCode !== null ? ha_escape((string) $deviceCode['code']) . ' · ' . (int) $deviceCode['channels'] . '-channel relay' : 'No device linked' ?></span>
                    <span class="dash-date"><?= ha_escape(date('l, F j, Y')) ?></span>
                </div>
            </section>

            <section class="dash-stats" aria-label="Overview stats">
                <article class="dash-stat">
                    <div class="dash-stat__icon dash-stat__icon--blue"><svg viewBox="0 0 24 24" fill="none"><path d="M4 6h16v12H4zM8 6V4m8 2V4" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/></svg></div>
                    <div><span class="dash-stat__label">Total devices</span><strong class="dash-stat__value"><?= $totalDevices ?></strong><span class="dash-stat__meta">Added to your home</span></div>
                </article>
                <article class="dash-stat">
                    <div class="dash-stat__icon dash-stat__icon--green"><svg viewBox="0 0 24 24" fill="none"><path d="M13 2 4.5 13H11l-1 9 9.5-11H13l1-9Z" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/></svg></div>
                    <div><span class="dash-stat__label">Active</span><strong class="dash-stat__value"><?= $activeDevices ?></strong><span class="dash-stat__meta">Currently on</span></div>
                </article>
                <article class="dash-stat">
                    <div class="dash-stat__icon dash-stat__icon--amber"><svg viewBox="0 0 24 24" fill="none"><circle cx="12" cy="12" r="9" stroke="currentColor" stroke-width="1.7"/><path d="M12 7v5l3 2" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/></svg></div>
                    <div><span class="dash-stat__label">Standby</span><strong class="dash-stat__value"><?= max(0, $totalDevices - $activeDevices) ?></strong><span class="dash-stat__meta">Currently off</span></div>
                </article>
                <article class="dash-stat">
                    <div class="dash-stat__icon dash-stat__icon--cyan"><svg viewBox="0 0 24 24" fill="none"><path d="M12 3 5 6v5.4c0 4.2 2.8 7.9 7 9.6 4.2-1.7 7-5.4 7-9.6V6l-7-3Z" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/></svg></div>
                    <div><span class="dash-stat__label">Security</span><strong class="dash-stat__value">Ready</strong><span class="dash-stat__meta">Account protected</span></div>
                </article>
            </section>

            <div class="dash-grid">
                <section class="dash-card" aria-label="Your devices">
                    <div class="dash-card__head">
                        <div><p class="eyebrow">Devices</p><h2>Your devices</h2></div>
                        <span class="dash-badge"><?= $totalDevices ?> total</span>
                    </div>

                    <?php if (!$deviceOnline): ?>
                        <div class="alert" role="status" data-offline-alert <?= $deviceOnline ? 'hidden' : '' ?> style="margin-bottom:16px;"><span>System is offline. Controls are unavailable until the ESP32 reconnects.</span></div>
                    <?php endif; ?>

                    <?php if ($errorMessage !== ''): ?>
                        <div class="alert" role="alert" style="margin-bottom:16px;"><span><?= $errorMessage ?></span></div>
                    <?php endif; ?>

                    <?php if ($nextChannel !== null): ?>
                        <form class="add-device-form" method="post" action="dashboard.php">
                            <input type="hidden" name="csrf_token" value="<?= $csrfToken ?>">
                            <input type="hidden" name="action" value="add_device">
                            <input type="hidden" name="channel" value="<?= $nextChannel ?>">
                            <div class="channel-hint">
                                <span class="channel-hint__label">Relay channel</span>
                                <strong class="channel-hint__value">Channel <?= $nextChannel ?></strong>
                                <span class="channel-hint__meta"><?= count($usedChannels) ?> of <?= $maxChannels ?> used</span>
                            </div>
                            <div class="field add-device-field">
                                <input id="device_name" name="device_name" type="text" placeholder=" " maxlength="120" required value="<?= $escapedDeviceName ?>">
                                <label for="device_name">Name this device</label>
                                <svg class="field__icon" viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M12 5v14M5 12h14" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/></svg>
                            </div>
                            <button class="button add-device-btn" type="submit" data-offline-control <?= $deviceOnline ? '' : 'disabled aria-disabled="true"' ?>><span>Add device</span></button>
                        </form>
                    <?php else: ?>
                        <div class="alert" style="margin-bottom:16px;border-color:#bfdbfe;background:rgba(59,130,246,0.12);color:#bfdbfe;"><span>All <?= $maxChannels ?> relay channels are in use. Delete a device to free a channel.</span></div>
                    <?php endif; ?>

                    <div class="device-list">
                        <?php if (!$devices): ?>
                            <div class="empty-devices">
                                <p>No devices yet. Add your first device above.</p>
                            </div>
                        <?php else: ?>
                            <?php foreach ($devices as $device): ?>
                                <?php $isOn = (int) $device['is_on'] === 1; ?>
                                <div class="device-row">
                                    <div class="device-row__info">
                                        <span class="device-row__icon"><svg viewBox="0 0 24 24" fill="none"><rect x="4" y="4" width="16" height="16" rx="3" stroke="currentColor" stroke-width="1.7"/><path d="M8 12h8" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/></svg></span>
                                        <div>
                                            <strong><?= ha_escape((string) $device['name']) ?></strong>
                                            <span class="device-status" data-channel="<?= (int) ($device['channel'] ?? 0) ?>">Channel <?= (int) ($device['channel'] ?? 0) ?> · <?= $isOn ? 'On' : 'Off' ?></span>
                                        </div>
                                    </div>
                                    <div class="device-row__actions">
                                        <form method="post" action="dashboard.php" class="toggle-form inline-form">
                                            <input type="hidden" name="csrf_token" value="<?= $csrfToken ?>">
                                            <input type="hidden" name="action" value="toggle_device">
                                            <input type="hidden" name="device_id" value="<?= (int) $device['id'] ?>">
                                            <button class="toggle <?= $isOn ? 'is-on' : '' ?>" type="submit" role="switch" aria-checked="<?= $isOn ? 'true' : 'false' ?>" aria-label="Toggle <?= ha_escape((string) $device['name']) ?>" data-offline-control <?= $deviceOnline ? '' : 'disabled aria-disabled="true"' ?>>
                                                <span class="toggle__thumb"></span>
                                            </button>
                                        </form>
                                        <form method="post" action="dashboard.php" class="inline-form" onsubmit="return confirm('Delete this device?');">
                                            <input type="hidden" name="csrf_token" value="<?= $csrfToken ?>">
                                            <input type="hidden" name="action" value="delete_device">
                                            <input type="hidden" name="device_id" value="<?= (int) $device['id'] ?>">
                                            <button class="device-delete" type="submit" aria-label="Delete <?= ha_escape((string) $device['name']) ?>" data-offline-control <?= $deviceOnline ? '' : 'disabled aria-disabled="true"' ?>>
                                                <svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M4 7h16M9 7V5h6v2M7 7l1 12h8l1-12" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/></svg>
                                            </button>
                                        </form>
                                    </div>
                                </div>
                            <?php endforeach; ?>
                        <?php endif; ?>
                    </div>
                </section>

                <div class="dash-side">
                    <section class="dash-card" aria-label="Device setup">
                        <div class="dash-card__head">
                            <div style="display:flex;align-items:center;gap:8px;">
                                <?php if ($deviceCode !== null): ?>
                                    <button class="qa-add-btn" type="button" id="wifi-modal-open" data-offline-control aria-label="<?= $deviceOnline ? 'WiFi connection' : 'WiFi connection unavailable - device offline' ?>" title="<?= $deviceOnline ? 'WiFi connection' : 'Device offline - WiFi connection unavailable' ?>" aria-haspopup="dialog" aria-controls="wifi-modal" <?= $deviceOnline ? '' : 'disabled aria-disabled="true"' ?>><svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M2.6 8.6a14.5 14.5 0 0 1 18.8 0" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/><path d="M5.9 12.3a9.5 9.5 0 0 1 12.2 0" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/><path d="M9.1 15.9a5.2 5.2 0 0 1 5.8 0" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/><circle cx="12" cy="19.4" r="1.35" fill="currentColor"/></svg></button>
                                <?php endif; ?>
                                <?php if ($deviceCode === null): ?>
                                    <span class="admin-pill admin-pill--off">Not linked</span>
                                <?php else: ?>
                                    <span class="admin-pill <?= $deviceOnline ? 'admin-pill--ok' : 'admin-pill--off' ?>" data-device-online-pill><?= $deviceOnline ? 'Online' : 'Offline' ?></span>
                                <?php endif; ?>
                            </div>
                        </div>
                        <?php if ($deviceCode === null): ?>
                            <div class="empty-devices"><p>No relay board linked yet.</p></div>
                        <?php else: ?>
                            <div style="display:grid;gap:12px;">
                                <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;">
                                    <span class="admin-muted">Device code</span>
                                    <span class="dash-relay"><?= ha_escape($deviceCode['code']) ?></span>
                                </div>
                                <div style="display:flex;justify-content:space-between;gap:12px;">
                                    <span class="admin-muted">Channels</span>
                                    <strong><?= (int) $deviceCode['channels'] ?></strong>
                                </div>
                                <div style="display:grid;gap:4px;">
                                    <span class="admin-muted">API key</span>
                                    <code style="font-size:12px;word-break:break-all;color:#bae6fd;"><?= $deviceCode['api_key'] !== '' ? ha_escape($deviceCode['api_key']) : '—' ?></code>
                                </div>
                                <div style="display:flex;justify-content:space-between;gap:12px;">
                                    <span class="admin-muted">Last seen</span>
                                    <strong data-device-last-seen><?= $deviceCode['last_seen_display'] !== null && $deviceCode['last_seen_display'] !== '' ? ha_escape((string) $deviceCode['last_seen_display']) : 'Never' ?></strong>
                                </div>
                            </div>
                            <p class="admin-muted" style="margin-top:12px;">Put these values into <code>esp32code.ino</code> (DEVICE_CODE and DEVICE_KEY).</p>
                        <?php endif; ?>
                    </section>

                    <section class="dash-card" aria-label="Quick actions">
                        <div class="dash-card__head">
                            <div><p class="eyebrow">Scenes</p><h2>Quick actions</h2></div>
                            <a class="text-link" href="account.php?view=quick-actions" data-offline-control <?= $deviceOnline ? '' : 'disabled aria-disabled="true"' ?> style="<?= $deviceOnline ? '' : 'opacity:.45;pointer-events:none;cursor:not-allowed;' ?>">Customize</a>
                        </div>
                        <?php if (!$quickActions): ?>
                            <div class="empty-devices"><span class="empty-devices__icon" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none"><path d="M13 2 4.5 13H11l-1 9 9.5-11H13l1-9Z" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"/></svg></span><p>No quick actions yet</p><span><a class="text-link" href="account.php?view=quick-actions">Create your first quick action</a></span></div>
                        <?php else: ?>
                            <div class="scene-grid">
                                <?php
                                    $qaIconPaths = [
                                        'bolt' => '<path d="M13 2 4.5 13H11l-1 9 9.5-11H13l1-9Z" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"/>',
                                        'sun' => '<circle cx="12" cy="12" r="4" stroke="currentColor" stroke-width="1.8"/><path d="M12 2.5v2.5M12 19v2.5M4.9 4.9l1.8 1.8M17.3 17.3l1.8 1.8M2.5 12H5M19 12h2.5M4.9 19.1l1.8-1.8M17.3 6.7l1.8-1.8" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/>',
                                        'moon' => '<path d="M20 14.5A8.5 8.5 0 1 1 9.5 4a7 7 0 0 0 10.5 10.5Z" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"/>',
                                        'movie' => '<rect x="3.5" y="5" width="17" height="12" rx="2.2" stroke="currentColor" stroke-width="1.8"/><path d="M8 5v12M16 5v12M3.5 9h4.5M16 9h4.5M3.5 15h4.5M16 15h4.5" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/>',
                                        'away' => '<path d="M4 12h12m0 0-4-4m4 4-4 4M14 5h3a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2h-3" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>',
                                        'lamp' => '<path d="M9 21h6M12 3a7 7 0 0 0-4 12.7V18h8v-2.3A7 7 0 0 0 12 3Z" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>',
                                        'lock' => '<rect x="5" y="10" width="14" height="10" rx="2.2" stroke="currentColor" stroke-width="1.8"/><path d="M8 10V7.5a4 4 0 1 1 8 0V10" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/>',
                                        'temp' => '<path d="M10 14.5a4 4 0 1 0 4 0V5a2 2 0 1 0-4 0v9.5Z" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>',
                                        'tv' => '<rect x="3.5" y="5" width="17" height="11" rx="2.2" stroke="currentColor" stroke-width="1.8"/><path d="M8 19h8M9 5l3-2 3 2" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>',
                                        'music' => '<path d="M9 18V6l10-2v12" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/><circle cx="7" cy="18" r="2" stroke="currentColor" stroke-width="1.8"/><circle cx="17" cy="16" r="2" stroke="currentColor" stroke-width="1.8"/>',
                                    ];
                                    foreach ($quickActions as $qa): $qid = (int) $qa['id']; $cnt = $quickActionCounts[$qid] ?? 0; $icon = (string) $qa['icon']; $iconSvg = $qaIconPaths[$icon] ?? $qaIconPaths['bolt'];
                                ?>
                                    <button class="scene-btn qa-run-btn" type="button" data-offline-control <?= $deviceOnline ? '' : 'disabled aria-disabled="true"' ?> data-qa-id="<?= $qid ?>" data-targets="<?= ha_escape(json_encode($quickActionTargets[$qid] ?? [], JSON_FORCE_OBJECT)) ?>">
                                        <span class="scene-btn__icon" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none"><?= $iconSvg ?></svg></span>
                                        <strong><?= ha_escape((string) $qa['name']) ?></strong>
                                        <span><?= $cnt ?> device<?= $cnt === 1 ? '' : 's' ?></span>
                                    </button>
                                <?php endforeach; ?>
                            </div>
                        <?php endif; ?>
                    </section>

                    <section class="dash-card" aria-label="Recent activity">
                        <div class="dash-card__head">
                            <div><p class="eyebrow">Activity</p><h2>Recent events</h2></div>
                        </div>
                        <ul class="activity-list">
                            <li><span class="activity-dot activity-dot--green"></span><div><strong>Account signed in</strong><span>Just now</span></div></li>
                            <li><span class="activity-dot activity-dot--blue"></span><div><strong>Dashboard ready</strong><span>Today</span></div></li>
                            <li><span class="activity-dot activity-dot--cyan"></span><div><strong>Security system active</strong><span>Today</span></div></li>
                        </ul>
                    </section>
                </div>
            </div>
        </main>
    </div>

    <div class="qa-modal wifi-modal" id="wifi-modal" role="dialog" aria-modal="true" aria-labelledby="wifi-modal-title" aria-hidden="true">
        <div class="qa-modal__backdrop" data-wifi-modal-close></div>
        <div class="qa-modal__panel" role="document">
            <div class="qa-modal__head">
                <div><p class="eyebrow">Network</p><h2 id="wifi-modal-title">WiFi connection</h2></div>
                <button class="qa-modal__close" type="button" data-wifi-modal-close aria-label="Close"><svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M6 6l12 12M18 6 6 18" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg></button>
            </div>
            <?php if ($wifiNoticeMessage !== ''): ?>
                <div class="alert" role="status" style="margin-bottom:14px;"><span><?= ha_escape($wifiNoticeMessage) ?></span></div>
            <?php endif; ?>
            <?php if ($deviceCode === null): ?>
                <div class="empty-devices"><p>Link a relay board before configuring WiFi.</p></div>
            <?php else: ?>
                <div style="display:grid;gap:10px;margin-bottom:16px;">
                    <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;">
                        <span class="admin-muted">Status</span>
                        <span class="admin-pill <?= ha_escape($wifiStatusClass) ?>" data-wifi-pill><?= ha_escape($wifiStatusLabel) ?></span>
                    </div>
                    <div style="display:flex;justify-content:space-between;gap:12px;">
                        <span class="admin-muted">Network</span>
                        <strong data-wifi-ssid><?= ha_escape($wifiSsidDisplay) ?></strong>
                    </div>
                    <div style="display:flex;justify-content:space-between;gap:12px;">
                        <span class="admin-muted">IP address</span>
                        <strong data-wifi-ip><?= ha_escape($wifiIpDisplay) ?></strong>
                    </div>
                    <div style="display:flex;justify-content:space-between;gap:12px;">
                        <span class="admin-muted">Signal</span>
                        <strong data-wifi-rssi><?= ha_escape($wifiRssiDisplay) ?></strong>
                    </div>
                    <div style="display:flex;justify-content:space-between;gap:12px;">
                        <span class="admin-muted">Mode</span>
                        <strong data-wifi-mode><?= $deviceCode['wifi_mode'] !== null ? ha_escape($deviceCode['wifi_mode']) : 'Not reported' ?></strong>
                    </div>
                </div>

                <form method="post" action="dashboard.php" style="display:grid;gap:10px;">
                    <fieldset class="offline-fieldset" data-offline-control <?= $deviceOnline ? '' : 'disabled' ?>>
                        <input type="hidden" name="csrf_token" value="<?= $csrfToken ?>">
                        <input type="hidden" name="action" value="wifi_save">
                        <div class="field">
                            <input id="wifi_ssid" name="wifi_ssid" type="text" placeholder=" " maxlength="32" required value="<?= ha_escape($deviceCode['wifi_ssid'] ?? '') ?>">
                            <label for="wifi_ssid">WiFi network name</label>
                        </div>
                        <div class="field">
                            <input id="wifi_password" name="wifi_password" type="password" placeholder=" " maxlength="63" autocomplete="new-password">
                            <label for="wifi_password">WiFi password</label>
                        </div>
                        <button class="button" type="submit"><span>Save &amp; connect</span></button>
                    </fieldset>
                </form>

                <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:12px;">
                    <form method="post" action="dashboard.php">
                        <fieldset class="offline-fieldset" data-offline-control <?= $deviceOnline ? '' : 'disabled' ?>>
                            <input type="hidden" name="csrf_token" value="<?= $csrfToken ?>">
                            <input type="hidden" name="action" value="wifi_setup">
                            <button class="button button--ghost" type="submit"><span>Start setup mode</span></button>
                        </fieldset>
                    </form>
                    <form method="post" action="dashboard.php" onsubmit="return confirm('Turn WiFi off? The board will restart into setup AP mode and will not be reachable from this dashboard until reconfigured.');">
                        <fieldset class="offline-fieldset" data-offline-control <?= $deviceOnline ? '' : 'disabled' ?>>
                            <input type="hidden" name="csrf_token" value="<?= $csrfToken ?>">
                            <input type="hidden" name="action" value="wifi_off">
                            <button class="button button--ghost" type="submit"><span>Turn WiFi off</span></button>
                        </fieldset>
                    </form>
                </div>

                <p class="admin-muted" style="margin-top:12px;">If the board is offline, join <code><?= ha_escape($setupApSsid) ?></code> with password <code><?= ha_escape($setupApPassword) ?></code>, then open <code>http://192.168.4.1</code>. Changing WiFi takes up to 20 seconds. If the saved network is not visible on 2.4 GHz (for example a 5 GHz-only SSID) the board opens the setup AP right away; otherwise it keeps retrying the saved network and only opens the AP after 10 minutes offline. The AP stays open until a network is joined, then closes itself. Always use a 2.4 GHz network — the ESP32 cannot see 5 GHz WiFi.</p>
            <?php endif; ?>
        </div>
    </div>

    <script>
        (() => {
            const modal = document.getElementById('wifi-modal');
            const openBtn = document.getElementById('wifi-modal-open');
            if (!modal || !openBtn) return;
            const openWifiModal = (force = false) => {
                if (openBtn.disabled && !force) return;
                modal.classList.add('is-open');
                modal.setAttribute('aria-hidden', 'false');
                document.body.classList.add('qa-modal-open');
                setTimeout(() => modal.querySelector('input[name="wifi_ssid"]')?.focus(), 60);
            };
            const closeWifiModal = () => {
                modal.classList.remove('is-open');
                modal.setAttribute('aria-hidden', 'true');
                document.body.classList.remove('qa-modal-open');
                openBtn.focus();
            };
            openBtn.addEventListener('click', openWifiModal);
            modal.querySelectorAll('[data-wifi-modal-close]').forEach((el) => el.addEventListener('click', closeWifiModal));
            document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && modal.classList.contains('is-open')) closeWifiModal(); });

            // Opened right after a WiFi action so the queued/saved result is visible.
            const params = new URLSearchParams(window.location.search);
            if (params.has('wifi') && !openBtn.disabled) openWifiModal(true);
        })();
    </script>
    <script>
        (() => {
            const loader = document.getElementById('page-loader');
            if (!loader) return;
            const hide = () => loader.classList.add('is-hidden');
            if (document.readyState === 'complete') { hide(); }
            else { window.addEventListener('load', hide, { once: true }); }
            window.addEventListener('pageshow', hide);
        })();
        const menuBtn = document.querySelector('.dash-menu-btn');
        const nav = document.getElementById('dash-nav');
        if (menuBtn && nav) {
            const closeMenu = () => { nav.classList.remove('is-open'); menuBtn.setAttribute('aria-expanded', 'false'); };
            menuBtn.addEventListener('click', (e) => { e.stopPropagation(); const open = nav.classList.toggle('is-open'); menuBtn.setAttribute('aria-expanded', open ? 'true' : 'false'); });
            document.addEventListener('click', (e) => { if (!nav.contains(e.target) && !menuBtn.contains(e.target)) closeMenu(); });
            document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeMenu(); });
            const settingsToggle = nav.querySelector('[data-settings-toggle]');
            const settingsSub = nav.querySelector('#dash-nav-settings');
            const setSettingsOpen = (open) => { settingsToggle?.setAttribute('aria-expanded', open ? 'true' : 'false'); settingsSub?.classList.toggle('is-open', open); };
            settingsToggle?.addEventListener('click', (e) => { e.preventDefault(); e.stopPropagation(); const open = !settingsSub?.classList.contains('is-open'); setSettingsOpen(open); });
        }
        function updateDeviceStats() {
            const toggles = document.querySelectorAll('.toggle-form .toggle');
            let active = 0;
            toggles.forEach(t => { if (t.classList.contains('is-on')) active++; });
            const total = toggles.length;
            const vals = document.querySelectorAll('.dash-stat__value');
            if (vals[0]) vals[0].textContent = total;
            if (vals[1]) vals[1].textContent = active;
            if (vals[2]) vals[2].textContent = Math.max(0, total - active);
            const badge = document.querySelector('.dash-card__head .dash-badge');
            if (badge) badge.textContent = total + ' total';
        }

        function setOnlineUI(online, lastSeenDisplay) {
            currentOnline = online;
            document.querySelectorAll('[data-offline-control]').forEach((el) => {
                if ('disabled' in el) el.disabled = !online;
                el.setAttribute('aria-disabled', online ? 'false' : 'true');
                if (el.classList.contains('text-link')) el.style.pointerEvents = online ? '' : 'none';
            });
            document.querySelectorAll('.dash-avatar-status').forEach((el) => {
                el.classList.toggle('is-online', online);
                el.classList.toggle('is-offline', !online);
                const label = online ? 'Device online' : 'Device offline';
                el.setAttribute('aria-label', label);
                el.dataset.status = label;
            });
            const pill = document.querySelector('[data-device-online-pill]');
            if (pill) {
                pill.classList.toggle('admin-pill--ok', online);
                pill.classList.toggle('admin-pill--off', !online);
                pill.textContent = online ? 'Online' : 'Offline';
            }
            const alert = document.querySelector('[data-offline-alert]');
            if (alert) alert.hidden = online;
            const wifiOpenBtn = document.getElementById('wifi-modal-open');
            if (wifiOpenBtn) {
                wifiOpenBtn.disabled = !online;
                wifiOpenBtn.setAttribute('aria-disabled', online ? 'false' : 'true');
                wifiOpenBtn.setAttribute('aria-label', online ? 'WiFi connection' : 'WiFi connection unavailable - device offline');
                wifiOpenBtn.title = online ? 'WiFi connection' : 'Device offline - WiFi connection unavailable';
            }
            const lastSeen = document.querySelector('[data-device-last-seen]');
            if (lastSeen) lastSeen.textContent = lastSeenDisplay || 'Never';
        }

        function setWifiUI(wifi, online) {
            if (!wifi) return;
            const ssid = document.querySelector('[data-wifi-ssid]');
            const ip = document.querySelector('[data-wifi-ip]');
            const rssi = document.querySelector('[data-wifi-rssi]');
            const mode = document.querySelector('[data-wifi-mode]');
            if (ssid) ssid.textContent = wifi.ssid || 'Not reported';
            if (ip) ip.textContent = wifi.ip || 'Not reported';
            if (rssi) rssi.textContent = wifi.rssi !== null && wifi.rssi !== undefined ? wifi.rssi + ' dBm' : 'Not reported';
            if (mode) mode.textContent = wifi.mode || 'Not reported';
            const pill = document.querySelector('[data-wifi-pill]');
            if (!pill) return;
            let label = 'Unknown';
            let ok = false;
            if (wifi.enabled === false) {
                label = 'Off';
            } else if (wifi.mode === 'ap') {
                label = 'Setup AP';
            } else if (online && wifi.mode === 'sta') {
                label = 'Connected';
                ok = true;
            } else if (online) {
                label = 'Online';
                ok = true;
            }
            pill.textContent = label;
            pill.classList.toggle('admin-pill--ok', ok);
            pill.classList.toggle('admin-pill--off', !ok);
        }

        function setDeviceUI(deviceId, on) {
            const form = document.querySelector('.toggle-form input[name="device_id"][value="' + deviceId + '"]')?.closest('form');
            if (!form) return;
            const btn = form.querySelector('.toggle');
            const row = form.closest('.device-row');
            const status = row ? row.querySelector('.device-status') : null;
            const ch = status ? (status.dataset.channel || '') : '';
            btn.classList.toggle('is-on', on);
            btn.setAttribute('aria-checked', on ? 'true' : 'false');
            if (status) status.textContent = 'Channel ' + ch + ' · ' + (on ? 'On' : 'Off');
        }

        function applyTargets(targets) {
            Object.keys(targets || {}).forEach((id) => setDeviceUI(String(id), Number(targets[id]) === 1));
            updateDeviceStats();
        }

        function readToggleState(deviceId) {
            const form = document.querySelector('.toggle-form input[name="device_id"][value="' + deviceId + '"]')?.closest('form');
            if (!form) return null;
            return form.querySelector('.toggle').classList.contains('is-on') ? 1 : 0;
        }

        const csrfToken = <?= json_encode((string) $_SESSION['csrf_token']) ?>;
        let currentOnline = <?= json_encode($deviceOnline) ?>;
        document.querySelectorAll('.qa-run-btn').forEach((btn) => {
            btn.addEventListener('click', async () => {
                const qaId = btn.dataset.qaId;
                if (!qaId || btn.disabled) return;
                btn.disabled = true;
                btn.classList.add('is-active');
                // Apply the scene immediately, then reconcile with the server reply.
                const targets = JSON.parse(btn.dataset.targets || '{}');
                const previous = {};
                Object.keys(targets).forEach((id) => {
                    const state = readToggleState(id);
                    if (state !== null) previous[id] = state;
                });
                applyTargets(targets);
                const fd = new FormData();
                fd.append('csrf_token', csrfToken);
                fd.append('action', 'run_quick_action');
                fd.append('quick_action_id', qaId);
                fd.append('ajax', '1');
                try {
                    const res = await fetch('dashboard.php', { method: 'POST', body: fd, credentials: 'same-origin' });
                    const data = await res.json();
                    if (!res.ok || !data.ok) {
                        if (res.status === 409 || data.error === 'device_offline') setOnlineUI(false, document.querySelector('[data-device-last-seen]')?.textContent || null);
                        throw new Error(data.error || 'failed');
                    }
                    (data.devices || []).forEach((d) => setDeviceUI(String(d.id), Number(d.is_on) === 1));
                    updateDeviceStats();
                } catch (_) {
                    applyTargets(previous);
                    btn.classList.add('qa-run-btn--error');
                    setTimeout(() => btn.classList.remove('qa-run-btn--error'), 800);
                } finally {
                    btn.disabled = !currentOnline;
                    setTimeout(() => btn.classList.remove('is-active'), 450);
                }
            });
        });

        const pollTimers = async () => {
            const fd = new FormData();
            fd.append('csrf_token', csrfToken);
            fd.append('action', 'poll_timers');
            fd.append('ajax', '1');
            try {
                const res = await fetch('dashboard.php', { method: 'POST', body: fd, credentials: 'same-origin' });
                const data = await res.json();
                if (data.ok) {
                    if (typeof data.online === 'boolean') {
                        setOnlineUI(data.online, data.last_seen_display || null);
                    }
                    if (data.wifi) {
                        setWifiUI(data.wifi, data.online === true);
                    }
                    if (Array.isArray(data.devices) && data.devices.length) {
                        data.devices.forEach((d) => setDeviceUI(String(d.id), Number(d.is_on) === 1));
                        updateDeviceStats();
                    }
                }
            } catch (_) {}
        };
        pollTimers();
        setInterval(pollTimers, 5000);
        window.addEventListener('pageshow', pollTimers);

        document.querySelectorAll('.toggle-form').forEach((form) => {
            const btn = form.querySelector('.toggle');
            const row = form.closest('.device-row');
            const status = row ? row.querySelector('.device-status') : null;
            const ch = status ? (status.dataset.channel || '') : '';
            let desiredOn = btn.classList.contains('is-on');
            let pending = false;
            let queued = false;

            const applyUI = (on) => {
                btn.classList.toggle('is-on', on);
                btn.setAttribute('aria-checked', on ? 'true' : 'false');
                if (status) status.textContent = 'Channel ' + ch + ' · ' + (on ? 'On' : 'Off');
                updateDeviceStats();
            };

            const flush = async () => {
                if (pending) { queued = true; return; }
                pending = true;
                const target = desiredOn;
                const fd = new FormData(form);
                fd.append('ajax', '1');
                fd.append('set_on', target ? '1' : '0');
                try {
                    const res = await fetch('dashboard.php', { method: 'POST', body: fd, credentials: 'same-origin' });
                    const data = await res.json();
                    if (!res.ok || !data.ok) {
                        if (res.status === 409 || data.error === 'device_offline') setOnlineUI(false, document.querySelector('[data-device-last-seen]')?.textContent || null);
                        throw new Error('toggle failed');
                    }
                    const confirmed = Number(data.is_on) === 1;
                    if (!queued) {
                        desiredOn = confirmed;
                        applyUI(confirmed);
                    }
                } catch (_) {
                    if (!queued) {
                        desiredOn = !target;
                        applyUI(desiredOn);
                    }
                } finally {
                    pending = false;
                    if (queued) { queued = false; flush(); }
                }
            };

            form.addEventListener('submit', (e) => {
                e.preventDefault();
                if (btn.disabled) return;
                desiredOn = !btn.classList.contains('is-on');
                applyUI(desiredOn);
                flush();
            });
        });
    </script>
</body>
</html>
