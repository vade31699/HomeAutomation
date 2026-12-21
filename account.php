<?php
declare(strict_types=1);

if (session_status() !== PHP_SESSION_ACTIVE) {
    session_start();
}

require_once __DIR__ . DIRECTORY_SEPARATOR . 'db.php';
require_once __DIR__ . DIRECTORY_SEPARATOR . 'timers.php';
require_once __DIR__ . DIRECTORY_SEPARATOR . 'support.php';
require_once __DIR__ . DIRECTORY_SEPARATOR . 'mailer.php';

if (!isset($_SESSION['user']) || !is_array($_SESSION['user'])) {
    header('Location: login.php');
    exit;
}

function ha_escape(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function ha_account_device_online(PDO $pdo, int $userId): bool
{
    $stmt = $pdo->prepare('SELECT TIMESTAMPDIFF(SECOND, last_seen, NOW()) AS age_seconds, wifi_enabled, wifi_mode FROM device_codes WHERE user_id = :user_id ORDER BY id ASC LIMIT 1');
    $stmt->execute(['user_id' => $userId]);
    $row = $stmt->fetch();
    if (!$row || $row['age_seconds'] === null) return false;
    $age = (int) $row['age_seconds'];
    return $age >= 0 && $age <= 15 && (int) $row['wifi_enabled'] === 1 && ($row['wifi_mode'] === null || $row['wifi_mode'] !== 'ap');
}

$userId = (int) ($_SESSION['user']['id'] ?? 0);
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

$errors = [];
$success = '';
$action = '';
$view = isset($_GET['view']) && is_string($_GET['view']) ? $_GET['view'] : '';
$allowedViews = ['profile', 'email', 'password', 'security', 'settings', '2fa', 'quick-actions', 'messages'];
if (!in_array($view, $allowedViews, true)) {
    $view = '';
}
$qaTab = isset($_GET['tab']) && $_GET['tab'] === 'timers' ? 'timers' : 'actions';
$quickActionIcons = ['bolt','sun','moon','movie','away','lamp','lock','temp','tv','music'];
$maxQuickActions = 8;
$maxTimers = 8;

try {
    $pdo = ha_db();
    $stmt = $pdo->prepare('SELECT first_name, last_name, email, mobile_number, created_at, two_factor_enabled, two_factor_method FROM users WHERE id = :id LIMIT 1');
    $stmt->execute(['id' => $userId]);
    $user = $stmt->fetch();
    if (!$user) {
        header('Location: login.php?logout=1');
        exit;
    }
} catch (Throwable $e) {
    error_log('[account:load] ' . $e->getMessage());
    $user = ['first_name' => '', 'last_name' => '', 'email' => (string)($_SESSION['user']['email'] ?? ''), 'mobile_number' => '', 'created_at' => '', 'two_factor_enabled' => 0, 'two_factor_method' => null];
    $errors[] = 'Could not load account right now.';
}

if ($pdo instanceof PDO) {
    ha_support_ensure_schema($pdo);
}

$devices = [];
$quickActions = [];
$quickActionDeviceMap = [];
$timers = [];
$timerTimezoneSupported = false;
$systemOnline = false;
if ($pdo instanceof PDO) {
    try {
        $systemOnline = ha_account_device_online($pdo, $userId);
    } catch (Throwable $e) {
        error_log('[account:presence] ' . $e->getMessage());
    }
}
if ($pdo instanceof PDO) {
    $timerTimezoneSupported = ha_timer_ensure_timezone_column($pdo);
    if ($systemOnline) {
        try { ha_apply_due_timers($pdo, $userId); } catch (Throwable $e) { error_log('[account:apply-timers] ' . $e->getMessage()); }
    }
    try {
        $stmt = $pdo->prepare('SELECT id, channel, name, is_on FROM devices WHERE user_id = :user_id ORDER BY channel ASC, id ASC');
        $stmt->execute(['user_id' => $userId]);
        $devices = $stmt->fetchAll();
    } catch (Throwable $e) {
        error_log('[account:devices] ' . $e->getMessage());
    }
    try {
        $stmt = $pdo->prepare('SELECT id, name, icon, sort_order, created_at FROM quick_actions WHERE user_id = :user_id ORDER BY sort_order ASC, id ASC');
        $stmt->execute(['user_id' => $userId]);
        $quickActions = $stmt->fetchAll();
        $qaIds = array_map(static fn($qa) => (int) $qa['id'], $quickActions);
        if ($qaIds) {
            $ph = implode(',', array_fill(0, count($qaIds), '?'));
            $stmt = $pdo->prepare('SELECT quick_action_id, device_id, target_state FROM quick_action_devices WHERE quick_action_id IN (' . $ph . ')');
            $stmt->execute($qaIds);
            foreach ($stmt->fetchAll() as $row) {
                $qid = (int) $row['quick_action_id'];
                if (!isset($quickActionDeviceMap[$qid])) $quickActionDeviceMap[$qid] = [];
                $quickActionDeviceMap[$qid][(int) $row['device_id']] = (int) $row['target_state'] === 1 ? 1 : 0;
            }
        }
    } catch (Throwable $e) {
        error_log('[account:quick-actions] ' . $e->getMessage());
        if ($view === 'quick-actions' && $qaTab === 'actions' && !$errors) $errors[] = 'Could not load quick actions.';
    }
    try {
        $timerColumns = 't.id, t.device_id, t.name, t.schedule_type, t.days_mask, t.start_time, t.end_time' . ($timerTimezoneSupported ? ', t.timezone' : '') . ', t.all_day, t.enabled, d.name AS device_name, d.channel';
        $stmt = $pdo->prepare('SELECT ' . $timerColumns . ' FROM device_timers t INNER JOIN devices d ON d.id = t.device_id AND d.user_id = t.user_id WHERE t.user_id = :user_id ORDER BY t.enabled DESC, t.start_time ASC, t.id ASC');
        $stmt->execute(['user_id' => $userId]);
        $timers = $stmt->fetchAll();
    } catch (Throwable $e) {
        error_log('[account:timers] ' . $e->getMessage());
        if ($view === 'quick-actions' && $qaTab === 'timers' && !$errors) $errors[] = 'Could not load timers.';
    }
}

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
    $pollToken = isset($_POST['csrf_token']) && is_string($_POST['csrf_token']) ? $_POST['csrf_token'] : '';
    $pollAction = isset($_POST['action']) && is_string($_POST['action']) ? $_POST['action'] : '';
    if ($pollAction === 'poll_presence') {
        header('Content-Type: application/json');
        if (!hash_equals($_SESSION['csrf_token'], $pollToken)) {
            header('Content-Type: application/json', true, 403);
            echo json_encode(['ok' => false, 'error' => 'session']);
            exit;
        }
        echo json_encode(['ok' => true, 'online' => $pdo instanceof PDO && ha_account_device_online($pdo, $userId)]);
        exit;
    }
}

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && !$errors) {
    $submittedToken = isset($_POST['csrf_token']) && is_string($_POST['csrf_token']) ? $_POST['csrf_token'] : '';
    $action = isset($_POST['action']) && is_string($_POST['action']) ? $_POST['action'] : '';
    if ($action === 'update_profile') $view = 'profile';
    if ($action === 'update_email') {
        $view = 'email';
        if (isset($_GET['settings']) && $_GET['settings'] === 'open') { $view = 'settings'; }
    }
    if ($action === 'update_password') {
        $view = 'password';
        if (isset($_GET['settings']) && $_GET['settings'] === 'open') { $view = 'settings'; }
    }
    if (in_array($action, ['start_two_factor', 'confirm_two_factor', 'disable_two_factor'], true)) $view = '2fa';
    if (in_array($action, ['add_quick_action', 'update_quick_action', 'delete_quick_action'], true)) { $view = 'quick-actions'; $qaTab = 'actions'; }
    if (in_array($action, ['add_timer', 'update_timer', 'delete_timer', 'toggle_timer_enabled'], true)) { $view = 'quick-actions'; $qaTab = 'timers'; }
    if (in_array($action, ['new_support_thread', 'reply_support_thread'], true)) { $view = 'messages'; }
    $qaControlActions = ['add_quick_action', 'update_quick_action', 'delete_quick_action', 'add_timer', 'update_timer', 'delete_timer', 'toggle_timer_enabled'];
    $systemOnlineNow = $pdo instanceof PDO && ha_account_device_online($pdo, $userId);
    $offlineControlsBlocked = in_array($action, $qaControlActions, true) && !$systemOnlineNow;
    if (!hash_equals($_SESSION['csrf_token'], $submittedToken)) {
        $errors[] = 'Your session expired. Please try again.';
    } elseif ($offlineControlsBlocked) {
        if (isset($_POST['ajax']) && (string) $_POST['ajax'] === '1') {
            header('Content-Type: application/json', true, 409);
            echo json_encode(['ok' => false, 'error' => 'device_offline']);
            exit;
        }
        $errors[] = 'System is offline. Quick actions and timers are unavailable until the ESP32 is online.';
    } elseif ($action === 'update_profile') {
        $firstName = isset($_POST['first_name']) && is_string($_POST['first_name']) ? trim($_POST['first_name']) : '';
        $lastName = isset($_POST['last_name']) && is_string($_POST['last_name']) ? trim($_POST['last_name']) : '';
        $mobile = isset($_POST['mobile_number']) && is_string($_POST['mobile_number']) ? trim($_POST['mobile_number']) : '';
        $normalizedMobile = preg_replace('/[\s\-()]+/', '', $mobile) ?? '';
        if ($firstName === '' || $lastName === '') {
            $errors[] = 'Enter your first and last name.';
        } elseif ($normalizedMobile === '' || !preg_match('/^\+?[0-9]{7,15}$/', $normalizedMobile)) {
            $errors[] = 'Enter a valid mobile number.';
        } else {
            try {
                $stmt = $pdo->prepare('UPDATE users SET first_name = :first_name, last_name = :last_name, mobile_number = :mobile WHERE id = :id');
                $stmt->execute(['first_name' => $firstName, 'last_name' => $lastName, 'mobile' => $normalizedMobile, 'id' => $userId]);
                $user['first_name'] = $firstName;
                $user['last_name'] = $lastName;
                $user['mobile_number'] = $normalizedMobile;
                $_SESSION['user']['name'] = trim($firstName . ' ' . $lastName);
                $success = 'Profile updated.';
            } catch (Throwable $e) {
                error_log('[account:profile] ' . $e->getMessage());
                $errors[] = 'Could not update profile.';
            }
        }
    } elseif ($action === 'update_email') {
        $newEmail = isset($_POST['email']) && is_string($_POST['email']) ? trim($_POST['email']) : '';
        $password = isset($_POST['current_password']) && is_string($_POST['current_password']) ? $_POST['current_password'] : '';
        if (!filter_var($newEmail, FILTER_VALIDATE_EMAIL)) {
            $errors[] = 'Enter a valid email address.';
        } elseif ($password === '') {
            $errors[] = 'Enter your current password to change email.';
        } else {
            try {
                $stmt = $pdo->prepare('SELECT password_hash FROM users WHERE id = :id LIMIT 1');
                $stmt->execute(['id' => $userId]);
                $row = $stmt->fetch();
                if (!$row || !password_verify($password, (string) $row['password_hash'])) {
                    $errors[] = 'Current password is incorrect.';
                } else {
                    $stmt = $pdo->prepare('UPDATE users SET email = :email WHERE id = :id');
                    $stmt->execute(['email' => strtolower($newEmail), 'id' => $userId]);
                    $user['email'] = strtolower($newEmail);
                    $_SESSION['user']['email'] = strtolower($newEmail);
                    $success = 'Email updated.';
                }
            } catch (PDOException $e) {
                if ((string) ($e->errorInfo[1] ?? '') === '1062' || str_contains($e->getMessage(), 'Duplicate entry')) {
                    $errors[] = 'That email is already in use.';
                } else {
                    error_log('[account:email] ' . $e->getMessage());
                    $errors[] = 'Could not update email.';
                }
            } catch (Throwable $e) {
                error_log('[account:email] ' . $e->getMessage());
                $errors[] = 'Could not update email.';
            }
        }
    } elseif ($action === 'update_password') {
        $current = isset($_POST['current_password']) && is_string($_POST['current_password']) ? $_POST['current_password'] : '';
        $new = isset($_POST['new_password']) && is_string($_POST['new_password']) ? $_POST['new_password'] : '';
        $confirm = isset($_POST['confirm_password']) && is_string($_POST['confirm_password']) ? $_POST['confirm_password'] : '';
        if ($current === '' || $new === '' || $confirm === '') {
            $errors[] = 'Fill in all password fields.';
        } elseif (strlen($new) < 8) {
            $errors[] = 'New password must be at least 8 characters.';
        } elseif ($new !== $confirm) {
            $errors[] = 'New passwords do not match.';
        } else {
            try {
                $stmt = $pdo->prepare('SELECT password_hash FROM users WHERE id = :id LIMIT 1');
                $stmt->execute(['id' => $userId]);
                $row = $stmt->fetch();
                if (!$row || !password_verify($current, (string) $row['password_hash'])) {
                    $errors[] = 'Current password is incorrect.';
                } else {
                    $stmt = $pdo->prepare('UPDATE users SET password_hash = :hash WHERE id = :id');
                    $stmt->execute(['hash' => password_hash($new, PASSWORD_DEFAULT), 'id' => $userId]);
                    $success = 'Password updated.';
                }
            } catch (Throwable $e) {
                error_log('[account:password] ' . $e->getMessage());
                $errors[] = 'Could not update password.';
            }
        }
    } elseif ($action === 'start_two_factor') {
        $method = isset($_POST['two_factor_method']) && is_string($_POST['two_factor_method']) ? trim($_POST['two_factor_method']) : '';
        if (!in_array($method, ['email', 'phone'], true)) {
            $errors[] = 'Choose where to receive your code.';
        } elseif ($method === 'phone' && trim((string)($user['mobile_number'] ?? '')) === '') {
            $errors[] = 'Add a mobile number to your profile before using phone verification.';
        } else {
            $code = (string) random_int(100000, 999999);
            $_SESSION['twofa_setup'] = [
                'method' => $method,
                'code_hash' => hash('sha256', $code),
                'expires_at' => time() + 600,
                'user_id' => $userId,
            ];
            $dest = $method === 'email' ? (string) $user['email'] : (string) $user['mobile_number'];
            $sent = false;
            if ($method === 'email') {
                $sent = ha_send_mail($dest, 'Home Automation 2FA code', "Your Home Automation verification code is: {$code}\nThis code expires in 10 minutes.");
                if (!$sent) {
                    error_log('[account:2fa-mail] Failed to send 2FA code email.');
                }
            }

            if ($method !== 'email') {
                unset($_SESSION['twofa_setup']);
                $errors[] = 'SMS delivery is not configured. Choose email verification.';
            } elseif (!$sent) {
                unset($_SESSION['twofa_setup']);
                $errors[] = 'Could not send the verification email right now. Please try again later.';
            } else {
                $success = 'Verification code sent to your email address. Enter it below with your password to confirm.';
            }
        }
    } elseif ($action === 'confirm_two_factor') {
        $code = isset($_POST['two_factor_code']) && is_string($_POST['two_factor_code']) ? trim($_POST['two_factor_code']) : '';
        $password = isset($_POST['current_password']) && is_string($_POST['current_password']) ? $_POST['current_password'] : '';
        $setup = isset($_SESSION['twofa_setup']) && is_array($_SESSION['twofa_setup']) ? $_SESSION['twofa_setup'] : null;
        if (!$setup || (int)($setup['user_id'] ?? 0) !== $userId) {
            $errors[] = 'Start 2-factor setup first.';
        } elseif ((int)($setup['expires_at'] ?? 0) < time()) {
            $errors[] = 'That code expired. Send a new one.';
            unset($_SESSION['twofa_setup']);
        } elseif (!preg_match('/^\d{6}$/', $code) || !hash_equals((string)$setup['code_hash'], hash('sha256', $code))) {
            $errors[] = 'Incorrect verification code.';
        } elseif ($password === '') {
            $errors[] = 'Enter your current password to confirm.';
        } else {
            try {
                $stmt = $pdo->prepare('SELECT password_hash FROM users WHERE id = :id LIMIT 1');
                $stmt->execute(['id' => $userId]);
                $row = $stmt->fetch();
                if (!$row || !password_verify($password, (string) $row['password_hash'])) {
                    $errors[] = 'Current password is incorrect.';
                } else {
                    $method = (string) $setup['method'];
                    $stmt = $pdo->prepare('UPDATE users SET two_factor_enabled = 1, two_factor_method = :method WHERE id = :id');
                    $stmt->execute(['method' => $method, 'id' => $userId]);
                    $user['two_factor_enabled'] = 1;
                    $user['two_factor_method'] = $method;
                    unset($_SESSION['twofa_setup']);
                    $success = 'Two-factor authentication enabled.';
                    $view = 'settings';
                }
            } catch (Throwable $e) {
                error_log('[account:2fa-confirm] ' . $e->getMessage());
                $errors[] = 'Could not enable 2-factor authentication.';
            }
        }
    } elseif ($action === 'disable_two_factor') {
        $password = isset($_POST['current_password']) && is_string($_POST['current_password']) ? $_POST['current_password'] : '';
        if ($password === '') {
            $errors[] = 'Enter your current password to disable 2-factor authentication.';
        } else {
            try {
                $stmt = $pdo->prepare('SELECT password_hash FROM users WHERE id = :id LIMIT 1');
                $stmt->execute(['id' => $userId]);
                $row = $stmt->fetch();
                if (!$row || !password_verify($password, (string) $row['password_hash'])) {
                    $errors[] = 'Current password is incorrect.';
                } else {
                    $stmt = $pdo->prepare('UPDATE users SET two_factor_enabled = 0, two_factor_method = NULL WHERE id = :id');
                    $stmt->execute(['id' => $userId]);
                    $user['two_factor_enabled'] = 0;
                    $user['two_factor_method'] = null;
                    unset($_SESSION['twofa_setup']);
                    $success = 'Two-factor authentication disabled.';
                    $view = 'settings';
                }
            } catch (Throwable $e) {
                error_log('[account:2fa-disable] ' . $e->getMessage());
                $errors[] = 'Could not disable 2-factor authentication.';
            }
        }
    } elseif ($action === 'add_quick_action' || $action === 'update_quick_action') {
        $qaName = isset($_POST['qa_name']) && is_string($_POST['qa_name']) ? trim($_POST['qa_name']) : '';
        $qaIcon = isset($_POST['qa_icon']) && is_string($_POST['qa_icon']) ? trim($_POST['qa_icon']) : 'âš¡';
        $qaId = isset($_POST['quick_action_id']) && ctype_digit((string) $_POST['quick_action_id']) ? (int) $_POST['quick_action_id'] : 0;
        $qaDeviceStates = isset($_POST['qa_device_state']) && is_array($_POST['qa_device_state']) ? $_POST['qa_device_state'] : [];
        $qaDeviceEnabled = isset($_POST['qa_device_enabled']) && is_array($_POST['qa_device_enabled']) ? $_POST['qa_device_enabled'] : [];
        if (!in_array($qaIcon, $quickActionIcons, true)) $qaIcon = 'bolt';
        $deviceIds = array_map(static fn($d) => (int) $d['id'], $devices);
        $selected = [];
        foreach ($qaDeviceEnabled as $did => $enabled) {
            if ((string) $enabled !== '1') continue;
            $did = ctype_digit((string) $did) ? (int) $did : 0;
            if ($did <= 0 || !in_array($did, $deviceIds, true)) continue;
            $state = $qaDeviceStates[$did] ?? '0';
            $selected[$did] = ((string) $state === '1') ? 1 : 0;
        }
        if ($qaName === '') {
            $errors[] = 'Enter a quick action name.';
        } elseif (mb_strlen($qaName) > 60) {
            $errors[] = 'Quick action name is too long.';
        } elseif (!$selected) {
            $errors[] = 'Select at least one device for this quick action.';
        } elseif ($action === 'add_quick_action' && count($quickActions) >= $maxQuickActions) {
            $errors[] = 'You can create up to ' . $maxQuickActions . ' quick actions.';
        } else {
            try {
                $pdo->beginTransaction();
                if ($action === 'add_quick_action') {
                    $stmt = $pdo->prepare('INSERT INTO quick_actions (user_id, name, icon, sort_order) VALUES (:user_id, :name, :icon, :sort_order)');
                    $stmt->execute(['user_id' => $userId, 'name' => $qaName, 'icon' => $qaIcon, 'sort_order' => count($quickActions)]);
                    $qaId = (int) $pdo->lastInsertId();
                } else {
                    $stmt = $pdo->prepare('SELECT id FROM quick_actions WHERE id = :id AND user_id = :user_id LIMIT 1');
                    $stmt->execute(['id' => $qaId, 'user_id' => $userId]);
                    if (!$stmt->fetch()) throw new RuntimeException('Quick action not found.');
                    $stmt = $pdo->prepare('UPDATE quick_actions SET name = :name, icon = :icon WHERE id = :id AND user_id = :user_id');
                    $stmt->execute(['name' => $qaName, 'icon' => $qaIcon, 'id' => $qaId, 'user_id' => $userId]);
                    $stmt = $pdo->prepare('DELETE FROM quick_action_devices WHERE quick_action_id = :id');
                    $stmt->execute(['id' => $qaId]);
                }
                $ins = $pdo->prepare('INSERT INTO quick_action_devices (quick_action_id, device_id, target_state) VALUES (:qa_id, :device_id, :target_state)');
                foreach ($selected as $did => $state) {
                    $ins->execute(['qa_id' => $qaId, 'device_id' => $did, 'target_state' => $state]);
                }
                $pdo->commit();
                header('Location: account.php?view=quick-actions&saved=1');
                exit;
            } catch (Throwable $e) {
                if ($pdo->inTransaction()) $pdo->rollBack();
                error_log('[account:quick-action-save] ' . $e->getMessage());
                $errors[] = 'Could not save quick action.';
            }
        }
    } elseif ($action === 'delete_quick_action') {
        $qaId = isset($_POST['quick_action_id']) && ctype_digit((string) $_POST['quick_action_id']) ? (int) $_POST['quick_action_id'] : 0;
        if ($qaId > 0) {
            try {
                $stmt = $pdo->prepare('DELETE FROM quick_actions WHERE id = :id AND user_id = :user_id');
                $stmt->execute(['id' => $qaId, 'user_id' => $userId]);
                header('Location: account.php?view=quick-actions&tab=actions&deleted=1');
                exit;
            } catch (Throwable $e) {
                error_log('[account:quick-action-delete] ' . $e->getMessage());
                $errors[] = 'Could not delete quick action.';
            }
        }
    } elseif ($action === 'add_timer' || $action === 'update_timer') {
        $timerId = isset($_POST['timer_id']) && ctype_digit((string) $_POST['timer_id']) ? (int) $_POST['timer_id'] : 0;
        $timerDeviceId = isset($_POST['timer_device_id']) && ctype_digit((string) $_POST['timer_device_id']) ? (int) $_POST['timer_device_id'] : 0;
        $timerName = isset($_POST['timer_name']) && is_string($_POST['timer_name']) ? trim($_POST['timer_name']) : '';
        $scheduleType = isset($_POST['schedule_type']) && $_POST['schedule_type'] === 'custom' ? 'custom' : 'daily';
        $allDay = isset($_POST['all_day']) && (string) $_POST['all_day'] === '1';
        $startTime = isset($_POST['start_time']) && is_string($_POST['start_time']) ? trim($_POST['start_time']) : '';
        $endTime = isset($_POST['end_time']) && is_string($_POST['end_time']) ? trim($_POST['end_time']) : '';
        $daysInput = isset($_POST['days']) && is_array($_POST['days']) ? $_POST['days'] : [];
        $daysMask = $scheduleType === 'daily' ? 127 : ha_timer_days_mask($daysInput);
        $timerTimezoneInput = isset($_POST['timer_timezone']) && is_string($_POST['timer_timezone']) ? trim($_POST['timer_timezone']) : ha_timer_timezone_default();
        $timerTimezone = ha_timer_normalize_timezone($timerTimezoneInput);
        $deviceIds = array_map(static fn($d) => (int) $d['id'], $devices);
        $validTime = static fn($t) => preg_match('/^\d{2}:\d{2}$/', $t) === 1;
        if ($timerName !== '' && mb_strlen($timerName) > 60) {
            $errors[] = 'Timer name is too long.';
        } elseif ($timerDeviceId <= 0 || !in_array($timerDeviceId, $deviceIds, true)) {
            $errors[] = 'Select a valid device.';
        } elseif ($scheduleType === 'custom' && $daysMask === 0) {
            $errors[] = 'Select at least one day.';
        } elseif (!$allDay && (!$validTime($startTime) || !$validTime($endTime))) {
            $errors[] = 'Enter valid start and end times.';
        } elseif (!$allDay && $startTime === $endTime) {
            $errors[] = 'Start and end times must be different.';
        } elseif ($action === 'add_timer' && count($timers) >= $maxTimers) {
            $errors[] = 'You can create up to ' . $maxTimers . ' timers.';
        } else {
            try {
                $startDb = $allDay ? null : ($startTime . ':00');
                $endDb = $allDay ? null : ($endTime . ':00');
                if ($action === 'add_timer') {
                    if ($timerTimezoneSupported) {
                        $stmt = $pdo->prepare('INSERT INTO device_timers (user_id, device_id, name, schedule_type, days_mask, start_time, end_time, timezone, all_day, enabled) VALUES (:user_id, :device_id, :name, :schedule_type, :days_mask, :start_time, :end_time, :timezone, :all_day, 1)');
                        $stmt->execute(['user_id'=>$userId,'device_id'=>$timerDeviceId,'name'=>$timerName,'schedule_type'=>$scheduleType,'days_mask'=>$daysMask,'start_time'=>$startDb,'end_time'=>$endDb,'timezone'=>$timerTimezone,'all_day'=>$allDay?1:0]);
                    } else {
                        $stmt = $pdo->prepare('INSERT INTO device_timers (user_id, device_id, name, schedule_type, days_mask, start_time, end_time, all_day, enabled) VALUES (:user_id, :device_id, :name, :schedule_type, :days_mask, :start_time, :end_time, :all_day, 1)');
                        $stmt->execute(['user_id'=>$userId,'device_id'=>$timerDeviceId,'name'=>$timerName,'schedule_type'=>$scheduleType,'days_mask'=>$daysMask,'start_time'=>$startDb,'end_time'=>$endDb,'all_day'=>$allDay?1:0]);
                    }
                } else {
                    $stmt = $pdo->prepare('SELECT id FROM device_timers WHERE id = :id AND user_id = :user_id LIMIT 1');
                    $stmt->execute(['id'=>$timerId,'user_id'=>$userId]);
                    if (!$stmt->fetch()) throw new RuntimeException('Timer not found.');
                    if ($timerTimezoneSupported) {
                        $stmt = $pdo->prepare('UPDATE device_timers SET device_id=:device_id, name=:name, schedule_type=:schedule_type, days_mask=:days_mask, start_time=:start_time, end_time=:end_time, timezone=:timezone, all_day=:all_day, last_applied_slot=NULL WHERE id=:id AND user_id=:user_id');
                        $stmt->execute(['device_id'=>$timerDeviceId,'name'=>$timerName,'schedule_type'=>$scheduleType,'days_mask'=>$daysMask,'start_time'=>$startDb,'end_time'=>$endDb,'timezone'=>$timerTimezone,'all_day'=>$allDay?1:0,'id'=>$timerId,'user_id'=>$userId]);
                    } else {
                        $stmt = $pdo->prepare('UPDATE device_timers SET device_id=:device_id, name=:name, schedule_type=:schedule_type, days_mask=:days_mask, start_time=:start_time, end_time=:end_time, all_day=:all_day, last_applied_slot=NULL WHERE id=:id AND user_id=:user_id');
                        $stmt->execute(['device_id'=>$timerDeviceId,'name'=>$timerName,'schedule_type'=>$scheduleType,'days_mask'=>$daysMask,'start_time'=>$startDb,'end_time'=>$endDb,'all_day'=>$allDay?1:0,'id'=>$timerId,'user_id'=>$userId]);
                    }
                }
                ha_apply_due_timers($pdo, $userId);
                header('Location: account.php?view=quick-actions&tab=timers&saved=1');
                exit;
            } catch (Throwable $e) {
                error_log('[account:timer-save] ' . $e->getMessage());
                $errors[] = 'Could not save timer.';
            }
        }
    } elseif ($action === 'delete_timer') {
        $timerId = isset($_POST['timer_id']) && ctype_digit((string) $_POST['timer_id']) ? (int) $_POST['timer_id'] : 0;
        if ($timerId > 0) {
            try {
                $stmt = $pdo->prepare('DELETE FROM device_timers WHERE id = :id AND user_id = :user_id');
                $stmt->execute(['id'=>$timerId,'user_id'=>$userId]);
                header('Location: account.php?view=quick-actions&tab=timers&deleted=1');
                exit;
            } catch (Throwable $e) {
                error_log('[account:timer-delete] ' . $e->getMessage());
                $errors[] = 'Could not delete timer.';
            }
        }
    } elseif ($action === 'toggle_timer_enabled') {
        $timerId = isset($_POST['timer_id']) && ctype_digit((string) $_POST['timer_id']) ? (int) $_POST['timer_id'] : 0;
        $enabled = isset($_POST['enabled']) && (string) $_POST['enabled'] === '1' ? 1 : 0;
        $isAjax = isset($_POST['ajax']) && (string) $_POST['ajax'] === '1';
        if ($timerId > 0) {
            try {
                $stmt = $pdo->prepare('UPDATE device_timers SET enabled = :enabled, last_applied_slot = NULL WHERE id = :id AND user_id = :user_id');
                $stmt->execute(['enabled'=>$enabled,'id'=>$timerId,'user_id'=>$userId]);
                ha_apply_due_timers($pdo, $userId);
                if ($isAjax) { header('Content-Type: application/json'); echo json_encode(['ok'=>true]); exit; }
                header('Location: account.php?view=quick-actions&tab=timers&saved=1');
                exit;
            } catch (Throwable $e) {
                error_log('[account:timer-toggle] ' . $e->getMessage());
                if ($isAjax) { header('Content-Type: application/json', true, 500); echo json_encode(['ok'=>false]); exit; }
                $errors[] = 'Could not update timer.';
            }
        }
    } elseif ($action === 'new_support_thread') {
        $subject = isset($_POST['subject']) && is_string($_POST['subject']) ? trim($_POST['subject']) : '';
        $body = isset($_POST['message']) && is_string($_POST['message']) ? trim($_POST['message']) : '';
        if ($subject === '') {
            $errors[] = 'Enter a subject for your concern.';
        } elseif (mb_strlen($subject) > 160) {
            $errors[] = 'The subject is too long.';
        } elseif ($body === '') {
            $errors[] = 'Describe the problem or concern you are reporting.';
        } elseif (mb_strlen($body) > 5000) {
            $errors[] = 'Messages can be up to 5000 characters.';
        } else {
            try {
                $threadId = ha_support_create_thread($pdo, $userId, $subject, $body);
                header('Location: account.php?view=messages&thread=' . $threadId . '&sent=1');
                exit;
            } catch (Throwable $e) {
                error_log('[account:support-new] ' . $e->getMessage());
                $errors[] = 'Could not send your message right now. Please try again.';
            }
        }
    } elseif ($action === 'reply_support_thread') {
        $threadId = isset($_POST['thread_id']) && ctype_digit((string) $_POST['thread_id']) ? (int) $_POST['thread_id'] : 0;
        $body = isset($_POST['message']) && is_string($_POST['message']) ? trim($_POST['message']) : '';
        if ($body === '') {
            $errors[] = 'Write a reply before sending.';
        } elseif (mb_strlen($body) > 5000) {
            $errors[] = 'Messages can be up to 5000 characters.';
        } else {
            try {
                $thread = $threadId > 0 ? ha_support_thread($pdo, $threadId, $userId) : null;
                if (!$thread) {
                    $errors[] = 'That conversation could not be found.';
                } else {
                    ha_support_add_message($pdo, $threadId, $userId, 'user', $body);
                    header('Location: account.php?view=messages&thread=' . $threadId . '&sent=1');
                    exit;
                }
            } catch (Throwable $e) {
                error_log('[account:support-reply] ' . $e->getMessage());
                $errors[] = 'Could not send your reply right now. Please try again.';
            }
        }
    }
}

$supportUnread = 0;
$supportThreads = [];
$supportThread = null;
$supportMessages = [];
$supportThreadId = isset($_GET['thread']) && ctype_digit((string) $_GET['thread']) ? (int) $_GET['thread'] : 0;
if ($pdo instanceof PDO) {
    if ($view === 'messages') {
        try {
            if ($supportThreadId > 0) {
                ha_support_mark_read($pdo, $supportThreadId, 'user', $userId);
            } else {
                ha_support_mark_all_read_for_user($pdo, $userId);
            }
        } catch (Throwable $e) {
            error_log('[account:support-read] ' . $e->getMessage());
        }
    }
    try {
        $supportUnread = ha_support_user_unread_count($pdo, $userId);
        if ($view === 'messages') {
            $supportThreads = ha_support_threads_for_user($pdo, $userId);
            if ($supportThreadId > 0) {
                $supportThread = ha_support_thread($pdo, $supportThreadId, $userId);
                if ($supportThread) {
                    $supportMessages = ha_support_messages($pdo, $supportThreadId);
                } else {
                    $supportThreadId = 0;
                }
            }
        }
    } catch (Throwable $e) {
        error_log('[account:support-load] ' . $e->getMessage());
        if ($view === 'messages') {
            $errors[] = 'Could not load messages right now.';
        }
    }
}

if ($view === 'messages' && isset($_GET['sent'])) $success = 'Message sent.';
if ($view === 'quick-actions' && isset($_GET['saved'])) $success = $qaTab === 'timers' ? 'Timer saved.' : 'Quick action saved.';
if ($view === 'quick-actions' && isset($_GET['deleted'])) $success = $qaTab === 'timers' ? 'Timer deleted.' : 'Quick action deleted.';

$name = trim((string) $user['first_name'] . ' ' . (string) $user['last_name']);
if ($name === '') $name = 'User';
$firstName = (string) $user['first_name'];
$lastName = (string) $user['last_name'];
$email = (string) $user['email'];
$mobile = (string) $user['mobile_number'];
$initial = strtoupper(substr($name, 0, 1));
$csrfToken = ha_escape((string) $_SESSION['csrf_token']);
$errorMessage = $errors ? ha_escape($errors[0]) : '';
$successMessage = $success !== '' ? ha_escape($success) : '';
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="theme-color" content="#071120">
    <title>Account Â· Home Automation</title>
    <link rel="stylesheet" href="style.css">
</head>
<body class="dashboard-page account-page">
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
                    <span class="dash-avatar-status <?= $systemOnline ? 'is-online' : 'is-offline' ?>" role="img" aria-label="<?= $systemOnline ? 'System online' : 'System offline' ?>" data-status="<?= $systemOnline ? 'System online' : 'System offline' ?>">
                        <span class="dash-menu-btn__avatar" aria-hidden="true"><?= ha_escape($initial) ?></span>
                        <span class="dash-avatar-status__dot" aria-hidden="true"></span>
                    </span>
                    <svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M4 7h16M4 12h16M4 17h16" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>
                </button>
                <nav class="dash-nav" id="dash-nav" aria-label="Main menu">
                    <div class="dash-nav__head">
                        <span class="dash-avatar-status dash-avatar-status--lg <?= $systemOnline ? 'is-online' : 'is-offline' ?>" role="img" aria-label="<?= $systemOnline ? 'System online' : 'System offline' ?>" data-status="<?= $systemOnline ? 'System online' : 'System offline' ?>">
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
                    <p class="eyebrow">Account</p>
                    <h1><?php
                        if ($view === '') echo 'Account & settings';
                        elseif ($view === 'profile') echo 'Account profile';
                        elseif ($view === 'quick-actions') echo 'Quick actions';
                        elseif ($view === 'messages') echo 'Messages & support';
                        elseif ($view === 'email') echo 'Change email';
                        elseif ($view === 'password') echo 'Change password';
                        elseif ($view === '2fa') echo '2-Factor Authentication';
                        else echo 'Account settings';
                    ?></h1>
                    <p class="dash-hero__sub"><?php
                        if ($view === '') echo 'Choose an option to manage your account.';
                        elseif ($view === 'quick-actions') echo 'Create one-tap actions that set multiple devices at once.';
                        elseif ($view === 'messages') echo 'Report a problem and view replies from the admin team.';
                        elseif ($view === 'email') echo 'Update the email address for your account.';
                        elseif ($view === 'password') echo 'Set a new password for your account.';
                        elseif ($view === '2fa') echo 'Secure your account with a verification code.';
                        else echo 'Manage your email, password, and 2-factor authentication.';
                    ?></p>
                </div>

            </section>

            <?php if ($errorMessage !== ''): ?>
                <div class="alert" role="alert"><span><?= $errorMessage ?></span></div>
            <?php endif; ?>
            <?php if ($successMessage !== ''): ?>
                <div class="alert alert--success" role="status"><span><?= $successMessage ?></span></div>
            <?php endif; ?>

            <?php if ($view === '' || $view === 'settings' || $view === 'security'): ?>
                <div class="account-grid account-grid--single">
                    <?php if ($view === ''): ?>
                    <section class="dash-card account-profile-card">
                        <div class="account-profile">
                            <span class="account-profile__avatar"><?= ha_escape($initial) ?></span>
                            <div>
                                <h2><?= ha_escape($name) ?></h2>
                                <p><?= ha_escape($email) ?></p>
                                <p class="account-profile__meta">Mobile: <?= ha_escape($mobile !== '' ? $mobile : '—') ?></p>
                            </div>
                        </div>
                    </section>
                    <?php endif; ?>
                    <section class="dash-card account-settings-card">
                        <div class="dash-card__head"><div><p class="eyebrow">Settings</p><h2>Account settings</h2></div></div>
                        <div class="account-settings-list">
                            <a class="account-option account-option--inner" href="account.php?view=messages">
                                <div class="account-option__icon"><svg viewBox="0 0 24 24" fill="none"><path d="M3.5 6.5h17v11a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2v-11Z" stroke="currentColor" stroke-width="1.7"/><path d="m4 8 8 6 8-6" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/></svg></div>
                                <div><strong>Messages &amp; support</strong><span>Report a problem and read admin replies</span></div>
                                <span class="account-option__arrow">&rarr;</span>
                            </a>
                            <a class="account-option account-option--inner" href="account.php?view=email">
                                <div class="account-option__icon"><svg viewBox="0 0 24 24" fill="none"><rect x="3" y="5" width="18" height="14" rx="2.5" stroke="currentColor" stroke-width="1.7"/><path d="m4 7 8 6 8-6" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/></svg></div>
                                <div><strong>Change email</strong><span><?= ha_escape($email) ?></span></div>
                                <span class="account-option__arrow">&rarr;</span>
                            </a>
                            <a class="account-option account-option--inner" href="account.php?view=password">
                                <div class="account-option__icon"><svg viewBox="0 0 24 24" fill="none"><rect x="4.5" y="10" width="15" height="10" rx="2.5" stroke="currentColor" stroke-width="1.7"/><path d="M8 10V7.5a4 4 0 0 1 8 0V10" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/></svg></div>
                                <div><strong>Change password</strong><span>Update your account password</span></div>
                                <span class="account-option__arrow">&rarr;</span>
                            </a>
                            <a class="account-option account-option--inner" href="account.php?view=2fa">
                                <div class="account-option__icon"><svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M12 3 19 6v5c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V6l7-3Z" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/><path d="m9 12 2 2 4-5" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/></svg></div>
                                <div>
                                    <strong>2-Factor Authentication</strong>
                                    <span><?= !empty($user['two_factor_enabled']) ? 'Enabled (' . ha_escape((string)($user['two_factor_method'] ?? 'email')) . ')' : 'Disabled' ?></span>
                                </div>
                                <span class="account-option__arrow">&rarr;</span>
                            </a>
                        </div>
                    </section>
                </div>

            <?php elseif ($view === 'email'): ?>
                <div class="account-grid account-grid--single">
                    <section class="dash-card">
                        <div class="dash-card__head"><div><p class="eyebrow">Account settings</p><h2>Change email</h2></div></div>
                        <form class="login-form" method="post" action="account.php?view=email" novalidate>
                            <input type="hidden" name="csrf_token" value="<?= $csrfToken ?>">
                            <input type="hidden" name="action" value="update_email">
                            <div class="field">
                                <input id="email" name="email" type="email" placeholder=" " required value="<?= ha_escape($email) ?>">
                                <label for="email">Email address</label>
                                <svg class="field__icon" viewBox="0 0 24 24" fill="none" aria-hidden="true"><rect x="3" y="5" width="18" height="14" rx="2.5" stroke="currentColor" stroke-width="1.6"/><path d="m4 7 8 6 8-6" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/></svg>
                            </div>
                            <div class="field">
                                <input id="email_current_password" name="current_password" type="password" placeholder=" " required>
                                <label for="email_current_password">Current password</label>
                                <svg class="field__icon" viewBox="0 0 24 24" fill="none" aria-hidden="true"><rect x="4.5" y="10" width="15" height="10" rx="2.5" stroke="currentColor" stroke-width="1.6"/><path d="M8 10V7.5a4 4 0 0 1 8 0V10" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>
                                <button class="password-toggle" type="button" data-password-toggle="email_current_password" aria-label="Show password"><svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M2.5 12S6 6.2 12 6.2 21.5 12 21.5 12 18 17.8 12 17.8 2.5 12 2.5 12Z" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/><circle cx="12" cy="12" r="2.8" stroke="currentColor" stroke-width="1.6"/></svg></button>
                            </div>
                            <button class="button" type="submit"><span>Update email</span></button>
                        </form>
                    </section>
                </div>
            <?php elseif ($view === 'password'): ?>
                <div class="account-grid account-grid--single">
                    <section class="dash-card">
                        <div class="dash-card__head"><div><p class="eyebrow">Account settings</p><h2>Change password</h2></div></div>
                        <form class="login-form" method="post" action="account.php?view=password" novalidate>
                            <input type="hidden" name="csrf_token" value="<?= $csrfToken ?>">
                            <input type="hidden" name="action" value="update_password">
                            <div class="field">
                                <input id="current_password" name="current_password" type="password" placeholder=" " required>
                                <label for="current_password">Current password</label>
                                <svg class="field__icon" viewBox="0 0 24 24" fill="none" aria-hidden="true"><rect x="4.5" y="10" width="15" height="10" rx="2.5" stroke="currentColor" stroke-width="1.6"/><path d="M8 10V7.5a4 4 0 0 1 8 0V10" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>
                                <button class="password-toggle" type="button" data-password-toggle="current_password" aria-label="Show password"><svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M2.5 12S6 6.2 12 6.2 21.5 12 21.5 12 18 17.8 12 17.8 2.5 12 2.5 12Z" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/><circle cx="12" cy="12" r="2.8" stroke="currentColor" stroke-width="1.6"/></svg></button>
                            </div>
                            <div class="field">
                                <input id="new_password" name="new_password" type="password" placeholder=" " required>
                                <label for="new_password">New password</label>
                                <svg class="field__icon" viewBox="0 0 24 24" fill="none" aria-hidden="true"><rect x="4.5" y="10" width="15" height="10" rx="2.5" stroke="currentColor" stroke-width="1.6"/><path d="M8 10V7.5a4 4 0 0 1 8 0V10" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>
                                <button class="password-toggle" type="button" data-password-toggle="new_password" aria-label="Show password"><svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M2.5 12S6 6.2 12 6.2 21.5 12 21.5 12 18 17.8 12 17.8 2.5 12 2.5 12Z" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/><circle cx="12" cy="12" r="2.8" stroke="currentColor" stroke-width="1.6"/></svg></button>
                            </div>
                            <div class="field">
                                <input id="confirm_new_password" name="confirm_password" type="password" placeholder=" " required>
                                <label for="confirm_new_password">Confirm new password</label>
                                <svg class="field__icon" viewBox="0 0 24 24" fill="none" aria-hidden="true"><rect x="4.5" y="10" width="15" height="10" rx="2.5" stroke="currentColor" stroke-width="1.6"/><path d="M8 10V7.5a4 4 0 0 1 8 0V10" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>
                                <button class="password-toggle" type="button" data-password-toggle="confirm_new_password" aria-label="Show password"><svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M2.5 12S6 6.2 12 6.2 21.5 12 21.5 12 18 17.8 12 17.8 2.5 12 2.5 12Z" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/><circle cx="12" cy="12" r="2.8" stroke="currentColor" stroke-width="1.6"/></svg></button>
                            </div>
                            <button class="button" type="submit"><span>Update password</span></button>
                        </form>
                    </section>
                </div>
            <?php elseif ($view === '2fa'): ?>
                <div class="account-grid account-grid--single">
                    <section class="dash-card">
                        <div class="dash-card__head">
                            <div>
                                <p class="eyebrow">Account settings</p>
                                <h2>2-Factor Authentication</h2>
                            </div>
                            <?php
                                $twofaPending = isset($_SESSION['twofa_setup']) && is_array($_SESSION['twofa_setup']) && (int)($_SESSION['twofa_setup']['user_id'] ?? 0) === $userId && (int)($_SESSION['twofa_setup']['expires_at'] ?? 0) >= time();
                                $twofaMethod = $twofaPending ? (string)($_SESSION['twofa_setup']['method'] ?? 'email') : ((string)($user['two_factor_method'] ?? 'email') ?: 'email');
                                $twofaEnabled = !empty($user['two_factor_enabled']);
                                $hasMobile = trim((string)($user['mobile_number'] ?? '')) !== '';
                            ?>
                            <span class="status-pill <?= $twofaEnabled ? 'status-pill--on' : '' ?>" style="margin-left:auto;">
                                <span class="status-pill__dot"></span><?= $twofaEnabled ? 'Enabled' : 'Not enabled' ?>
                            </span>
                        </div>

                        <div class="twofa-wrap">
                            <div class="twofa-hero">
                                <div class="twofa-hero__icon" aria-hidden="true">
                                    <svg viewBox="0 0 24 24" fill="none"><path d="M12 3 19 6v5c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V6l7-3Z" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/><path d="m9 12 2 2 4-5" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/></svg>
                                </div>
                                <div>
                                    <h3 class="twofa-hero__title">Protect your account</h3>
                                    <p class="twofa-hero__text">Two-factor authentication adds a one-time verification code when you sign in, so only you can access your account.</p>
                                    <?php if ($twofaEnabled): ?>
                                        <p class="twofa-hero__meta">Active method: <strong><?= ha_escape(ucfirst((string)($user['two_factor_method'] ?? 'email'))) ?></strong></p>
                                    <?php endif; ?>
                                </div>
                            </div>

                            <?php if (!$twofaEnabled): ?>
                                <div class="twofa-steps" aria-label="Setup steps">
                                    <span class="twofa-step is-done"><span class="twofa-step__num">1</span>Choose method</span>
                                    <span class="twofa-step <?= $twofaPending ? 'is-active' : '' ?>"><span class="twofa-step__num">2</span>Verify code</span>
                                    <span class="twofa-step"><span class="twofa-step__num">3</span>Secured</span>
                                </div>

                                <form method="post" action="account.php?view=2fa" novalidate class="twofa-block">
                                    <input type="hidden" name="csrf_token" value="<?= $csrfToken ?>">
                                    <input type="hidden" name="action" value="start_two_factor">
                                    <div class="twofa-block__head">
                                        <p class="twofa-block__eyebrow">Step 1</p>
                                        <h3>Choose delivery method</h3>
                                        <p>Where should we send your 6-digit verification code?</p>
                                    </div>
                                    <div class="twofa-methods">
                                        <label class="twofa-method <?= $twofaMethod !== 'phone' ? 'is-selected' : '' ?>">
                                            <input class="twofa-method__radio" type="radio" name="two_factor_method" value="email" <?= $twofaMethod !== 'phone' ? 'checked' : '' ?>>
                                            <span class="twofa-method__icon" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none"><rect x="3" y="5" width="18" height="14" rx="2.5" stroke="currentColor" stroke-width="1.7"/><path d="m4 7 8 6 8-6" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/></svg></span>
                                            <span class="twofa-method__body">
                                                <span class="twofa-method__title">Email address</span>
                                                <span class="twofa-method__desc"><?= ha_escape($email) ?></span>
                                            </span>
                                            <span class="twofa-method__check" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none"><path d="m5 12.5 4.5 4.5L19 7.5" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg></span>
                                        </label>
                                        <label class="twofa-method <?= $twofaMethod === 'phone' ? 'is-selected' : '' ?> <?= $hasMobile ? '' : 'is-disabled' ?>">
                                            <input class="twofa-method__radio" type="radio" name="two_factor_method" value="phone" <?= $twofaMethod === 'phone' ? 'checked' : '' ?> <?= $hasMobile ? '' : 'disabled' ?>>
                                            <span class="twofa-method__icon" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none"><rect x="6.5" y="3.5" width="11" height="17" rx="2.2" stroke="currentColor" stroke-width="1.7"/><path d="M9.5 6.5h5M10.5 17.5h3" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/></svg></span>
                                            <span class="twofa-method__body">
                                                <span class="twofa-method__title">Phone number</span>
                                                <span class="twofa-method__desc"><?= $hasMobile ? ha_escape($mobile) : 'Add a mobile number in your profile to use this option' ?></span>
                                            </span>
                                            <span class="twofa-method__check" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none"><path d="m5 12.5 4.5 4.5L19 7.5" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg></span>
                                        </label>
                                    </div>
                                    <div class="twofa-actions">
                                        <button class="button" type="submit"><span><?= $twofaPending ? 'Resend code' : 'Send verification code' ?></span></button>
                                    </div>
                                </form>

                                <?php if ($twofaPending): ?>
                                    <div class="twofa-block twofa-block--verify">
                                        <div class="twofa-block__head">
                                            <p class="twofa-block__eyebrow">Step 2</p>
                                            <h3>Confirm your code</h3>
                                            <p>Enter the 6-digit code sent to your <?= $twofaMethod === 'phone' ? 'phone number' : 'email address' ?> and confirm with your password.</p>
                                        </div>
                                        <form class="login-form" method="post" action="account.php?view=2fa" novalidate>
                                            <input type="hidden" name="csrf_token" value="<?= $csrfToken ?>">
                                            <input type="hidden" name="action" value="confirm_two_factor">
                                            <div class="field">
                                                <input id="two_factor_code" name="two_factor_code" type="text" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" placeholder=" " required>
                                                <label for="two_factor_code">6-digit verification code</label>
                                                <svg class="field__icon" viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M12 3 19 6v5c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V6l7-3Z" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/></svg>
                                            </div>
                                            <div class="field">
                                                <input id="twofa_current_password" name="current_password" type="password" placeholder=" " required>
                                                <label for="twofa_current_password">Current password</label>
                                                <svg class="field__icon" viewBox="0 0 24 24" fill="none" aria-hidden="true"><rect x="4.5" y="10" width="15" height="10" rx="2.5" stroke="currentColor" stroke-width="1.6"/><path d="M8 10V7.5a4 4 0 0 1 8 0V10" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>
                                                <button class="password-toggle" type="button" data-password-toggle="twofa_current_password" aria-label="Show password"><svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M2.5 12S6 6.2 12 6.2 21.5 12 21.5 12 18 17.8 12 17.8 2.5 12 2.5 12Z" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/><circle cx="12" cy="12" r="2.8" stroke="currentColor" stroke-width="1.6"/></svg></button>
                                            </div>
                                            <div class="twofa-actions">
                                                <button class="button" type="submit"><span>Verify &amp; enable 2FA</span></button>
                                            </div>
                                        </form>
                                    </div>
                                <?php endif; ?>

                            <?php else: ?>
                                <div class="twofa-block">
                                    <div class="twofa-block__head">
                                        <p class="twofa-block__eyebrow">Manage</p>
                                        <h3>Two-factor authentication is on</h3>
                                        <p>Your account is protected with a verification code sent to your <?= ha_escape((string)($user['two_factor_method'] ?? 'email')) ?>. Enter your password to turn it off.</p>
                                    </div>
                                    <form class="login-form" method="post" action="account.php?view=2fa" novalidate>
                                        <input type="hidden" name="csrf_token" value="<?= $csrfToken ?>">
                                        <input type="hidden" name="action" value="disable_two_factor">
                                        <div class="field">
                                            <input id="twofa_disable_password" name="current_password" type="password" placeholder=" " required>
                                            <label for="twofa_disable_password">Current password</label>
                                            <svg class="field__icon" viewBox="0 0 24 24" fill="none" aria-hidden="true"><rect x="4.5" y="10" width="15" height="10" rx="2.5" stroke="currentColor" stroke-width="1.6"/><path d="M8 10V7.5a4 4 0 0 1 8 0V10" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>
                                            <button class="password-toggle" type="button" data-password-toggle="twofa_disable_password" aria-label="Show password"><svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M2.5 12S6 6.2 12 6.2 21.5 12 21.5 12 18 17.8 12 17.8 2.5 12 2.5 12Z" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/><circle cx="12" cy="12" r="2.8" stroke="currentColor" stroke-width="1.6"/></svg></button>
                                        </div>
                                        <div class="twofa-actions">
                                            <button class="button button--ghost" type="submit"><span>Disable 2-factor authentication</span></button>
                                        </div>
                                    </form>
                                </div>
                            <?php endif; ?>
                        </div>
                    </section>
                </div>
            <?php elseif ($view === 'profile'): ?>
                <div class="account-grid account-grid--single">
                    <section class="dash-card">
                        <div class="dash-card__head"><div><p class="eyebrow">Account profile</p><h2>Personal information</h2></div></div>
                        <form class="login-form" method="post" action="account.php?view=profile" novalidate>
                            <input type="hidden" name="csrf_token" value="<?= $csrfToken ?>">
                            <input type="hidden" name="action" value="update_profile">
                            <div class="field-row">
                                <div class="field">
                                    <input id="first_name" name="first_name" type="text" placeholder=" " required value="<?= ha_escape($firstName) ?>">
                                    <label for="first_name">First name</label>
                                    <svg class="field__icon" viewBox="0 0 24 24" fill="none" aria-hidden="true"><circle cx="12" cy="8" r="3.2" stroke="currentColor" stroke-width="1.6"/><path d="M4.5 19.2c0-3.2 3.1-5.7 7.5-5.7s7.5 2.5 7.5 5.7" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>
                                </div>
                                <div class="field">
                                    <input id="last_name" name="last_name" type="text" placeholder=" " required value="<?= ha_escape($lastName) ?>">
                                    <label for="last_name">Last name</label>
                                    <svg class="field__icon" viewBox="0 0 24 24" fill="none" aria-hidden="true"><circle cx="12" cy="8" r="3.2" stroke="currentColor" stroke-width="1.6"/><path d="M4.5 19.2c0-3.2 3.1-5.7 7.5-5.7s7.5 2.5 7.5 5.7" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>
                                </div>
                            </div>
                            <div class="field">
                                <input id="mobile_number" name="mobile_number" type="tel" placeholder=" " required value="<?= ha_escape($mobile) ?>">
                                <label for="mobile_number">Mobile number</label>
                                <svg class="field__icon" viewBox="0 0 24 24" fill="none" aria-hidden="true"><rect x="6.5" y="3.5" width="11" height="17" rx="2.2" stroke="currentColor" stroke-width="1.6"/><path d="M9.5 6.5h5M10.5 17.5h3" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>
                            </div>
                            <button class="button" type="submit"><span>Save profile</span></button>
                        </form>
                    </section>
                </div>
            <?php elseif ($view === 'quick-actions'): ?>
                <?php
                    $qaIconLabels = ['bolt'=>'Bolt','sun'=>'Sun','moon'=>'Moon','movie'=>'Movie','away'=>'Away','lamp'=>'Lamp','lock'=>'Lock','temp'=>'Temp','tv'=>'TV','music'=>'Music'];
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
                    $dayLabels = [0=>'Sun',1=>'Mon',2=>'Tue',3=>'Wed',4=>'Thu',5=>'Fri',6=>'Sat'];
                ?>
                <div class="account-grid account-grid--single">
                    <section class="dash-card">
                        <div class="dash-card__head qa-panel-head">
                            <div><p class="eyebrow">Customize</p><h2>Quick actions & timers</h2></div>
                            <div class="qa-head-actions">
                                <span class="dash-badge"><?= $qaTab === 'timers' ? (count($timers) . ' / ' . $maxTimers) : (count($quickActions) . ' / ' . $maxQuickActions) ?></span>
                                <?php if ($qaTab === 'actions' && count($quickActions) < $maxQuickActions): ?>
                                    <button class="qa-add-btn" type="button" id="qa-add-open" data-offline-control <?= $systemOnline ? '' : 'disabled aria-disabled="true"' ?> aria-label="Add quick action" aria-haspopup="dialog" aria-controls="qa-add-modal"><svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M12 5v14M5 12h14" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg></button>
                                <?php elseif ($qaTab === 'timers' && count($timers) < $maxTimers): ?>
                                    <button class="qa-add-btn" type="button" id="timer-add-open" data-offline-control <?= $systemOnline ? '' : 'disabled aria-disabled="true"' ?> aria-label="Add timer" aria-haspopup="dialog" aria-controls="timer-add-modal"><svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M12 5v14M5 12h14" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg></button>
                                <?php endif; ?>
                            </div>
                        </div>
                        <div class="alert" role="status" data-offline-alert <?= $systemOnline ? 'hidden' : '' ?> style="margin-bottom:16px;"><span>System is offline. Quick actions and timers are unavailable until the ESP32 reconnects.</span></div>
                        <div class="qa-tabs" role="tablist" aria-label="Quick actions and timers">
                            <a class="qa-tab <?= $qaTab === 'actions' ? 'is-active' : '' ?>" href="account.php?view=quick-actions&tab=actions">Quick Actions</a>
                            <a class="qa-tab <?= $qaTab === 'timers' ? 'is-active' : '' ?>" href="account.php?view=quick-actions&tab=timers">Timers</a>
                        </div>

                        <?php if ($qaTab === 'actions'): ?>
                            <?php if (!$quickActions): ?>
                                <div class="empty-devices"><span class="empty-devices__icon" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none"><path d="M13 2 4.5 13H11l-1 9 9.5-11H13l1-9Z" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"/></svg></span><p>No quick actions yet</p><span>Create one to control multiple devices with one tap.</span></div>
                            <?php else: ?>
                                <div class="qa-list">
                                    <?php foreach ($quickActions as $qa): $qid = (int) $qa['id']; $map = $quickActionDeviceMap[$qid] ?? []; $icon = (string) $qa['icon']; $iconSvg = $qaIconPaths[$icon] ?? $qaIconPaths['bolt']; ?>
                                        <details class="qa-item">
                                            <summary class="qa-item__summary">
                                                <span class="qa-item__icon" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none"><?= $iconSvg ?></svg></span>
                                                <span class="qa-item__meta"><strong><?= ha_escape((string) $qa['name']) ?></strong><span><?= count($map) ?> device<?= count($map) === 1 ? '' : 's' ?> configured</span></span>
                                                <span class="qa-item__chevron" aria-hidden="true">?</span>
                                            </summary>
                                            <div class="qa-item__body">
                                                <form method="post" action="account.php?view=quick-actions&tab=actions" class="login-form qa-form" novalidate>
                                                    <fieldset class="offline-fieldset" data-offline-control <?= $systemOnline ? '' : 'disabled' ?>>
                                                    <input type="hidden" name="csrf_token" value="<?= $csrfToken ?>"><input type="hidden" name="action" value="update_quick_action"><input type="hidden" name="quick_action_id" value="<?= $qid ?>">
                                                    <div class="field-row">
                                                        <div class="field"><input id="qa_name_<?= $qid ?>" name="qa_name" type="text" maxlength="60" placeholder=" " required value="<?= ha_escape((string) $qa['name']) ?>"><label for="qa_name_<?= $qid ?>">Action name</label></div>
                                                        <div class="field qa-icon-field"><div class="qa-icon-picker" data-icon-picker><span class="qa-icon-picker__preview" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none"><?= $iconSvg ?></svg></span><select id="qa_icon_<?= $qid ?>" name="qa_icon" class="qa-select qa-icon-picker__select" data-icon-select><?php foreach ($quickActionIcons as $ic): ?><option value="<?= ha_escape($ic) ?>" <?= (string)$qa['icon']===$ic?'selected':'' ?>><?= ha_escape($qaIconLabels[$ic] ?? ucfirst($ic)) ?></option><?php endforeach; ?></select></div><label for="qa_icon_<?= $qid ?>" class="sr-only">Icon</label></div>
                                                    </div>
                                                    <div class="qa-devices"><p class="qa-devices__label">Device actions <span>(enable devices to include in this action)</span></p>
                                                        <?php if (!$devices): ?><p class="qa-devices__empty">No devices available. <a class="text-link" href="dashboard.php">Add devices first</a>.</p>
                                                        <?php else: foreach ($devices as $d): $did=(int)$d['id']; $included=array_key_exists($did,$map); $cur=$included?(int)$map[$did]:0; ?>
                                                            <div class="qa-device-row <?= $included?'is-included':'' ?>" data-qa-device-row><label class="qa-device-row__include"><input type="checkbox" name="qa_device_enabled[<?= $did ?>]" value="1" <?= $included?'checked':'' ?> data-qa-include><span class="qa-device-row__name"><?= ha_escape((string)$d['name']) ?><small>Channel <?= (int)$d['channel'] ?></small></span></label><div class="qa-device-row__state"><span class="qa-device-row__state-label" data-qa-state-label><?= $cur===1?'On':'Off' ?></span><input type="hidden" name="qa_device_state[<?= $did ?>]" value="<?= $cur ?>" data-qa-state><button class="toggle <?= $cur===1?'is-on':'' ?>" type="button" role="switch" aria-checked="<?= $cur===1?'true':'false' ?>" data-qa-toggle <?= $included?'':'disabled' ?>><span class="toggle__thumb"></span></button></div></div>
                                                        <?php endforeach; endif; ?>
                                                    </div>
                                                    <div class="qa-form__actions"><button class="button add-device-btn" type="submit"><span>Save changes</span></button></div>
                                                    </fieldset>
                                                </form>
                                                <form method="post" action="account.php?view=quick-actions&tab=actions" class="qa-delete-form" onsubmit="return confirm('Delete this quick action?');"><input type="hidden" name="csrf_token" value="<?= $csrfToken ?>"><input type="hidden" name="action" value="delete_quick_action"><input type="hidden" name="quick_action_id" value="<?= $qid ?>"><button class="qa-delete-btn" type="submit" data-offline-control <?= $systemOnline ? '' : 'disabled aria-disabled="true"' ?>>Delete quick action</button></form>
                                            </div>
                                        </details>
                                    <?php endforeach; ?>
                                </div>
                            <?php endif; ?>
                        <?php else: ?>
                            <?php if (!$timers): ?>
                                <div class="empty-devices"><span class="empty-devices__icon" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none"><circle cx="12" cy="13" r="7" stroke="currentColor" stroke-width="1.8"/><path d="M12 10v3l2 2M9 2h6" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/></svg></span><p>No timers yet</p><span>Create a timer to turn a device on and off on a schedule.</span></div>
                            <?php else: ?>
                                <div class="qa-list timer-list">
                                    <?php foreach ($timers as $t): $tid=(int)$t['id']; $tEnabled=(int)$t['enabled']===1; $tAllDay=(int)$t['all_day']===1; $tMask=(int)$t['days_mask']; $tSchedule=((string)$t['schedule_type']==='custom')?'custom':'daily'; $tStart=substr((string)($t['start_time']??''),0,5); $tEnd=substr((string)($t['end_time']??''),0,5); $tTz=ha_timer_normalize_timezone((string)($t['timezone']??'')); $tTzOptions=ha_timer_timezone_options($tTz); ?>
                                        <details class="qa-item timer-item <?= $tEnabled?'':'is-disabled' ?>">
                                            <summary class="qa-item__summary">
                                                <span class="qa-item__icon" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none"><circle cx="12" cy="13" r="7" stroke="currentColor" stroke-width="1.8"/><path d="M12 10v3l2 2M9 2h6" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/></svg></span>
                                                <span class="qa-item__meta"><strong><?= ha_escape((string)$t['device_name']) ?><?= $t['name']!==''?' ? '.ha_escape((string)$t['name']):'' ?></strong><span><?= ha_escape(ha_timer_summary($t)) ?></span></span>
                                                <span class="timer-item__status"><?= $tEnabled?'Enabled':'Disabled' ?></span><span class="qa-item__chevron" aria-hidden="true">?</span>
                                            </summary>
                                            <div class="qa-item__body">
                                                <form method="post" action="account.php?view=quick-actions&tab=timers" class="login-form qa-form timer-form" novalidate data-timer-form>
                                                    <fieldset class="offline-fieldset" data-offline-control <?= $systemOnline ? '' : 'disabled' ?>>
                                                    <input type="hidden" name="csrf_token" value="<?= $csrfToken ?>"><input type="hidden" name="action" value="update_timer"><input type="hidden" name="timer_id" value="<?= $tid ?>">
                                                    <div class="field-row"><div class="field"><input id="timer_name_<?= $tid ?>" name="timer_name" type="text" maxlength="60" placeholder=" " value="<?= ha_escape((string)$t['name']) ?>"><label for="timer_name_<?= $tid ?>">Timer name (optional)</label></div><div class="field"><select id="timer_device_<?= $tid ?>" name="timer_device_id" class="qa-select" required><?php foreach ($devices as $d): $did=(int)$d['id']; ?><option value="<?= $did ?>" <?= (int)$t['device_id']===$did?'selected':'' ?>><?= ha_escape((string)$d['name']) ?> (Ch <?= (int)$d['channel'] ?>)</option><?php endforeach; ?></select><label for="timer_device_<?= $tid ?>">Device</label></div></div>
                                                    <div class="timer-schedule"><label class="timer-radio"><input type="radio" name="schedule_type" value="daily" <?= $tSchedule==='daily'?'checked':'' ?> data-schedule-type><span>Daily</span></label><label class="timer-radio"><input type="radio" name="schedule_type" value="custom" <?= $tSchedule==='custom'?'checked':'' ?> data-schedule-type><span>Custom days</span></label></div>
                                                    <div class="timer-days <?= $tSchedule==='custom'?'':'is-hidden' ?>" data-days-wrap><?php foreach ($dayLabels as $dVal=>$dLabel): ?><label class="timer-day"><input type="checkbox" name="days[]" value="<?= $dVal ?>" <?= ($tMask&(1<<$dVal))!==0?'checked':'' ?>><span><?= $dLabel ?></span></label><?php endforeach; ?></div>
                                                    <label class="timer-allday"><input type="checkbox" name="all_day" value="1" <?= $tAllDay?'checked':'' ?> data-all-day><span>Whole day (ON all day)</span></label>
                                                    <div class="field-row"><div class="field"><select id="timer_timezone_<?= $tid ?>" name="timer_timezone" class="qa-select" data-timer-timezone data-saved-timezone="<?= ha_escape($tTz) ?>"><?php foreach ($tTzOptions as $tzValue=>$tzLabel): ?><option value="<?= ha_escape((string)$tzValue) ?>" <?= (string)$tzValue===$tTz?'selected':'' ?>><?= ha_escape((string)$tzLabel) ?></option><?php endforeach; ?></select><label for="timer_timezone_<?= $tid ?>">Time zone</label></div></div>
                                                    <div class="field-row timer-time-row <?= $tAllDay?'is-hidden':'' ?>" data-time-wrap><div class="field"><input id="timer_start_<?= $tid ?>" name="start_time" type="time" value="<?= ha_escape($tStart) ?>" <?= $tAllDay?'':'required' ?>><label for="timer_start_<?= $tid ?>">Start time</label></div><div class="field"><input id="timer_end_<?= $tid ?>" name="end_time" type="time" value="<?= ha_escape($tEnd) ?>" <?= $tAllDay?'':'required' ?>><label for="timer_end_<?= $tid ?>">End time</label></div></div>
                                                    <p class="timer-hint">Timer turns device ON at start and OFF at end. Overnight ranges supported. Timers override quick actions. Times use Philippine Time by default, or choose this device's time zone.</p>
                                                    <div class="qa-form__actions"><button class="button add-device-btn" type="submit"><span>Save timer</span></button></div>
                                                    </fieldset>
                                                </form>
                                                <div class="timer-item__footer">
                                                    <form method="post" action="account.php?view=quick-actions&tab=timers" class="timer-toggle-form" data-timer-toggle-form><input type="hidden" name="csrf_token" value="<?= $csrfToken ?>"><input type="hidden" name="action" value="toggle_timer_enabled"><input type="hidden" name="timer_id" value="<?= $tid ?>"><input type="hidden" name="enabled" value="<?= $tEnabled?'1':'0' ?>" data-timer-enabled-input><label class="timer-enable"><span>Enabled</span><button class="toggle <?= $tEnabled?'is-on':'' ?>" type="button" role="switch" aria-checked="<?= $tEnabled?'true':'false' ?>" data-timer-enabled-toggle data-offline-control <?= $systemOnline ? '' : 'disabled aria-disabled="true"' ?>><span class="toggle__thumb"></span></button></label></form>
                                                    <form method="post" action="account.php?view=quick-actions&tab=timers" class="qa-delete-form" onsubmit="return confirm('Delete this timer?');"><input type="hidden" name="csrf_token" value="<?= $csrfToken ?>"><input type="hidden" name="action" value="delete_timer"><input type="hidden" name="timer_id" value="<?= $tid ?>"><button class="qa-delete-btn" type="submit" data-offline-control <?= $systemOnline ? '' : 'disabled aria-disabled="true"' ?>>Delete timer</button></form>
                                                </div>
                                            </div>
                                        </details>
                                    <?php endforeach; ?>
                                </div>
                            <?php endif; ?>
                        <?php endif; ?>
                    </section>

                    <div class="qa-modal" id="qa-add-modal" role="dialog" aria-modal="true" aria-labelledby="qa-add-title" aria-hidden="true">
                        <div class="qa-modal__backdrop" data-qa-modal-close></div>
                        <div class="qa-modal__panel" role="document">
                            <div class="qa-modal__head"><div><p class="eyebrow">Create</p><h2 id="qa-add-title">Add quick action</h2></div><button class="qa-modal__close" type="button" data-qa-modal-close aria-label="Close"><svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M6 6l12 12M18 6 6 18" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg></button></div>
                            <?php if (count($quickActions) >= $maxQuickActions): ?><div class="alert alert--info"><span>You've reached the maximum of <?= $maxQuickActions ?> quick actions.</span></div>
                            <?php else: ?>
                                <form method="post" action="account.php?view=quick-actions&tab=actions" class="login-form qa-form" novalidate>
                                    <fieldset class="offline-fieldset" data-offline-control <?= $systemOnline ? '' : 'disabled' ?>>
                                    <input type="hidden" name="csrf_token" value="<?= $csrfToken ?>"><input type="hidden" name="action" value="add_quick_action">
                                    <div class="field-row"><div class="field"><input id="qa_name_new" name="qa_name" type="text" maxlength="60" placeholder=" " required><label for="qa_name_new">Action name</label></div><div class="field qa-icon-field"><div class="qa-icon-picker" data-icon-picker><span class="qa-icon-picker__preview" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none"><?= $qaIconPaths['bolt'] ?></svg></span><select id="qa_icon_new" name="qa_icon" class="qa-select qa-icon-picker__select" data-icon-select><?php foreach ($quickActionIcons as $ic): ?><option value="<?= ha_escape($ic) ?>"><?= ha_escape($qaIconLabels[$ic] ?? ucfirst($ic)) ?></option><?php endforeach; ?></select></div><label for="qa_icon_new" class="sr-only">Icon</label></div></div>
                                    <div class="qa-devices"><p class="qa-devices__label">Device actions <span>(enable devices to include in this action)</span></p><?php if (!$devices): ?><p class="qa-devices__empty">No devices available. <a class="text-link" href="dashboard.php">Add devices on the dashboard first</a>.</p><?php else: foreach ($devices as $d): $did=(int)$d['id']; ?><div class="qa-device-row" data-qa-device-row><label class="qa-device-row__include"><input type="checkbox" name="qa_device_enabled[<?= $did ?>]" value="1" data-qa-include><span class="qa-device-row__name"><?= ha_escape((string)$d['name']) ?><small>Channel <?= (int)$d['channel'] ?></small></span></label><div class="qa-device-row__state"><span class="qa-device-row__state-label" data-qa-state-label>Off</span><input type="hidden" name="qa_device_state[<?= $did ?>]" value="0" data-qa-state><button class="toggle" type="button" role="switch" aria-checked="false" data-qa-toggle disabled><span class="toggle__thumb"></span></button></div></div><?php endforeach; endif; ?></div>
                                    <div class="qa-form__actions"><button class="button add-device-btn" type="button" data-qa-modal-close><span>Cancel</span></button><button class="button" type="submit" <?= !$devices?'disabled':'' ?>><span>Create action</span></button></div>
                                    </fieldset>
                                </form>
                            <?php endif; ?>
                        </div>
                    </div>

                    <div class="qa-modal" id="timer-add-modal" role="dialog" aria-modal="true" aria-labelledby="timer-add-title" aria-hidden="true">
                        <div class="qa-modal__backdrop" data-timer-modal-close></div>
                        <div class="qa-modal__panel" role="document">
                            <div class="qa-modal__head"><div><p class="eyebrow">Create</p><h2 id="timer-add-title">Add timer</h2></div><button class="qa-modal__close" type="button" data-timer-modal-close aria-label="Close"><svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M6 6l12 12M18 6 6 18" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg></button></div>
                            <?php if (count($timers) >= $maxTimers): ?><div class="alert alert--info"><span>You've reached the maximum of <?= $maxTimers ?> timers.</span></div>
                            <?php elseif (!$devices): ?><div class="alert alert--info"><span>No devices available. <a class="text-link" href="dashboard.php">Add a device first</a>.</span></div>
                            <?php else: ?>
                                <form method="post" action="account.php?view=quick-actions&tab=timers" class="login-form qa-form timer-form" novalidate data-timer-form>
                                    <fieldset class="offline-fieldset" data-offline-control <?= $systemOnline ? '' : 'disabled' ?>>
                                    <input type="hidden" name="csrf_token" value="<?= $csrfToken ?>"><input type="hidden" name="action" value="add_timer">
                                    <div class="field-row"><div class="field"><input id="timer_name_new" name="timer_name" type="text" maxlength="60" placeholder=" "><label for="timer_name_new">Timer name (optional)</label></div><div class="field"><select id="timer_device_new" name="timer_device_id" class="qa-select" required><?php foreach ($devices as $d): ?><option value="<?= (int)$d['id'] ?>"><?= ha_escape((string)$d['name']) ?> (Ch <?= (int)$d['channel'] ?>)</option><?php endforeach; ?></select><label for="timer_device_new">Device</label></div></div>
                                    <div class="timer-schedule"><label class="timer-radio"><input type="radio" name="schedule_type" value="daily" checked data-schedule-type><span>Daily</span></label><label class="timer-radio"><input type="radio" name="schedule_type" value="custom" data-schedule-type><span>Custom days</span></label></div>
                                    <div class="timer-days is-hidden" data-days-wrap><?php foreach ($dayLabels as $dVal=>$dLabel): ?><label class="timer-day"><input type="checkbox" name="days[]" value="<?= $dVal ?>"><span><?= $dLabel ?></span></label><?php endforeach; ?></div>
                                    <label class="timer-allday"><input type="checkbox" name="all_day" value="1" data-all-day><span>Whole day (ON all day)</span></label>
                                    <div class="field-row"><div class="field"><select id="timer_timezone_new" name="timer_timezone" class="qa-select" data-timer-timezone data-saved-timezone="<?= ha_escape(ha_timer_timezone_default()) ?>"><?php foreach (ha_timer_timezone_options(ha_timer_timezone_default()) as $tzValue=>$tzLabel): ?><option value="<?= ha_escape((string)$tzValue) ?>" <?= (string)$tzValue===ha_timer_timezone_default()?'selected':'' ?>><?= ha_escape((string)$tzLabel) ?></option><?php endforeach; ?></select><label for="timer_timezone_new">Time zone</label></div></div>
                                    <div class="field-row timer-time-row" data-time-wrap><div class="field"><input id="timer_start_new" name="start_time" type="time" required><label for="timer_start_new">Start time</label></div><div class="field"><input id="timer_end_new" name="end_time" type="time" required><label for="timer_end_new">End time</label></div></div>
                                    <p class="timer-hint">Timer turns device ON at start and OFF at end. Overnight ranges supported. Timers override quick actions. Times use Philippine Time by default, or choose this device's time zone.</p>
                                    <div class="qa-form__actions"><button class="button add-device-btn" type="button" data-timer-modal-close><span>Cancel</span></button><button class="button" type="submit"><span>Create timer</span></button></div>
                                    </fieldset>
                                </form>
                            <?php endif; ?>
                        </div>
                    </div>
                </div>
            <?php elseif ($view === 'messages'): ?>
                <div class="dash-grid support-grid">
                    <section class="dash-card" aria-label="Conversation">
                        <?php if ($supportThread): ?>
                            <div class="dash-card__head">
                                <div>
                                    <p class="eyebrow">Conversation</p>
                                    <h2><?= ha_escape((string) $supportThread['subject']) ?></h2>
                                    <p class="support-thread-sub">Opened <?= ha_escape(ha_support_format_time((string) $supportThread['created_at'])) ?></p>
                                </div>
                                <a class="text-link" href="account.php?view=messages">New concern</a>
                            </div>
                            <div class="support-thread">
                                <?php foreach ($supportMessages as $msg): ?>
                                    <?php $fromAdmin = (string) $msg['sender'] === 'admin'; ?>
                                    <article class="support-msg <?= $fromAdmin ? 'support-msg--admin' : 'support-msg--user' ?>">
                                        <div class="support-msg__meta">
                                            <strong><?= $fromAdmin ? 'Admin' . ((string) ($msg['admin_email'] ?? '') !== '' ? ' Â· ' . ha_escape((string) $msg['admin_email']) : '') : 'You' ?></strong>
                                            <span><?= ha_escape(ha_support_format_time((string) $msg['created_at'])) ?></span>
                                        </div>
                                        <p class="support-msg__body"><?= nl2br(ha_escape((string) $msg['body'])) ?></p>
                                    </article>
                                <?php endforeach; ?>
                            </div>
                            <form method="post" action="account.php?view=messages&amp;thread=<?= (int) $supportThreadId ?>" class="support-form support-reply-form" novalidate>
                                <input type="hidden" name="csrf_token" value="<?= $csrfToken ?>">
                                <input type="hidden" name="action" value="reply_support_thread">
                                <input type="hidden" name="thread_id" value="<?= (int) $supportThreadId ?>">
                                <label class="admin-note-label" for="support_reply">Write a reply</label>
                                <textarea class="admin-note-input" id="support_reply" name="message" rows="4" maxlength="5000" placeholder="Add more details or reply to the admin..." required></textarea>
                                <button class="button" type="submit"><span>Send reply</span></button>
                            </form>
                        <?php else: ?>
                            <div class="dash-card__head">
                                <div><p class="eyebrow">Support</p><h2>Report a problem</h2></div>
                            </div>
                            <form method="post" action="account.php?view=messages" class="login-form support-form" novalidate>
                                <input type="hidden" name="csrf_token" value="<?= $csrfToken ?>">
                                <input type="hidden" name="action" value="new_support_thread">
                                <div class="field">
                                    <input id="support_subject" name="subject" type="text" placeholder=" " maxlength="160" required>
                                    <label for="support_subject">Subject</label>
                                    <svg class="field__icon" viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M4 6h16v12H4z" stroke="currentColor" stroke-width="1.6"/><path d="M7 9.5h10M7 13h7" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>
                                </div>
                                <label class="admin-note-label" for="support_message">Describe the problem or concern</label>
                                <textarea class="admin-note-input" id="support_message" name="message" rows="7" maxlength="5000" placeholder="Tell us what happened and what you need help with..." required></textarea>
                                <p class="admin-add-hint">The admin team will reply here in Messages. Do not include your password.</p>
                                <button class="button" type="submit"><span>Send message</span></button>
                            </form>
                        <?php endif; ?>
                    </section>

                    <section class="dash-card" aria-label="Your conversations">
                        <div class="dash-card__head">
                            <div><p class="eyebrow">History</p><h2>Conversations</h2></div>
                            <span class="dash-badge"><?= count($supportThreads) ?> total</span>
                        </div>
                        <?php if (!$supportThreads): ?>
                            <div class="admin-empty">No messages yet. Report a problem and the admin team will reply.</div>
                        <?php else: ?>
                            <div class="support-thread-list">
                                <?php foreach ($supportThreads as $thread): ?>
                                    <?php
                                    $tid = (int) $thread['id'];
                                    $preview = trim((string) preg_replace('/\s+/', ' ', (string) ($thread['last_body'] ?? '')));
                                    if (mb_strlen($preview) > 110) {
                                        $preview = mb_substr($preview, 0, 110) . 'â€¦';
                                    }
                                    $unread = (int) ($thread['unread'] ?? 0);
                                    ?>
                                    <a class="support-thread-link <?= $tid === $supportThreadId ? 'is-active' : '' ?>" href="account.php?view=messages&amp;thread=<?= $tid ?>">
                                        <span class="support-thread-link__top">
                                            <strong><?= ha_escape((string) $thread['subject']) ?></strong>
                                            <?php if ($unread > 0): ?><span class="support-unread"><?= $unread ?></span><?php endif; ?>
                                        </span>
                                        <span class="support-thread-link__preview"><?= (string) $thread['last_sender'] === 'admin' ? 'Admin: ' : 'You: ' ?><?= ha_escape($preview) ?></span>
                                        <span class="support-thread-link__time"><?= ha_escape(ha_support_format_time((string) ($thread['last_at'] ?? $thread['updated_at']))) ?></span>
                                    </a>
                                <?php endforeach; ?>
                            </div>
                        <?php endif; ?>
                    </section>
                </div>
            <?php endif; ?>
        </main>
    </div>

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
            const currentView = new URLSearchParams(window.location.search).get('view');
            if (['settings','email','password','2fa','security'].includes(currentView || '')) setSettingsOpen(true);
        }
        document.querySelectorAll('[data-password-toggle]').forEach((button) => {
            button.addEventListener('click', () => {
                const input = document.getElementById(button.dataset.passwordToggle);
                if (!input) return;
                const isPassword = input.type === 'password';
                input.type = isPassword ? 'text' : 'password';
                button.setAttribute('aria-label', isPassword ? 'Hide password' : 'Show password');
                button.classList.toggle('is-visible', isPassword);
            });
        });
        const qaIconPaths = <?= json_encode($qaIconPaths ?? []) ?>;
        const accountCsrfToken = <?= json_encode((string) $_SESSION['csrf_token']) ?>;
        let accountOnline = <?= json_encode($systemOnline) ?>;
        const qaRowSyncs = [];
        const syncQaRows = () => qaRowSyncs.forEach((sync) => sync());
        const setAccountOnline = (online) => {
            accountOnline = online;
            document.querySelectorAll('[data-offline-control]').forEach((el) => {
                if ('disabled' in el) el.disabled = !online;
                if (el.tagName !== 'FIELDSET') el.setAttribute('aria-disabled', online ? 'false' : 'true');
            });
            syncQaRows();
            const alert = document.querySelector('[data-offline-alert]');
            if (alert) alert.hidden = online;
        };
        const pollPresence = async () => {
            const fd = new FormData();
            fd.append('csrf_token', accountCsrfToken);
            fd.append('action', 'poll_presence');
            try {
                const res = await fetch('account.php', { method: 'POST', body: fd, credentials: 'same-origin' });
                const data = await res.json();
                if (data.ok && typeof data.online === 'boolean') setAccountOnline(data.online);
            } catch (_) {}
        };
        pollPresence();
        setInterval(pollPresence, 5000);
        document.querySelectorAll('[data-icon-picker]').forEach((picker) => {
            const select = picker.querySelector('[data-icon-select]');
            const preview = picker.querySelector('.qa-icon-picker__preview svg');
            if (!select || !preview) return;
            const syncIcon = () => { preview.innerHTML = qaIconPaths[select.value] || qaIconPaths.bolt || ''; };
            select.addEventListener('change', syncIcon);
            syncIcon();
        });
        const qaModal = document.getElementById('qa-add-modal');
        const qaAddOpen = document.getElementById('qa-add-open');
        const openQaModal = () => { if (!qaModal || !accountOnline || qaAddOpen?.disabled) return; qaModal.classList.add('is-open'); qaModal.setAttribute('aria-hidden','false'); document.body.classList.add('qa-modal-open'); setTimeout(() => qaModal.querySelector('input[name="qa_name"]')?.focus(), 60); };
        const closeQaModal = () => { if (!qaModal) return; qaModal.classList.remove('is-open'); qaModal.setAttribute('aria-hidden','true'); document.body.classList.remove('qa-modal-open'); qaAddOpen?.focus(); };
        qaAddOpen?.addEventListener('click', openQaModal);
        qaModal?.querySelectorAll('[data-qa-modal-close]').forEach((el) => el.addEventListener('click', closeQaModal));

        const timerModal = document.getElementById('timer-add-modal');
        const timerAddOpen = document.getElementById('timer-add-open');
        const openTimerModal = () => { if (!timerModal || !accountOnline || timerAddOpen?.disabled) return; timerModal.classList.add('is-open'); timerModal.setAttribute('aria-hidden','false'); document.body.classList.add('qa-modal-open'); setTimeout(() => timerModal.querySelector('input[name="timer_name"],select[name="timer_device_id"]')?.focus(), 60); };
        const closeTimerModal = () => { if (!timerModal) return; timerModal.classList.remove('is-open'); timerModal.setAttribute('aria-hidden','true'); document.body.classList.remove('qa-modal-open'); timerAddOpen?.focus(); };
        timerAddOpen?.addEventListener('click', openTimerModal);
        timerModal?.querySelectorAll('[data-timer-modal-close]').forEach((el) => el.addEventListener('click', closeTimerModal));
        document.addEventListener('keydown', (e) => { if (e.key !== 'Escape') return; if (qaModal?.classList.contains('is-open')) closeQaModal(); if (timerModal?.classList.contains('is-open')) closeTimerModal(); });
        <?php if ($view === 'quick-actions' && $_SERVER['REQUEST_METHOD'] === 'POST' && $action === 'add_quick_action' && $errors): ?>
        openQaModal();
        <?php endif; ?>
        <?php if ($view === 'quick-actions' && $_SERVER['REQUEST_METHOD'] === 'POST' && $action === 'add_timer' && $errors): ?>
        openTimerModal();
        <?php endif; ?>

        // Timer form behavior
        document.querySelectorAll('[data-timer-form]').forEach((form) => {
            const schedule = form.querySelectorAll('[data-schedule-type]');
            const daysWrap = form.querySelector('[data-days-wrap]');
            const allDay = form.querySelector('[data-all-day]');
            const timeWrap = form.querySelector('[data-time-wrap]');
            const timeInputs = form.querySelectorAll('input[type="time"]');
            const sync = () => {
                const type = form.querySelector('[data-schedule-type]:checked')?.value || 'daily';
                daysWrap?.classList.toggle('is-hidden', type !== 'custom');
                const whole = !!allDay?.checked;
                timeWrap?.classList.toggle('is-hidden', whole);
                timeInputs.forEach((i) => { i.required = !whole; });
            };
            schedule.forEach((r) => r.addEventListener('change', sync));
            allDay?.addEventListener('change', sync);
            sync();
        });
        const detectedTimerTimezone = (() => {
            try { return Intl.DateTimeFormat().resolvedOptions().timeZone || 'Asia/Manila'; }
            catch (_) { return 'Asia/Manila'; }
        })();
        document.querySelectorAll('[data-timer-timezone]').forEach((select) => {
            const deviceOption = select.querySelector('option[value="__DEVICE__"]');
            if (!deviceOption) return;
            deviceOption.textContent = 'This device (' + detectedTimerTimezone + ')';
            select.closest('form')?.addEventListener('submit', () => {
                if (select.value === '__DEVICE__') deviceOption.value = detectedTimerTimezone;
            });
        });
        document.querySelectorAll('[data-timer-enabled-toggle]').forEach((btn) => {
            btn.addEventListener('click', async () => {
                const form = btn.closest('[data-timer-toggle-form]');
                if (!form || !accountOnline || btn.disabled) return;
                const input = form.querySelector('[data-timer-enabled-input]');
                const previous = input.value;
                const next = btn.classList.contains('is-on') ? '0' : '1';
                input.value = next;
                btn.classList.toggle('is-on', next === '1');
                btn.setAttribute('aria-checked', next === '1' ? 'true' : 'false');
                const fd = new FormData(form); fd.append('ajax','1');
                try {
                    const res = await fetch(form.action, { method:'POST', body: fd, credentials:'same-origin' });
                    const data = await res.json();
                    if (!res.ok || !data.ok) {
                        if (res.status === 409 || data.error === 'device_offline') setAccountOnline(false);
                        throw new Error('toggle failed');
                    }
                } catch (_) {
                    input.value = previous;
                    btn.classList.toggle('is-on', previous === '1');
                    btn.setAttribute('aria-checked', previous === '1' ? 'true' : 'false');
                }
            });
        });
        document.querySelectorAll('[data-qa-device-row]').forEach((row) => {
            const include = row.querySelector('[data-qa-include]');
            const toggle = row.querySelector('[data-qa-toggle]');
            const state = row.querySelector('[data-qa-state]');
            const label = row.querySelector('[data-qa-state-label]');
            if (!include || !toggle || !state) return;
            const sync = () => {
                const on = state.value === '1';
                const enabled = include.checked;
                row.classList.toggle('is-included', enabled);
                toggle.classList.toggle('is-on', on);
                toggle.setAttribute('aria-checked', on ? 'true' : 'false');
                toggle.disabled = !enabled || !accountOnline;
                if (label) label.textContent = on ? 'On' : 'Off';
            };
            qaRowSyncs.push(sync);
            include.addEventListener('change', sync);
            toggle.addEventListener('click', () => {
                if (!accountOnline || toggle.disabled) return;
                state.value = state.value === '1' ? '0' : '1';
                sync();
            });
            sync();
        });
    </script>
</body>
</html>
