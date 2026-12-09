<?php
declare(strict_types=1);

if (session_status() !== PHP_SESSION_ACTIVE) {
    session_start();
}

require_once __DIR__ . DIRECTORY_SEPARATOR . 'db.php';
require_once __DIR__ . DIRECTORY_SEPARATOR . 'support.php';

function ha_escape(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

if (!isset($_SESSION['admin']) || !is_array($_SESSION['admin'])) {
    header('Location: admin-login.php');
    exit;
}

if (isset($_GET['logout'])) {
    unset($_SESSION['admin']);
    header('Location: admin-login.php');
    exit;
}

if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

$allowedViews = ['overview', 'accounts', 'codes', 'settings', 'messages'];
$view = isset($_GET['view']) && is_string($_GET['view']) && in_array($_GET['view'], $allowedViews, true)
    ? $_GET['view']
    : 'overview';

$errors = [];
$notice = '';
$adminId = (int) ($_SESSION['admin']['id'] ?? 0);
$adminEmail = (string) ($_SESSION['admin']['email'] ?? '');
$pdo = null;
$systemOnline = false;

try {
    $pdo = ha_db();
    $systemOnline = true;
    ha_support_ensure_schema($pdo);
} catch (Throwable $e) {
    error_log('[admin] ' . $e->getMessage());
    $errors[] = 'Database connection failed.';
}

if ($pdo instanceof PDO && ($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
    $submittedToken = isset($_POST['csrf_token']) && is_string($_POST['csrf_token']) ? $_POST['csrf_token'] : '';

    if (!hash_equals($_SESSION['csrf_token'], $submittedToken)) {
        $errors[] = 'Your session expired. Please try again.';
        $view = 'settings';
    } else {
        $action = isset($_POST['action']) && is_string($_POST['action']) ? $_POST['action'] : '';

        if ($action === 'admin_reply') {
            $view = 'messages';
        }

        if ($action === 'update_email' || $action === 'update_password') {
            $view = 'settings';
            $current = isset($_POST['current_password']) && is_string($_POST['current_password']) ? $_POST['current_password'] : '';

            try {
                $stmt = $pdo->prepare('SELECT id, email, password_hash FROM admins WHERE id = :id LIMIT 1');
                $stmt->execute(['id' => $adminId]);
                $adminRow = $stmt->fetch();

                if (!$adminRow) {
                    $_SESSION = [];
                    session_destroy();
                    header('Location: admin-login.php');
                    exit;
                }

                if ($current === '') {
                    $errors[] = 'Enter your current admin password.';
                } elseif (!password_verify($current, (string) $adminRow['password_hash'])) {
                    $errors[] = 'Current admin password is incorrect.';
                } elseif ($action === 'update_email') {
                    $newEmail = isset($_POST['email']) && is_string($_POST['email']) ? trim($_POST['email']) : '';

                    if (!filter_var($newEmail, FILTER_VALIDATE_EMAIL)) {
                        $errors[] = 'Enter a valid email address.';
                    } else {
                        $dup = $pdo->prepare('SELECT id FROM admins WHERE email = :email AND id <> :id LIMIT 1');
                        $dup->execute(['email' => strtolower($newEmail), 'id' => $adminId]);

                        if ($dup->fetch()) {
                            $errors[] = 'Another admin account already uses that email.';
                        } else {
                            $pdo->prepare('UPDATE admins SET email = :email WHERE id = :id')
                                ->execute(['email' => strtolower($newEmail), 'id' => $adminId]);
                            $_SESSION['admin']['email'] = strtolower($newEmail);
                            header('Location: admin.php?view=settings&saved=email');
                            exit;
                        }
                    }
                } else {
                    $newPassword = isset($_POST['new_password']) && is_string($_POST['new_password']) ? $_POST['new_password'] : '';
                    $confirmPassword = isset($_POST['confirm_password']) && is_string($_POST['confirm_password']) ? $_POST['confirm_password'] : '';

                    $passwordProblems = [];
                    if (strlen($newPassword) < 8) {
                        $passwordProblems[] = 'at least 8 characters';
                    }
                    if (!preg_match('/[A-Z]/', $newPassword)) {
                        $passwordProblems[] = 'one uppercase letter';
                    }
                    if (!preg_match('/[a-z]/', $newPassword)) {
                        $passwordProblems[] = 'one lowercase letter';
                    }
                    if (!preg_match('/[0-9]/', $newPassword)) {
                        $passwordProblems[] = 'one number';
                    }
                    if (!preg_match('/[-_!@]/', $newPassword)) {
                        $passwordProblems[] = 'one special character (- _ ! @)';
                    }

                    if ($passwordProblems) {
                        $errors[] = 'New password needs ' . implode(', ', $passwordProblems) . '.';
                    } elseif ($newPassword !== $confirmPassword) {
                        $errors[] = 'New passwords do not match.';
                    } else {
                        $pdo->prepare('UPDATE admins SET password_hash = :hash WHERE id = :id')
                            ->execute(['hash' => password_hash($newPassword, PASSWORD_DEFAULT), 'id' => $adminId]);
                        session_regenerate_id(true);
                        header('Location: admin.php?view=settings&saved=password');
                        exit;
                    }
                }
            } catch (PDOException $e) {
                if ((string) ($e->errorInfo[1] ?? '') === '1062' || str_contains($e->getMessage(), 'Duplicate entry')) {
                    $errors[] = 'Another admin account already uses that email.';
                } else {
                    error_log('[admin:settings] ' . $e->getMessage());
                    $errors[] = 'Could not save the changes right now. Please try again.';
                }
            } catch (Throwable $e) {
                error_log('[admin:settings] ' . $e->getMessage());
                $errors[] = 'Could not save the changes right now. Please try again.';
            }
        } elseif ($action === 'add_code') {
            $view = 'codes';
            $rawCode = isset($_POST['code']) && is_string($_POST['code']) ? $_POST['code'] : '';
            $newCode = strtoupper((string) preg_replace('/[^A-Za-z0-9]/', '', $rawCode));
            $newChannels = isset($_POST['channels']) && is_string($_POST['channels']) ? (int) $_POST['channels'] : 0;
            $rawKey = isset($_POST['api_key']) && is_string($_POST['api_key']) ? trim($_POST['api_key']) : '';
            $newKey = (string) preg_replace('/[^A-Za-z0-9_\-]/', '', $rawKey);
            if ($newKey === '') {
                $newKey = bin2hex(random_bytes(16));
            }

            if ($newCode === '' || strlen($newCode) > 16) {
                $errors[] = 'Enter a valid device code using letters and numbers (up to 16 characters).';
            } elseif (!in_array($newChannels, [4, 8, 16], true)) {
                $errors[] = 'Choose the number of channels: 4, 8 or 16.';
            } elseif (strlen($newKey) > 64) {
                $errors[] = 'API key must be 64 characters or fewer.';
            } else {
                try {
                    $pdo->prepare('INSERT INTO device_codes (code, channels, api_key) VALUES (:code, :channels, :api_key)')
                        ->execute(['code' => $newCode, 'channels' => $newChannels, 'api_key' => $newKey]);
                    header('Location: admin.php?view=codes&saved=code-added');
                    exit;
                } catch (PDOException $e) {
                    if ((string) ($e->errorInfo[1] ?? '') === '1062' || str_contains($e->getMessage(), 'Duplicate entry')) {
                        $errors[] = 'That device code already exists in the inventory.';
                    } else {
                        error_log('[admin:add-code] ' . $e->getMessage());
                        $errors[] = 'Could not add the device code right now. Please try again.';
                    }
                }
            }
        } elseif ($action === 'delete_code') {
            $view = 'codes';
            $rawCode = isset($_POST['code']) && is_string($_POST['code']) ? $_POST['code'] : '';
            $codeToDelete = strtoupper((string) preg_replace('/[^A-Za-z0-9]/', '', $rawCode));

            try {
                $stmt = $pdo->prepare('SELECT id, user_id FROM device_codes WHERE code = :code LIMIT 1');
                $stmt->execute(['code' => $codeToDelete]);
                $codeRow = $stmt->fetch();

                if (!$codeRow) {
                    $errors[] = 'That device code is not in the inventory.';
                } elseif ($codeRow['user_id'] !== null) {
                    $errors[] = 'That code is linked to an account, so it cannot be removed.';
                } else {
                    $delete = $pdo->prepare('DELETE FROM device_codes WHERE id = :id AND user_id IS NULL');
                    $delete->execute(['id' => (int) $codeRow['id']]);

                    if ($delete->rowCount() !== 1) {
                        $errors[] = 'That code was just linked to an account and cannot be removed.';
                    } else {
                        header('Location: admin.php?view=codes&saved=code-removed');
                        exit;
                    }
                }
            } catch (Throwable $e) {
                error_log('[admin:delete-code] ' . $e->getMessage());
                $errors[] = 'Could not remove the device code right now. Please try again.';
            }
        } elseif ($action === 'delete_codes') {
            $view = 'codes';
            $rawCodes = $_POST['codes'] ?? [];
            $codesToDelete = [];

            if (is_array($rawCodes)) {
                foreach ($rawCodes as $rawCode) {
                    if (!is_string($rawCode)) {
                        continue;
                    }
                    $normalized = strtoupper((string) preg_replace('/[^A-Za-z0-9]/', '', $rawCode));
                    if ($normalized !== '' && strlen($normalized) <= 16) {
                        $codesToDelete[$normalized] = $normalized;
                    }
                }
            }

            if (!$codesToDelete) {
                $errors[] = 'Select at least one device code to remove.';
            } else {
                try {
                    $placeholders = implode(', ', array_fill(0, count($codesToDelete), '?'));
                    $delete = $pdo->prepare("DELETE FROM device_codes WHERE code IN ($placeholders) AND user_id IS NULL");
                    $delete->execute(array_values($codesToDelete));
                    $removedCount = $delete->rowCount();

                    if ($removedCount > 0) {
                        header('Location: admin.php?view=codes&saved=codes-removed&removed=' . $removedCount);
                        exit;
                    }

                    $errors[] = 'The selected codes are linked to accounts, so they cannot be removed.';
                } catch (Throwable $e) {
                    error_log('[admin:delete-codes] ' . $e->getMessage());
                    $errors[] = 'Could not remove the device codes right now. Please try again.';
                }
            }
        } elseif ($action === 'delete_account') {
            $view = 'accounts';
            $userId = isset($_POST['user_id']) && ctype_digit((string) $_POST['user_id']) ? (int) $_POST['user_id'] : 0;

            if ($userId <= 0) {
                $errors[] = 'That account could not be found.';
            } else {
                try {
                    $pdo->beginTransaction();

                    $stmt = $pdo->prepare('SELECT id, first_name, last_name, email FROM users WHERE id = :id LIMIT 1');
                    $stmt->execute(['id' => $userId]);
                    $accountRow = $stmt->fetch();

                    if (!$accountRow) {
                        $pdo->rollBack();
                        $errors[] = 'That account could not be found.';
                    } else {
                        // Remove the relay code linked to this account, then the user account itself.
                        $pdo->prepare('DELETE FROM device_codes WHERE user_id = :id')->execute(['id' => $userId]);
                        $pdo->prepare('DELETE FROM users WHERE id = :id')->execute(['id' => $userId]);
                        $pdo->commit();

                        $removedName = trim((string) $accountRow['first_name'] . ' ' . (string) $accountRow['last_name']);
                        header('Location: admin.php?view=accounts&saved=account-removed&name=' . rawurlencode($removedName));
                        exit;
                    }
                } catch (Throwable $e) {
                    if ($pdo->inTransaction()) {
                        $pdo->rollBack();
                    }
                    error_log('[admin:delete-account] ' . $e->getMessage());
                    $errors[] = 'Could not remove the account right now. Please try again.';
                }
            }
        } elseif ($action === 'admin_reply') {
            $view = 'messages';
            $threadId = isset($_POST['thread_id']) && ctype_digit((string) $_POST['thread_id']) ? (int) $_POST['thread_id'] : 0;
            $body = isset($_POST['message']) && is_string($_POST['message']) ? trim($_POST['message']) : '';

            if ($body === '') {
                $errors[] = 'Write a reply before sending.';
            } elseif (mb_strlen($body) > 5000) {
                $errors[] = 'Replies can be up to 5000 characters.';
            } else {
                try {
                    $thread = $threadId > 0 ? ha_support_thread($pdo, $threadId) : null;
                    if (!$thread) {
                        $errors[] = 'That conversation could not be found.';
                    } else {
                        ha_support_add_message($pdo, $threadId, (int) $thread['user_id'], 'admin', $body, $adminId, $adminEmail);
                        ha_support_mark_read($pdo, $threadId, 'admin');
                        header('Location: admin.php?view=messages&thread=' . $threadId . '&saved=replied');
                        exit;
                    }
                } catch (Throwable $e) {
                    error_log('[admin:support-reply] ' . $e->getMessage());
                    $errors[] = 'Could not send the reply right now. Please try again.';
                }
            }
        }
    }
}

$saved = isset($_GET['saved']) && is_string($_GET['saved']) ? $_GET['saved'] : '';
if ($saved === 'email') {
    $notice = 'Admin email updated.';
} elseif ($saved === 'password') {
    $notice = 'Admin password updated.';
} elseif ($saved === 'code-added') {
    $notice = 'Device code added to the inventory.';
} elseif ($saved === 'code-removed') {
    $notice = 'Device code removed from the inventory.';
} elseif ($saved === 'codes-removed') {
    $removedCount = isset($_GET['removed']) ? max(0, (int) $_GET['removed']) : 0;
    $notice = $removedCount === 1
        ? '1 device code removed from the inventory.'
        : $removedCount . ' device codes removed from the inventory.';
} elseif ($saved === 'account-removed') {
    $removedName = isset($_GET['name']) && is_string($_GET['name']) ? trim($_GET['name']) : '';
    $notice = $removedName !== ''
        ? 'Account ' . $removedName . ' and its device code were removed.'
        : 'Account and its device code were removed.';
} elseif ($saved === 'replied') {
    $notice = 'Reply sent to the account holder.';
}

if ($adminEmail === '' && isset($_SESSION['admin']['email'])) {
    $adminEmail = (string) $_SESSION['admin']['email'];
}

$accounts = [];
$devices = [];
$deviceCodes = [];
$totalCodes = 0;

if ($pdo instanceof PDO) {
    try {
        $accounts = $pdo->query(
            "SELECT u.id, u.first_name, u.last_name, u.email, u.created_at,
                    dc.code, dc.channels, dc.claimed_at,
                    (SELECT COUNT(*) FROM account_notes an WHERE an.user_id = u.id) AS note_count,
                    (SELECT COUNT(*) FROM devices d WHERE d.user_id = u.id) AS device_count,
                    (SELECT COUNT(*) FROM devices d WHERE d.user_id = u.id AND d.is_on = 1) AS active_devices
             FROM users u
             LEFT JOIN device_codes dc ON dc.user_id = u.id
             ORDER BY u.created_at DESC, u.id DESC"
        )->fetchAll();
    } catch (Throwable $e) {
        error_log('[admin:accounts] ' . $e->getMessage());
        $errors[] = 'Could not load accounts.';
    }

    try {
        $devices = $pdo->query(
            "SELECT d.id, d.name, d.channel, d.is_on, d.created_at,
                    u.first_name, u.last_name, u.email,
                    dc.code
             FROM devices d
             JOIN users u ON u.id = d.user_id
             LEFT JOIN device_codes dc ON dc.user_id = u.id
             ORDER BY d.is_on DESC, d.created_at DESC, d.id DESC"
        )->fetchAll();
    } catch (Throwable $e) {
        error_log('[admin:devices] ' . $e->getMessage());
        $errors[] = 'Could not load devices.';
    }

    try {
        $deviceCodes = $pdo->query(
            "SELECT dc.code, dc.channels, dc.claimed_at, dc.user_id, dc.api_key,
                    u.first_name, u.last_name, u.email,
                    (SELECT COUNT(*) FROM devices d WHERE d.user_id = dc.user_id) AS device_count
             FROM device_codes dc
             LEFT JOIN users u ON u.id = dc.user_id
             ORDER BY LENGTH(dc.code), dc.code"
        )->fetchAll();
    } catch (Throwable $e) {
        error_log('[admin:codes] ' . $e->getMessage());
        $errors[] = 'Could not load the device code inventory.';
    }

    try {
        $totalCodes = (int) $pdo->query('SELECT COUNT(*) FROM device_codes')->fetchColumn();
    } catch (Throwable $e) {
        error_log('[admin:codes] ' . $e->getMessage());
    }
}

$adminUnread = 0;
$adminSupportThreads = [];
$adminSupportThread = null;
$adminSupportMessages = [];
$adminSupportThreadId = isset($_GET['thread']) && ctype_digit((string) $_GET['thread']) ? (int) $_GET['thread'] : 0;
if ($pdo instanceof PDO) {
    if ($view === 'messages' && $adminSupportThreadId > 0) {
        try {
            ha_support_mark_read($pdo, $adminSupportThreadId, 'admin');
        } catch (Throwable $e) {
            error_log('[admin:support-read] ' . $e->getMessage());
        }
    }
    try {
        $adminUnread = ha_support_admin_unread_count($pdo);
    } catch (Throwable $e) {
        error_log('[admin:support-unread] ' . $e->getMessage());
    }
    if ($view === 'messages') {
        try {
            $adminSupportThreads = ha_support_admin_threads($pdo);
            if ($adminSupportThreadId > 0) {
                $adminSupportThread = ha_support_thread($pdo, $adminSupportThreadId);
                if ($adminSupportThread) {
                    $adminSupportMessages = ha_support_messages($pdo, $adminSupportThreadId);
                } else {
                    $adminSupportThreadId = 0;
                }
            }
        } catch (Throwable $e) {
            error_log('[admin:support-load] ' . $e->getMessage());
            $errors[] = 'Could not load the support messages.';
        }
    }
}

$totalAccounts = count($accounts);
$linkedAccounts = 0;
foreach ($accounts as $account) {
    if ($account['code'] !== null) {
        $linkedAccounts++;
    }
}

$totalDevices = count($devices);
$activeDevices = 0;
foreach ($devices as $device) {
    if ((int) $device['is_on'] === 1) {
        $activeDevices++;
    }
}

$freeCodes = max(0, $totalCodes - $linkedAccounts);

$assignedCodes = 0;
$availableCodes = 0;
$relayChannels = 0;
foreach ($deviceCodes as $codeRow) {
    $relayChannels += (int) $codeRow['channels'];
    if ($codeRow['user_id'] !== null) {
        $assignedCodes++;
    } else {
        $availableCodes++;
    }
}

$codeFilter = isset($_GET['state']) && is_string($_GET['state']) && in_array($_GET['state'], ['all', 'assigned', 'available'], true)
    ? $_GET['state']
    : 'all';

$channelFilter = isset($_GET['channels']) && in_array((string) $_GET['channels'], ['4', '8', '16'], true)
    ? (int) $_GET['channels']
    : 0;

$visibleCodes = array_values(array_filter($deviceCodes, static function (array $codeRow) use ($codeFilter, $channelFilter): bool {
    if ($channelFilter > 0 && (int) $codeRow['channels'] !== $channelFilter) {
        return false;
    }
    if ($codeFilter === 'assigned') {
        return $codeRow['user_id'] !== null;
    }
    if ($codeFilter === 'available') {
        return $codeRow['user_id'] === null;
    }
    return true;
}));

$viewTitles = [
    'overview' => ['System overview.', 'Every account, relay code and device in one place.'],
    'accounts' => ['Active accounts.', 'Accounts and the Homeautomation relay code linked to each one.'],
    'codes' => ['Device code inventory.', 'Every Homeautomation relay code, its capacity and the account it is linked to.'],
    'messages' => ['Support messages.', 'Read problems reported by users and reply from here or the account page.'],
    'settings' => ['Admin settings.', 'Manage the credentials used to sign in to this console.'],
];
[$heroTitle, $heroSub] = $viewTitles[$view];

$errorMessage = $errors ? ha_escape($errors[0]) : '';
$noticeMessage = $notice !== '' ? ha_escape($notice) : '';
$csrfToken = ha_escape((string) $_SESSION['csrf_token']);
$adminInitial = 'AD';
$recentAccounts = array_slice($accounts, 0, 6);
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="theme-color" content="#071120">
    <title>Admin console · Home Automation</title>
    <link rel="stylesheet" href="style.css">
</head>
<body class="dashboard-page account-page admin-page">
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
                <a class="dash-brand" href="admin.php" aria-label="Go to admin overview">
                    <span class="brand__mark" aria-hidden="true">
                        <svg viewBox="0 0 24 24" fill="none"><path d="M3.5 10.8 12 3.5l8.5 7.3v8.1a1.6 1.6 0 0 1-1.6 1.6H5.1a1.6 1.6 0 0 1-1.6-1.6v-8.1Z" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/><path d="M9.2 20.5v-6.2h5.6v6.2" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/></svg>
                    </span>
                    <span class="brand__name">Home<span>Automation</span></span>
                </a>
                <div class="admin-topbar__right">
                    <a class="admin-msg-btn" href="admin.php?view=messages" aria-label="Support messages<?= $adminUnread > 0 ? ' (' . (int) $adminUnread . ' unread)' : '' ?>" title="Support messages">
                        <svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M3.5 6.5h17v11a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2v-11Z" stroke="currentColor" stroke-width="1.7"/><path d="m4 8 8 6 8-6" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/></svg>
                        <?php if ($adminUnread > 0): ?><span class="admin-msg-badge"><?= $adminUnread > 99 ? '99+' : (int) $adminUnread ?></span><?php endif; ?>
                    </a>
                    <span class="admin-chip">Admin console</span>
                    <button class="dash-menu-btn" type="button" aria-label="Open main menu" aria-expanded="false" aria-controls="dash-nav">
                        <span class="dash-menu-btn__avatar" aria-hidden="true"><?= $adminInitial ?></span>
                        <svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M4 7h16M4 12h16M4 17h16" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>
                    </button>
                    <nav class="dash-nav" id="dash-nav" aria-label="Main menu">
                        <div class="dash-nav__head">
                            <span class="dash-user__avatar" aria-hidden="true"><?= $adminInitial ?></span>
                            <div class="dash-nav__user">
                                <strong>Administrator</strong>
                                <span><?= ha_escape($adminEmail) ?></span>
                            </div>
                        </div>
                        <a class="dash-nav__link <?= $view === 'overview' ? 'is-active' : '' ?>" href="admin.php?view=overview">Overview</a>
                        <a class="dash-nav__link <?= $view === 'accounts' ? 'is-active' : '' ?>" href="admin.php?view=accounts">Accounts</a>
                        <a class="dash-nav__link <?= $view === 'codes' ? 'is-active' : '' ?>" href="admin.php?view=codes">Device codes</a>
                        <a class="dash-nav__link <?= $view === 'messages' ? 'is-active' : '' ?>" href="admin.php?view=messages">Messages<?php if ($adminUnread > 0): ?><span class="dash-nav__badge"><?= (int) $adminUnread ?></span><?php endif; ?></a>
                        <a class="dash-nav__link <?= $view === 'settings' ? 'is-active' : '' ?>" href="admin.php?view=settings">Settings</a>
                        <div class="dash-nav__divider"></div>
                        <a class="dash-nav__link dash-nav__link--danger" href="admin.php?logout=1">Sign out</a>
                    </nav>
                </div>
            </div>
        </header>

        <main class="dash-main">
            <section class="dash-hero">
                <div>
                    <p class="eyebrow">Admin console</p>
                    <h1><?= ha_escape($heroTitle) ?></h1>
                    <p class="dash-hero__sub"><?= ha_escape($heroSub) ?></p>
                </div>
                <div class="dash-hero__status">
                    <span class="admin-pill <?= $systemOnline ? 'admin-pill--ok' : 'admin-pill--off' ?>"><?= $systemOnline ? 'System online' : 'System offline' ?></span>
                    <span class="dash-date"><?= ha_escape(date('l, F j, Y')) ?></span>
                </div>
            </section>

            <?php if ($view === 'overview'): ?>
                <section class="dash-stats" aria-label="Platform stats">
                    <article class="dash-stat">
                        <div class="dash-stat__icon dash-stat__icon--blue"><svg viewBox="0 0 24 24" fill="none"><circle cx="9" cy="8" r="3.2" stroke="currentColor" stroke-width="1.7"/><path d="M3.5 19c0-3 2.5-5.2 5.5-5.2s5.5 2.2 5.5 5.2M16 5.5a3 3 0 0 1 0 5.6M17.5 13.8c2 .6 3.2 2.3 3.2 4.4" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/></svg></div>
                        <div><span class="dash-stat__label">Accounts</span><strong class="dash-stat__value"><?= $totalAccounts ?></strong><span class="dash-stat__meta"><?= $linkedAccounts ?> with a relay</span></div>
                    </article>
                    <article class="dash-stat">
                        <div class="dash-stat__icon dash-stat__icon--cyan"><svg viewBox="0 0 24 24" fill="none"><rect x="6" y="6" width="12" height="12" rx="2.4" stroke="currentColor" stroke-width="1.7"/><path d="M9.5 3.5V6M14.5 3.5V6M9.5 18v2.5M14.5 18v2.5M3.5 9.5H6M3.5 14.5H6M18 9.5h2.5M18 14.5h2.5" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/></svg></div>
                        <div><span class="dash-stat__label">Relay codes</span><strong class="dash-stat__value"><?= $totalCodes - $freeCodes ?></strong><span class="dash-stat__meta"><?= $freeCodes ?> still available</span></div>
                    </article>
                    <article class="dash-stat">
                        <div class="dash-stat__icon dash-stat__icon--amber"><svg viewBox="0 0 24 24" fill="none"><rect x="4" y="4" width="16" height="16" rx="3" stroke="currentColor" stroke-width="1.7"/><path d="M8 12h8" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/></svg></div>
                        <div><span class="dash-stat__label">Devices added</span><strong class="dash-stat__value"><?= $totalDevices ?></strong><span class="dash-stat__meta">Across all accounts</span></div>
                    </article>
                    <article class="dash-stat">
                        <div class="dash-stat__icon dash-stat__icon--green"><svg viewBox="0 0 24 24" fill="none"><path d="M13 2 4.5 13H11l-1 9 9.5-11H13l1-9Z" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/></svg></div>
                        <div><span class="dash-stat__label">Active devices</span><strong class="dash-stat__value"><?= $activeDevices ?></strong><span class="dash-stat__meta">Currently switched on</span></div>
                    </article>
                </section>

                <div class="dash-grid">
                    <section class="dash-card" aria-label="Recent accounts">
                        <div class="dash-card__head">
                            <div><p class="eyebrow">Accounts</p><h2>Active accounts</h2></div>
                            <a class="text-link" href="admin.php?view=accounts">View all</a>
                        </div>
                        <?php if (!$recentAccounts): ?>
                            <div class="admin-empty">No accounts yet. New signups will appear here with their relay code.</div>
                        <?php else: ?>
                            <div class="admin-table-wrap">
                                <table class="admin-table">
                                    <thead><tr><th>Account</th><th>Device code</th><th>Devices</th><th>Status</th></tr></thead>
                                    <tbody>
                                        <?php foreach ($recentAccounts as $account): ?>
                                            <tr>
                                                <td>
                                                    <?php $noteCount = (int) ($account['note_count'] ?? 0); ?>
                                                    <a class="admin-person admin-account-link" href="admin-account-note.php?user_id=<?= (int) $account['id'] ?>" target="_blank" rel="noopener">
                                                        <strong><?= ha_escape(trim((string) $account['first_name'] . ' ' . (string) $account['last_name'])) ?></strong>
                                                        <span><?= ha_escape((string) $account['email']) ?></span>
                                                        <?php if ($noteCount > 0): ?>
                                                            <span class="admin-note-flag"><?= $noteCount === 1 ? '1 note' : $noteCount . ' notes' ?></span>
                                                        <?php endif; ?>
                                                    </a>
                                                </td>
                                                <td><?= $account['code'] !== null ? '<span class="dash-relay">' . ha_escape((string) $account['code']) . ' · ' . (int) $account['channels'] . '-channel</span>' : '<span class="admin-muted">Not linked</span>' ?></td>
                                                <td><?= (int) $account['device_count'] ?> <span class="admin-muted">/ <?= (int) $account['active_devices'] ?> on</span></td>
                                                <td><span class="admin-pill <?= $account['code'] !== null ? 'admin-pill--ok' : 'admin-pill--pending' ?>"><?= $account['code'] !== null ? 'Active' : 'Pending' ?></span></td>
                                            </tr>
                                        <?php endforeach; ?>
                                    </tbody>
                                </table>
                            </div>
                        <?php endif; ?>
                    </section>

                    <div class="dash-side">
                        <section class="dash-card" aria-label="System status">
                            <div class="dash-card__head">
                                <div><p class="eyebrow">Health</p><h2>System status</h2></div>
                            </div>
                            <div class="admin-status-list">
                                <div class="admin-status-row"><span>Database</span><strong><?= $systemOnline ? '<span class="admin-pill admin-pill--ok">Online</span>' : '<span class="admin-pill admin-pill--off">Offline</span>' ?></strong></div>
                                <div class="admin-status-row"><span>Relay inventory</span><strong><?= $freeCodes ?> of <?= $totalCodes ?> free</strong></div>
                                <div class="admin-status-row"><span>Active devices</span><strong><?= $activeDevices ?> of <?= $totalDevices ?> on</strong></div>
                                <div class="admin-status-row"><span>Admin email</span><strong><?= ha_escape($adminEmail) ?></strong></div>
                            </div>
                        </section>
                    </div>
                </div>
            <?php elseif ($view === 'accounts'): ?>
                <?php if ($errorMessage !== ''): ?>
                    <div class="alert" role="alert"><span><?= $errorMessage ?></span></div>
                <?php endif; ?>
                <?php if ($noticeMessage !== ''): ?>
                    <div class="alert alert--success" role="status"><span><?= $noticeMessage ?></span></div>
                <?php endif; ?>
                <section class="dash-card" aria-label="All accounts">
                    <div class="dash-card__head">
                        <div><p class="eyebrow">Accounts</p><h2>All accounts</h2></div>
                        <span class="dash-badge"><?= $totalAccounts ?> total</span>
                    </div>
                    <?php if (!$accounts): ?>
                        <div class="admin-empty">No accounts yet. New signups will appear here with their relay code.</div>
                    <?php else: ?>
                        <div class="admin-table-wrap">
                            <table class="admin-table">
                                <thead><tr><th>Account</th><th>Device code</th><th>Channels</th><th>Devices</th><th>Status</th><th>Joined</th><th>Actions</th></tr></thead>
                                <tbody>
                                    <?php foreach ($accounts as $account): ?>
                                        <tr>
                                            <td>
                                                <?php $noteCount = (int) ($account['note_count'] ?? 0); ?>
                                                <a class="admin-person admin-account-link" href="admin-account-note.php?user_id=<?= (int) $account['id'] ?>" target="_blank" rel="noopener">
                                                    <strong><?= ha_escape(trim((string) $account['first_name'] . ' ' . (string) $account['last_name'])) ?></strong>
                                                    <span><?= ha_escape((string) $account['email']) ?></span>
                                                    <?php if ($noteCount > 0): ?>
                                                        <span class="admin-note-flag"><?= $noteCount === 1 ? '1 note' : $noteCount . ' notes' ?></span>
                                                    <?php endif; ?>
                                                </a>
                                            </td>
                                            <td><?= $account['code'] !== null ? '<span class="dash-relay">' . ha_escape((string) $account['code']) . '</span>' : '<span class="admin-muted">Not linked</span>' ?></td>
                                            <td><?= $account['code'] !== null ? (int) $account['channels'] . ' relay' : '<span class="admin-muted">—</span>' ?></td>
                                            <td><?= (int) $account['device_count'] ?> <span class="admin-muted">/ <?= (int) $account['active_devices'] ?> on</span></td>
                                            <td><span class="admin-pill <?= $account['code'] !== null ? 'admin-pill--ok' : 'admin-pill--pending' ?>"><?= $account['code'] !== null ? 'Active' : 'Pending' ?></span></td>
                                            <td class="admin-muted"><?= ha_escape(date('M j, Y', strtotime((string) $account['created_at']))) ?></td>
                                            <td>
                                                <form method="post" action="admin.php?view=accounts" class="inline-form" onsubmit="return confirm('Remove account <?= ha_escape((string) $account['email']) ?> and its device code? This cannot be undone.');">
                                                    <input type="hidden" name="csrf_token" value="<?= $csrfToken ?>">
                                                    <input type="hidden" name="action" value="delete_account">
                                                    <input type="hidden" name="user_id" value="<?= (int) $account['id'] ?>">
                                                    <button class="device-delete" type="submit" aria-label="Remove account <?= ha_escape((string) $account['email']) ?>">
                                                        <svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M4 7h16M9 7V5h6v2M7 7l1 12h8l1-12" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/></svg>
                                                    </button>
                                                </form>
                                            </td>
                                        </tr>
                                    <?php endforeach; ?>
                                </tbody>
                            </table>
                        </div>
                    <?php endif; ?>
                </section>
            <?php elseif ($view === 'codes'): ?>
                <?php if ($errorMessage !== ''): ?>
                    <div class="alert" role="alert"><span><?= $errorMessage ?></span></div>
                <?php endif; ?>
                <?php if ($noticeMessage !== ''): ?>
                    <div class="alert alert--success" role="status"><span><?= $noticeMessage ?></span></div>
                <?php endif; ?>

                <section class="dash-stats" aria-label="Device code inventory stats">
                    <article class="dash-stat">
                        <div class="dash-stat__icon dash-stat__icon--cyan"><svg viewBox="0 0 24 24" fill="none"><rect x="3" y="5" width="18" height="14" rx="2.5" stroke="currentColor" stroke-width="1.7"/><path d="M7 9h4M7 13h7M17 9h.01M17 13h.01" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/></svg></div>
                        <div><span class="dash-stat__label">Total codes</span><strong class="dash-stat__value"><?= $totalCodes ?></strong><span class="dash-stat__meta">Homeautomation inventory</span></div>
                    </article>
                    <article class="dash-stat">
                        <div class="dash-stat__icon dash-stat__icon--blue"><svg viewBox="0 0 24 24" fill="none"><path d="m9 12 2.2 2.2L15.5 10" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/><circle cx="12" cy="12" r="9" stroke="currentColor" stroke-width="1.7"/></svg></div>
                        <div><span class="dash-stat__label">Assigned</span><strong class="dash-stat__value"><?= $assignedCodes ?></strong><span class="dash-stat__meta">Linked to an account</span></div>
                    </article>
                    <article class="dash-stat">
                        <div class="dash-stat__icon dash-stat__icon--green"><svg viewBox="0 0 24 24" fill="none"><path d="M12 5v14M5 12h14" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/></svg></div>
                        <div><span class="dash-stat__label">Available</span><strong class="dash-stat__value"><?= $availableCodes ?></strong><span class="dash-stat__meta">Ready to claim</span></div>
                    </article>
                    <article class="dash-stat">
                        <div class="dash-stat__icon dash-stat__icon--amber"><svg viewBox="0 0 24 24" fill="none"><path d="M4 8h16v10a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V8Z" stroke="currentColor" stroke-width="1.7"/><path d="M9 8V6a3 3 0 0 1 6 0v2" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/></svg></div>
                        <div><span class="dash-stat__label">Relay channels</span><strong class="dash-stat__value"><?= $relayChannels ?></strong><span class="dash-stat__meta">Total across inventory</span></div>
                    </article>
                </section>

                <section class="dash-card inventory-card" id="code-inventory" aria-label="Device code inventory">
                    <div class="dash-card__head">
                        <div><p class="eyebrow">Inventory</p><h2>Homeautomation device codes</h2></div>
                        <span class="dash-badge"><?= $assignedCodes ?> assigned</span>
                    </div>

                    <nav class="admin-filters" aria-label="Filter device codes">
                        <a class="admin-filter <?= $codeFilter === 'all' && $channelFilter === 0 ? 'is-active' : '' ?>" href="admin.php?view=codes">All <span><?= $totalCodes ?></span></a>
                        <a class="admin-filter <?= $codeFilter === 'assigned' && $channelFilter === 0 ? 'is-active' : '' ?>" href="admin.php?view=codes&amp;state=assigned">Assigned <span><?= $assignedCodes ?></span></a>
                        <a class="admin-filter <?= $codeFilter === 'available' && $channelFilter === 0 ? 'is-active' : '' ?>" href="admin.php?view=codes&amp;state=available">Available <span><?= $availableCodes ?></span></a>
                        <a class="admin-filter <?= $channelFilter === 4 ? 'is-active' : '' ?>" href="admin.php?view=codes&amp;channels=4">4-channel</a>
                        <a class="admin-filter <?= $channelFilter === 8 ? 'is-active' : '' ?>" href="admin.php?view=codes&amp;channels=8">8-channel</a>
                        <a class="admin-filter <?= $channelFilter === 16 ? 'is-active' : '' ?>" href="admin.php?view=codes&amp;channels=16">16-channel</a>
                        <div class="admin-filter-tools">
                            <button class="qa-add-btn admin-code-add-btn" type="button" id="code-add-open" aria-label="Add device code" title="Add device code" aria-haspopup="dialog" aria-controls="code-add-modal">
                                <svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M12 5v14M5 12h14" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>
                            </button>
                            <div class="admin-card-menu" id="code-card-menu">
                                <button class="admin-menu-btn" type="button" aria-haspopup="true" aria-expanded="false" aria-controls="code-card-menu-list" aria-label="Inventory options" title="Inventory options">
                                    <svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><circle cx="12" cy="5" r="1.7" fill="currentColor"/><circle cx="12" cy="12" r="1.7" fill="currentColor"/><circle cx="12" cy="19" r="1.7" fill="currentColor"/></svg>
                                </button>
                                <div class="admin-menu" id="code-card-menu-list" role="menu">
                                    <button class="admin-menu__item" type="button" role="menuitem" data-code-edit="start">Select codes to remove</button>
                                    <button class="admin-menu__item admin-menu__item--danger" type="button" role="menuitem" data-code-edit="cancel" hidden>Cancel selection</button>
                                </div>
                            </div>
                        </div>
                    </nav>

                    <form id="bulk-codes-form" method="post" action="admin.php?view=codes">
                        <input type="hidden" name="csrf_token" value="<?= $csrfToken ?>">
                        <input type="hidden" name="action" value="delete_codes">
                    </form>

                    <div class="admin-bulk-bar" id="code-bulk-bar">
                        <span class="admin-bulk-bar__count" id="code-select-count">0 selected</span>
                        <div class="admin-bulk-actions">
                            <button class="admin-bulk-btn admin-bulk-btn--ghost" type="button" data-code-edit="cancel">Cancel</button>
                            <button class="admin-bulk-btn admin-bulk-btn--danger" type="submit" form="bulk-codes-form" id="code-bulk-delete" disabled>
                                <svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M4 7h16M9 7V5h6v2M7 7l1 12h8l1-12" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/></svg>
                                Delete selected
                            </button>
                        </div>
                    </div>

                    <?php if (!$visibleCodes): ?>
                        <div class="admin-empty">No device codes match this filter.</div>
                    <?php else: ?>
                        <div class="admin-table-wrap">
                            <table class="admin-table">
                                <thead><tr><th class="admin-select-col"><input class="admin-select-box" type="checkbox" id="code-select-all" aria-label="Select all removable device codes" title="Select all removable device codes"></th><th>Code</th><th>API key</th><th>Capacity</th><th>Status</th><th>Account</th><th>Devices</th><th>Claimed</th><th>Actions</th></tr></thead>
                                <tbody>
                                    <?php foreach ($visibleCodes as $codeRow): ?>
                                        <?php $isAssigned = $codeRow['user_id'] !== null; ?>
                                        <tr>
                                            <td class="admin-select-col">
                                                <?php if ($isAssigned): ?>
                                                    <input class="admin-select-box code-select-box" type="checkbox" disabled title="Linked to an account — cannot be removed" aria-label="<?= ha_escape((string) $codeRow['code']) ?> cannot be removed">
                                                <?php else: ?>
                                                    <input class="admin-select-box code-select-box" type="checkbox" name="codes[]" form="bulk-codes-form" value="<?= ha_escape((string) $codeRow['code']) ?>" aria-label="Select <?= ha_escape((string) $codeRow['code']) ?>">
                                                <?php endif; ?>
                                            </td>
                                            <td><span class="dash-relay"><?= ha_escape((string) $codeRow['code']) ?></span></td>
                                            <td><?php $rowKey = (string) ($codeRow['api_key'] ?? ''); ?><?= $rowKey !== '' ? '<code style="font-size:12px;word-break:break-all;">' . ha_escape($rowKey) . '</code>' : '<span class="admin-muted">—</span>' ?></td>
                                            <td><?= (int) $codeRow['channels'] ?>-channel</td>
                                            <td><span class="admin-pill <?= $isAssigned ? 'admin-pill--info' : 'admin-pill--ok' ?>"<?= $isAssigned ? ' title="Linked to an account"' : '' ?>><?= $isAssigned ? 'Assigned' : 'Available' ?></span></td>
                                            <td>
                                                <?php if ($isAssigned): ?>
                                                    <div class="admin-person">
                                                        <strong><?= ha_escape(trim((string) $codeRow['first_name'] . ' ' . (string) $codeRow['last_name'])) ?></strong>
                                                        <span><?= ha_escape((string) $codeRow['email']) ?></span>
                                                    </div>
                                                <?php else: ?>
                                                    <span class="admin-muted">Unclaimed</span>
                                                <?php endif; ?>
                                            </td>
                                            <td><?= $isAssigned ? (int) $codeRow['device_count'] : '<span class="admin-muted">—</span>' ?></td>
                                            <td class="admin-muted"><?= $codeRow['claimed_at'] !== null ? ha_escape(date('M j, Y', strtotime((string) $codeRow['claimed_at']))) : '<span class="admin-muted">—</span>' ?></td>
                                            <td>
                                                <?php if (!$isAssigned): ?>
                                                    <form method="post" action="admin.php?view=codes" class="inline-form" onsubmit="return confirm('Remove device code <?= ha_escape((string) $codeRow['code']) ?> from the inventory?');">
                                                        <input type="hidden" name="csrf_token" value="<?= $csrfToken ?>">
                                                        <input type="hidden" name="action" value="delete_code">
                                                        <input type="hidden" name="code" value="<?= ha_escape((string) $codeRow['code']) ?>">
                                                        <button class="device-delete" type="submit" aria-label="Remove <?= ha_escape((string) $codeRow['code']) ?>">
                                                            <svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M4 7h16M9 7V5h6v2M7 7l1 12h8l1-12" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/></svg>
                                                        </button>
                                                    </form>
                                                <?php else: ?>
                                                    <span class="admin-muted">Linked</span>
                                                <?php endif; ?>
                                            </td>
                                        </tr>
                                    <?php endforeach; ?>
                                </tbody>
                            </table>
                        </div>
                    <?php endif; ?>
                </section>

                <div class="qa-modal" id="code-add-modal" role="dialog" aria-modal="true" aria-labelledby="code-add-title" aria-hidden="true">
                    <div class="qa-modal__backdrop" data-code-modal-close></div>
                    <div class="qa-modal__panel" role="document">
                        <div class="qa-modal__head">
                            <div><p class="eyebrow">Inventory</p><h2 id="code-add-title">Add device code</h2></div>
                            <button class="qa-modal__close" type="button" data-code-modal-close aria-label="Close"><svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M6 6l12 12M18 6 6 18" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg></button>
                        </div>
                        <form method="post" action="admin.php?view=codes" class="login-form qa-form" novalidate>
                            <input type="hidden" name="csrf_token" value="<?= $csrfToken ?>">
                            <input type="hidden" name="action" value="add_code">
                            <div class="field">
                                <input id="new_code" name="code" type="text" placeholder=" " autocomplete="off" spellcheck="false" maxlength="16" required>
                                <label for="new_code">Device code</label>
                                <svg class="field__icon" viewBox="0 0 24 24" fill="none" aria-hidden="true"><rect x="3" y="5" width="18" height="14" rx="2.5" stroke="currentColor" stroke-width="1.6"/><path d="M7 9h4M7 13h7M17 9h.01M17 13h.01" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>
                            </div>
                            <div class="field">
                                <select id="new_code_channels" name="channels" class="qa-select" required>
                                    <option value="4">4 channels</option>
                                    <option value="8">8 channels</option>
                                    <option value="16">16 channels</option>
                                </select>
                                <label for="new_code_channels">Number of channels</label>
                            </div>
                            <div class="field">
                                <input id="new_code_api_key" name="api_key" type="text" placeholder=" " autocomplete="off" spellcheck="false" maxlength="64">
                                <label for="new_code_api_key">API key (optional)</label>
                            </div>
                            <p class="admin-add-hint">Enter the code printed on the relay board and choose how many relay channels it has. For your ESP32, type the exact API key hardcoded in <code>esp32code.ino</code> (e.g. A001SECRET123); leave blank to auto-generate one.</p>
                            <div class="qa-form__actions">
                                <button class="button" type="button" data-code-modal-close><span>Cancel</span></button>
                                <button class="button" type="submit"><span>Add device code</span></button>
                            </div>
                        </form>
                    </div>
                </div>
            <?php elseif ($view === 'messages'): ?>
                <?php if ($errorMessage !== ''): ?>
                    <div class="alert" role="alert"><span><?= $errorMessage ?></span></div>
                <?php endif; ?>
                <?php if ($noticeMessage !== ''): ?>
                    <div class="alert alert--success" role="status"><span><?= $noticeMessage ?></span></div>
                <?php endif; ?>

                <?php if ($adminSupportThread): ?>
                    <div class="account-grid account-grid--single">
                        <section class="dash-card" aria-label="Support conversation">
                            <div class="dash-card__head support-head">
                                <div>
                                    <p class="eyebrow">Support conversation</p>
                                    <h2><?= ha_escape((string) $adminSupportThread['subject']) ?></h2>
                                    <p class="support-thread-sub"><?= ha_escape(ha_support_user_display_name($adminSupportThread)) ?> · <?= ha_escape((string) $adminSupportThread['email']) ?> · opened <?= ha_escape(ha_support_format_time((string) $adminSupportThread['created_at'])) ?></p>
                                </div>
                                <div class="support-head__actions">
                                    <a class="text-link" href="admin.php?view=messages">All messages</a>
                                    <a class="text-link" href="admin-account-note.php?user_id=<?= (int) $adminSupportThread['user_id'] ?>" target="_blank" rel="noopener">Account page</a>
                                </div>
                            </div>
                            <div class="support-thread">
                                <?php foreach ($adminSupportMessages as $msg): ?>
                                    <?php $fromAdmin = (string) $msg['sender'] === 'admin'; ?>
                                    <article class="support-msg <?= $fromAdmin ? 'support-msg--admin' : 'support-msg--user' ?>">
                                        <div class="support-msg__meta">
                                            <strong><?= $fromAdmin ? 'Admin' . ((string) ($msg['admin_email'] ?? '') !== '' ? ' · ' . ha_escape((string) $msg['admin_email']) : '') : ha_escape(ha_support_user_display_name($adminSupportThread)) ?></strong>
                                            <span><?= ha_escape(ha_support_format_time((string) $msg['created_at'])) ?></span>
                                        </div>
                                        <p class="support-msg__body"><?= nl2br(ha_escape((string) $msg['body'])) ?></p>
                                    </article>
                                <?php endforeach; ?>
                            </div>
                            <form method="post" action="admin.php?view=messages&amp;thread=<?= (int) $adminSupportThreadId ?>" class="support-form support-reply-form" novalidate>
                                <input type="hidden" name="csrf_token" value="<?= $csrfToken ?>">
                                <input type="hidden" name="action" value="admin_reply">
                                <input type="hidden" name="thread_id" value="<?= (int) $adminSupportThreadId ?>">
                                <label class="admin-note-label" for="admin_reply_message">Reply to <?= ha_escape(ha_support_user_display_name($adminSupportThread)) ?></label>
                                <textarea class="admin-note-input" id="admin_reply_message" name="message" rows="5" maxlength="5000" placeholder="Write a reply about this problem..." required></textarea>
                                <button class="button" type="submit"><span>Send reply</span></button>
                            </form>
                        </section>
                    </div>
                <?php else: ?>
                    <section class="dash-card" aria-label="Support messages">
                        <div class="dash-card__head">
                            <div><p class="eyebrow">Support</p><h2>User messages</h2></div>
                            <span class="dash-badge"><?= count($adminSupportThreads) ?> conversations</span>
                        </div>
                        <?php if (!$adminSupportThreads): ?>
                            <div class="admin-empty">No support messages yet. When a user reports a problem, it will appear here.</div>
                        <?php else: ?>
                            <div class="admin-table-wrap">
                                <table class="admin-table">
                                    <thead><tr><th>Account</th><th>Subject</th><th>Messages</th><th>Unread</th><th>Last activity</th><th>Status</th><th>Actions</th></tr></thead>
                                    <tbody>
                                        <?php foreach ($adminSupportThreads as $thread): ?>
                                            <?php
                                            $threadId = (int) $thread['id'];
                                            $threadUnread = (int) ($thread['unread'] ?? 0);
                                            $preview = trim((string) preg_replace('/\s+/', ' ', (string) ($thread['last_body'] ?? '')));
                                            if (mb_strlen($preview) > 70) {
                                                $preview = mb_substr($preview, 0, 70) . '…';
                                            }
                                            ?>
                                            <tr>
                                                <td>
                                                    <a class="admin-person admin-account-link" href="admin-account-note.php?user_id=<?= (int) $thread['user_id'] ?>" target="_blank" rel="noopener">
                                                        <strong><?= ha_escape(ha_support_user_display_name($thread)) ?></strong>
                                                        <span><?= ha_escape((string) $thread['email']) ?></span>
                                                    </a>
                                                </td>
                                                <td>
                                                    <strong><?= ha_escape((string) $thread['subject']) ?></strong>
                                                    <span class="admin-muted support-preview"><?= (string) $thread['last_sender'] === 'admin' ? 'Admin: ' : 'User: ' ?><?= ha_escape($preview) ?></span>
                                                </td>
                                                <td><?= (int) $thread['message_count'] ?></td>
                                                <td><?= $threadUnread > 0 ? '<span class="admin-pill admin-pill--pending">' . $threadUnread . ' new</span>' : '<span class="admin-muted">—</span>' ?></td>
                                                <td class="admin-muted"><?= ha_escape(ha_support_format_time((string) ($thread['last_at'] ?? $thread['updated_at']))) ?></td>
                                                <td><span class="admin-pill <?= (string) $thread['status'] === 'open' ? 'admin-pill--ok' : 'admin-pill--info' ?>"><?= ha_escape(ucfirst((string) $thread['status'])) ?></span></td>
                                                <td><a class="text-link" href="admin.php?view=messages&amp;thread=<?= $threadId ?>">Open</a></td>
                                            </tr>
                                        <?php endforeach; ?>
                                    </tbody>
                                </table>
                            </div>
                        <?php endif; ?>
                    </section>
                <?php endif; ?>
            <?php else: ?>
                <?php if ($errorMessage !== ''): ?>
                    <div class="alert" role="alert"><span><?= $errorMessage ?></span></div>
                <?php endif; ?>
                <?php if ($noticeMessage !== ''): ?>
                    <div class="alert alert--success" role="status"><span><?= $noticeMessage ?></span></div>
                <?php endif; ?>

                <div class="account-grid admin-settings">
                    <section class="dash-card">
                        <div class="dash-card__head">
                            <div><p class="eyebrow">Credentials</p><h2>Admin email</h2></div>
                        </div>
                        <form class="login-form" method="post" action="admin.php?view=settings" novalidate>
                            <input type="hidden" name="csrf_token" value="<?= $csrfToken ?>">
                            <input type="hidden" name="action" value="update_email">

                            <div class="field">
                                <input id="email" name="email" type="email" placeholder=" " autocomplete="username" spellcheck="false" required value="<?= ha_escape($adminEmail) ?>">
                                <label for="email">Admin email address</label>
                                <svg class="field__icon" viewBox="0 0 24 24" fill="none" aria-hidden="true"><rect x="3" y="5" width="18" height="14" rx="2.5" stroke="currentColor" stroke-width="1.6"/><path d="m4 7 8 6 8-6" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/></svg>
                            </div>

                            <div class="field">
                                <input id="email_current_password" name="current_password" type="password" placeholder=" " autocomplete="current-password" required>
                                <label for="email_current_password">Current admin password</label>
                                <svg class="field__icon" viewBox="0 0 24 24" fill="none" aria-hidden="true"><rect x="4.5" y="10" width="15" height="10" rx="2.5" stroke="currentColor" stroke-width="1.6"/><path d="M8 10V7.5a4 4 0 0 1 8 0V10" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>
                            </div>

                            <button class="button" type="submit"><span>Update email</span></button>
                        </form>
                    </section>

                    <section class="dash-card">
                        <div class="dash-card__head">
                            <div><p class="eyebrow">Security</p><h2>Admin password</h2></div>
                        </div>
                        <form class="login-form" method="post" action="admin.php?view=settings" novalidate>
                            <input type="hidden" name="csrf_token" value="<?= $csrfToken ?>">
                            <input type="hidden" name="action" value="update_password">

                            <div class="field">
                                <input id="current_password" name="current_password" type="password" placeholder=" " autocomplete="current-password" required>
                                <label for="current_password">Current admin password</label>
                                <svg class="field__icon" viewBox="0 0 24 24" fill="none" aria-hidden="true"><rect x="4.5" y="10" width="15" height="10" rx="2.5" stroke="currentColor" stroke-width="1.6"/><path d="M8 10V7.5a4 4 0 0 1 8 0V10" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>
                            </div>

                            <div class="field">
                                <input id="new_password" name="new_password" type="password" placeholder=" " autocomplete="new-password" required>
                                <label for="new_password">New password</label>
                                <svg class="field__icon" viewBox="0 0 24 24" fill="none" aria-hidden="true"><rect x="4.5" y="10" width="15" height="10" rx="2.5" stroke="currentColor" stroke-width="1.6"/><path d="M8 10V7.5a4 4 0 0 1 8 0V10" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>
                            </div>

                            <div class="field">
                                <input id="confirm_password" name="confirm_password" type="password" placeholder=" " autocomplete="new-password" required>
                                <label for="confirm_password">Confirm new password</label>
                                <svg class="field__icon" viewBox="0 0 24 24" fill="none" aria-hidden="true"><rect x="4.5" y="10" width="15" height="10" rx="2.5" stroke="currentColor" stroke-width="1.6"/><path d="M8 10V7.5a4 4 0 0 1 8 0V10" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>
                            </div>

                            <button class="button" type="submit"><span>Update password</span></button>
                        </form>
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
            menuBtn.addEventListener('click', (e) => {
                e.stopPropagation();
                const open = nav.classList.toggle('is-open');
                menuBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
            });
            document.addEventListener('click', (e) => { if (!nav.contains(e.target) && !menuBtn.contains(e.target)) closeMenu(); });
            document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeMenu(); });
        }

        (() => {
            const inventory = document.getElementById('code-inventory');
            const cardMenu = document.getElementById('code-card-menu');
            if (!inventory || !cardMenu) return;

            const codeMenuBtn = cardMenu.querySelector('.admin-menu-btn');
            const startBtn = cardMenu.querySelector('[data-code-edit="start"]');
            const cancelBtns = document.querySelectorAll('[data-code-edit="cancel"]');
            const selectAll = document.getElementById('code-select-all');
            const selectBoxes = Array.from(document.querySelectorAll('.code-select-box'));
            const countLabel = document.getElementById('code-select-count');
            const bulkDelete = document.getElementById('code-bulk-delete');
            const bulkForm = document.getElementById('bulk-codes-form');

            const closeCardMenu = () => {
                cardMenu.classList.remove('is-open');
                if (codeMenuBtn) codeMenuBtn.setAttribute('aria-expanded', 'false');
            };

            const updateSelection = () => {
                const enabled = selectBoxes.filter((box) => !box.disabled);
                const selected = enabled.filter((box) => box.checked);

                if (countLabel) countLabel.textContent = selected.length + ' selected';
                if (bulkDelete) bulkDelete.disabled = selected.length === 0;

                if (selectAll) {
                    selectAll.disabled = enabled.length === 0;
                    selectAll.checked = enabled.length > 0 && selected.length === enabled.length;
                    selectAll.indeterminate = selected.length > 0 && selected.length < enabled.length;
                }
            };

            const startEditing = () => {
                inventory.classList.add('is-editing');
                if (startBtn) startBtn.hidden = true;
                cancelBtns.forEach((btn) => { btn.hidden = false; });
                closeCardMenu();
                updateSelection();
            };

            const stopEditing = () => {
                inventory.classList.remove('is-editing');
                if (startBtn) startBtn.hidden = false;
                cancelBtns.forEach((btn) => { btn.hidden = true; });
                selectBoxes.forEach((box) => { if (!box.disabled) box.checked = false; });
                updateSelection();
                closeCardMenu();
            };

            codeMenuBtn.addEventListener('click', (e) => {
                e.stopPropagation();
                const open = cardMenu.classList.toggle('is-open');
                codeMenuBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
            });

            document.addEventListener('click', (e) => {
                if (!cardMenu.contains(e.target)) closeCardMenu();
            });

            document.addEventListener('keydown', (e) => {
                if (e.key === 'Escape') closeCardMenu();
            });

            if (startBtn) startBtn.addEventListener('click', startEditing);
            cancelBtns.forEach((btn) => btn.addEventListener('click', stopEditing));

            if (selectAll) {
                selectAll.addEventListener('change', () => {
                    selectBoxes.forEach((box) => {
                        if (!box.disabled) box.checked = selectAll.checked;
                    });
                    updateSelection();
                });
            }

            selectBoxes.forEach((box) => box.addEventListener('change', updateSelection));

            if (bulkForm) {
                bulkForm.addEventListener('submit', (e) => {
                    const selected = selectBoxes.filter((box) => !box.disabled && box.checked);
                    if (selected.length === 0) {
                        e.preventDefault();
                        return;
                    }
                    const label = selected.length === 1 ? 'device code' : 'device codes';
                    if (!window.confirm('Remove ' + selected.length + ' ' + label + ' from the inventory? Codes linked to accounts are kept.')) {
                        e.preventDefault();
                    }
                });
            }

            updateSelection();
        })();

        (() => {
            const codeModal = document.getElementById('code-add-modal');
            const codeAddOpen = document.getElementById('code-add-open');
            if (!codeModal || !codeAddOpen) return;

            const openCodeModal = () => {
                codeModal.classList.add('is-open');
                codeModal.setAttribute('aria-hidden', 'false');
                document.body.classList.add('qa-modal-open');
                setTimeout(() => codeModal.querySelector('input[name="code"]')?.focus(), 60);
            };
            const closeCodeModal = () => {
                codeModal.classList.remove('is-open');
                codeModal.setAttribute('aria-hidden', 'true');
                document.body.classList.remove('qa-modal-open');
                codeAddOpen.focus();
            };

            codeAddOpen.addEventListener('click', openCodeModal);
            codeModal.querySelectorAll('[data-code-modal-close]').forEach((el) => el.addEventListener('click', closeCodeModal));
            document.addEventListener('keydown', (e) => {
                if (e.key === 'Escape' && codeModal.classList.contains('is-open')) closeCodeModal();
            });

            <?php if ($view === 'codes' && ($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && ($_POST['action'] ?? '') === 'add_code' && $errors): ?>
            openCodeModal();
            <?php endif; ?>
        })();
    </script>
</body>
</html>
