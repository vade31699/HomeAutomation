<?php
declare(strict_types=1);

if (session_status() !== PHP_SESSION_ACTIVE) {
    session_start();
}

require_once __DIR__ . DIRECTORY_SEPARATOR . 'db.php';

function ha_escape(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

$errors = [];
$success = false;
$token = isset($_GET['token']) && is_string($_GET['token']) ? trim($_GET['token']) : '';
if ($token === '' && isset($_POST['token']) && is_string($_POST['token'])) {
    $token = trim($_POST['token']);
}

$resetRow = null;
if ($token !== '' && preg_match('/^[a-f0-9]{64}$/', $token)) {
    try {
        $pdo = ha_db();
        $stmt = $pdo->prepare('SELECT pr.id, pr.user_id, pr.expires_at, pr.used_at FROM password_resets pr WHERE pr.token_hash = :hash LIMIT 1');
        $stmt->execute(['hash' => hash('sha256', $token)]);
        $resetRow = $stmt->fetch();
        if (!$resetRow || $resetRow['used_at'] !== null || strtotime((string) $resetRow['expires_at']) < time()) {
            $resetRow = null;
            $errors[] = 'This reset link is invalid or has expired.';
        }
    } catch (Throwable $e) {
        error_log('[reset-password] ' . $e->getMessage());
        $errors[] = 'Could not validate reset link right now.';
    }
} elseif ($token !== '') {
    $errors[] = 'This reset link is invalid.';
}

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && $resetRow && !$errors) {
    $submittedToken = isset($_POST['csrf_token']) && is_string($_POST['csrf_token']) ? $_POST['csrf_token'] : '';
    if (!hash_equals($_SESSION['csrf_token'], $submittedToken)) {
        $errors[] = 'Your session expired. Please try again.';
    }
    $password = isset($_POST['password']) && is_string($_POST['password']) ? $_POST['password'] : '';
    $confirm = isset($_POST['confirm_password']) && is_string($_POST['confirm_password']) ? $_POST['confirm_password'] : '';
    if (strlen($password) < 8) {
        $errors[] = 'Password must be at least 8 characters.';
    }
    if ($password !== $confirm) {
        $errors[] = 'Passwords do not match.';
    }
    if (!$errors) {
        try {
            $pdo = ha_db();
            $pdo->beginTransaction();
            $pdo->prepare('UPDATE users SET password_hash = :hash WHERE id = :id')->execute([
                'hash' => password_hash($password, PASSWORD_DEFAULT),
                'id' => (int) $resetRow['user_id'],
            ]);
            $pdo->prepare('UPDATE password_resets SET used_at = NOW() WHERE user_id = :user_id AND used_at IS NULL')->execute(['user_id' => (int) $resetRow['user_id']]);
            $pdo->commit();
            $success = true;
        } catch (Throwable $e) {
            if (isset($pdo) && $pdo->inTransaction()) {
                $pdo->rollBack();
            }
            error_log('[reset-password] ' . $e->getMessage());
            $errors[] = 'Could not reset password right now. Please try again.';
        }
    }
}

$errorMessage = $errors ? ha_escape($errors[0]) : '';
$csrfToken = ha_escape((string) $_SESSION['csrf_token']);
$escapedToken = ha_escape($token);
$formAction = ha_escape($_SERVER['PHP_SELF'] ?? 'reset-password.php');
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="theme-color" content="#071120">
    <title>Reset password · Home Automation</title>
    <link rel="stylesheet" href="style.css">
</head>
<body class="login-page">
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
    <main class="shell">
        <section class="showcase" aria-label="Home Automation overview">
            <header class="brand">
                <a class="brand__link" href="dashboard.php" aria-label="Go to dashboard">
                    <span class="brand__mark" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none"><path d="M3.5 10.8 12 3.5l8.5 7.3v8.1a1.6 1.6 0 0 1-1.6 1.6H5.1a1.6 1.6 0 0 1-1.6-1.6v-8.1Z" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/><path d="M9.2 20.5v-6.2h5.6v6.2" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/></svg></span>
                    <span class="brand__name">Home<span>Automation</span></span>
                </a>
            </header>
            <div class="showcase__content">
                <p class="eyebrow">Account recovery</p>
                <h1>Choose a new password.</h1>
                <p class="lede">Set a strong password to secure your account.</p>
            </div>
            <footer class="showcase__footer"><span>Private by design.</span><span>Encrypted end to end.</span></footer>
        </section>
        <section class="auth-panel">
            <div class="auth-card">
                <?php if ($success): ?>
                    <div class="success-state">
                        <span class="success-state__icon" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none"><path d="m5 12.5 4.3 4.3L19 7" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg></span>
                        <p class="eyebrow">Password updated</p>
                        <h2>You're ready to sign in.</h2>
                        <p class="auth-card__subtitle">Your password has been reset successfully.</p>
                        <div class="success-state__actions"><a class="button" href="login.php">Sign in</a></div>
                    </div>
                <?php else: ?>
                    <header class="auth-card__header">
                        <p class="eyebrow">Reset password</p>
                        <h2>Set a new password</h2>
                        <p class="auth-card__subtitle">Enter and confirm your new password.</p>
                    </header>
                    <?php if ($errorMessage !== ''): ?>
                        <div class="alert" role="alert"><span><?= $errorMessage ?></span></div>
                    <?php endif; ?>
                    <?php if ($resetRow): ?>
                        <form class="login-form" method="post" action="<?= $formAction ?>" novalidate>
                            <input type="hidden" name="csrf_token" value="<?= $csrfToken ?>">
                            <input type="hidden" name="token" value="<?= $escapedToken ?>">
                            <div class="field">
                                <input id="password" name="password" type="password" placeholder=" " autocomplete="new-password" required>
                                <label for="password">New password</label>
                                <svg class="field__icon" viewBox="0 0 24 24" fill="none" aria-hidden="true"><rect x="4.5" y="10" width="15" height="10" rx="2.5" stroke="currentColor" stroke-width="1.6"/><path d="M8 10V7.5a4 4 0 0 1 8 0V10" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>
                                <button class="password-toggle" type="button" data-password-toggle="password" aria-label="Show password" aria-controls="password"><svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M2.5 12S6 6.2 12 6.2 21.5 12 21.5 12 18 17.8 12 17.8 2.5 12 2.5 12Z" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/><circle cx="12" cy="12" r="2.8" stroke="currentColor" stroke-width="1.6"/></svg></button>
                            </div>
                            <div class="field">
                                <input id="confirm_password" name="confirm_password" type="password" placeholder=" " autocomplete="new-password" required>
                                <label for="confirm_password">Confirm new password</label>
                                <svg class="field__icon" viewBox="0 0 24 24" fill="none" aria-hidden="true"><rect x="4.5" y="10" width="15" height="10" rx="2.5" stroke="currentColor" stroke-width="1.6"/><path d="M8 10V7.5a4 4 0 0 1 8 0V10" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>
                                <button class="password-toggle" type="button" data-password-toggle="confirm_password" aria-label="Show password" aria-controls="confirm_password"><svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M2.5 12S6 6.2 12 6.2 21.5 12 21.5 12 18 17.8 12 17.8 2.5 12 2.5 12Z" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/><circle cx="12" cy="12" r="2.8" stroke="currentColor" stroke-width="1.6"/></svg></button>
                            </div>
                            <button class="button" type="submit"><span>Reset password</span></button>
                        </form>
                    <?php else: ?>
                        <p class="auth-switch"><a class="text-link" href="forgot-password.php">Request a new reset link</a></p>
                    <?php endif; ?>
                    <p class="auth-switch"><a class="text-link" href="login.php">Back to sign in</a></p>
                <?php endif; ?>
            </div>
            <footer class="auth-footer"><span>© <?= date('Y') ?> Home Automation</span><span>Secure access</span></footer>
        </section>
    </main>
    <script>
        (() => {
            const loader = document.getElementById('page-loader');
            if (!loader) return;
            const hide = () => loader.classList.add('is-hidden');
            if (document.readyState === 'complete') { hide(); }
            else { window.addEventListener('load', hide, { once: true }); }
            window.addEventListener('pageshow', hide);
        })();
        document.querySelectorAll('[data-password-toggle]').forEach((button) => {
            button.addEventListener('click', () => {
                const input = document.getElementById(button.dataset.passwordToggle);
                const isPassword = input.type === 'password';
                input.type = isPassword ? 'text' : 'password';
                button.setAttribute('aria-label', isPassword ? 'Hide password' : 'Show password');
                button.classList.toggle('is-visible', isPassword);
            });
        });
    </script>
</body>
</html>
