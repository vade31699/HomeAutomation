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
$email = '';
$success = false;
$resetLink = '';

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
    $submittedToken = isset($_POST['csrf_token']) && is_string($_POST['csrf_token']) ? $_POST['csrf_token'] : '';
    if (!hash_equals($_SESSION['csrf_token'], $submittedToken)) {
        $errors[] = 'Your session expired. Please try again.';
    }

    $email = isset($_POST['email']) && is_string($_POST['email']) ? trim($_POST['email']) : '';
    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $errors[] = 'Enter a valid email address.';
    }

    if (!$errors) {
        try {
            $pdo = ha_db();
            $stmt = $pdo->prepare('SELECT id FROM users WHERE email = :email LIMIT 1');
            $stmt->execute(['email' => strtolower($email)]);
            $user = $stmt->fetch();
            if ($user) {
                $token = bin2hex(random_bytes(32));
                $tokenHash = hash('sha256', $token);
                $expiresAt = (new DateTimeImmutable('+1 hour'))->format('Y-m-d H:i:s');
                $pdo->prepare('DELETE FROM password_resets WHERE user_id = :user_id OR expires_at < NOW() OR used_at IS NOT NULL')->execute(['user_id' => (int) $user['id']]);
                $pdo->prepare('INSERT INTO password_resets (user_id, token_hash, expires_at) VALUES (:user_id, :token_hash, :expires_at)')
                    ->execute(['user_id' => (int) $user['id'], 'token_hash' => $tokenHash, 'expires_at' => $expiresAt]);
                $base = rtrim(dirname($_SERVER['SCRIPT_NAME'] ?? ''), '/\\');
                $resetLink = ($base === '' ? '' : $base) . '/reset-password.php?token=' . urlencode($token);
            }
            $success = true;
        } catch (Throwable $e) {
            error_log('[forgot-password] ' . $e->getMessage());
            $errors[] = 'Could not process your request right now. Please try again.';
        }
    }
}

$errorMessage = $errors ? ha_escape($errors[0]) : '';
$escapedEmail = ha_escape($email);
$csrfToken = ha_escape((string) $_SESSION['csrf_token']);
$formAction = ha_escape($_SERVER['PHP_SELF'] ?? 'forgot-password.php');
$escapedResetLink = ha_escape($resetLink);
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="theme-color" content="#071120">
    <title>Forgot password · Home Automation</title>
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
                <h1>Reset your password safely.</h1>
                <p class="lede">We’ll help you get back into your home control center.</p>
            </div>
            <footer class="showcase__footer"><span>Private by design.</span><span>Encrypted end to end.</span></footer>
        </section>
        <section class="auth-panel">
            <div class="auth-card">
                <?php if ($success): ?>
                    <div class="success-state">
                        <span class="success-state__icon" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none"><path d="m5 12.5 4.3 4.3L19 7" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg></span>
                        <p class="eyebrow">Check your email</p>
                        <h2>Reset link ready</h2>
                        <p class="auth-card__subtitle">If an account exists for <strong><?= $escapedEmail ?></strong>, a reset link was generated.</p>
                        <?php if ($resetLink !== ''): ?>
                            <div class="alert alert--info" style="margin-top:16px;">
                                <span>Dev reset link: <a class="text-link" href="<?= $escapedResetLink ?>"><?= $escapedResetLink ?></a></span>
                            </div>
                        <?php endif; ?>
                        <div class="success-state__actions">
                            <a class="button" href="login.php">Back to sign in</a>
                        </div>
                    </div>
                <?php else: ?>
                    <header class="auth-card__header">
                        <p class="eyebrow">Forgot password</p>
                        <h2>Reset your password</h2>
                        <p class="auth-card__subtitle">Enter your email and we’ll create a password reset link.</p>
                    </header>
                    <?php if ($errorMessage !== ''): ?>
                        <div class="alert" role="alert"><span><?= $errorMessage ?></span></div>
                    <?php endif; ?>
                    <form class="login-form" method="post" action="<?= $formAction ?>" novalidate>
                        <input type="hidden" name="csrf_token" value="<?= $csrfToken ?>">
                        <div class="field">
                            <input id="email" name="email" type="email" placeholder=" " autocomplete="username" spellcheck="false" required value="<?= $escapedEmail ?>">
                            <label for="email">Email address</label>
                            <svg class="field__icon" viewBox="0 0 24 24" fill="none" aria-hidden="true"><rect x="3" y="5" width="18" height="14" rx="2.5" stroke="currentColor" stroke-width="1.6"/><path d="m4 7 8 6 8-6" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/></svg>
                        </div>
                        <button class="button" type="submit"><span>Send reset link</span></button>
                        <p class="auth-switch"><a class="text-link" href="login.php">Back to sign in</a></p>
                    </form>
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
    </script>
</body>
</html>
