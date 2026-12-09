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

if (!empty($_SESSION['admin']) && is_array($_SESSION['admin'])) {
    header('Location: admin.php');
    exit;
}

if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

$errors = [];
$email = '';

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
    $submittedToken = isset($_POST['csrf_token']) && is_string($_POST['csrf_token']) ? $_POST['csrf_token'] : '';

    if (!hash_equals($_SESSION['csrf_token'], $submittedToken)) {
        $errors[] = 'Your session expired. Please try again.';
    }

    $email = isset($_POST['email']) && is_string($_POST['email']) ? trim($_POST['email']) : '';
    $password = isset($_POST['password']) && is_string($_POST['password']) ? $_POST['password'] : '';

    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $errors[] = 'Enter a valid admin email address.';
    }

    if ($password === '') {
        $errors[] = 'Enter your admin password.';
    }

    if (!$errors) {
        try {
            $pdo = ha_db();
            $stmt = $pdo->prepare('SELECT id, email, password_hash FROM admins WHERE email = :email LIMIT 1');
            $stmt->execute(['email' => strtolower($email)]);
            $admin = $stmt->fetch();

            if ($admin && password_verify($password, (string) $admin['password_hash'])) {
                session_regenerate_id(true);
                $_SESSION['admin'] = [
                    'id' => (int) $admin['id'],
                    'email' => (string) $admin['email'],
                ];

                header('Location: admin.php');
                exit;
            }

            $errors[] = 'Those admin credentials do not match our records.';
        } catch (Throwable $e) {
            error_log('[admin-login] ' . $e->getMessage());
            $errors[] = 'Could not sign in right now. Please try again.';
        }
    }
}

$errorMessage = $errors ? ha_escape($errors[0]) : '';
$escapedEmail = ha_escape($email);
$csrfToken = ha_escape((string) $_SESSION['csrf_token']);
$formAction = ha_escape($_SERVER['PHP_SELF'] ?? 'admin-login.php');
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="theme-color" content="#071120">
    <title>Admin sign in · Home Automation</title>
    <link rel="stylesheet" href="style.css">
</head>
<body class="admin-login-page">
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

    <main class="admin-login">
        <a class="admin-login__brand" href="admin-login.php" aria-label="Admin console">
            <span class="brand__mark" aria-hidden="true">
                <svg viewBox="0 0 24 24" fill="none">
                    <path d="M3.5 10.8 12 3.5l8.5 7.3v8.1a1.6 1.6 0 0 1-1.6 1.6H5.1a1.6 1.6 0 0 1-1.6-1.6v-8.1Z" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/>
                    <path d="M9.2 20.5v-6.2h5.6v6.2" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/>
                </svg>
            </span>
            <span class="brand__name">Home<span>Automation</span></span>
        </a>

        <section class="admin-login__card" aria-labelledby="admin-login-title">
            <span class="admin-login__badge">Administrator</span>
            <h1 id="admin-login-title">Admin sign in</h1>
            <p class="admin-login__sub">This console is restricted to administrators only.</p>

            <?php if ($errorMessage !== ''): ?>
                <div class="alert" role="alert">
                    <svg viewBox="0 0 24 24" fill="none" aria-hidden="true">
                        <circle cx="12" cy="12" r="9" stroke="currentColor" stroke-width="1.6"/>
                        <path d="M12 7.5v5.2M12 16.2h.01" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/>
                    </svg>
                    <span><?= $errorMessage ?></span>
                </div>
            <?php endif; ?>

            <form class="login-form" method="post" action="<?= $formAction ?>" autocomplete="off" novalidate>
                <input type="hidden" name="csrf_token" value="<?= $csrfToken ?>">

                <div class="field">
                    <input id="email" name="email" type="email" placeholder=" " autocomplete="off" spellcheck="false" required value="<?= $escapedEmail ?>">
                    <label for="email">Admin email address</label>
                    <svg class="field__icon" viewBox="0 0 24 24" fill="none" aria-hidden="true">
                        <rect x="3" y="5" width="18" height="14" rx="2.5" stroke="currentColor" stroke-width="1.6"/>
                        <path d="m4 7 8 6 8-6" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/>
                    </svg>
                </div>

                <div class="field">
                    <input id="password" name="password" type="password" placeholder=" " autocomplete="new-password" required>
                    <label for="password">Admin password</label>
                    <svg class="field__icon" viewBox="0 0 24 24" fill="none" aria-hidden="true">
                        <rect x="4.5" y="10" width="15" height="10" rx="2.5" stroke="currentColor" stroke-width="1.6"/>
                        <path d="M8 10V7.5a4 4 0 0 1 8 0V10" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/>
                        <circle cx="12" cy="15" r="1.2" fill="currentColor"/>
                    </svg>
                    <button class="password-toggle" type="button" data-password-toggle="password" aria-label="Show password" aria-controls="password">
                        <svg viewBox="0 0 24 24" fill="none" aria-hidden="true">
                            <path d="M2.5 12S6 6.2 12 6.2 21.5 12 21.5 12 18 17.8 12 17.8 2.5 12 2.5 12Z" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/>
                            <circle cx="12" cy="12" r="2.8" stroke="currentColor" stroke-width="1.6"/>
                        </svg>
                    </button>
                </div>

                <button class="button" type="submit">
                    <span>Sign in to console</span>
                    <svg viewBox="0 0 24 24" fill="none" aria-hidden="true">
                        <path d="M5 12h13M13 6l6 6-6 6" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>
                    </svg>
                </button>
            </form>
        </section>

        <footer class="admin-login__footer">
            <span>© <?= date('Y') ?> Home Automation</span>
            <span>Restricted access</span>
        </footer>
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
