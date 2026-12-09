<?php
declare(strict_types=1);

if (session_status() !== PHP_SESSION_ACTIVE) {
    session_start();
}

require_once __DIR__ . DIRECTORY_SEPARATOR . 'db.php';

$cookieName = 'home_automation_remember';
$secret = ha_env('HOME_AUTOMATION_SECRET', 'home-automation-demo-secret');

function ha_escape(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function ha_is_secure_request(): bool
{
    $https = $_SERVER['HTTPS'] ?? '';
    $forwarded = $_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '';

    return ($https !== '' && $https !== 'off') || $forwarded === 'https';
}

function ha_sign_remember_token(string $token, string $secret): string
{
    return hash_hmac('sha256', $token, $secret);
}

function ha_set_remember_cookie(string $name, string $secret): void
{
    $token = bin2hex(random_bytes(32));

    setcookie($name, $token . ':' . ha_sign_remember_token($token, $secret), [
        'expires' => time() + 60 * 60 * 24 * 30,
        'path' => '/',
        'secure' => ha_is_secure_request(),
        'httponly' => true,
        'samesite' => 'Lax',
    ]);
}

function ha_clear_remember_cookie(string $name): void
{
    setcookie($name, '', [
        'expires' => time() - 3600,
        'path' => '/',
        'secure' => ha_is_secure_request(),
        'httponly' => true,
        'samesite' => 'Lax',
    ]);
}

if (isset($_GET['logout'])) {
    $_SESSION = [];
    ha_clear_remember_cookie($cookieName);

    if (ini_get('session.use_cookies')) {
        $params = session_get_cookie_params();
        setcookie(session_name(), '', [
            'expires' => time() - 3600,
            'path' => $params['path'],
            'domain' => $params['domain'],
            'secure' => $params['secure'],
            'httponly' => $params['httponly'],
            'samesite' => 'Lax',
        ]);
    }

    session_destroy();
    header('Location: login.php');
    exit;
}

if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

if (!isset($_SESSION['user']) && isset($_COOKIE[$cookieName]) && is_string($_COOKIE[$cookieName])) {
    $parts = explode(':', $_COOKIE[$cookieName], 2);

    if (
        count($parts) === 2
        && $parts[0] !== ''
        && ctype_digit($parts[0])
        && hash_equals(ha_sign_remember_token($parts[0], $secret), $parts[1])
    ) {
        try {
            $pdo = ha_db();
            $stmt = $pdo->prepare('SELECT id, first_name, last_name, email FROM users WHERE id = :id LIMIT 1');
            $stmt->execute(['id' => (int) $parts[0]]);
            $user = $stmt->fetch();
            if ($user) {
                session_regenerate_id(true);
                $_SESSION['user'] = [
                    'id' => (int) $user['id'],
                    'email' => (string) $user['email'],
                    'name' => trim((string) $user['first_name'] . ' ' . (string) $user['last_name']),
                ];
            }
        } catch (Throwable $e) {
            // ignore auto-login failure
        }
    }
}

$errors = [];
$email = '';
$remember = false;

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
    $submittedToken = isset($_POST['csrf_token']) && is_string($_POST['csrf_token'])
        ? $_POST['csrf_token']
        : '';

    if (!hash_equals($_SESSION['csrf_token'], $submittedToken)) {
        $errors[] = 'Your session expired. Please try again.';
    }

    $email = isset($_POST['email']) && is_string($_POST['email']) ? trim($_POST['email']) : '';
    $password = isset($_POST['password']) && is_string($_POST['password']) ? $_POST['password'] : '';
    $remember = isset($_POST['remember']);

    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $errors[] = 'Enter a valid email address.';
    }

    if ($password === '') {
        $errors[] = 'Enter your password.';
    }

    if (!$errors) {
        try {
            $pdo = ha_db();
            $stmt = $pdo->prepare('SELECT id, first_name, last_name, email, password_hash FROM users WHERE email = :email LIMIT 1');
            $stmt->execute(['email' => strtolower($email)]);
            $user = $stmt->fetch();

            if ($user && password_verify($password, (string) $user['password_hash'])) {
                session_regenerate_id(true);
                $_SESSION['user'] = [
                    'id' => (int) $user['id'],
                    'email' => (string) $user['email'],
                    'name' => trim((string) $user['first_name'] . ' ' . (string) $user['last_name']),
                ];

                if ($remember) {
                    $token = (string) $user['id'];
                    setcookie($cookieName, $token . ':' . ha_sign_remember_token($token, $secret), [
                        'expires' => time() + 60 * 60 * 24 * 30,
                        'path' => '/',
                        'secure' => ha_is_secure_request(),
                        'httponly' => true,
                        'samesite' => 'Lax',
                    ]);
                } else {
                    ha_clear_remember_cookie($cookieName);
                }

                header('Location: dashboard.php');
                exit;
            }

            $errors[] = 'Those credentials do not match our records.';
        } catch (Throwable $e) {
            error_log('[login] ' . $e->getMessage());
            $errors[] = 'Could not sign in right now. Please try again.';
        }
    }
}

$signedIn = isset($_SESSION['user']) && is_array($_SESSION['user']);
if ($signedIn && !isset($_GET['stay'])) {
    header('Location: dashboard.php');
    exit;
}
$displayName = ha_escape((string) ($_SESSION['user']['name'] ?? ''));
$displayEmail = ha_escape((string) ($_SESSION['user']['email'] ?? ''));
$errorMessage = $errors ? ha_escape($errors[0]) : '';
$escapedEmail = ha_escape($email);
$csrfToken = ha_escape((string) $_SESSION['csrf_token']);
$formAction = ha_escape($_SERVER['PHP_SELF'] ?? 'login.php');
$hasDashboard = is_file(__DIR__ . DIRECTORY_SEPARATOR . 'dashboard.php');
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="description" content="Secure sign in to your Home Automation control center.">
    <meta name="theme-color" content="#071120">
    <title>Sign in · Home Automation</title>
    <script>
        (() => {
            const root = document.documentElement;
            const dir = sessionStorage.getItem('auth-slide');
            if (dir) {
                sessionStorage.removeItem('auth-slide');
                root.classList.add('skip-page-loader');
                root.classList.add(dir === 'from-left' ? 'enter-from-left' : 'enter-from-right');
            }
            document.addEventListener('animationend', (event) => {
                if (event.animationName === 'enter-from-right' || event.animationName === 'enter-from-left') {
                    root.classList.remove('enter-from-right', 'enter-from-left');
                }
            });
        })();
    </script>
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
                    <span class="brand__mark" aria-hidden="true">
                        <svg viewBox="0 0 24 24" fill="none">
                            <path d="M3.5 10.8 12 3.5l8.5 7.3v8.1a1.6 1.6 0 0 1-1.6 1.6H5.1a1.6 1.6 0 0 1-1.6-1.6v-8.1Z" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/>
                            <path d="M9.2 20.5v-6.2h5.6v6.2" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/>
                            <path d="M12 7.1 7.9 10.7v4.6" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/>
                        </svg>
                    </span>
                    <span class="brand__name">Home<span>Automation</span></span>
                </a>
            </header>

            <div class="showcase__content">
                <p class="eyebrow">Smart living, effortlessly controlled</p>
                <h1>Your home, beautifully connected.</h1>
                <p class="lede">Lighting, climate, security, and entertainment in one calm, intelligent place.</p>

                <div class="home-card" aria-hidden="true">
                    <div class="home-card__header">
                        <div>
                            <span class="home-card__eyebrow">Today · 8:42 PM</span>
                            <strong>Home overview</strong>
                        </div>
                        <span class="status-pill"><span></span> All systems online</span>
                    </div>

                    <div class="home-card__grid">
                        <article class="device-tile device-tile--featured">
                            <span class="device-tile__icon">
                                <svg viewBox="0 0 24 24" fill="none">
                                    <path d="M12 3a6 6 0 0 0-3.6 10.8c.6.5.9 1.2.9 1.9v.3h5.4v-.3c0-.7.3-1.4.9-1.9A6 6 0 0 0 12 3Z" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/>
                                    <path d="M9.3 18.5h5.4M10 21h4" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/>
                                </svg>
                            </span>
                            <span class="device-tile__label">Lighting</span>
                            <strong>6 rooms active</strong>
                            <span class="device-tile__meta">Warm white · 72%</span>
                        </article>

                        <article class="device-tile">
                            <span class="device-tile__icon">
                                <svg viewBox="0 0 24 24" fill="none">
                                    <path d="M10 14.8a4.8 4.8 0 1 1 6.8-6.8 4.8 4.8 0 0 1-6.8 6.8Z" stroke="currentColor" stroke-width="1.6"/>
                                    <path d="M12 3v2M12 19v2M3 12h2M19 12h2M5.6 5.6 7 7M17 17l1.4 1.4M18.4 5.6 17 7M7 17l-1.4 1.4" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/>
                                </svg>
                            </span>
                            <span class="device-tile__label">Climate</span>
                            <strong>21.5°C</strong>
                            <span class="device-tile__meta">Eco mode</span>
                        </article>

                        <article class="device-tile">
                            <span class="device-tile__icon">
                                <svg viewBox="0 0 24 24" fill="none">
                                    <path d="M12 3 5 6v5.4c0 4.2 2.8 7.9 7 9.6 4.2-1.7 7-5.4 7-9.6V6l-7-3Z" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/>
                                    <path d="m9.2 12.2 1.9 1.9 3.8-4" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/>
                                </svg>
                            </span>
                            <span class="device-tile__label">Security</span>
                            <strong>Armed</strong>
                            <span class="device-tile__meta">4 cameras active</span>
                        </article>
                    </div>
                </div>

                <ul class="metrics" aria-label="System status">
                    <li><strong>24</strong><span>devices connected</span></li>
                    <li><strong>99.9%</strong><span>uptime this month</span></li>
                    <li><strong>3</strong><span>automations running</span></li>
                </ul>
            </div>

            <footer class="showcase__footer">
                <span>Private by design.</span>
                <span>Encrypted end to end.</span>
            </footer>
        </section>

        <section class="auth-panel">
            <div class="auth-card">
                <?php if ($signedIn): ?>
                    <div class="success-state">
                        <span class="success-state__icon" aria-hidden="true">
                            <svg viewBox="0 0 24 24" fill="none">
                                <path d="m5 12.5 4.3 4.3L19 7" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
                            </svg>
                        </span>
                        <p class="eyebrow">Access granted</p>
                        <h2>Welcome back, <?= $displayName ?>.</h2>
                        <p class="auth-card__subtitle">You are signed in as <strong><?= $displayEmail ?></strong>.</p>

                        <div class="success-state__actions">
                            <?php if ($hasDashboard): ?>
                                <a class="button" href="dashboard.php">Open dashboard</a>
                            <?php endif; ?>
                            <a class="text-link" href="?logout=1">Sign out</a>
                        </div>
                    </div>
                <?php else: ?>
                    <header class="auth-card__header">
                        <p class="eyebrow">Welcome back</p>
                        <h2>Sign in to your home</h2>
                        <p class="auth-card__subtitle">Enter your credentials to access the control center.</p>
                    </header>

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
                            <input
                                id="email"
                                name="email"
                                type="email"
                                placeholder=" "
                                autocomplete="off"
                                spellcheck="false"
                                required
                                value="<?= $escapedEmail ?>"
                            >
                            <label for="email">Email address</label>
                            <svg class="field__icon" viewBox="0 0 24 24" fill="none" aria-hidden="true">
                                <rect x="3" y="5" width="18" height="14" rx="2.5" stroke="currentColor" stroke-width="1.6"/>
                                <path d="m4 7 8 6 8-6" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/>
                            </svg>
                        </div>

                        <div class="field">
                            <input
                                id="password"
                                name="password"
                                type="password"
                                placeholder=" "
                                autocomplete="new-password"
                                required
                            >
                            <label for="password">Password</label>
                            <svg class="field__icon" viewBox="0 0 24 24" fill="none" aria-hidden="true">
                                <rect x="4.5" y="10" width="15" height="10" rx="2.5" stroke="currentColor" stroke-width="1.6"/>
                                <path d="M8 10V7.5a4 4 0 0 1 8 0V10" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/>
                                <circle cx="12" cy="15" r="1.2" fill="currentColor"/>
                            </svg>
                            <button
                                class="password-toggle"
                                type="button"
                                data-password-toggle="password"
                                aria-label="Show password"
                                aria-controls="password"
                            >
                                <svg viewBox="0 0 24 24" fill="none" aria-hidden="true">
                                    <path d="M2.5 12S6 6.2 12 6.2 21.5 12 21.5 12 18 17.8 12 17.8 2.5 12 2.5 12Z" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/>
                                    <circle cx="12" cy="12" r="2.8" stroke="currentColor" stroke-width="1.6"/>
                                </svg>
                            </button>
                        </div>

                        <div class="form-row">
                            <label class="checkbox">
                                <input type="checkbox" name="remember" <?= $remember ? 'checked' : '' ?>>
                                <span class="checkbox__box" aria-hidden="true">
                                    <svg viewBox="0 0 16 16" fill="none">
                                        <path d="m3.5 8.2 3 3 6-6.2" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
                                    </svg>
                                </span>
                                <span>Remember this device</span>
                            </label>
                            <a class="text-link" href="forgot-password.php">Forgot password?</a>
                        </div>

                        <button class="button" type="submit">
                            <span>Sign in securely</span>
                            <svg viewBox="0 0 24 24" fill="none" aria-hidden="true">
                                <path d="M5 12h13M13 6l6 6-6 6" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>
                            </svg>
                        </button>

                        <p class="auth-switch">Don't have an account? <a class="text-link" href="createaccount.php" data-slide-nav="to-create">Create account</a></p>
                    </form>
                <?php endif; ?>
            </div>

            <footer class="auth-footer">
                <span>© <?= date('Y') ?> Home Automation</span>
                <span>Secure access</span>
            </footer>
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

        document.querySelectorAll('[data-slide-nav]').forEach((link) => {
            link.addEventListener('click', (event) => {
                if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
                event.preventDefault();
                const toCreate = link.dataset.slideNav === 'to-create';
                sessionStorage.setItem('auth-slide', toCreate ? 'from-right' : 'from-left');
                document.body.classList.add(toCreate ? 'slide-left' : 'slide-right');
                setTimeout(() => { window.location.href = link.href; }, 320);
            });
        });

        window.addEventListener('pageshow', (event) => {
            if (!event.persisted) return;
            document.body.classList.remove('slide-left', 'slide-right');
            document.documentElement.classList.remove('enter-from-left', 'enter-from-right', 'skip-page-loader');
        });
    </script>
</body>
</html>
