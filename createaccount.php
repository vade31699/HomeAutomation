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
$firstName = '';
$lastName = '';
$mobileNumber = '';
$email = '';
$deviceCode = '';

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
    $submittedToken = isset($_POST['csrf_token']) && is_string($_POST['csrf_token'])
        ? $_POST['csrf_token']
        : '';

    if (!hash_equals($_SESSION['csrf_token'], $submittedToken)) {
        $errors[] = 'Your session expired. Please try again.';
    }

    $firstName = isset($_POST['first_name']) && is_string($_POST['first_name']) ? trim($_POST['first_name']) : '';
    $lastName = isset($_POST['last_name']) && is_string($_POST['last_name']) ? trim($_POST['last_name']) : '';
    $mobileNumber = isset($_POST['mobile_number']) && is_string($_POST['mobile_number']) ? trim($_POST['mobile_number']) : '';
    $email = isset($_POST['email']) && is_string($_POST['email']) ? trim($_POST['email']) : '';
    $deviceCode = isset($_POST['device_code']) && is_string($_POST['device_code']) ? trim($_POST['device_code']) : '';
    $password = isset($_POST['password']) && is_string($_POST['password']) ? $_POST['password'] : '';
    $confirmPassword = isset($_POST['confirm_password']) && is_string($_POST['confirm_password']) ? $_POST['confirm_password'] : '';

    if ($firstName === '') {
        $errors[] = 'Enter your first name.';
    }

    if ($lastName === '') {
        $errors[] = 'Enter your last name.';
    }

    $normalizedMobile = preg_replace('/[\s\-()]+/', '', $mobileNumber) ?? '';
    if ($normalizedMobile === '' || !preg_match('/^\+?[0-9]{7,15}$/', $normalizedMobile)) {
        $errors[] = 'Enter a valid mobile number.';
    } else {
        $mobileNumber = $normalizedMobile;
    }

    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $errors[] = 'Enter a valid email address.';
    }

    $normalizedDeviceCode = strtoupper(preg_replace('/[^A-Za-z0-9]/', '', $deviceCode) ?? '');
    if ($normalizedDeviceCode === '' || strlen($normalizedDeviceCode) > 16) {
        $errors[] = 'Enter a valid Homeautomation device code. Your account is not created without one.';
    }

    $passwordProblems = [];
    if (strlen($password) < 8) {
        $passwordProblems[] = 'at least 8 characters';
    }
    if (!preg_match('/[A-Z]/', $password)) {
        $passwordProblems[] = 'one uppercase letter';
    }
    if (!preg_match('/[a-z]/', $password)) {
        $passwordProblems[] = 'one lowercase letter';
    }
    if (!preg_match('/[0-9]/', $password)) {
        $passwordProblems[] = 'one number';
    }
    if (!preg_match('/[-_!@]/', $password)) {
        $passwordProblems[] = 'one special character (- _ ! @)';
    }
    if ($passwordProblems) {
        $errors[] = 'Password needs ' . implode(', ', $passwordProblems) . '.';
    }

    if ($password !== $confirmPassword) {
        $errors[] = 'Passwords do not match.';
    }

    if (!$errors) {
        $pdo = null;
        try {
            $pdo = ha_db();
            $pdo->beginTransaction();

            $stmt = $pdo->prepare('SELECT id, user_id FROM device_codes WHERE code = :code LIMIT 1');
            $stmt->execute(['code' => $normalizedDeviceCode]);
            $deviceCodeRow = $stmt->fetch();

            if (!$deviceCodeRow) {
                $pdo->rollBack();
                $errors[] = 'That Homeautomation device code was not found. Check the label on your relay board.';
            } elseif ($deviceCodeRow['user_id'] !== null) {
                $pdo->rollBack();
                $errors[] = 'That device code is already linked to another account.';
            } else {
                $stmt = $pdo->prepare(
                    'INSERT INTO users (first_name, last_name, mobile_number, email, password_hash)
                     VALUES (:first_name, :last_name, :mobile_number, :email, :password_hash)'
                );
                $stmt->execute([
                    'first_name' => $firstName,
                    'last_name' => $lastName,
                    'mobile_number' => $mobileNumber,
                    'email' => strtolower($email),
                    'password_hash' => password_hash($password, PASSWORD_DEFAULT),
                ]);
                $newUserId = (int) $pdo->lastInsertId();

                $claim = $pdo->prepare('UPDATE device_codes SET user_id = :user_id, claimed_at = NOW() WHERE id = :id AND user_id IS NULL');
                $claim->execute(['user_id' => $newUserId, 'id' => (int) $deviceCodeRow['id']]);

                if ($claim->rowCount() !== 1) {
                    $pdo->rollBack();
                    $errors[] = 'That device code was just linked to another account. Please try a different code.';
                } else {
                    $pdo->commit();

                    // The account owns a relay already, so it can go straight to the dashboard.
                    session_regenerate_id(true);
                    $_SESSION['user'] = [
                        'id' => $newUserId,
                        'email' => strtolower($email),
                        'name' => trim($firstName . ' ' . $lastName),
                    ];

                    header('Location: dashboard.php');
                    exit;
                }
            }
        } catch (PDOException $e) {
            if ($pdo instanceof PDO && $pdo->inTransaction()) {
                $pdo->rollBack();
            }
            if ((string) ($e->errorInfo[1] ?? '') === '1062' || str_contains($e->getMessage(), 'Duplicate entry')) {
                $errors[] = 'An account with this email already exists.';
            } else {
                error_log('[createaccount] ' . $e->getMessage());
                $errors[] = 'Could not create account right now. Please try again.';
            }
        } catch (Throwable $e) {
            if ($pdo instanceof PDO && $pdo->inTransaction()) {
                $pdo->rollBack();
            }
            error_log('[createaccount] ' . $e->getMessage());
            $errors[] = 'Database is not configured yet. Please check your .env and TiDB connection.';
        }
    }
}

$errorMessage = $errors ? ha_escape($errors[0]) : '';
$escapedFirstName = ha_escape($firstName);
$escapedLastName = ha_escape($lastName);
$escapedMobile = ha_escape($mobileNumber);
$escapedEmail = ha_escape($email);
$escapedDeviceCode = ha_escape($deviceCode);
$csrfToken = ha_escape((string) $_SESSION['csrf_token']);
$formAction = ha_escape($_SERVER['PHP_SELF'] ?? 'createaccount.php');
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="description" content="Create your Home Automation account.">
    <meta name="theme-color" content="#071120">
    <title>Create account · Home Automation</title>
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
<body class="login-page create-page">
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
                <h1>Set up your connected home.</h1>
                <p class="lede">Create an account to manage lighting, climate, security, and automations from one place.</p>

                <div class="home-card" aria-hidden="true">
                    <div class="home-card__header">
                        <div>
                            <span class="home-card__eyebrow">Get started</span>
                            <strong>Personalized control</strong>
                        </div>
                        <span class="status-pill"><span></span> Ready to connect</span>
                    </div>

                    <div class="home-card__grid">
                        <article class="device-tile device-tile--featured">
                            <span class="device-tile__icon">
                                <svg viewBox="0 0 24 24" fill="none">
                                    <path d="M12 3a6 6 0 0 0-3.6 10.8c.6.5.9 1.2.9 1.9v.3h5.4v-.3c0-.7.3-1.4.9-1.9A6 6 0 0 0 12 3Z" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/>
                                    <path d="M9.3 18.5h5.4M10 21h4" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/>
                                </svg>
                            </span>
                            <span class="device-tile__label">Automation</span>
                            <strong>Smart routines</strong>
                            <span class="device-tile__meta">Personalized for you</span>
                        </article>

                        <article class="device-tile">
                            <span class="device-tile__icon">
                                <svg viewBox="0 0 24 24" fill="none">
                                    <path d="M12 3 5 6v5.4c0 4.2 2.8 7.9 7 9.6 4.2-1.7 7-5.4 7-9.6V6l-7-3Z" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/>
                                    <path d="m9.2 12.2 1.9 1.9 3.8-4" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/>
                                </svg>
                            </span>
                            <span class="device-tile__label">Security</span>
                            <strong>Protected</strong>
                            <span class="device-tile__meta">Encrypted access</span>
                        </article>

                        <article class="device-tile">
                            <span class="device-tile__icon">
                                <svg viewBox="0 0 24 24" fill="none">
                                    <path d="M10 14.8a4.8 4.8 0 1 1 6.8-6.8 4.8 4.8 0 0 1-6.8 6.8Z" stroke="currentColor" stroke-width="1.6"/>
                                    <path d="M12 3v2M12 19v2M3 12h2M19 12h2M5.6 5.6 7 7M17 17l1.4 1.4M18.4 5.6 17 7M7 17l-1.4 1.4" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/>
                                </svg>
                            </span>
                            <span class="device-tile__label">Climate</span>
                            <strong>Comfort</strong>
                            <span class="device-tile__meta">Always optimized</span>
                        </article>
                    </div>
                </div>

                <ul class="metrics" aria-label="System status">
                    <li><strong>24</strong><span>devices supported</span></li>
                    <li><strong>Fast</strong><span>simple setup</span></li>
                    <li><strong>Secure</strong><span>private by design</span></li>
                </ul>
            </div>

            <footer class="showcase__footer">
                <span>Private by design.</span>
                <span>Encrypted end to end.</span>
            </footer>
        </section>

        <section class="auth-panel">
            <div class="auth-card">
                    <header class="auth-card__header">
                        <p class="eyebrow">Get started</p>
                        <h2>Create your account</h2>
                        <p class="auth-card__subtitle">Set up your credentials to start managing your home.</p>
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

                    <form class="login-form" method="post" action="<?= $formAction ?>" novalidate>
                        <input type="hidden" name="csrf_token" value="<?= $csrfToken ?>">

                        <div class="field-row">
                            <div class="field">
                                <input id="first_name" name="first_name" type="text" placeholder=" " autocomplete="given-name" required value="<?= $escapedFirstName ?>">
                                <label for="first_name">First name</label>
                                <svg class="field__icon" viewBox="0 0 24 24" fill="none" aria-hidden="true">
                                    <circle cx="12" cy="8" r="3.2" stroke="currentColor" stroke-width="1.6"/>
                                    <path d="M4.5 19.2c0-3.2 3.1-5.7 7.5-5.7s7.5 2.5 7.5 5.7" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/>
                                </svg>
                            </div>
                            <div class="field">
                                <input id="last_name" name="last_name" type="text" placeholder=" " autocomplete="family-name" required value="<?= $escapedLastName ?>">
                                <label for="last_name">Last name</label>
                                <svg class="field__icon" viewBox="0 0 24 24" fill="none" aria-hidden="true">
                                    <circle cx="12" cy="8" r="3.2" stroke="currentColor" stroke-width="1.6"/>
                                    <path d="M4.5 19.2c0-3.2 3.1-5.7 7.5-5.7s7.5 2.5 7.5 5.7" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/>
                                </svg>
                            </div>
                        </div>

                        <div class="field">
                            <input id="mobile_number" name="mobile_number" type="tel" placeholder=" " autocomplete="tel" inputmode="tel" required value="<?= $escapedMobile ?>">
                            <label for="mobile_number">Mobile number</label>
                            <svg class="field__icon" viewBox="0 0 24 24" fill="none" aria-hidden="true">
                                <rect x="6.5" y="3.5" width="11" height="17" rx="2.2" stroke="currentColor" stroke-width="1.6"/>
                                <path d="M9.5 6.5h5M10.5 17.5h3" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/>
                            </svg>
                        </div>

                        <div class="field">
                            <input id="email" name="email" type="email" placeholder=" " autocomplete="username" spellcheck="false" required value="<?= $escapedEmail ?>">
                            <label for="email">Email address</label>
                            <svg class="field__icon" viewBox="0 0 24 24" fill="none" aria-hidden="true">
                                <rect x="3" y="5" width="18" height="14" rx="2.5" stroke="currentColor" stroke-width="1.6"/>
                                <path d="m4 7 8 6 8-6" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/>
                            </svg>
                        </div>

                        <div class="field">
                            <input id="device_code" name="device_code" type="text" placeholder=" " autocomplete="off" spellcheck="false" class="device-code-input" required value="<?= $escapedDeviceCode ?>">
                            <label for="device_code">Homeautomation device code</label>
                            <svg class="field__icon" viewBox="0 0 24 24" fill="none" aria-hidden="true">
                                <rect x="6" y="6" width="12" height="12" rx="2.4" stroke="currentColor" stroke-width="1.6"/>
                                <path d="M9.5 3.5V6M14.5 3.5V6M9.5 18v2.5M14.5 18v2.5M3.5 9.5H6M3.5 14.5H6M18 9.5h2.5M18 14.5h2.5" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/>
                            </svg>
                        </div>

                        <div class="field">
                            <input id="password" name="password" type="password" placeholder=" " autocomplete="new-password" required>
                            <label for="password">Password</label>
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

                        <div class="password-strength" id="password-strength" data-strength="0" hidden>
                            <div class="password-strength__bars" aria-hidden="true">
                                <span></span><span></span><span></span><span></span>
                            </div>
                            <p class="password-strength__label" role="status" aria-live="polite">Strength: <strong data-strength-label>Very weak</strong></p>
                            <p class="password-strength__hint">Use 8+ characters with uppercase, lowercase, a number, and one of <code>- _ ! @</code>.</p>
                        </div>

                        <div class="field">
                            <input id="confirm_password" name="confirm_password" type="password" placeholder=" " autocomplete="new-password" required>
                            <label for="confirm_password">Confirm password</label>
                            <svg class="field__icon" viewBox="0 0 24 24" fill="none" aria-hidden="true">
                                <rect x="4.5" y="10" width="15" height="10" rx="2.5" stroke="currentColor" stroke-width="1.6"/>
                                <path d="M8 10V7.5a4 4 0 0 1 8 0V10" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/>
                                <circle cx="12" cy="15" r="1.2" fill="currentColor"/>
                            </svg>
                            <button class="password-toggle" type="button" data-password-toggle="confirm_password" aria-label="Show password" aria-controls="confirm_password">
                                <svg viewBox="0 0 24 24" fill="none" aria-hidden="true">
                                    <path d="M2.5 12S6 6.2 12 6.2 21.5 12 21.5 12 18 17.8 12 17.8 2.5 12 2.5 12Z" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/>
                                    <circle cx="12" cy="12" r="2.8" stroke="currentColor" stroke-width="1.6"/>
                                </svg>
                            </button>
                        </div>

                        <button class="button" type="submit">
                            <span>Create account</span>
                            <svg viewBox="0 0 24 24" fill="none" aria-hidden="true">
                                <path d="M5 12h13M13 6l6 6-6 6" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>
                            </svg>
                        </button>

                        <p class="auth-switch">Already have an account? <a class="text-link" href="login.php" data-slide-nav="to-login">Sign in</a></p>
                    </form>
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
        document.querySelectorAll('.device-code-input').forEach((input) => {
            input.addEventListener('input', () => {
                const pos = input.selectionStart;
                input.value = input.value.toUpperCase();
                if (pos !== null) input.setSelectionRange(pos, pos);
            });
        });

        document.querySelectorAll('[data-password-toggle]').forEach((button) => {
            button.addEventListener('click', () => {
                const input = document.getElementById(button.dataset.passwordToggle);
                const isPassword = input.type === 'password';
                input.type = isPassword ? 'text' : 'password';
                button.setAttribute('aria-label', isPassword ? 'Hide password' : 'Show password');
                button.classList.toggle('is-visible', isPassword);
            });
        });

        (() => {
            const input = document.getElementById('password');
            const meter = document.getElementById('password-strength');
            if (!input || !meter) return;

            const label = meter.querySelector('[data-strength-label]');
            const levels = ['Very weak', 'Weak', 'Strong', 'Very strong'];

            const scorePassword = (value) => {
                let points = 0;
                if (value.length >= 8) points += 2;
                else if (value.length >= 6) points += 1;
                if (/[A-Z]/.test(value)) points += 1;
                if (/[a-z]/.test(value)) points += 1;
                if (/[0-9]/.test(value)) points += 1;
                if (/[-_!@]/.test(value)) points += 1;
                if (value.length >= 12) points += 1;
                if (value.length >= 16) points += 1;
                return points;
            };

            const updateStrength = () => {
                const value = input.value;
                if (!value) {
                    meter.hidden = true;
                    meter.dataset.strength = '0';
                    return;
                }
                meter.hidden = false;
                const points = scorePassword(value);
                const level = points <= 3 ? 0 : points <= 5 ? 1 : points <= 7 ? 2 : 3;
                meter.dataset.strength = String(level + 1);
                label.textContent = levels[level];
            };

            input.addEventListener('input', updateStrength);
            updateStrength();
        })();

        document.querySelectorAll('[data-slide-nav]').forEach((link) => {
            link.addEventListener('click', (event) => {
                if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
                event.preventDefault();
                const toLogin = link.dataset.slideNav === 'to-login';
                sessionStorage.setItem('auth-slide', toLogin ? 'from-left' : 'from-right');
                document.body.classList.add(toLogin ? 'slide-right' : 'slide-left');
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
