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

if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

$adminId = (int) ($_SESSION['admin']['id'] ?? 0);
$adminEmail = (string) ($_SESSION['admin']['email'] ?? '');
$csrfToken = (string) $_SESSION['csrf_token'];
$userId = isset($_GET['user_id']) ? (int) $_GET['user_id'] : 0;

$errors = [];
$notice = '';
$pdo = null;
$account = null;
$notes = [];
$supportThreads = [];
$supportThread = null;
$supportMessages = [];
$supportThreadId = isset($_GET['thread']) && ctype_digit((string) $_GET['thread']) ? (int) $_GET['thread'] : 0;
$supportUnread = 0;
$showSupportModal = isset($_GET['messages']) || $supportThreadId > 0;

try {
    $pdo = ha_db();
    ha_support_ensure_schema($pdo);
    $pdo->exec(
        'CREATE TABLE IF NOT EXISTS account_notes (
            id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
            user_id BIGINT UNSIGNED NOT NULL,
            admin_id BIGINT UNSIGNED NULL,
            admin_email VARCHAR(255) NOT NULL,
            note TEXT NOT NULL,
            created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            KEY idx_account_notes_user (user_id, created_at),
            CONSTRAINT fk_account_notes_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        )'
    );
} catch (Throwable $e) {
    error_log('[account-note] ' . $e->getMessage());
    $errors[] = 'Database connection failed.';
}

if ($pdo instanceof PDO) {
    if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
        $submittedToken = isset($_POST['csrf_token']) && is_string($_POST['csrf_token']) ? $_POST['csrf_token'] : '';
        $action = isset($_POST['action']) && is_string($_POST['action']) ? $_POST['action'] : '';

        if (!hash_equals($csrfToken, $submittedToken)) {
            $errors[] = 'Your session expired. Please try again.';
        } elseif ($action === 'add_note') {
            $noteText = isset($_POST['note']) && is_string($_POST['note']) ? trim($_POST['note']) : '';

            if ($userId <= 0) {
                $errors[] = 'This account could not be found.';
            } elseif ($noteText === '') {
                $errors[] = 'Write a note before saving.';
            } elseif (strlen($noteText) > 5000) {
                $errors[] = 'Notes can be up to 5000 characters.';
            } else {
                try {
                    $stmt = $pdo->prepare('SELECT id FROM users WHERE id = :id LIMIT 1');
                    $stmt->execute(['id' => $userId]);

                    if (!$stmt->fetch()) {
                        $errors[] = 'This account could not be found.';
                    } else {
                        $pdo->prepare(
                            'INSERT INTO account_notes (user_id, admin_id, admin_email, note) VALUES (:user_id, :admin_id, :admin_email, :note)'
                        )->execute([
                            'user_id' => $userId,
                            'admin_id' => $adminId,
                            'admin_email' => $adminEmail,
                            'note' => $noteText,
                        ]);

                        header('Location: admin-account-note.php?user_id=' . $userId . '&saved=1');
                        exit;
                    }
                } catch (Throwable $e) {
                    error_log('[account-note:save] ' . $e->getMessage());
                    $errors[] = 'Could not save the note right now. Please try again.';
                }
            }
        } elseif ($action === 'admin_reply') {
            $threadId = isset($_POST['thread_id']) && ctype_digit((string) $_POST['thread_id']) ? (int) $_POST['thread_id'] : 0;
            $body = isset($_POST['message']) && is_string($_POST['message']) ? trim($_POST['message']) : '';

            if ($userId <= 0) {
                $errors[] = 'This account could not be found.';
            } elseif ($body === '') {
                $errors[] = 'Write a reply before sending.';
            } elseif (mb_strlen($body) > 5000) {
                $errors[] = 'Replies can be up to 5000 characters.';
            } else {
                try {
                    $thread = $threadId > 0 ? ha_support_thread($pdo, $threadId, $userId) : null;

                    if (!$thread) {
                        $errors[] = 'That conversation could not be found for this account.';
                    } else {
                        ha_support_add_message($pdo, $threadId, $userId, 'admin', $body, $adminId, $adminEmail);
                        ha_support_mark_read($pdo, $threadId, 'admin');
                        header('Location: admin-account-note.php?user_id=' . $userId . '&messages=1&thread=' . $threadId . '&saved=reply');
                        exit;
                    }
                } catch (Throwable $e) {
                    error_log('[account-note:support-reply] ' . $e->getMessage());
                    $errors[] = 'Could not send the reply right now. Please try again.';
                }
            }
        }
    }

    if ($userId > 0) {
        try {
            $stmt = $pdo->prepare(
                'SELECT u.id, u.first_name, u.last_name, u.email, u.created_at, dc.code, dc.channels
                 FROM users u
                 LEFT JOIN device_codes dc ON dc.user_id = u.id
                 WHERE u.id = :id
                 LIMIT 1'
            );
            $stmt->execute(['id' => $userId]);
            $account = $stmt->fetch() ?: null;

            if ($account) {
                $stmt = $pdo->prepare(
                    'SELECT id, note, admin_email, created_at FROM account_notes WHERE user_id = :id ORDER BY created_at DESC, id DESC'
                );
                $stmt->execute(['id' => $userId]);
                $notes = $stmt->fetchAll();

                try {
                    if ($supportThreadId > 0) {
                        $supportThread = ha_support_thread($pdo, $supportThreadId, $userId);
                        if ($supportThread) {
                            ha_support_mark_read($pdo, $supportThreadId, 'admin');
                            $supportMessages = ha_support_messages($pdo, $supportThreadId);
                        } else {
                            $supportThreadId = 0;
                        }
                    }

                    $supportThreads = ha_support_admin_threads($pdo, $userId);
                    foreach ($supportThreads as $supportRow) {
                        $supportUnread += (int) ($supportRow['unread'] ?? 0);
                    }
                } catch (Throwable $e) {
                    error_log('[account-note:support-load] ' . $e->getMessage());
                    $errors[] = 'Could not load the support messages for this account.';
                }
            }
        } catch (Throwable $e) {
            error_log('[account-note:load] ' . $e->getMessage());
            $errors[] = 'Could not load this account right now.';
        }
    }

    if (isset($_GET['saved']) && $_GET['saved'] === '1') {
        $notice = 'Note saved with the admin name, date and time.';
    } elseif (isset($_GET['saved']) && $_GET['saved'] === 'reply') {
        $notice = 'Reply sent to the account holder.';
        $showSupportModal = true;
    }
}

$displayName = $account
    ? trim((string) $account['first_name'] . ' ' . (string) $account['last_name'])
    : '';
if ($displayName === '' && $account) {
    $displayName = (string) $account['email'];
}
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="theme-color" content="#071120">
    <title>Account notes · Home Automation</title>
    <link rel="stylesheet" href="style.css">
</head>
<body class="dashboard-page account-page admin-page<?= $showSupportModal ? ' qa-modal-open' : '' ?>">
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
                    <span class="admin-chip">Account notes</span>
                    <a class="text-link" href="admin.php?view=accounts">Back to accounts</a>
                </div>
            </div>
        </header>

        <main class="dash-main">
            <?php if (!$account): ?>
                <section class="dash-card">
                    <div class="dash-card__head">
                        <div><p class="eyebrow">Account notes</p><h2>Account not found</h2></div>
                    </div>
                    <div class="admin-empty">This account could not be found. It may have been removed.</div>
                    <a class="button note-back-btn" href="admin.php?view=accounts"><span>Back to accounts</span></a>
                </section>
            <?php else: ?>
                <section class="dash-hero">
                    <div>
                        <p class="eyebrow">Account notes</p>
                        <h1><?= ha_escape($displayName) ?></h1>
                        <p class="dash-hero__sub"><?= ha_escape((string) $account['email']) ?><?= $account['code'] !== null ? ' · Relay ' . ha_escape((string) $account['code']) : '' ?> · Joined <?= ha_escape(date('F j, Y', strtotime((string) $account['created_at']))) ?></p>
                    </div>
                    <div class="dash-hero__status">
                        <div class="account-hero-badges">
                            <a class="account-msg-icon" href="admin-account-note.php?user_id=<?= (int) $userId ?>&amp;messages=1" data-support-open aria-label="Messages with this account<?= $supportUnread > 0 ? ' (' . (int) $supportUnread . ' unread)' : '' ?>" title="Messages with this account">
                                <svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M3.5 6.5h17v11a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2v-11Z" stroke="currentColor" stroke-width="1.7"/><path d="m4 8 8 6 8-6" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/></svg>
                                <?php if ($supportUnread > 0): ?><span class="account-msg-icon__badge"><?= $supportUnread > 99 ? '99+' : (int) $supportUnread ?></span><?php endif; ?>
                            </a>
                            <span class="admin-pill <?= $account['code'] !== null ? 'admin-pill--ok' : 'admin-pill--pending' ?>"><?= $account['code'] !== null ? 'Relay linked' : 'No relay yet' ?></span>
                        </div>
                    </div>
                </section>

                <?php if ($errors): ?>
                    <div class="alert" role="alert"><span><?= ha_escape(implode(' ', $errors)) ?></span></div>
                <?php endif; ?>
                <?php if ($notice !== ''): ?>
                    <div class="alert alert--success" role="status"><span><?= ha_escape($notice) ?></span></div>
                <?php endif; ?>

                <div class="dash-grid note-grid">
                    <section class="dash-card" aria-label="Write a note">
                        <div class="dash-card__head">
                            <div><p class="eyebrow">New note</p><h2>Write a note</h2></div>
                        </div>
                        <form method="post" action="admin-account-note.php?user_id=<?= (int) $userId ?>" class="admin-note-form">
                            <input type="hidden" name="csrf_token" value="<?= ha_escape($csrfToken) ?>">
                            <input type="hidden" name="action" value="add_note">
                            <label class="admin-note-label" for="account-note-text">Note about this account</label>
                            <textarea class="admin-note-input" id="account-note-text" name="note" rows="7" maxlength="5000" placeholder="Add a private note about this account..." required></textarea>
                            <p class="admin-add-hint">Saved with your admin email, the date and time. Only admins can see notes. Maximum 5000 characters.</p>
                            <div class="qa-form__actions">
                                <a class="button note-cancel" href="admin.php?view=accounts"><span>Cancel</span></a>
                                <button class="button" type="submit"><span>Save note</span></button>
                            </div>
                        </form>
                    </section>

                    <section class="dash-card" aria-label="Saved notes">
                        <div class="dash-card__head">
                            <div><p class="eyebrow">History</p><h2>Saved notes</h2></div>
                            <span class="dash-badge"><?= count($notes) ?> total</span>
                        </div>
                        <?php if (!$notes): ?>
                            <div class="admin-empty">No notes yet for this account. The first note you save will appear here.</div>
                        <?php else: ?>
                            <ol class="note-list">
                                <?php foreach ($notes as $note): ?>
                                    <li class="note-item">
                                        <div class="note-item__meta">
                                            <strong><?= ha_escape((string) $note['admin_email']) ?></strong>
                                            <span><?= ha_escape(date('F j, Y \a\t g:i A', strtotime((string) $note['created_at']))) ?></span>
                                        </div>
                                        <p class="note-item__body"><?= nl2br(ha_escape((string) $note['note'])) ?></p>
                                    </li>
                                <?php endforeach; ?>
                            </ol>
                        <?php endif; ?>
                    </section>
                </div>
            <?php endif; ?>
        </main>
    </div>

    <?php if ($account): ?>
    <div class="qa-modal support-modal <?= $showSupportModal ? 'is-open' : '' ?>" id="account-support-modal" role="dialog" aria-modal="true" aria-labelledby="account-support-title" aria-hidden="<?= $showSupportModal ? 'false' : 'true' ?>">
        <div class="qa-modal__backdrop" data-support-close></div>
        <div class="qa-modal__panel support-modal__panel" role="document">
            <div class="qa-modal__head">
                <div>
                    <p class="eyebrow">Account</p>
                    <h2 id="account-support-title">Messages &amp; support</h2>
                    <p class="support-thread-sub"><?= ha_escape($displayName) ?> · <?= ha_escape((string) $account['email']) ?></p>
                </div>
                <button class="qa-modal__close" type="button" data-support-close aria-label="Close"><svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M6 6l12 12M18 6 6 18" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg></button>
            </div>

            <?php if ($errors): ?>
                <div class="alert" role="alert"><span><?= ha_escape(implode(' ', $errors)) ?></span></div>
            <?php endif; ?>
            <?php if ($notice !== ''): ?>
                <div class="alert alert--success" role="status"><span><?= ha_escape($notice) ?></span></div>
            <?php endif; ?>

            <div class="support-modal-grid">
                <section class="support-modal-pane" aria-label="Support conversations">
                    <div class="support-pane-head">
                        <div><p class="eyebrow">Conversations</p><h3>Messages</h3></div>
                        <span class="dash-badge"><?= count($supportThreads) ?> total</span>
                    </div>
                    <?php if (!$supportThreads): ?>
                        <div class="admin-empty">This account has not reported any problems yet.</div>
                    <?php else: ?>
                        <ul class="support-thread-list">
                            <?php foreach ($supportThreads as $thread): ?>
                                <?php
                                $listThreadId = (int) $thread['id'];
                                $listUnread = (int) ($thread['unread'] ?? 0);
                                $listPreview = trim((string) preg_replace('/\s+/', ' ', (string) ($thread['last_body'] ?? '')));
                                if (mb_strlen($listPreview) > 80) {
                                    $listPreview = mb_substr($listPreview, 0, 80) . '…';
                                }
                                ?>
                                <li>
                                    <a class="support-thread-link <?= $supportThreadId === $listThreadId ? 'is-active' : '' ?>" href="admin-account-note.php?user_id=<?= (int) $userId ?>&amp;messages=1&amp;thread=<?= $listThreadId ?>">
                                        <span class="support-thread-link__top">
                                            <strong><?= ha_escape((string) $thread['subject']) ?></strong>
                                            <?php if ($listUnread > 0): ?><span class="support-unread"><?= $listUnread ?></span><?php endif; ?>
                                        </span>
                                        <span class="support-thread-link__meta"><?= (string) $thread['last_sender'] === 'admin' ? 'Admin' : 'User' ?> · <?= ha_escape(ha_support_format_time((string) ($thread['last_at'] ?? $thread['updated_at']))) ?></span>
                                        <span class="support-thread-link__preview"><?= ha_escape($listPreview) ?></span>
                                    </a>
                                </li>
                            <?php endforeach; ?>
                        </ul>
                    <?php endif; ?>
                </section>

                <section class="support-modal-pane" aria-label="Support conversation">
                    <?php if (!$supportThread): ?>
                        <div class="support-pane-head">
                            <div><p class="eyebrow">Conversation</p><h3>Select a message</h3></div>
                        </div>
                        <div class="admin-empty">Choose a conversation from the list to read it and reply to this account.</div>
                    <?php else: ?>
                        <div class="support-pane-head support-head">
                            <div>
                                <p class="eyebrow">Conversation</p>
                                <h3><?= ha_escape((string) $supportThread['subject']) ?></h3>
                                <p class="support-thread-sub">Opened <?= ha_escape(ha_support_format_time((string) $supportThread['created_at'])) ?> · <?= ha_escape(ucfirst((string) $supportThread['status'])) ?></p>
                            </div>
                            <div class="support-head__actions">
                                <a class="text-link" href="admin.php?view=messages&amp;thread=<?= (int) $supportThreadId ?>" target="_blank" rel="noopener">Open in messages</a>
                            </div>
                        </div>
                        <div class="support-thread">
                            <?php foreach ($supportMessages as $msg): ?>
                                <?php $fromAdmin = (string) $msg['sender'] === 'admin'; ?>
                                <article class="support-msg <?= $fromAdmin ? 'support-msg--admin' : 'support-msg--user' ?>">
                                    <div class="support-msg__meta">
                                        <strong><?= $fromAdmin ? 'Admin' . ((string) ($msg['admin_email'] ?? '') !== '' ? ' · ' . ha_escape((string) $msg['admin_email']) : '') : ha_escape($displayName) ?></strong>
                                        <span><?= ha_escape(ha_support_format_time((string) $msg['created_at'])) ?></span>
                                    </div>
                                    <p class="support-msg__body"><?= nl2br(ha_escape((string) $msg['body'])) ?></p>
                                </article>
                            <?php endforeach; ?>
                        </div>
                        <form method="post" action="admin-account-note.php?user_id=<?= (int) $userId ?>&amp;messages=1&amp;thread=<?= (int) $supportThreadId ?>" class="support-form support-reply-form" novalidate>
                            <input type="hidden" name="csrf_token" value="<?= ha_escape($csrfToken) ?>">
                            <input type="hidden" name="action" value="admin_reply">
                            <input type="hidden" name="thread_id" value="<?= (int) $supportThreadId ?>">
                            <label class="admin-note-label" for="account-support-reply">Reply to <?= ha_escape($displayName) ?></label>
                            <textarea class="admin-note-input" id="account-support-reply" name="message" rows="4" maxlength="5000" placeholder="Write a reply about this problem..." required></textarea>
                            <button class="button" type="submit"><span>Send reply</span></button>
                        </form>
                    <?php endif; ?>
                </section>
            </div>
        </div>
    </div>
    <script>
        (() => {
            const modal = document.getElementById('account-support-modal');
            if (!modal) return;
            const open = () => {
                modal.classList.add('is-open');
                modal.setAttribute('aria-hidden', 'false');
                document.body.classList.add('qa-modal-open');
            };
            const close = () => {
                modal.classList.remove('is-open');
                modal.setAttribute('aria-hidden', 'true');
                document.body.classList.remove('qa-modal-open');
            };
            document.querySelectorAll('[data-support-open]').forEach((el) => {
                el.addEventListener('click', (event) => {
                    event.preventDefault();
                    open();
                });
            });
            modal.querySelectorAll('[data-support-close]').forEach((el) => {
                el.addEventListener('click', close);
            });
            document.addEventListener('keydown', (event) => {
                if (event.key === 'Escape' && modal.classList.contains('is-open')) close();
            });
        })();
    </script>
    <?php endif; ?>
</body>
</html>
