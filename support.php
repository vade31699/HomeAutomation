<?php
declare(strict_types=1);

function ha_support_ensure_schema(PDO $pdo): void
{
    static $done = false;
    if ($done) {
        return;
    }

    try {
        $pdo->exec(
            'CREATE TABLE IF NOT EXISTS support_threads (
                id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
                user_id BIGINT UNSIGNED NOT NULL,
                subject VARCHAR(160) NOT NULL,
                status VARCHAR(16) NOT NULL DEFAULT \'open\',
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
                KEY idx_support_threads_user (user_id, updated_at),
                CONSTRAINT fk_support_threads_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            )'
        );
        $pdo->exec(
            'CREATE TABLE IF NOT EXISTS support_messages (
                id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
                thread_id BIGINT UNSIGNED NOT NULL,
                user_id BIGINT UNSIGNED NOT NULL,
                sender VARCHAR(10) NOT NULL,
                admin_id BIGINT UNSIGNED NULL,
                admin_email VARCHAR(255) NULL,
                body TEXT NOT NULL,
                read_by_admin TINYINT(1) NOT NULL DEFAULT 0,
                read_by_user TINYINT(1) NOT NULL DEFAULT 0,
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                KEY idx_support_messages_thread (thread_id, created_at),
                KEY idx_support_messages_user_read (user_id, read_by_user),
                CONSTRAINT fk_support_messages_thread FOREIGN KEY (thread_id) REFERENCES support_threads(id) ON DELETE CASCADE,
                CONSTRAINT fk_support_messages_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            )'
        );
        $done = true;
    } catch (Throwable $e) {
        error_log('[support:schema] ' . $e->getMessage());
    }
}

function ha_support_add_message(PDO $pdo, int $threadId, int $userId, string $sender, string $body, ?int $adminId = null, string $adminEmail = ''): void
{
    $isAdmin = $sender === 'admin';
    $stmt = $pdo->prepare(
        'INSERT INTO support_messages (thread_id, user_id, sender, admin_id, admin_email, body, read_by_admin, read_by_user)
         VALUES (:thread_id, :user_id, :sender, :admin_id, :admin_email, :body, :read_by_admin, :read_by_user)'
    );
    $stmt->execute([
        'thread_id' => $threadId,
        'user_id' => $userId,
        'sender' => $isAdmin ? 'admin' : 'user',
        'admin_id' => $isAdmin ? $adminId : null,
        'admin_email' => $isAdmin ? $adminEmail : null,
        'body' => $body,
        'read_by_admin' => $isAdmin ? 1 : 0,
        'read_by_user' => $isAdmin ? 0 : 1,
    ]);

    $pdo->prepare('UPDATE support_threads SET updated_at = CURRENT_TIMESTAMP, status = \'open\' WHERE id = :id')
        ->execute(['id' => $threadId]);
}

function ha_support_create_thread(PDO $pdo, int $userId, string $subject, string $body): int
{
    $pdo->beginTransaction();
    try {
        $stmt = $pdo->prepare('INSERT INTO support_threads (user_id, subject) VALUES (:user_id, :subject)');
        $stmt->execute(['user_id' => $userId, 'subject' => $subject]);
        $threadId = (int) $pdo->lastInsertId();
        ha_support_add_message($pdo, $threadId, $userId, 'user', $body);
        $pdo->commit();
        return $threadId;
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        throw $e;
    }
}

function ha_support_threads_for_user(PDO $pdo, int $userId): array
{
    $stmt = $pdo->prepare(
        'SELECT t.id, t.subject, t.status, t.created_at, t.updated_at,
                (SELECT COUNT(*) FROM support_messages m WHERE m.thread_id = t.id) AS message_count,
                (SELECT COUNT(*) FROM support_messages m WHERE m.thread_id = t.id AND m.sender = \'admin\' AND m.read_by_user = 0) AS unread,
                (SELECT m.body FROM support_messages m WHERE m.thread_id = t.id ORDER BY m.id DESC LIMIT 1) AS last_body,
                (SELECT m.sender FROM support_messages m WHERE m.thread_id = t.id ORDER BY m.id DESC LIMIT 1) AS last_sender,
                (SELECT m.created_at FROM support_messages m WHERE m.thread_id = t.id ORDER BY m.id DESC LIMIT 1) AS last_at
         FROM support_threads t
         WHERE t.user_id = :user_id
         ORDER BY t.updated_at DESC, t.id DESC'
    );
    $stmt->execute(['user_id' => $userId]);
    return $stmt->fetchAll();
}

function ha_support_thread(PDO $pdo, int $threadId, ?int $userId = null): ?array
{
    $sql = 'SELECT t.id, t.user_id, t.subject, t.status, t.created_at, t.updated_at,
                   u.first_name, u.last_name, u.email
            FROM support_threads t
            INNER JOIN users u ON u.id = t.user_id
            WHERE t.id = :id';
    $params = ['id' => $threadId];
    if ($userId !== null) {
        $sql .= ' AND t.user_id = :user_id';
        $params['user_id'] = $userId;
    }
    $sql .= ' LIMIT 1';

    $stmt = $pdo->prepare($sql);
    $stmt->execute($params);
    $row = $stmt->fetch();
    return $row ?: null;
}

function ha_support_messages(PDO $pdo, int $threadId): array
{
    $stmt = $pdo->prepare('SELECT id, thread_id, sender, admin_email, body, created_at FROM support_messages WHERE thread_id = :id ORDER BY created_at ASC, id ASC');
    $stmt->execute(['id' => $threadId]);
    return $stmt->fetchAll();
}

function ha_support_mark_read(PDO $pdo, int $threadId, string $reader, ?int $userId = null): void
{
    if ($reader === 'admin') {
        $pdo->prepare('UPDATE support_messages SET read_by_admin = 1 WHERE thread_id = :id AND sender = \'user\' AND read_by_admin = 0')
            ->execute(['id' => $threadId]);
        return;
    }

    $sql = 'UPDATE support_messages SET read_by_user = 1 WHERE thread_id = :id AND sender = \'admin\' AND read_by_user = 0';
    $params = ['id' => $threadId];
    if ($userId !== null) {
        $sql .= ' AND user_id = :user_id';
        $params['user_id'] = $userId;
    }
    $pdo->prepare($sql)->execute($params);
}

function ha_support_mark_all_read_for_user(PDO $pdo, int $userId): void
{
    $pdo->prepare('UPDATE support_messages SET read_by_user = 1 WHERE user_id = :user_id AND sender = \'admin\' AND read_by_user = 0')
        ->execute(['user_id' => $userId]);
}

function ha_support_user_unread_count(PDO $pdo, int $userId): int
{
    $stmt = $pdo->prepare('SELECT COUNT(*) FROM support_messages WHERE user_id = :user_id AND sender = \'admin\' AND read_by_user = 0');
    $stmt->execute(['user_id' => $userId]);
    return (int) $stmt->fetchColumn();
}

function ha_support_admin_unread_count(PDO $pdo): int
{
    return (int) $pdo->query('SELECT COUNT(*) FROM support_messages WHERE sender = \'user\' AND read_by_admin = 0')->fetchColumn();
}

function ha_support_admin_threads(PDO $pdo, ?int $userId = null): array
{
    $sql = 'SELECT t.id, t.subject, t.status, t.created_at, t.updated_at,
                   u.id AS user_id, u.first_name, u.last_name, u.email,
                   (SELECT COUNT(*) FROM support_messages m WHERE m.thread_id = t.id) AS message_count,
                   (SELECT COUNT(*) FROM support_messages m WHERE m.thread_id = t.id AND m.sender = \'user\' AND m.read_by_admin = 0) AS unread,
                   (SELECT m.body FROM support_messages m WHERE m.thread_id = t.id ORDER BY m.id DESC LIMIT 1) AS last_body,
                   (SELECT m.sender FROM support_messages m WHERE m.thread_id = t.id ORDER BY m.id DESC LIMIT 1) AS last_sender,
                   (SELECT m.created_at FROM support_messages m WHERE m.thread_id = t.id ORDER BY m.id DESC LIMIT 1) AS last_at
            FROM support_threads t
            INNER JOIN users u ON u.id = t.user_id';
    $params = [];
    if ($userId !== null) {
        $sql .= ' WHERE t.user_id = :user_id';
        $params['user_id'] = $userId;
    }
    $sql .= ' ORDER BY t.updated_at DESC, t.id DESC';

    $stmt = $pdo->prepare($sql);
    $stmt->execute($params);
    return $stmt->fetchAll();
}

function ha_support_user_display_name(array $thread): string
{
    $name = trim((string) ($thread['first_name'] ?? '') . ' ' . (string) ($thread['last_name'] ?? ''));
    return $name !== '' ? $name : (string) ($thread['email'] ?? 'Account');
}

function ha_support_format_time(string $value): string
{
    $ts = strtotime($value);
    return $ts !== false ? date('M j, Y \a\t g:i A', $ts) : $value;
}
