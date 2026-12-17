<?php
declare(strict_types=1);

function ha_timer_timezone_default(): string
{
    return defined('HA_APP_TIMEZONE') ? (string) HA_APP_TIMEZONE : 'Asia/Manila';
}

function ha_timer_valid_timezone(string $timezone): bool
{
    static $valid = null;
    if ($valid === null) {
        $valid = array_flip(DateTimeZone::listIdentifiers());
    }
    return isset($valid[$timezone]);
}

function ha_timer_normalize_timezone(string $timezone): string
{
    $timezone = trim($timezone);
    if ($timezone === '' || $timezone === '__DEVICE__' || !ha_timer_valid_timezone($timezone)) {
        return ha_timer_timezone_default();
    }
    return $timezone;
}

function ha_timer_timezone(array $timer): DateTimeZone
{
    return new DateTimeZone(ha_timer_normalize_timezone((string) ($timer['timezone'] ?? '')));
}

function ha_timer_ensure_timezone_column(PDO $pdo): bool
{
    static $supported = null;
    if ($supported !== null) return $supported;

    try {
        $stmt = $pdo->prepare(
            'SELECT COUNT(*) FROM information_schema.columns
             WHERE table_schema = DATABASE() AND table_name = :table AND column_name = :column'
        );
        $stmt->execute(['table' => 'device_timers', 'column' => 'timezone']);
        if ((int) $stmt->fetchColumn() === 0) {
            $pdo->exec("ALTER TABLE device_timers ADD COLUMN timezone VARCHAR(64) NOT NULL DEFAULT 'Asia/Manila'");
        }
        $supported = true;
    } catch (Throwable $e) {
        error_log('[timers:timezone-column] ' . $e->getMessage());
        $supported = false;
    }

    return $supported;
}

function ha_timer_timezone_options(string $selected): array
{
    $options = [
        'Asia/Manila' => 'Philippine Time (UTC+8)',
        '__DEVICE__' => 'This device time zone',
        'UTC' => 'UTC',
    ];
    $selected = trim($selected);
    if ($selected !== '' && !isset($options[$selected]) && ha_timer_valid_timezone($selected)) {
        $options[$selected] = 'Saved: ' . $selected;
    }
    return $options;
}

function ha_timer_days_mask(array $days): int
{
    $mask = 0;
    foreach ($days as $day) {
        $d = ctype_digit((string) $day) ? (int) $day : -1;
        if ($d >= 0 && $d <= 6) $mask |= (1 << $d);
    }
    return $mask & 127;
}

function ha_timer_days_from_mask(int $mask): array
{
    $out = [];
    for ($i = 0; $i <= 6; $i++) {
        if (($mask & (1 << $i)) !== 0) $out[] = $i;
    }
    return $out;
}

function ha_timer_day_matches(int $mask, DateTimeImmutable $dt): bool
{
    $dow = (int) $dt->format('w');
    return ($mask & (1 << $dow)) !== 0;
}

function ha_timer_window_state(array $timer, DateTimeImmutable $now): array
{
    $timezone = ha_timer_normalize_timezone((string) ($timer['timezone'] ?? ''));
    $now = $now->setTimezone(ha_timer_timezone($timer));
    $allDay = (int) ($timer['all_day'] ?? 0) === 1;
    $mask = (int) ($timer['days_mask'] ?? 127);
    $start = (string) ($timer['start_time'] ?? '');
    $end = (string) ($timer['end_time'] ?? '');
    $base = ['active' => false, 'desired' => null, 'slot' => null];

    if ($allDay) {
        if (ha_timer_day_matches($mask, $now)) {
            return ['active' => true, 'desired' => 1, 'slot' => 'all:' . $timezone . ':' . $now->format('Y-m-d')];
        }
        if (ha_timer_day_matches($mask, $now->modify('-1 day'))) {
            return ['active' => false, 'desired' => 0, 'slot' => 'off-all:' . $timezone . ':' . $now->format('Y-m-d')];
        }
        return $base;
    }

    if (!preg_match('/^\d{2}:\d{2}(:\d{2})?$/', $start) || !preg_match('/^\d{2}:\d{2}(:\d{2})?$/', $end)) {
        return $base;
    }
    $start = substr($start, 0, 5);
    $end = substr($end, 0, 5);
    $today = $now->format('Y-m-d');
    $yesterday = $now->modify('-1 day')->format('Y-m-d');
    $nowMin = (int) $now->format('H') * 60 + (int) $now->format('i');
    $sMin = ((int) substr($start, 0, 2)) * 60 + (int) substr($start, 3, 2);
    $eMin = ((int) substr($end, 0, 2)) * 60 + (int) substr($end, 3, 2);

    if ($start === $end) return $base;

    if ($sMin < $eMin) {
        if (ha_timer_day_matches($mask, $now) && $nowMin >= $sMin && $nowMin < $eMin) {
            return ['active' => true, 'desired' => 1, 'slot' => 'on:' . $timezone . ':' . $today . ':' . $start];
        }
        if (ha_timer_day_matches($mask, $now) && $nowMin >= $eMin) {
            return ['active' => false, 'desired' => 0, 'slot' => 'off:' . $timezone . ':' . $today . ':' . $end];
        }
        return $base;
    }

    $activeTodayStart = ha_timer_day_matches($mask, $now) && $nowMin >= $sMin;
    $activeYesterdayStart = ha_timer_day_matches($mask, $now->modify('-1 day')) && $nowMin < $eMin;
    if ($activeTodayStart || $activeYesterdayStart) {
        $slotDay = $activeTodayStart ? $today : $yesterday;
        return ['active' => true, 'desired' => 1, 'slot' => 'on:' . $timezone . ':' . $slotDay . ':' . $start];
    }
    if (ha_timer_day_matches($mask, $now->modify('-1 day')) && $nowMin >= $eMin) {
        return ['active' => false, 'desired' => 0, 'slot' => 'off:' . $timezone . ':' . $yesterday . ':' . $end];
    }
    return $base;
}

function ha_apply_due_timers(PDO $pdo, int $userId, ?DateTimeImmutable $now = null): array
{
    $now = $now ?: new DateTimeImmutable('now', new DateTimeZone(ha_timer_timezone_default()));
    $changes = [];
    $hasTimezone = ha_timer_ensure_timezone_column($pdo);
    $columns = 'id, device_id, days_mask, start_time, end_time, all_day, enabled, last_applied_slot';
    if ($hasTimezone) $columns .= ', timezone';
    $stmt = $pdo->prepare('SELECT ' . $columns . ' FROM device_timers WHERE user_id = :user_id AND enabled = 1 ORDER BY id ASC');
    $stmt->execute(['user_id' => $userId]);
    $timers = $stmt->fetchAll();
    if (!$timers) return [];

    $updDevice = $pdo->prepare('UPDATE devices SET is_on = :is_on WHERE id = :id AND user_id = :user_id');
    $updTimer = $pdo->prepare('UPDATE device_timers SET last_applied_slot = :slot WHERE id = :id AND user_id = :user_id');
    $getDevice = $pdo->prepare('SELECT is_on FROM devices WHERE id = :id AND user_id = :user_id LIMIT 1');

    foreach ($timers as $timer) {
        $state = ha_timer_window_state($timer, $now);
        if ($state['desired'] === null || $state['slot'] === null) continue;
        $slot = (string) $state['slot'];
        if ((string) ($timer['last_applied_slot'] ?? '') === $slot) continue;
        $deviceId = (int) $timer['device_id'];
        $desired = (int) $state['desired'] === 1 ? 1 : 0;

        $getDevice->execute(['id' => $deviceId, 'user_id' => $userId]);
        $row = $getDevice->fetch();
        if (!$row) {
            $updTimer->execute(['slot' => $slot, 'id' => (int) $timer['id'], 'user_id' => $userId]);
            continue;
        }
        $current = (int) $row['is_on'] === 1 ? 1 : 0;
        if ($current !== $desired) {
            $updDevice->execute(['is_on' => $desired, 'id' => $deviceId, 'user_id' => $userId]);
        }
        $updTimer->execute(['slot' => $slot, 'id' => (int) $timer['id'], 'user_id' => $userId]);
        $changes[$deviceId] = ['id' => $deviceId, 'is_on' => $desired];
    }

    return array_values($changes);
}

function ha_timer_summary(array $timer): string
{
    $allDay = (int) ($timer['all_day'] ?? 0) === 1;
    $mask = (int) ($timer['days_mask'] ?? 127);
    $days = $mask === 127 ? 'Daily' : implode(', ', array_map(static fn($d) => ['Sun','Mon','Tue','Wed','Thu','Fri','Sat'][$d] ?? (string)$d, ha_timer_days_from_mask($mask)));
    $timezone = ha_timer_normalize_timezone((string) ($timer['timezone'] ?? ''));
    $timezoneLabel = $timezone === 'Asia/Manila' ? 'PH time' : $timezone;
    if ($allDay) return $days . ' - Whole day (' . $timezoneLabel . ')';
    $start = substr((string) ($timer['start_time'] ?? ''), 0, 5);
    $end = substr((string) ($timer['end_time'] ?? ''), 0, 5);
    return $days . ' - ' . $start . ' to ' . $end . ' (' . $timezoneLabel . ')';
}
