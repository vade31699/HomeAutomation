CREATE TABLE IF NOT EXISTS users (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    first_name VARCHAR(100) NOT NULL,
    last_name VARCHAR(100) NOT NULL,
    mobile_number VARCHAR(20) NOT NULL,
    email VARCHAR(255) NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uk_users_email (email)
);

CREATE TABLE IF NOT EXISTS account_notes (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id BIGINT UNSIGNED NOT NULL,
    admin_id BIGINT UNSIGNED NULL,
    admin_email VARCHAR(255) NOT NULL,
    note TEXT NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_account_notes_user (user_id, created_at),
    CONSTRAINT fk_account_notes_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS support_threads (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id BIGINT UNSIGNED NOT NULL,
    subject VARCHAR(160) NOT NULL,
    status VARCHAR(16) NOT NULL DEFAULT 'open',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    KEY idx_support_threads_user (user_id, updated_at),
    CONSTRAINT fk_support_threads_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS support_messages (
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
);

CREATE TABLE IF NOT EXISTS device_codes (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    code VARCHAR(16) NOT NULL,
    channels TINYINT UNSIGNED NOT NULL,
    user_id BIGINT UNSIGNED NULL,
    claimed_at DATETIME NULL,
    api_key VARCHAR(64) NULL DEFAULT NULL,
    last_seen DATETIME NULL DEFAULT NULL,
    wifi_ssid VARCHAR(64) NULL DEFAULT NULL,
    ip_address VARCHAR(45) NULL DEFAULT NULL,
    wifi_rssi SMALLINT NULL DEFAULT NULL,
    wifi_enabled TINYINT(1) NOT NULL DEFAULT 1,
    wifi_mode VARCHAR(16) NULL DEFAULT NULL,
    status_at DATETIME NULL DEFAULT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uk_device_codes_code (code),
    UNIQUE KEY uk_device_codes_user (user_id),
    CONSTRAINT fk_device_codes_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS device_commands (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    device_code_id BIGINT UNSIGNED NOT NULL,
    command VARCHAR(32) NOT NULL,
    payload TEXT NULL,
    status ENUM('pending', 'delivered', 'done', 'failed', 'expired') NOT NULL DEFAULT 'pending',
    result VARCHAR(255) NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    delivered_at DATETIME NULL,
    completed_at DATETIME NULL,
    expires_at DATETIME NULL,
    INDEX idx_device_commands_pending (device_code_id, status, id),
    CONSTRAINT fk_device_commands_code FOREIGN KEY (device_code_id) REFERENCES device_codes(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS password_resets (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id BIGINT UNSIGNED NOT NULL,
    token_hash CHAR(64) NOT NULL,
    expires_at DATETIME NOT NULL,
    used_at DATETIME NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_password_resets_user_id (user_id),
    INDEX idx_password_resets_token_hash (token_hash),
    CONSTRAINT fk_password_resets_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS devices (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id BIGINT UNSIGNED NOT NULL,
    channel TINYINT UNSIGNED NOT NULL,
    name VARCHAR(120) NOT NULL,
    is_on TINYINT(1) NOT NULL DEFAULT 0,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uk_devices_user_channel (user_id, channel),
    INDEX idx_devices_user_id (user_id),
    CONSTRAINT fk_devices_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS quick_actions (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id BIGINT UNSIGNED NOT NULL,
    name VARCHAR(60) NOT NULL,
    icon VARCHAR(16) NOT NULL DEFAULT '⚡',
    sort_order INT NOT NULL DEFAULT 0,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_quick_actions_user_id (user_id),
    CONSTRAINT fk_quick_actions_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS quick_action_devices (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    quick_action_id BIGINT UNSIGNED NOT NULL,
    device_id BIGINT UNSIGNED NOT NULL,
    target_state TINYINT(1) NOT NULL DEFAULT 0,
    UNIQUE KEY uk_qad_action_device (quick_action_id, device_id),
    INDEX idx_qad_device_id (device_id),
    CONSTRAINT fk_qad_action FOREIGN KEY (quick_action_id) REFERENCES quick_actions(id) ON DELETE CASCADE,
    CONSTRAINT fk_qad_device FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS device_timers (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id BIGINT UNSIGNED NOT NULL,
    device_id BIGINT UNSIGNED NOT NULL,
    name VARCHAR(60) NOT NULL DEFAULT '',
    schedule_type VARCHAR(10) NOT NULL DEFAULT 'daily',
    days_mask TINYINT UNSIGNED NOT NULL DEFAULT 127,
    start_time TIME NULL,
    end_time TIME NULL,
    timezone VARCHAR(64) NOT NULL DEFAULT 'Asia/Manila',
    all_day TINYINT(1) NOT NULL DEFAULT 0,
    enabled TINYINT(1) NOT NULL DEFAULT 1,
    last_applied_slot VARCHAR(64) NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_device_timers_user_enabled (user_id, enabled),
    INDEX idx_device_timers_device (device_id),
    CONSTRAINT fk_device_timers_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    CONSTRAINT fk_device_timers_device FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE
);

-- Admin console accounts.
CREATE TABLE IF NOT EXISTS admins (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    email VARCHAR(255) NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uk_admins_email (email)
);

-- Seed the default administrator. ON DUPLICATE KEY keeps any email/password set from the console.
INSERT INTO admins (id, email, password_hash) VALUES
    (1, 'dvidad31699@gmail.com', '$2y$10$1ru0/Fhz5H.YJOu3.5F.DO1Pg8EllcJbc66UWpFWQb2SI2ycSSeVa')
ON DUPLICATE KEY UPDATE password_hash = password_hash;

-- Device codes are created from the admin console (admin.php), not seeded here.
