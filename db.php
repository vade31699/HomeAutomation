<?php
declare(strict_types=1);

const HA_APP_TIMEZONE = 'Asia/Manila';

date_default_timezone_set(HA_APP_TIMEZONE);

function ha_load_env(string $path): void
{
    if (!is_file($path) || !is_readable($path)) {
        return;
    }

    $lines = file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
    if ($lines === false) {
        return;
    }

    foreach ($lines as $line) {
        $line = trim($line);
        if ($line === '' || str_starts_with($line, '#')) {
            continue;
        }
        $parts = explode('=', $line, 2);
        if (count($parts) !== 2) {
            continue;
        }
        $key = trim($parts[0]);
        $value = trim($parts[1]);
        if ($key === '') {
            continue;
        }
        if (
            (str_starts_with($value, '"') && str_ends_with($value, '"'))
            || (str_starts_with($value, "'") && str_ends_with($value, "'"))
        ) {
            $value = substr($value, 1, -1);
        }
        if (getenv($key) === false && !isset($_ENV[$key])) {
            putenv($key . '=' . $value);
            $_ENV[$key] = $value;
            $_SERVER[$key] = $value;
        }
    }
}

function ha_env(string $key, string $default = ''): string
{
    $value = getenv($key);
    if ($value !== false && $value !== '') {
        return $value;
    }
    if (isset($_ENV[$key]) && is_string($_ENV[$key]) && $_ENV[$key] !== '') {
        return $_ENV[$key];
    }
    return $default;
}

function ha_db(): PDO
{
    static $pdo = null;
    if ($pdo instanceof PDO) {
        return $pdo;
    }

    ha_load_env(__DIR__ . DIRECTORY_SEPARATOR . '.env');

    // Accept two naming styles so a host's env vars work whether they were
    // entered as TIDB_* (this project's .env) or DB_* (used by hosting panels).
    $env = static function (array $keys, string $default = ''): string {
        foreach ($keys as $key) {
            $value = ha_env($key);
            if ($value !== '') {
                return $value;
            }
        }
        return $default;
    };

    $host = $env(['TIDB_HOST', 'DB_HOST']);
    $port = $env(['TIDB_PORT', 'DB_PORT'], '4000');
    $db = $env(['TIDB_DATABASE', 'TIDB_NAME', 'TIDB_DB', 'DB_NAME', 'DB_DATABASE']);
    $user = $env(['TIDB_USER', 'DB_USER']);
    $password = $env(['TIDB_PASSWORD', 'TIDB_PASS', 'DB_PASS', 'DB_PASSWORD']);
    $sslCa = $env(['TIDB_SSL_CA', 'DB_SSL_CA']);
    $sslVerify = $env(['TIDB_SSL_VERIFY', 'DB_SSL_VERIFY'], '1') !== '0';

    if ($host === '' || $db === '' || $user === '') {
        throw new RuntimeException('Database is not configured. Set TIDB_HOST/TIDB_DATABASE/TIDB_USER/TIDB_PASSWORD (or DB_HOST/DB_NAME/DB_USER/DB_PASS) in the environment or .env.');
    }

    $dsn = sprintf('mysql:host=%s;port=%s;dbname=%s;charset=utf8mb4', $host, $port, $db);
    $options = [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES => false,
        PDO::ATTR_TIMEOUT => 5,
    ];

    // Only use a CA file that really exists on this machine. A path left over
    // from another computer (for example C:\wamp64\... in a host's env vars)
    // would otherwise make every single connection fail.
    $caCandidates = [];
    if ($sslCa !== '') {
        $caCandidates[] = preg_match('/^[A-Za-z]:\\\\|^\//', $sslCa)
            ? $sslCa
            : __DIR__ . DIRECTORY_SEPARATOR . $sslCa;
    }
    $caCandidates[] = __DIR__ . DIRECTORY_SEPARATOR . 'isrgrootx1.pem';
    $iniCa = ini_get('openssl.cafile');
    if (is_string($iniCa) && $iniCa !== '') {
        $caCandidates[] = $iniCa;
    }
    $iniCurl = ini_get('curl.cainfo');
    if (is_string($iniCurl) && $iniCurl !== '') {
        $caCandidates[] = $iniCurl;
    }
    $caCandidates[] = '/etc/ssl/certs/ca-certificates.crt';
    $caCandidates[] = '/etc/pki/tls/certs/ca-bundle.crt';
    $caCandidates[] = '/etc/ssl/cert.pem';

    $caPath = '';
    foreach ($caCandidates as $candidate) {
        if ($candidate !== '' && is_file($candidate) && is_readable($candidate)) {
            $caPath = $candidate;
            break;
        }
    }

    if ($sslCa !== '' && $caPath !== $caCandidates[0]) {
        error_log('[db:ssl] the configured SSL CA path is not a readable file here, ignoring it and falling back to "' . ($caPath !== '' ? $caPath : 'no CA bundle') . '"');
    }

    if ($caPath !== '') {
        $options[PDO::MYSQL_ATTR_SSL_CA] = $caPath;
        $options[PDO::MYSQL_ATTR_SSL_VERIFY_SERVER_CERT] = $sslVerify;
    } else {
        // TiDB Cloud requires TLS; if no CA bundle is found, enable TLS without server cert verification.
        $options[PDO::MYSQL_ATTR_SSL_VERIFY_SERVER_CERT] = false;
    }

    try {
        $pdo = new PDO($dsn, $user, $password, $options);
    } catch (PDOException $e) {
        if ($db !== 'test' && str_contains($e->getMessage(), 'Unknown database')) {
            $adminDsn = sprintf('mysql:host=%s;port=%s;charset=utf8mb4', $host, $port);
            $adminPdo = new PDO($adminDsn, $user, $password, $options);
            $adminPdo->exec(sprintf('CREATE DATABASE IF NOT EXISTS `%s`', str_replace('`', '``', $db)));
            $pdo = new PDO($dsn, $user, $password, $options);
        } else {
            throw $e;
        }
    }

    try {
        $pdo->exec("SET time_zone = '+08:00'");
    } catch (Throwable $e) {
        error_log('[db:timezone] ' . $e->getMessage());
    }

    return $pdo;
}
