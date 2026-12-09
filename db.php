<?php
declare(strict_types=1);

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

    $host = ha_env('TIDB_HOST');
    $port = ha_env('TIDB_PORT', '4000');
    $db = ha_env('TIDB_DATABASE');
    $user = ha_env('TIDB_USER');
    $password = ha_env('TIDB_PASSWORD');
    $sslCa = ha_env('TIDB_SSL_CA');
    $sslVerify = ha_env('TIDB_SSL_VERIFY', '1') !== '0';

    if ($host === '' || $db === '' || $user === '') {
        throw new RuntimeException('Database is not configured. Set TIDB_HOST, TIDB_DATABASE, TIDB_USER, and TIDB_PASSWORD in .env.');
    }

    $dsn = sprintf('mysql:host=%s;port=%s;dbname=%s;charset=utf8mb4', $host, $port, $db);
    $options = [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES => false,
    ];

    $caPath = '';
    if ($sslCa !== '') {
        $caPath = $sslCa;
        if (!preg_match('/^[A-Za-z]:\\\\|^\//', $caPath)) {
            $caPath = __DIR__ . DIRECTORY_SEPARATOR . $caPath;
        }
    } else {
        $iniCa = ini_get('openssl.cafile');
        if (is_string($iniCa) && $iniCa !== '' && is_file($iniCa)) {
            $caPath = $iniCa;
        } else {
            $defaultCert = ini_get('curl.cainfo');
            if (is_string($defaultCert) && $defaultCert !== '' && is_file($defaultCert)) {
                $caPath = $defaultCert;
            }
        }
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
    return $pdo;
}
