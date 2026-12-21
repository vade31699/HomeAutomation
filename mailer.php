<?php
declare(strict_types=1);

require_once __DIR__ . DIRECTORY_SEPARATOR . 'db.php';

function ha_send_mail(string $to, string $subject, string $text): bool
{
    $to = trim($to);
    if ($to === '' || !filter_var($to, FILTER_VALIDATE_EMAIL)) {
        return false;
    }

    ha_load_env(__DIR__ . DIRECTORY_SEPARATOR . '.env');

    $driver = strtolower(trim(ha_env('MAIL_DRIVER', '')));
    $provider = strtolower(trim(ha_env('MAIL_API_PROVIDER', ha_env('MAILER', ''))));
    $from = trim(ha_env('MAIL_FROM', ''));
    $fromName = trim(ha_env('MAIL_FROM_NAME', 'Home Automation'));
    $apiKey = trim(ha_env('MAIL_API_KEY', ha_env('BREVO_API_KEY', '')));
    $useBrevo = in_array($driver, ['brevo', 'sendinblue'], true) || in_array($provider, ['brevo', 'sendinblue'], true);

    if ($useBrevo) {
        if ($apiKey === '' || $from === '') {
            error_log('[mail] Brevo mailer is not configured (missing MAIL_API_KEY or MAIL_FROM).');
            return false;
        }

        $payload = json_encode([
            'sender' => ['name' => $fromName !== '' ? $fromName : 'Home Automation', 'email' => $from],
            'to' => [['email' => $to]],
            'subject' => $subject,
            'textContent' => $text,
        ], JSON_UNESCAPED_UNICODE);
        if (!is_string($payload)) {
            return false;
        }

        $caBundle = '';
        $caCandidates = [];
        $iniCurl = ini_get('curl.cainfo');
        $iniOpenSsl = ini_get('openssl.cafile');
        if (is_string($iniCurl) && $iniCurl !== '') $caCandidates[] = $iniCurl;
        if (is_string($iniOpenSsl) && $iniOpenSsl !== '') $caCandidates[] = $iniOpenSsl;
        $caCandidates[] = '/etc/ssl/certs/ca-certificates.crt';
        $caCandidates[] = '/etc/pki/tls/certs/ca-bundle.crt';
        $caCandidates[] = 'C:/Program Files/Git/mingw64/etc/ssl/certs/ca-bundle.crt';
        foreach ([
            'C:/wamp64/bin/php/php8.3.28/extras/ssl/cacert.pem',
            'C:/wamp64/bin/php/php8.2.13/extras/ssl/cacert.pem',
            'C:/wamp64/bin/apache/apache2.4.62.1/bin/curl-ca-bundle.crt',
        ] as $p) { $caCandidates[] = $p; }
        foreach ($caCandidates as $ca) {
            if (is_string($ca) && $ca !== '' && is_file($ca) && is_readable($ca)) { $caBundle = $ca; break; }
        }

        $status = 0;
        $body = false;
        $err = '';
        if (function_exists('curl_init')) {
            $ch = curl_init('https://api.brevo.com/v3/smtp/email');
            $opts = [
                CURLOPT_POST => true,
                CURLOPT_POSTFIELDS => $payload,
                CURLOPT_HTTPHEADER => [
                    'accept: application/json',
                    'content-type: application/json',
                    'api-key: ' . $apiKey,
                ],
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_TIMEOUT => 15,
            ];
            if ($caBundle !== '') {
                $opts[CURLOPT_CAINFO] = $caBundle;
            }
            curl_setopt_array($ch, $opts);
            $body = curl_exec($ch);
            $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
            $err = (string) curl_error($ch);
            curl_close($ch);
        } else {
            $http = [
                'method' => 'POST',
                'header' => "accept: application/json\r\ncontent-type: application/json\r\napi-key: " . $apiKey . "\r\n",
                'content' => $payload,
                'timeout' => 15,
                'ignore_errors' => true,
            ];
            $ssl = [];
            if ($caBundle !== '') {
                $ssl['cafile'] = $caBundle;
            }
            $context = stream_context_create(['http' => $http, 'ssl' => $ssl]);
            $body = @file_get_contents('https://api.brevo.com/v3/smtp/email', false, $context);
            foreach (($http_response_header ?? []) as $header) {
                if (preg_match('#^HTTP/\S+\s+(\d{3})#', $header, $m)) {
                    $status = (int) $m[1];
                }
            }
            if ($body === false) {
                $err = 'HTTP request failed';
            }
        }

        if ($body === false || $err !== '') {
            error_log('[mail] Brevo request failed: ' . $err);
            return false;
        }
        if ($status < 200 || $status >= 300) {
            error_log('[mail] Brevo send failed with status ' . $status . ' body=' . substr((string) $body, 0, 300));
            return false;
        }
        return true;
    }

    $headers = [];
    if ($from !== '') {
        $safeFromName = str_replace(["\r", "\n", '"'], '', $fromName);
        $headers[] = 'From: ' . ($safeFromName !== '' ? '"' . $safeFromName . '" <' . $from . '>' : $from);
    }
    $headers[] = 'Content-Type: text/plain; charset=UTF-8';
    return @mail($to, $subject, $text, implode("\r\n", $headers));
}
