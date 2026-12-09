<?php
declare(strict_types=1);

// Apache has no directory listing at "/" and there is no index.html, so a bare
// visit returned 403 Forbidden. Send people to the app instead.
if (session_status() !== PHP_SESSION_ACTIVE) {
    session_start();
}

if (isset($_SESSION['user']) && is_array($_SESSION['user'])) {
    header('Location: dashboard.php');
    exit;
}

header('Location: login.php');
exit;
