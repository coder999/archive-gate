<?php
require_once __DIR__ . '/lib/auth.php';

// Fail CLOSED, not open: if single-auth-mariadb is unreachable or the
// query throws for any reason, deny access with a clean 503 rather than
// let an uncaught PHP fatal (which could leak stack trace / DB host
// details via display_errors) reach the browser, and rather than treat
// "we couldn't check" as "allowed". This is the explicit, accepted
// trade-off from this plan's spec: the whole archive becomes
// unreachable if the identity DB has an incident, instead of silently
// bypassing the gate.
try {
    start_session();
    $user = current_user();
} catch (Throwable $e) {
    http_response_code(503);
    header('Content-Type: text/plain');
    echo 'Archive temporarily unavailable (identity service unreachable).';
    exit;
}

if ($user !== null) {
    http_response_code(200);
    exit;
}

// Not logged in -- redirect to the real login page, preserving the
// original request as an absolute URL so login.php can send the
// browser back to exactly what it originally asked for. Traefik's
// forwardAuth middleware sets these headers on every request it sends
// here, reflecting the ORIGINAL client request (not this request to
// verify.php itself).
$proto = $_SERVER['HTTP_X_FORWARDED_PROTO'] ?? 'https';
$host  = $_SERVER['HTTP_X_FORWARDED_HOST'] ?? '';
$uri   = $_SERVER['HTTP_X_FORWARDED_URI'] ?? '/';

if ($host === '' || !preg_match('/^[a-z0-9.-]+\.marktuttle\.dev$/', $host)) {
    // Defensive fallback -- should never happen in practice (Traefik
    // always sets these for a forwardAuth call), but never construct an
    // open redirect from an unexpected host value.
    header('Location: https://login.marktuttle.dev/login.php');
    exit;
}

$originalUrl = $proto . '://' . $host . $uri;
header('Location: https://login.marktuttle.dev/login.php?return=' . urlencode($originalUrl));
http_response_code(302);
exit;
