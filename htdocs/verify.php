<?php
// Fail CLOSED, not open: if single-auth-mariadb is unreachable, the
// identity config can't load, or the query throws for any reason, deny
// access with a clean 503 rather than let an uncaught PHP fatal (which
// could leak stack trace / DB host details via display_errors) reach
// the browser, and rather than treat "we couldn't check" as "allowed".
// The require_once is INSIDE this try block deliberately -- a
// config-load failure (e.g. Task 4's real secrets-permission bug) must
// also fail closed with this same clean 503, not an uncaught fatal.
try {
    require_once __DIR__ . '/lib/auth.php';
    // Anonymous visitors (no session cookie at all) cannot possibly be
    // logged in -- skip start_session() entirely for them rather than
    // write a pointless session row to the shared single_auth DB on
    // every unauthenticated request (bots, scanners, sub-resource
    // fetches included).
    if (isset($_COOKIE['identity_session'])) {
        start_session();
        $user = current_user();
    } else {
        $user = null;
    }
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

// Validate $uri too -- through real Cloudflare (which passes this
// header through, and Traefik's trustedIPs then trusts it), an
// attacker-controlled X-Forwarded-Uri could otherwise be used to build
// a malformed redirect authority (e.g. "@evil.com/"). Confirmed live
// during the final review; not currently exploitable only because
// login.php's separate return-URL regex happens to also reject it --
// close it here too, at the source.
if ($uri === '' || $uri[0] !== '/') {
    $uri = '/';
}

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
