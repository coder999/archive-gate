<?php
require_once __DIR__ . '/lib/auth.php';
header('Content-Type: text/plain');
try {
    identity_pdo()->query('SELECT 1');
    echo 'OK';
} catch (Throwable $e) {
    http_response_code(500);
    echo 'DB unreachable';
}
