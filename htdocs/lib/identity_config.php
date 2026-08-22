<?php
/**
 * Identity (single-auth) configuration -- APP_ENV-driven, matching the
 * current convention used by marktuttlemd/mdproductivity (not the older
 * local.marker-based convention some earlier sites like mensioxml still
 * use). single-auth-mariadb enforces TLS for every connection, local
 * Docker-network hop included.
 */

$isRemote = (getenv('APP_ENV') ?: 'local') === 'production';

$secretsFile = __DIR__ . '/../../secrets/identity-db-config.php';
$secrets = is_file($secretsFile) ? require $secretsFile : [];
$need = function (string $key) use ($secrets) {
    $value = getenv($key) ?: ($secrets[$key] ?? null);
    if ($value === null || $value === '') {
        throw new RuntimeException("Missing required identity config: $key");
    }
    return $value;
};

if ($isRemote) {
    define('IDENTITY_DB_HOST', $need('IDENTITY_DB_HOST'));
    define('IDENTITY_DB_PORT', (int) $need('IDENTITY_DB_PORT'));
    define('IDENTITY_DB_NAME', $need('IDENTITY_DB_NAME'));
    define('IDENTITY_DB_USER', $need('IDENTITY_DB_USER'));
    define('IDENTITY_DB_PASS', $need('IDENTITY_DB_PASSWORD'));
    define('IDENTITY_DB_SSL_CA', '/var/www/secrets/single-auth-ca.pem');
} else {
    define('IDENTITY_DB_HOST', getenv('IDENTITY_DB_HOST') ?: 'single-auth-mariadb');
    define('IDENTITY_DB_PORT', (int) (getenv('IDENTITY_DB_PORT') ?: 3306));
    define('IDENTITY_DB_NAME', getenv('IDENTITY_DB_NAME') ?: 'single_auth');
    define('IDENTITY_DB_USER', getenv('IDENTITY_DB_USER') ?: 'root');
    define('IDENTITY_DB_PASS', getenv('IDENTITY_DB_PASSWORD') ?: 'ChangeThisRootPassword');
    // No real local dev harness for this site yet -- placeholder path
    // only, matches every other site's resolution of this same question
    // (e.g. marktuttlemd's/mdproductivity's identity_config.php).
    define('IDENTITY_DB_SSL_CA', '/etc/single-auth-ca-local-placeholder.pem');
}
define('IDENTITY_COOKIE_DOMAIN', '.marktuttle.dev');
define('IDENTITY_COOKIE_SECURE', $isRemote);
