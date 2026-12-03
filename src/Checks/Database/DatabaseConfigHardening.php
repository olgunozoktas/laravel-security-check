<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Database;

use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;
use PDO;

/** Database connection hardening: TLS in production, non-root credentials, strict SQL mode, safe PDO options and SQLite path. */
final class DatabaseConfigHardening extends DatabaseCheck
{
    private const SUPERUSERS = ['root', 'postgres', 'sa', 'admin', 'superuser'];

    private const LOCAL_HOSTS = ['', 'localhost', '127.0.0.1', '::1', 'mysql', 'mariadb', 'postgres', 'pgsql', 'db', 'database', 'host.docker.internal'];

    public function applies(Context $context): bool
    {
        return is_array($context->config('database.connections'));
    }

    public function run(Context $context): array
    {
        $connections = (array) $context->config('database.connections', []);
        $defaultName = (string) $context->config('database.default', '');
        $publicRoot = rtrim($context->base(), '/').'/public';
        $out = [];

        foreach ($connections as $name => $conn) {
            if (! is_array($conn)) {
                continue;
            }
            $driver = strtolower((string) ($conn['driver'] ?? ''));
            $isDefault = ($name === $defaultName);

            // SQLite file inside public/ is dangerous regardless of whether it is default.
            if ($driver === 'sqlite') {
                $dbPath = (string) ($conn['database'] ?? '');
                if ($dbPath !== '' && $dbPath !== ':memory:' && (str_starts_with($dbPath, $publicRoot.'/') || preg_match('/(^|\/)public\/.+\.sqlite/i', $dbPath) === 1)) {
                    $out[] = $this->finding(
                        Severity::High,
                        "SQLite connection \"$name\" points inside public/ ($dbPath): anyone can download the entire database.",
                        'Move the SQLite database file into database/ or storage/ outside public/.',
                        'config/database.php',
                    );
                }

                continue;
            }

            // Inspect dangerous PDO options on every connection that sets them explicitly.
            $options = is_array($conn['options'] ?? null) ? $conn['options'] : [];
            if (($options[PDO::ATTR_EMULATE_PREPARES] ?? false) === true) {
                $out[] = $this->finding(
                    Severity::High,
                    "Database connection \"$name\" enables PDO::ATTR_EMULATE_PREPARES: emulated prepares weaken SQL injection protection and allow multi-statement smuggling on older drivers.",
                    'Set PDO::ATTR_EMULATE_PREPARES => false (or omit it to use native prepared statements).',
                    'config/database.php',
                );
            }
            $multiKey = defined('PDO::MYSQL_ATTR_MULTI_STATEMENTS') ? constant('PDO::MYSQL_ATTR_MULTI_STATEMENTS') : 1013;
            if (($options[$multiKey] ?? false) === true) {
                $out[] = $this->finding(
                    Severity::High,
                    "Database connection \"$name\" enables PDO::MYSQL_ATTR_MULTI_STATEMENTS: any SQL injection becomes stacked-query execution.",
                    'Remove PDO::MYSQL_ATTR_MULTI_STATEMENTS => true from config/database.php.',
                    'config/database.php',
                );
            }
            $infileKey = defined('PDO::MYSQL_ATTR_LOCAL_INFILE') ? constant('PDO::MYSQL_ATTR_LOCAL_INFILE') : 1001;
            if (($options[$infileKey] ?? false) === true) {
                $out[] = $this->finding(
                    Severity::High,
                    "Database connection \"$name\" enables PDO::MYSQL_ATTR_LOCAL_INFILE: a compromised or rogue database server can read arbitrary files from the PHP server.",
                    'Disable PDO::MYSQL_ATTR_LOCAL_INFILE unless strictly required for a dedicated import worker.',
                    'config/database.php',
                );
            }

            if (! $isDefault) {
                continue;
            }

            if (in_array($driver, ['mysql', 'mariadb'], true) && array_key_exists('strict', $conn) && $conn['strict'] === false) {
                $out[] = $this->finding(
                    Severity::Low,
                    "Database connection \"$name\" has strict mode disabled: MySQL silently truncates oversized values, which can bypass uniqueness or auth checks.",
                    'Set \'strict\' => true in config/database.php.',
                    'config/database.php',
                );
            }

            if (! $context->production() || ! in_array($driver, ['mysql', 'mariadb', 'pgsql', 'sqlsrv'], true)) {
                continue;
            }

            $password = (string) ($conn['password'] ?? '');
            if ($password === '' && empty($conn['unix_socket'])) {
                $out[] = $this->finding(
                    Severity::High,
                    "Default production database connection \"$name\" has an empty password.",
                    'Set a strong DB_PASSWORD in production .env and use a dedicated least-privilege database user.',
                    'config/database.php',
                );
            }

            $user = strtolower((string) ($conn['username'] ?? ''));
            if (in_array($user, self::SUPERUSERS, true)) {
                $out[] = $this->finding(
                    Severity::Medium,
                    "Production database connection \"$name\" connects as privileged superuser \"$user\".",
                    'Create a dedicated application database user granted only the privileges needed on its database.',
                    'config/database.php',
                );
            }

            $host = is_array($conn['host'] ?? null) ? (string) ($conn['host'][0] ?? '') : (string) ($conn['host'] ?? '');
            $isRemote = $host !== '' && empty($conn['unix_socket']) && ! in_array(strtolower($host), self::LOCAL_HOSTS, true);
            if ($isRemote) {
                if ($driver === 'pgsql') {
                    $ssl = strtolower((string) ($conn['sslmode'] ?? 'prefer'));
                    if (in_array($ssl, ['', 'disable', 'allow', 'prefer'], true)) {
                        $out[] = $this->finding(
                            Severity::Medium,
                            "Production PostgreSQL connection \"$name\" to remote host \"$host\" uses sslmode=\"{$ssl}\": database traffic is not guaranteed encrypted/verified.",
                            'Set DB_SSLMODE=require or verify-full in production.',
                            'config/database.php',
                        );
                    }
                } elseif (in_array($driver, ['mysql', 'mariadb'], true)) {
                    $sslCaKey = defined('PDO::MYSQL_ATTR_SSL_CA') ? constant('PDO::MYSQL_ATTR_SSL_CA') : 1009;
                    if (empty($options[$sslCaKey]) && empty($conn['sslmode'])) {
                        $out[] = $this->finding(
                            Severity::Medium,
                            "Production MySQL connection \"$name\" to remote host \"$host\" has no SSL CA configured.",
                            'Configure MYSQL_ATTR_SSL_CA in config/database.php so database traffic uses TLS.',
                            'config/database.php',
                        );
                    }
                }
            }
        }

        return $out;
    }
}
