<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Database;

use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** Database migration & seeder security: hardcoded/plaintext passwords in migrations and interpolated DB::unprepared(). */
final class DestructiveMigrations extends DatabaseCheck
{
    private const PLAINTEXT_PASSWORD = '/[\'"]password[\'"]\s*=>\s*[\'"]([^\'"]{3,})[\'"]/i';

    private const WEAK_HASHED_IN_MIGRATION = '/[\'"]password[\'"]\s*=>\s*(?:Hash::make|bcrypt|password_hash)\s*\(\s*[\'"](password|admin|admin123|123456|12345678|secret|qwerty|letmein|root|test)[\'"]/i';

    public function run(Context $context): array
    {
        $out = [];

        foreach ($context->files->list(['database/migrations'], ['.php']) as $file) {
            $masked = $context->files->phpLines($file);
            $raw = $context->files->lines($file);
            foreach ($masked as $i => $line) {
                $ln = $i + 1;
                $code = $raw[$i] ?? $line;

                if (preg_match(self::WEAK_HASHED_IN_MIGRATION, $line) === 1) {
                    $out[] = $this->finding(
                        Severity::High,
                        'A database migration creates a user with a weak hardcoded password: migrations run in production.',
                        'Never hardcode default passwords in migrations; generate a random password or use a CLI command/password reset flow.',
                        $file,
                        $ln,
                        $code,
                    );
                } elseif (preg_match(self::PLAINTEXT_PASSWORD, $line, $m) === 1 && ! $this->looksHashed($m[1])) {
                    $out[] = $this->finding(
                        Severity::High,
                        'A database migration writes a plaintext password literal directly into the database.',
                        'Hash passwords with Hash::make() and avoid seeding hardcoded credentials inside production migrations.',
                        $file,
                        $ln,
                        $code,
                    );
                }

                if (preg_match('/\bDB::unprepared\s*\(\s*(?:"[^"]*\{?\$\w[^"]*"|[^,)]*?\.\s*\$\w)/', $line) === 1) {
                    $out[] = $this->finding(
                        Severity::Medium,
                        'DB::unprepared() in a migration interpolates a variable into SQL.',
                        'Use static DDL strings or parameterised DB::statement() calls.',
                        $file,
                        $ln,
                        $code,
                    );
                }
            }
        }

        foreach ($context->files->list(['database/seeders'], ['.php']) as $file) {
            $masked = $context->files->phpLines($file);
            $raw = $context->files->lines($file);
            foreach ($masked as $i => $line) {
                if (preg_match(self::PLAINTEXT_PASSWORD, $line, $m) === 1 && ! $this->looksHashed($m[1])) {
                    $out[] = $this->finding(
                        Severity::Low,
                        'A database seeder assigns a plaintext password string without Hash::make()/bcrypt().',
                        'Hash passwords via Hash::make() (or rely on the model\'s \'hashed\' cast) and never run default-password seeders in production.',
                        $file,
                        $i + 1,
                        $raw[$i] ?? $line,
                    );
                }
            }
        }

        return $out;
    }

    private function looksHashed(string $value): bool
    {
        return preg_match('/^\$(?:2[ayb]|argon2i|argon2id)\$/', $value) === 1;
    }
}
