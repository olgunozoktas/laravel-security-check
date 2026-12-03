<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Database;

use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** Dangerous runtime database operations: DB::unprepared, disabled FK checks, bypassed global/tenant scopes, and raw SQL dumps. */
final class UnsafeDbOperations extends DatabaseCheck
{
    public function run(Context $context): array
    {
        $out = [];
        $files = $context->files->list(['app', 'routes'], ['.php']);

        foreach ($files as $file) {
            if (preg_match('/unprepared|disableForeignKeyConstraints|FOREIGN_KEY_CHECKS|foreign_keys|withoutGlobalScope|ddRawSql|enableQueryLog/i', $context->files->text($file)) !== 1) {
                continue;
            }
            $masked = $context->files->phpLines($file);
            $raw = $context->files->lines($file);

            foreach ($masked as $i => $line) {
                $ln = $i + 1;
                $code = $raw[$i] ?? $line;

                if (preg_match('/\bDB::unprepared\s*\(/', $line) === 1) {
                    $hasVar = preg_match('/\$\w+/', $line) === 1;
                    $out[] = $this->finding(
                        $hasVar ? Severity::High : Severity::Medium,
                        'DB::unprepared() runs SQL without prepared statements and allows stacked queries.',
                        'Use parameterised DB::statement() / query builder methods in application code; keep DB::unprepared() for static DDL in migrations only.',
                        $file,
                        $ln,
                        $code,
                    );
                }

                if (preg_match('/Schema::disableForeignKeyConstraints\s*\(|FOREIGN_KEY_CHECKS\s*=\s*0|PRAGMA\s+foreign_keys\s*=\s*OFF/i', $line) === 1) {
                    $out[] = $this->finding(
                        Severity::Medium,
                        'Foreign key constraints are disabled in runtime application code: this breaks referential integrity and can orphan or corrupt tenant data.',
                        'Remove foreign-key disabling from request/runtime code; delete or update rows in dependency order inside a DB::transaction().',
                        $file,
                        $ln,
                        $code,
                    );
                }

                if (preg_match('/(?:->|::)withoutGlobalScopes?\s*\(/', $line) === 1) {
                    $withRequest = preg_match('/\$request\b|request\s*\(/', $line) === 1;
                    $out[] = $this->finding(
                        $withRequest ? Severity::Medium : Severity::Low,
                        'withoutGlobalScope(s) bypasses model global scopes (such as tenant isolation or soft deletes).',
                        'Confirm the bypass is authorized and explicitly scoped (for example ->where(\'tenant_id\', $tenantId)), or remove only the specific non-tenant scope.',
                        $file,
                        $ln,
                        $code,
                    );
                }

                if (preg_match('/->ddRawSql\s*\(/', $line) === 1) {
                    $out[] = $this->finding(
                        Severity::Medium,
                        'ddRawSql() halts execution and dumps raw SQL with bound values (which can include tokens or PII).',
                        'Remove ddRawSql() before committing.',
                        $file,
                        $ln,
                        $code,
                    );
                } elseif (preg_match('/\bDB::enableQueryLog\s*\(/', $line) === 1) {
                    $out[] = $this->finding(
                        Severity::Low,
                        'DB::enableQueryLog() buffers every query and bound parameter in memory, risking memory exhaustion and secret leakage.',
                        'Restrict query logging to local development or temporary debugging.',
                        $file,
                        $ln,
                        $code,
                    );
                }
            }
        }

        return $out;
    }
}
