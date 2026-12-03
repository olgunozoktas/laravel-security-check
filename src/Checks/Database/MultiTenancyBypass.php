<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Database;

use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\FileCheck;
use Olgun\SecurityCheck\Severity;

/** Raw DB::table() queries in multi-tenant apps bypass Eloquent global tenant scopes and can leak or mutate records across tenants. */
final class MultiTenancyBypass extends DatabaseCheck implements FileCheck
{
    private const TENANT_PACKAGES = ['stancl/tenancy', 'spatie/laravel-multitenancy', 'tenancy/tenancy'];

    private const TENANT_FILTER = '/\b(?:tenant_id|workspace_id|team_id|organization_id|org_id|account_id|company_id)\b/i';

    public function applies(Context $context): bool
    {
        foreach (self::TENANT_PACKAGES as $pkg) {
            if (in_array($pkg, $context->requiredPackages(), true) || $context->files->exists('vendor/'.$pkg)) {
                return true;
            }
        }
        if ($context->files->exists('config/tenancy.php') || $context->files->exists('config/multitenancy.php')) {
            return true;
        }
        foreach ($context->files->listAll(['app'], ['.php']) as $file) {
            if (preg_match('/(?:BelongsToTenant|TenantScope|TenantMiddleware)\.php$/i', $file) === 1) {
                return true;
            }
        }

        return false;
    }

    public function files(Context $context): array
    {
        return $context->files->list(['app/Http', 'app/Livewire', 'app/Actions'], ['.php']);
    }

    public function run(Context $context): array
    {
        $out = [];
        foreach ($this->files($context) as $file) {
            array_push($out, ...$this->checkFile($file, $context));
        }

        return $out;
    }

    public function checkFile(string $file, Context $context): array
    {
        if (! str_contains($context->files->text($file), 'DB::table')) {
            return [];
        }
        $lines = $context->files->phpLines($file);
        $rawLines = $context->files->lines($file);
        $out = [];

        foreach ($lines as $i => $line) {
            if (preg_match('/\bDB::table\s*\(\s*[\'"]([^\'"]+)[\'"]/', $line, $m) !== 1) {
                continue;
            }
            $table = strtolower($m[1]);
            // Skip framework metadata tables that are inherently global.
            if (in_array($table, ['migrations', 'jobs', 'failed_jobs', 'job_batches', 'cache', 'cache_locks', 'sessions', 'password_reset_tokens', 'personal_access_tokens', 'tenants'], true)) {
                continue;
            }
            $window = implode("\n", array_slice($lines, $i, 8));
            if (preg_match(self::TENANT_FILTER, $window) === 1) {
                continue;
            }
            $out[] = $this->finding(
                Severity::Medium,
                "DB::table('{$table}') bypasses Eloquent global tenant scopes without an explicit tenant_id/workspace_id/team_id filter.",
                'Use a tenant-scoped Eloquent model, or add an explicit ->where(\'tenant_id\', ...) constraint to the query.',
                $file,
                $i + 1,
                $rawLines[$i] ?? $line,
            );
        }

        return $out;
    }
}
