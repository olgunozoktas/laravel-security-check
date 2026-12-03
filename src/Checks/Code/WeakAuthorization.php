<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Code;

use Olgun\SecurityCheck\BaseCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** Dangerous authorization bypasses: loginUsingId() from request input, unconditional Gate::before() true, and stripped auth/CSRF middleware. */
final class WeakAuthorization extends BaseCheck
{
    private const REQ = '(?:\$request->|\brequest\s*\(|\$_(?:GET|POST|REQUEST)\b)';

    public function group(): string { return 'code'; }

    public function run(Context $context): array
    {
        $out = [];
        $files = $context->files->list(['app', 'routes'], ['.php']);

        foreach ($files as $file) {
            if (preg_match('/loginUsingId|onceUsingId|Gate::before|withoutMiddleware/', $context->files->text($file)) !== 1) {
                continue;
            }
            $masked = $context->files->phpLines($file);
            $raw = $context->files->lines($file);

            foreach ($masked as $i => $line) {
                $ln = $i + 1;
                $code = $raw[$i] ?? $line;

                if (preg_match('/(?:Auth::|auth\(\)->)(?:loginUsingId|onceUsingId)\s*\(\s*'.self::REQ.'/', $line) === 1) {
                    $out[] = $this->finding(
                        Severity::High,
                        'loginUsingId()/onceUsingId() signs in an arbitrary user ID supplied by the request.',
                        'Never sign in a user directly from request input without verifying signed/authenticated credentials or admin authorization.',
                        $file,
                        $ln,
                        $code,
                    );
                }

                if (preg_match('/Gate::before\s*\(\s*(?:static\s+)?fn\s*\([^)]*\)\s*=>\s*true\b/', $line) === 1) {
                    $out[] = $this->finding(
                        Severity::High,
                        'Gate::before() unconditionally returns true: every authorization check passes for every user.',
                        'Return true only for verified super-admins (return $user->isSuperAdmin() ? true : null;) and null otherwise.',
                        $file,
                        $ln,
                        $code,
                    );
                }

                if (preg_match('/->withoutMiddleware\s*\([^;]*(?:VerifyCsrfToken|ValidateCsrfToken|Authenticate\b|[\'"]auth(?::[^\'"]+)?[\'"]|[\'"]csrf[\'"])/', $line) === 1) {
                    $out[] = $this->finding(
                        Severity::Medium,
                        'withoutMiddleware() strips authentication or CSRF protection from a route.',
                        'Verify this route enforces its own signature/token check, or restore auth/CSRF middleware.',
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
