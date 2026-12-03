<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck;

/**
 * Visitor Pattern contract for per-file security checks.
 *
 * CheckRegistry collects the union of files requested by all FileChecks and visits each file ONCE while its raw,
 * comment-stripped and taint views stay hot in single-file memory cache — cutting I/O and RAM dramatically on large
 * repositories and enabling per-file ResultCache hits.
 */
interface FileCheck extends Check
{
    /** Relative file paths this check inspects. @return list<string> */
    public function files(Context $context): array;

    /** Inspect a single file without mutating state. @return list<Finding> */
    public function checkFile(string $file, Context $context): array;
}
