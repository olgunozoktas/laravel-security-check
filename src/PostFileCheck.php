<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck;

/**
 * Interface Segregation extension for FileChecks that also run a single repository-wide check after the per-file
 * Visitor pass (for example, `git ls-files` for tracked `.env` or key files in `SecretsInCode`).
 */
interface PostFileCheck extends FileCheck
{
    /** @return list<Finding> */
    public function runGlobal(Context $context): array;
}
