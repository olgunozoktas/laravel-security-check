<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck;

/**
 * Template Method + Visitor base for per-file security checks.
 *
 * When invoked through CheckRegistry, the registry visits each file once across all FileChecks; calling run()
 * directly iterates files() and delegates to checkFile() so standalone/unit-test calls work identically.
 */
abstract class BaseFileCheck extends BaseCheck implements FileCheck
{
    public function run(Context $context): array
    {
        $out = [];
        foreach ($this->files($context) as $file) {
            array_push($out, ...$this->checkFile($file, $context));
        }

        return $out;
    }
}
