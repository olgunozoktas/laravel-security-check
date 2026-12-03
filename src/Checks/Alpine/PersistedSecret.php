<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Alpine;

use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\FileCheck;
use Olgun\SecurityCheck\Severity;

/** $persist writes plain-text localStorage that any script on the origin reads and that survives logout. */
final class PersistedSecret extends AlpineCheck implements FileCheck
{
    private const PATTERN = '/\b(token|secret|password|apiKey|api_key|role|isAdmin|is_admin|email|session)\w*\s*:\s*(?:this\.)?\$persist\(/i';

    public function files(Context $context): array
    {
        return [...$context->bladeFiles(), ...$context->frontendFiles()];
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
        if (! str_contains($context->files->text($file), '$persist(')) {
            return [];
        }
        $hits = str_ends_with($file, '.blade.php')
            ? $context->files->grepBlade([$file], self::PATTERN)
            : $context->files->grepJs([$file], self::PATTERN);
        $out = [];
        foreach ($hits as [, $line, $code]) {
            $out[] = $this->finding(
                Severity::Medium,
                '$persist keeps this value in plain-text localStorage: any script on the site reads it, and it stays after logout.',
                'Never persist a token, a role or personal data; keep it on the server. Persist only UI state (a tab, a theme).',
                $file,
                $line,
                $code,
            );
        }

        return $out;
    }
}
