<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Code;

use Olgun\SecurityCheck\BaseFileCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** A Blade form that posts with no @csrf: Laravel refuses it (419), or a CSRF exception lets another site post it. */
final class FormsWithoutCsrf extends BaseFileCheck
{
    public function group(): string { return 'code'; }

    public function files(Context $context): array
    {
        return $context->bladeFiles();
    }

    public function checkFile(string $file, Context $context): array
    {
        if (stripos($context->files->text($file), '<form') === false) {
            return [];
        }
        $lines = $context->files->bladeLines($file);
        $raw = $context->files->lines($file);
        $out = [];

        foreach ($lines as $i => $line) {
            if (preg_match('/<form\b[^>]*\bmethod\s*=\s*["\']?post/i', $line) !== 1 || preg_match('/wire:submit|x-on:submit|@submit|action\s*=\s*"https?:\/\//i', $line) === 1) {
                continue;
            }
            $form = implode("\n", array_slice($lines, $i, 30));
            $end = stripos($form, '</form>');
            if (! preg_match('/@csrf|csrf_field\(\)|csrf_token\(\)|name="_token"/', $end === false ? $form : substr($form, 0, $end))) {
                $out[] = $this->finding(Severity::Medium, 'A POST form with no @csrf.', 'Add @csrf as the form\'s first line.', $file, $i + 1, $raw[$i] ?? $line);
            }
        }

        return $out;
    }
}
