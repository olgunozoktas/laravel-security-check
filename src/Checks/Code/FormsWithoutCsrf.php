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
        $text = implode("\n", $context->files->bladeLines($file));
        $raw = $context->files->lines($file);
        $out = [];

        // The whole <form ...> tag (it may span lines; a quoted value may hold "->"), then its body up to </form>.
        preg_match_all('/<form\b(?:[^>"\']|"[^"]*"|\'[^\']*\')*>/i', $text, $tags, PREG_OFFSET_CAPTURE);
        foreach ($tags[0] as [$tag, $offset]) {
            if (preg_match('/\bmethod\s*=\s*["\']?post/i', $tag) !== 1 || preg_match('/wire:submit|x-on:submit|@submit|action\s*=\s*"https?:\/\//i', $tag) === 1) {
                continue;
            }
            $start = $offset + strlen($tag);
            $end = stripos($text, '</form>', $start);
            $body = $end === false ? substr($text, $start) : substr($text, $start, $end - $start);
            if (preg_match('/@csrf|csrf_field\(\)|csrf_token\(\)|name="_token"/', $tag.$body) !== 1) {
                $line = substr_count($text, "\n", 0, $offset);
                $out[] = $this->finding(Severity::Medium, 'A POST form with no @csrf.', 'Add @csrf as the form\'s first line.', $file, $line + 1, $raw[$line] ?? $tag);
            }
        }

        return $out;
    }
}
