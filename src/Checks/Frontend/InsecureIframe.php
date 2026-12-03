<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Frontend;

use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\FileCheck;
use Olgun\SecurityCheck\Severity;

/** Iframes with unsafe sandbox escape (`allow-scripts` + `allow-same-origin`) or dynamic `src` lacking a `sandbox` attribute. */
final class InsecureIframe extends FrontendCheck implements FileCheck
{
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
        if (stripos($context->files->text($file), '<iframe') === false) {
            return [];
        }
        $text = str_ends_with($file, '.blade.php') ? $context->files->bladeText($file) : $context->files->jsText($file);
        if (preg_match_all('/<iframe\b(?P<attrs>(?:[^>"\']|"[^"]*"|\'[^\']*\'|\{[^}]*\})*?)>/is', $text, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE) === 0) {
            return [];
        }
        $out = [];
        foreach ($matches as $m) {
            $attrs = $m['attrs'][0];
            $line = substr_count($text, "\n", 0, (int) $m[0][1]) + 1;
            $raw = $context->files->line($file, $line);

            if (preg_match('/\bsandbox\s*=\s*["\']([^"\']*)["\']/i', $attrs, $sb) === 1) {
                $tokens = preg_split('/\s+/', strtolower(trim($sb[1]))) ?: [];
                if (in_array('allow-scripts', $tokens, true) && in_array('allow-same-origin', $tokens, true)) {
                    $out[] = $this->finding(Severity::Medium, '<iframe> sandbox combines allow-scripts and allow-same-origin: the framed page can remove its own sandbox attribute and execute with same-origin privileges.', 'Remove either allow-same-origin or allow-scripts from sandbox (or host untrusted embedded content on a separate sandbox domain).', $file, $line, $raw);
                }

                continue;
            }
            if (preg_match('/(?::src|v-bind:src|x-bind:src)\s*=|\bsrc\s*=\s*(?:\{|["\'][^"\']*\{\{)/i', $attrs) === 1) {
                $out[] = $this->finding(Severity::Low, '<iframe> loads a dynamic src without a sandbox attribute.', 'Validate the iframe URL against an allow-list of trusted origins and add a restrictive sandbox attribute (without combining allow-scripts and allow-same-origin).', $file, $line, $raw);
            }
        }

        return $out;
    }
}
