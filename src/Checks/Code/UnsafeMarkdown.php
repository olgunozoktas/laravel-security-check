<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Code;

use Olgun\SecurityCheck\BaseFileCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;
use Olgun\SecurityCheck\TaintTracker;

/** Markdown rendered with CommonMark defaults (`Str::markdown()`), which keep raw HTML and `javascript:` links (stored XSS). */
final class UnsafeMarkdown extends BaseFileCheck
{
    /**
     * Laravel's Markdown helpers and the CommonMark converters; all keep raw HTML and unsafe links unless told not to.
     * `->markdown(` counts only on a string chain (`str($x)->markdown()`): a mail's `->markdown('emails.x')` takes a
     * view name, and Filament's column `->markdown()` cleans its HTML.
     */
    private const CALL = '/(?:\bStr::(?:inline)?[Mm]arkdown|(?:\bstr\s*\(|\bStr::of\s*\(|->(?:string|str)\s*\().*?->(?:inline)?[Mm]arkdown|\bnew\s+\\\\?(?:League\\\\CommonMark\\\\)?(?:CommonMark|GithubFlavoredMarkdown)Converter)\s*\(/';

    /** A sanitizer around the result, or a text that the app itself owns (a translation, a file of the app). */
    private const SAFE = '/\b(?:Purify::clean|clean|purify|strip_tags|sanitize\w*|HTMLPurifier\w*)\s*\(|->purify\s*\(|\b(?:__|trans|trans_choice|file_get_contents|File::get|resource_path|base_path)\s*\(/i';

    private const REQUEST = '/\$request\b|\brequest\s*\(|\$_(?:GET|POST|REQUEST|COOKIE)\b/';

    public function group(): string { return 'code'; }

    public function files(Context $context): array
    {
        return [
            ...$context->files->list(['app', 'routes'], ['.php']),
            ...$context->files->list(['resources/views'], ['.blade.php']),
        ];
    }

    public function checkFile(string $file, Context $context): array
    {
        if (stripos($context->files->text($file), 'markdown') === false) {
            return [];
        }
        $blade = str_ends_with($file, '.blade.php');
        $lines = $blade ? $context->files->bladeLines($file) : $context->files->phpLines($file);
        $raw = $context->files->lines($file);
        $taint = null;
        $out = [];

        foreach ($lines as $i => $line) {
            if (preg_match(self::CALL, $line, $m, PREG_OFFSET_CAPTURE) !== 1) {
                continue;
            }
            // `{{ Str::markdown($x) }}` escapes the HTML again: the page shows tags as text, and no script runs.
            if ($blade && ! str_contains(substr($line, 0, $m[0][1]), '{!!')) {
                continue;
            }
            if (preg_match('/\bfunction\s+(?:inline)?markdown\s*\(/i', $line) === 1 || preg_match(self::SAFE, $line) === 1) {
                continue;
            }
            $statement = self::statement($lines, $i, $m[0][1]);
            // The options can be an array variable that the lines above fill (`$options = ['html_input' => 'strip', ...]`).
            if (self::isLiteralOnly($statement) || self::isSafeOptions($statement)
                || (preg_match('/,\s*\$\w+|Converter\s*\(\s*\$\w+/', $statement) === 1 && self::isSafeOptions(implode("\n", array_slice($lines, max(0, $i - 15), min(15, $i)))))) {
                continue;
            }
            $live = preg_match(self::REQUEST, $statement) === 1
                || (! $blade && TaintTracker::containsAnyVar($statement, ($taint ??= $context->files->phpTaint($file))[$i] ?? []));
            $out[] = $this->finding(
                $live ? Severity::High : Severity::Medium,
                $live ? 'Markdown from request data is rendered with raw HTML and javascript: links allowed: an attacker can inject script (XSS).'
                    : 'Markdown is rendered with CommonMark defaults, which keep raw HTML and javascript: links: text that a user wrote can inject script (stored XSS).',
                "Pass the options ['html_input' => 'strip', 'allow_unsafe_links' => false] (Str::markdown(\$text, [...])), or clean the HTML with a sanitizer such as HTMLPurifier.",
                $file,
                $i + 1,
                $raw[$i] ?? $line,
            );
        }

        return $out;
    }

    /** The call and its arguments: from the call to the end of the statement (`;`, `!!}` or 6 lines). */
    private static function statement(array $lines, int $i, int $offset): string
    {
        $text = substr(implode("\n", array_slice($lines, $i, 6)), $offset);
        $end = strcspn($text, ';');
        $blade = strpos($text, '!!}');

        return substr($text, 0, $blade !== false && $blade < $end ? $blade : $end);
    }

    /** True when the only argument is a string literal with no variable in it: the app wrote that text. */
    private static function isLiteralOnly(string $statement): bool
    {
        return preg_match('/\(\s*(?:\'[^\'$]*\'|"[^"$]*")\s*\)/', $statement) === 1 && ! str_contains($statement, '$');
    }

    /** True when raw HTML is stripped or escaped AND unsafe links are off: the two settings that stop script. */
    private static function isSafeOptions(string $statement): bool
    {
        return preg_match('/[\'"]html_input[\'"]\s*=>\s*[\'"](?:strip|escape)[\'"]/', $statement) === 1
            && preg_match('/[\'"]allow_unsafe_links[\'"]\s*=>\s*false\b/', $statement) === 1;
    }
}
