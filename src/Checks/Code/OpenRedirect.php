<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Code;

use Olgun\SecurityCheck\BaseFileCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;
use Olgun\SecurityCheck\TaintTracker;

/** Redirecting to a URL from request input (direct or 1-hop tainted variable) enables phishing and OAuth token theft. */
final class OpenRedirect extends BaseFileCheck
{
    private const REQ = '(?:\$request->|\brequest\s*\(|\$_(?:GET|POST|REQUEST)\b)';

    private const DIRECT = [
        '/(?<![\w>:$])redirect\s*\(\s*'.self::REQ.'/',
        '/(?:redirect\s*\(\s*\)|Redirect)::(?:to|away)\s*\(\s*'.self::REQ.'/',
        '/->(?:to|away)\s*\(\s*'.self::REQ.'/',
        '/(?<![\w>:$])header\s*\(\s*[\'"]Location:\s*[\'"]\s*\.\s*'.self::REQ.'/i',
    ];

    private const TAINTED_ARG = '/(?:(?<![\w>:$])redirect\s*\(\s*|(?:redirect\s*\(\s*\)|Redirect)::(?:to|away)\s*\(\s*|(?<![\w>:$])header\s*\(\s*[\'"]Location:\s*[\'"]\s*\.\s*)([^,;\)]+)/i';

    public function group(): string { return 'code'; }

    public function files(Context $context): array
    {
        return $context->files->list(['app', 'routes'], ['.php']);
    }

    public function checkFile(string $file, Context $context): array
    {
        if (preg_match('/redirect|Location:/i', $context->files->text($file)) !== 1) {
            return [];
        }
        $masked = $context->files->phpLines($file);
        $raw = $context->files->lines($file);
        $taint = $context->files->phpTaint($file);
        $out = [];

        foreach ($masked as $i => $line) {
            $hit = false;
            foreach (self::DIRECT as $idx => $pattern) {
                if (preg_match($pattern, $line) !== 1) {
                    continue;
                }
                if ($idx === 2 && ! preg_match('/redirect/i', $line)) {
                    continue;
                }
                $hit = true;
                break;
            }
            if (! $hit && preg_match(self::TAINTED_ARG, $line, $m) === 1 && TaintTracker::containsAnyVar($m[1], $taint[$i] ?? [])) {
                $hit = true;
            } elseif (! $hit && preg_match('/redirect/i', $line) === 1 && preg_match('/->(?:to|away)\s*\(\s*([^,;\)]+)/', $line, $m) === 1 && TaintTracker::containsAnyVar($m[1], $taint[$i] ?? [])) {
                $hit = true;
            }
            if ($hit) {
                $out[] = $this->finding(
                    Severity::Medium,
                    'Redirect target comes from request input: attackers can send users to an external phishing site.',
                    'Use redirect()->route(...), redirect()->intended(...), or validate that the URL is relative (starts with "/" and not "//") or matches an allow-listed host.',
                    $file,
                    $i + 1,
                    $raw[$i] ?? $line,
                );
            }
        }

        return $out;
    }
}
