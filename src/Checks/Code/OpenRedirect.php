<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Code;

use Olgun\SecurityCheck\BaseCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** Redirecting to a URL taken directly from request input enables phishing and OAuth token theft (open redirect). */
final class OpenRedirect extends BaseCheck
{
    private const REQ = '(?:\$request->|\brequest\s*\(|\$_(?:GET|POST|REQUEST)\b)';

    private const PATTERNS = [
        '/(?<![\w>:$])redirect\s*\(\s*'.self::REQ.'/',
        '/(?:redirect\s*\(\s*\)|Redirect)::(?:to|away)\s*\(\s*'.self::REQ.'/',
        '/->(?:to|away)\s*\(\s*'.self::REQ.'/',
        '/(?<![\w>:$])header\s*\(\s*[\'"]Location:\s*[\'"]\s*\.\s*'.self::REQ.'/i',
    ];

    public function group(): string { return 'code'; }

    public function run(Context $context): array
    {
        $out = [];
        $files = $context->files->list(['app', 'routes'], ['.php']);

        foreach ($files as $file) {
            if (preg_match('/redirect|Location:/i', $context->files->text($file)) !== 1) {
                continue;
            }
            $masked = $context->files->phpLines($file);
            $raw = $context->files->lines($file);

            foreach ($masked as $i => $line) {
                // Skip mail ->to($request->email) or notification routing; require redirect context for ->to().
                foreach (self::PATTERNS as $idx => $pattern) {
                    if (preg_match($pattern, $line) !== 1) {
                        continue;
                    }
                    if ($idx === 2 && ! preg_match('/redirect/i', $line)) {
                        continue;
                    }
                    $out[] = $this->finding(
                        Severity::Medium,
                        'Redirect target comes directly from request input: attackers can send users to an external phishing site.',
                        'Use redirect()->route(...), redirect()->intended(...), or validate that the URL is relative (starts with "/" and not "//") or matches an allow-listed host.',
                        $file,
                        $i + 1,
                        $raw[$i] ?? $line,
                    );
                    break;
                }
            }
        }

        return $out;
    }
}
