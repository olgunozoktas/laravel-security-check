<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Frontend;

use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\FileCheck;
use Olgun\SecurityCheck\Severity;

/** Sending credentials/cookies (`credentials: 'include'` or `withCredentials: true`) with fetch/axios to URLs taken from query/hash/referrer input. */
final class FetchCredentialsUntrusted extends FrontendCheck implements FileCheck
{
    private const TAINT = '/(?:searchParams\.get|URLSearchParams|location\.search|location\.hash|document\.referrer|window\.name)/';

    public function applies(Context $context): bool
    {
        return $context->frontendFiles() !== [];
    }

    public function files(Context $context): array
    {
        return $context->frontendFiles();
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
        $raw = $context->files->text($file);
        if (! str_contains($raw, 'credentials') && ! str_contains($raw, 'withCredentials')) {
            return [];
        }
        $masked = $context->files->jsLines($file);
        $rawLines = $context->files->lines($file);
        $out = [];

        foreach ($masked as $i => $line) {
            if (preg_match('/\b(?:fetch|axios(?:\.\w+)?)\s*\(/', $line) !== 1) {
                continue;
            }
            $window = implode(' ', array_slice($masked, $i, 6));
            $sendsCreds = preg_match('/credentials\s*:\s*[\'"]include[\'"]|withCredentials\s*:\s*true/', $window) === 1;
            if ($sendsCreds && preg_match(self::TAINT, $window) === 1) {
                $out[] = $this->finding(
                    Severity::High,
                    'fetch()/axios sends browser cookies/credentials to a URL derived from query/hash/referrer input: an attacker can exfiltrate authenticated cookies or tokens.',
                    'Use credentials: \'same-origin\' or validate that the resolved URL origin matches an explicit trusted API origin.',
                    $file,
                    $i + 1,
                    $rawLines[$i] ?? $line,
                );
            }
        }

        return $out;
    }
}
