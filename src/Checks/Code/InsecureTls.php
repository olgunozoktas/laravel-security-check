<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Code;

use Olgun\SecurityCheck\BaseCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** Disabling TLS certificate verification in Laravel HTTP client, Guzzle, cURL or PHP streams enables active MITM attacks. */
final class InsecureTls extends BaseCheck
{
    private const PATTERNS = [
        '/->withoutVerifying\s*\(\s*\)|Http::withoutVerifying\s*\(\s*\)/',
        '/CURLOPT_SSL_VERIFYPEER\s*(?:=>|,)\s*(?:false|0)\b/i',
        '/CURLOPT_SSL_VERIFYHOST\s*(?:=>|,)\s*(?:false|0)\b/i',
        '/[\'"]verify[\'"]\s*=>\s*false\b/i',
        '/[\'"]verify_peer(?:_name)?[\'"]\s*=>\s*false\b/i',
    ];

    public function group(): string { return 'code'; }

    public function run(Context $context): array
    {
        $out = [];
        $files = $context->files->list(['app', 'routes', 'config'], ['.php']);

        foreach ($files as $file) {
            if (preg_match('/withoutVerifying|CURLOPT_SSL_VERIFY|verify_peer|[\'"]verify[\'"]/', $context->files->text($file)) !== 1) {
                continue;
            }
            $masked = $context->files->phpLines($file);
            $raw = $context->files->lines($file);

            foreach ($masked as $i => $line) {
                foreach (self::PATTERNS as $pattern) {
                    if (preg_match($pattern, $line) === 1) {
                        $out[] = $this->finding(
                            Severity::High,
                            'TLS certificate verification is disabled: outbound requests and credentials can be intercepted by a man-in-the-middle.',
                            'Remove withoutVerifying() / verify => false and fix the CA bundle (or only bypass verification conditionally in local environments).',
                            $file,
                            $i + 1,
                            $raw[$i] ?? $line,
                        );
                        break;
                    }
                }
            }
        }

        return $out;
    }
}
