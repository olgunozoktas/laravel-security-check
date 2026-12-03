<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Code;

use Olgun\SecurityCheck\BaseCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** Outbound HTTP requests to URLs taken directly from request input allow SSRF into internal networks and cloud metadata services. */
final class SsrfRequest extends BaseCheck
{
    private const REQ = '(?:\$request->|\brequest\s*\(|\$_(?:GET|POST|REQUEST)\b)';

    private const PATTERNS = [
        '/\bHttp::(?:[a-zA-Z0-9_]+\([^)]*\)->)*(?:get|post|put|patch|delete|head|send)\s*\(\s*(?:[\'"][A-Z]+[\'"]\s*,\s*)?'.self::REQ.'/',
        '/(?<![\w>:$])curl_init\s*\(\s*'.self::REQ.'/',
        '/CURLOPT_URL\s*(?:=>|,)\s*'.self::REQ.'/',
        '/->request\s*\(\s*[\'"](?:GET|POST|PUT|PATCH|DELETE|HEAD)[\'"]\s*,\s*'.self::REQ.'/i',
    ];

    public function group(): string { return 'code'; }

    public function run(Context $context): array
    {
        $out = [];
        $files = $context->files->list(['app', 'routes'], ['.php']);

        foreach ($files as $file) {
            if (preg_match('/Http::|curl_init|CURLOPT_URL|->request\s*\(/', $context->files->text($file)) !== 1) {
                continue;
            }
            $masked = $context->files->phpLines($file);
            $raw = $context->files->lines($file);

            foreach ($masked as $i => $line) {
                foreach (self::PATTERNS as $pattern) {
                    if (preg_match($pattern, $line) === 1) {
                        $out[] = $this->finding(
                            Severity::High,
                            'An outbound HTTP request uses a URL taken directly from request input (SSRF): attackers can reach internal services or cloud metadata (169.254.169.254).',
                            'Restrict URLs to https:// on an explicit host allow-list, resolve DNS and block private/loopback/link-local IP ranges (FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE).',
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
