<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Code;

use Olgun\SecurityCheck\BaseFileCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;
use Olgun\SecurityCheck\TaintTracker;

/** Outbound HTTP requests to URLs from request input (direct or 1-hop tainted variable) allow SSRF. */
final class SsrfRequest extends BaseFileCheck
{
    private const REQ = '(?:\$request->|\brequest\s*\(|\$_(?:GET|POST|REQUEST)\b)';

    private const DIRECT = [
        '/\bHttp::(?:[a-zA-Z0-9_]+\([^)]*\)->)*(?:get|post|put|patch|delete|head|send)\s*\(\s*(?:[\'"][A-Z]+[\'"]\s*,\s*)?'.self::REQ.'/',
        '/(?<![\w>:$])curl_init\s*\(\s*'.self::REQ.'/',
        '/CURLOPT_URL\s*(?:=>|,)\s*'.self::REQ.'/',
        '/->request\s*\(\s*[\'"](?:GET|POST|PUT|PATCH|DELETE|HEAD)[\'"]\s*,\s*'.self::REQ.'/i',
    ];

    private const TAINTED_ARG = '/(?:\bHttp::(?:[a-zA-Z0-9_]+\([^)]*\)->)*(?:get|post|put|patch|delete|head|send)\s*\(\s*(?:[\'"][A-Z]+[\'"]\s*,\s*)?|(?<![\w>:$])curl_init\s*\(\s*|CURLOPT_URL\s*(?:=>|,)\s*|->request\s*\(\s*[\'"](?:GET|POST|PUT|PATCH|DELETE|HEAD)[\'"]\s*,\s*)([^,;\)]+)/i';

    public function group(): string { return 'code'; }

    public function files(Context $context): array
    {
        return $context->files->list(['app', 'routes'], ['.php']);
    }

    public function checkFile(string $file, Context $context): array
    {
        if (preg_match('/Http::|curl_init|CURLOPT_URL|->request\s*\(/', $context->files->text($file)) !== 1) {
            return [];
        }
        $masked = $context->files->phpLines($file);
        $raw = $context->files->lines($file);
        $taint = $context->files->phpTaint($file);
        $out = [];

        foreach ($masked as $i => $line) {
            $hit = false;
            foreach (self::DIRECT as $pattern) {
                if (preg_match($pattern, $line) === 1) {
                    $hit = true;
                    break;
                }
            }
            if (! $hit && preg_match(self::TAINTED_ARG, $line, $m) === 1 && TaintTracker::containsAnyVar($m[1], $taint[$i] ?? [])) {
                $hit = true;
            }
            if ($hit) {
                $out[] = $this->finding(
                    Severity::High,
                    'An outbound HTTP request uses a URL derived from request input (SSRF): attackers can reach internal services or cloud metadata (169.254.169.254).',
                    'Restrict URLs to https:// on an explicit host allow-list, resolve DNS and block private/loopback/link-local IP ranges (FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE).',
                    $file,
                    $i + 1,
                    $raw[$i] ?? $line,
                );
            }
        }

        return $out;
    }
}
