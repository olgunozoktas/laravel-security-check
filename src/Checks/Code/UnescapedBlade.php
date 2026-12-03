<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Code;

use Olgun\SecurityCheck\BaseFileCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** {!! !!} prints HTML without escaping it: an XSS when any part of it comes from a user. */
final class UnescapedBlade extends BaseFileCheck
{
    /** A plain-text mail view: no HTML is rendered from it, so {!! !!} is the normal way to print text there. */
    private const PLAIN_TEXT_MAIL = '#(?:^|/)(?:mail|emails?)/(?:.+/)?(?:(?:text|plain)/|[^/]*[-_.](?:text|plain)\.blade\.php$)#';

    /** Output that no user controls: a framework helper, a number, a literal URL or translation, or a component bag. */
    private const SAFE_INNER = '/^(?:csrf_field\(\s*\)|method_field\(\s*[\'"]\w+[\'"]\s*\)|config\([^()]*\)'
        .'|(?:nl2br\(\s*)?e\((?:[^()]|\([^()]*\))*\)\s*\)?|number_format\((?:[^()]|\([^()]*\))*\)'
        .'|route\(\s*[\'"][\w.\-]+[\'"](?:[^()]|\([^()]*\))*\)|(?:url|asset|secure_asset)\(\s*[\'"][^\'"]*[\'"]\s*\)'
        .'|(?:\\\\?Illuminate\\\\Support\\\\Facades\\\\)?Vite::\w+\((?:[^()]|\([^()]*\))*\)|\$attributes(?:->\w+\((?:[^()]|\([^()]*\))*\))*|\$slot'
        .'|(?:__|trans)\(\s*[\'"][^\'"]*[\'"]\s*\))$/';

    public function group(): string { return 'code'; }

    public function files(Context $context): array
    {
        return $context->bladeFiles();
    }

    public function checkFile(string $file, Context $context): array
    {
        if (! str_contains($context->files->text($file), '{!!') || preg_match(self::PLAIN_TEXT_MAIL, $file) === 1) {
            return [];
        }
        $safe = (string) $context->config('security-check.safe_raw_output', '/^$/');
        $maskedLines = $context->files->bladeLines($file);
        $rawLines = $context->files->lines($file);
        $out = [];

        foreach ($maskedLines as $i => $masked) {
            if (! str_contains($masked, '{!!') || preg_match_all('/\{!!\s*(.+?)\s*!!\}/', $masked, $m) === 0) {
                continue;
            }
            $line = $i + 1;
            $code = $rawLines[$i] ?? $masked;
            foreach ($m[1] as $inner) {
                if (@preg_match($safe, $inner) === 1 || preg_match(self::SAFE_INNER, $inner) === 1 || preg_match('/^file_get_contents\(\s*(?:resource_path|base_path|public_path)\(/', $inner) === 1) {
                    continue;
                }
                if (preg_match('/^(?:json_encode|(?:\\\\?Illuminate\\\\Support\\\\)?Js::from)\(/', $inner) === 1) {
                    if (! str_contains($inner, 'JSON_HEX_TAG') && ! str_contains($inner, 'Js::from')) {
                        $out[] = $this->finding(Severity::Low, 'JSON printed with {!! !!}: a "</script>" inside the data ends the script.', 'Add JSON_HEX_TAG (json_encode($data, JSON_HEX_TAG | …)), or use @js / Js::from.', $file, $line, $code);
                    }

                    continue;
                }
                $out[] = $this->finding(Severity::Medium, "Unescaped output {!! $inner !!}: if any part comes from a user, a script runs in every visitor's browser.",
                    'Use {{ }} . If the HTML is wanted, clean it first (for example with a purifier) and add the pattern to security-check.safe_raw_output.', $file, $line, $code);
            }
        }

        return $out;
    }
}
