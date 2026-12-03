<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Frontend;

use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\FileCheck;
use Olgun\SecurityCheck\Severity;

/** React security sinks: unsanitized dangerouslySetInnerHTML, javascript: or URL-tainted href/src/action props. */
final class ReactDangerousHtml extends FrontendCheck implements FileCheck
{
    private const TAINT = '/\b(?:location\.(?:search|hash|href)|URLSearchParams|searchParams\.get|document\.referrer|window\.name)\b/';

    public function applies(Context $context): bool
    {
        return $context->reactFiles() !== [];
    }

    public function files(Context $context): array
    {
        return $context->reactFiles();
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
        $rawText = $context->files->text($file);
        if (! str_contains($rawText, 'dangerouslySetInnerHTML') && stripos($rawText, 'javascript:') === false && preg_match('/\b(?:href|src|action|formAction)\s*=/i', $rawText) !== 1) {
            return [];
        }
        $masked = $context->files->jsLines($file);
        $raw = $context->files->lines($file);
        $out = [];

        foreach ($masked as $i => $line) {
            $ln = $i + 1;
            $code = $raw[$i] ?? $line;

            if (str_contains($line, 'dangerouslySetInnerHTML')) {
                $window = implode(' ', array_slice($masked, $i, 4));
                if (preg_match('/dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:\s*(.+?)\s*\}\s*\}/', $window, $m) === 1) {
                    $expr = trim($m[1]);
                    if ($this->isSanitized($expr)) {
                        continue;
                    }
                    if (preg_match('/^JSON\.stringify\s*\(/', $expr) === 1) {
                        if (! str_contains($expr, '.replace(') && ! str_contains($expr, '\\u003c')) {
                            $out[] = $this->finding(Severity::Low, 'dangerouslySetInnerHTML embeds JSON.stringify() without escaping "</script>": closing script tags break out of JSON-LD/script blocks.', 'Escape "<" as "\\u003c": JSON.stringify(data).replace(/</g, \'\\u003c\').', $file, $ln, $code);
                        }

                        continue;
                    }
                    $tainted = preg_match(self::TAINT, $expr) === 1;
                    $out[] = $this->finding($tainted ? Severity::High : Severity::Medium, 'React dangerouslySetInnerHTML renders raw HTML without a sanitizer: untrusted input causes XSS.', 'Render text via JSX children, or sanitize first with DOMPurify.sanitize(html).', $file, $ln, $code);
                }
            }

            if (preg_match('/\b(?:href|src|action|formAction)\s*=\s*(?:["\']\s*javascript:|\{\s*[\'"`]\s*javascript:)/i', $line) === 1) {
                $out[] = $this->finding(Severity::High, 'A React JSX URL prop uses a javascript: URI, which executes script on click and fails strict CSP.', 'Replace javascript: URIs with an onClick handler and a <button type="button">.', $file, $ln, $code);
            } elseif (preg_match('/\b(?:href|src|action|formAction)\s*=\s*\{[^}]*(?:searchParams\.get|URLSearchParams|location\.search|location\.hash|document\.referrer)[^}]*\}/i', $line) === 1) {
                $out[] = $this->finding(Severity::Medium, 'A React JSX URL prop is bound directly from URL query/hash/referrer input: a javascript: value executes code when clicked.', 'Validate the URL scheme (allow only http:, https:, or relative "/" paths) before passing it to href/src/action.', $file, $ln, $code);
            }
        }

        return $out;
    }
}
