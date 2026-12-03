<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Alpine;

use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/**
 * Server output inside an Alpine EXPRESSION attribute (alpinejs-security, seam B; its reviewer's rule
 * `server-interp-in-expression`). HTML-escaping does not protect it: the browser decodes &#039; back to a quote before
 * Alpine compiles the attribute, so a value with a quote runs as code.
 */
final class BladeInAlpineExpression extends AlpineCheck
{
    public function run(Context $context): array
    {
        $rx = '/(?<![\w:.-])(?P<attr>'.AlpineSource::EXPR_ATTRS.')\s*=\s*(?P<q>["\'])(?P<val>(?:(?!(?P=q)).)*?'.AlpineSource::INTERP.'(?:(?!(?P=q)).)*?)(?P=q)/s';
        $safeConfig = $context->config('security-check.safe_alpine_expressions', []);
        $out = [];

        foreach ($context->bladeFiles() as $file) {
            $text = $context->files->bladeText($file);
            if (preg_match_all($rx, $text, $all, PREG_SET_ORDER | PREG_OFFSET_CAPTURE) === 0) {
                continue;
            }
            $seen = [];
            foreach ($all as $m) {
                [$whole, $at] = $m[0];
                $attr = $m['attr'][0];
                $val = $m['val'][0];

                if (str_starts_with($attr, ':') && AlpineSource::isComponentTag($text, $at)) {
                    continue;
                }
                if (AlpineSource::looksLikePhp($whole) || AlpineSource::encoded($whole)) {
                    continue;
                }
                if ($this->isSafeExpression($whole, $val, $safeConfig)) {
                    continue;
                }
                $line = substr_count($text, "\n", 0, $at) + 1;
                if (isset($seen[$line])) {
                    continue;
                }
                $seen[$line] = true;
                $out[] = $this->finding(
                    Severity::Medium,
                    "Server data inside the Alpine expression {$attr}: HTML-escaping does not protect JavaScript, so a value with a quote runs as code (latent for a hard-coded value, live for a user's).",
                    'Encode it for JavaScript: @js($value) / Js::from($value), pass it as data-x="{{ $value }}" and read $el.dataset.x, or register server-built constant code in security-check.safe_alpine_expressions.',
                    $file,
                    $line,
                    strtok($whole, "\n"),
                );
            }
        }

        return $out;
    }

    private function isSafeExpression(string $whole, string $val, mixed $safeConfig): bool
    {
        if (is_string($safeConfig) && $safeConfig !== '') {
            return @preg_match($safeConfig, $val) === 1 || @preg_match($safeConfig, $whole) === 1;
        }
        if (! is_array($safeConfig) || $safeConfig === []) {
            return false;
        }

        $entries = [];
        foreach ($safeConfig as $key => $value) {
            $entries[] = is_string($key) ? $key : (string) $value;
        }

        $trimmedVal = trim($val);
        $trimmedWhole = trim($whole);
        foreach ($entries as $entry) {
            $entry = trim($entry);
            if ($entry === '') {
                continue;
            }
            if (strlen($entry) > 2 && str_starts_with($entry, '/') && preg_match('/\/[imsxuADU]*$/', $entry) === 1) {
                if (@preg_match($entry, $trimmedVal) === 1 || @preg_match($entry, $trimmedWhole) === 1) {
                    return true;
                }

                continue;
            }
            if ($entry === $trimmedVal || $entry === $trimmedWhole) {
                return true;
            }
        }

        // Check if every individual interpolation inside $val is explicitly allow-listed (e.g. '$when' or '{{ $when }}').
        if (preg_match_all('/'.AlpineSource::INTERP.'/s', $val, $interps) === 0) {
            return false;
        }
        foreach ($interps[0] as $tag) {
            $inner = trim((string) preg_replace('/^(?:\{\{|\{!!|<\?=)\s*|\s*(?:\}\}|!!\}|\?>)$/', '', $tag));
            $matched = false;
            foreach ($entries as $entry) {
                $entry = trim($entry);
                if ($entry === $tag || $entry === $inner) {
                    $matched = true;
                    break;
                }
            }
            if (! $matched) {
                return false;
            }
        }

        return true;
    }
}
