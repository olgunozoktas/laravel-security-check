<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Code;

use Olgun\SecurityCheck\BaseFileCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** Password validation rules that accept passwords shorter than 8 characters (`min:6`, `Password::min(6)`). */
final class WeakPasswordRules extends BaseFileCheck
{
    /** The smallest length that NIST SP 800-63B accepts for a password that a user chooses. */
    private const MIN_LENGTH = 8;

    /** A rule key for a new password: `password`, `new_password`, `password_new`; not `current_password` or `*_confirmation`. */
    private const KEY = '/[\'"](?:new_?)?password(?:_new)?[\'"]\s*=>/i';

    private const PASSWORD_MIN = '/\bPassword::min\s*\(\s*(\d+)\s*\)|\bnew\s+(?:\\\\?Illuminate\\\\Validation\\\\Rules\\\\)?Password\s*\(\s*(\d+)\s*\)/';

    /** A Password rule object in a rule list: all rules must pass, so it sets the minimum (its own line is checked alone). */
    private const PASSWORD_OBJECT = '/\bPassword::(?:min|defaults|default|required|sometimes)\b|\bnew\s+(?:\\\\?Illuminate\\\\Validation\\\\Rules\\\\)?Password\s*\(/';

    private const VALIDATE_ATTRIBUTE = '/#\[\s*(?:\\\\?Livewire\\\\Attributes\\\\)?Validate\s*\((.*)\)\s*\]/';

    public function group(): string { return 'code'; }

    public function files(Context $context): array
    {
        return $context->files->list(['app'], ['.php']);
    }

    public function checkFile(string $file, Context $context): array
    {
        $text = $context->files->text($file);
        if (stripos($text, 'password') === false || (! str_contains($text, 'min') && ! str_contains($text, 'size:') && ! str_contains($text, 'between:'))) {
            return [];
        }
        // A login form only compares a password with the stored hash: its length rule sets no password policy.
        if (preg_match('/(?:^|\/)Login\w*\.php$/', $file) === 1) {
            return [];
        }
        $lines = $context->files->phpLines($file);
        $raw = $context->files->lines($file);
        $out = [];

        foreach ($lines as $i => $line) {
            $length = null;
            if (preg_match(self::PASSWORD_MIN, $line, $m) === 1) {
                $length = (int) ($m[1] !== '' ? $m[1] : $m[2]);
            } elseif (preg_match(self::KEY, $line, $m, PREG_OFFSET_CAPTURE) === 1) {
                $value = self::ruleValue(implode("\n", array_slice($lines, $i, 12)), $m[0][1] + strlen($m[0][0]));
                $length = preg_match(self::PASSWORD_OBJECT, $value) === 1 ? null : self::shortestLength($value);
            } elseif (preg_match(self::VALIDATE_ATTRIBUTE, $line, $m) === 1 && self::nextPropertyIsPassword($lines, $i)) {
                $length = preg_match(self::PASSWORD_OBJECT, $m[1]) === 1 ? null : self::shortestLength($m[1]);
            }
            if ($length === null || $length >= self::MIN_LENGTH) {
                continue;
            }
            $out[] = $this->finding(
                Severity::Medium,
                "A password rule accepts passwords of $length characters: short passwords fall quickly to guessing and credential stuffing.",
                'Require at least 8 characters: Password::min(8) (better 12, with ->uncompromised()), or set Password::defaults() in a service provider and use Password::defaults() in each rule.',
                $file,
                $i + 1,
                $raw[$i] ?? $line,
            );
        }

        return $out;
    }

    /** The rule value after `=>`: a whole `[...]` list (it can span lines) or one string literal. */
    private static function ruleValue(string $text, int $offset): string
    {
        $rest = ltrim(substr($text, $offset));
        if ($rest === '') {
            return '';
        }
        if ($rest[0] !== '[') {
            return (string) strtok($rest, "\n");
        }
        $depth = 0;
        $len = strlen($rest);
        for ($p = 0; $p < $len; $p++) {
            if ($rest[$p] === '[' || $rest[$p] === '(') {
                $depth++;
            } elseif (($rest[$p] === ']' || $rest[$p] === ')') && --$depth === 0) {
                return substr($rest, 0, $p + 1);
            }
        }

        return $rest;
    }

    /** The smallest length that a string rule accepts (`min:6`, `between:4,64`, `size:4`), or null. */
    private static function shortestLength(string $value): ?int
    {
        return preg_match('/(?:^|[\'"|\s])(?:min|size|between):(\d+)/', $value, $m) === 1 ? (int) $m[1] : null;
    }

    /** True when the first declaration after a `#[Validate]` line is a `$password` or `$new_password` property. */
    private static function nextPropertyIsPassword(array $lines, int $i): bool
    {
        for ($j = $i + 1, $end = min(count($lines), $i + 4); $j < $end; $j++) {
            if (trim($lines[$j]) === '' || str_starts_with(ltrim($lines[$j]), '#[')) {
                continue;
            }

            return preg_match('/\$(?:new_?)?password(?:_new)?\b(?!_)/i', $lines[$j]) === 1;
        }

        return false;
    }
}
