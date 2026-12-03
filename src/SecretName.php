<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck;

/**
 * Tells whether an identifier names a secret by its whole word parts, not by a substring: `$resetToken`, `OTP_CODE`
 * and `$apiKey` match, while `$shipping` ("pin"), `$footprint` ("otp") and `spinnerId` ("pin") do not. A word of five
 * letters or more also matches the start or the end of one part, for a name written in one piece (`authtoken`).
 */
final class SecretName
{
    /**
     * @param  list<string>  $words  each a lower-case word ("token") or words joined by a space ("api key"); a joined
     *                               form also matches one part ("apikey")
     */
    public static function matches(string $identifier, array $words): bool
    {
        $parts = self::parts($identifier);
        if ($parts === []) {
            return false;
        }
        $count = count($parts);
        foreach ($words as $word) {
            $need = explode(' ', $word);
            $n = count($need);
            for ($i = 0; $i + $n <= $count; $i++) {
                if (array_slice($parts, $i, $n) === $need) {
                    return true;
                }
            }
            if ($n > 1 && in_array(implode('', $need), $parts, true)) {
                return true;
            }
            if ($n === 1 && strlen($word) >= 5) {
                foreach ($parts as $part) {
                    if (str_starts_with($part, $word) || str_ends_with($part, $word)) {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    /** True when one of the identifiers names a secret. @param iterable<string> $identifiers @param list<string> $words */
    public static function any(iterable $identifiers, array $words): bool
    {
        foreach ($identifiers as $identifier) {
            if (self::matches($identifier, $words)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Lower-case word parts, split on non-alphanumerics and camelCase, with a plural "s" removed ("tokens" -> "token").
     *
     * @return list<string>
     */
    public static function parts(string $identifier): array
    {
        $raw = preg_split('/[^A-Za-z0-9]+|(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])/', $identifier, -1, PREG_SPLIT_NO_EMPTY) ?: [];
        $out = [];
        foreach ($raw as $part) {
            $part = strtolower($part);
            if (strlen($part) > 3 && str_ends_with($part, 's') && ! str_ends_with($part, 'ss')) {
                $part = substr($part, 0, -1);
            }
            $out[] = $part;
        }

        return $out;
    }
}
