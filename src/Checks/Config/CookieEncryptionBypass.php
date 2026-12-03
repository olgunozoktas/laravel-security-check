<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Config;

use Olgun\SecurityCheck\BaseCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** Cookies excluded from Laravel's EncryptCookies middleware are readable and tamperable by clients. */
final class CookieEncryptionBypass extends BaseCheck
{
    private const SENSITIVE = '/(?:^\*$|session|auth|token|jwt|remember|user|admin|role|secret|key|csrf|xsrf|credential|tenant)/i';

    /** Non-sensitive UI preference cookies shipped unencrypted by default in Laravel starter kits. */
    private const SAFE_UI_COOKIES = [
        'appearance', 'sidebar_state', 'theme', 'color_scheme', 'dark_mode',
        'locale', 'lang', 'language', 'timezone', 'tz', 'cookie_consent', 'consent',
        'palette', 'palette_accent',
    ];

    public function group(): string { return 'config'; }

    public function run(Context $context): array
    {
        $out = [];
        foreach (['bootstrap/app.php', 'app/Http/Middleware/EncryptCookies.php'] as $file) {
            if (! $context->files->exists($file)) {
                continue;
            }
            $text = $context->files->phpText($file);
            if (! preg_match('/(?:encryptCookies\s*\(\s*except\s*:\s*|\$except\s*=\s*)\[(.*?)\]/s', $text, $m, PREG_OFFSET_CAPTURE)) {
                continue;
            }
            $line = substr_count(substr($text, 0, (int) $m[0][1]), "\n") + 1;
            preg_match_all('/[\'"]([^\'"]+)[\'"]/', $m[1][0], $cookies);
            foreach ($cookies[1] as $name) {
                $sensitive = preg_match(self::SENSITIVE, $name) === 1;
                if (! $sensitive && in_array(strtolower($name), self::SAFE_UI_COOKIES, true)) {
                    continue;
                }
                $out[] = $this->finding(
                    $sensitive ? Severity::High : Severity::Low,
                    "Cookie \"$name\" is excluded from EncryptCookies: clients can inspect and forge its value.",
                    $sensitive ? "Remove \"$name\" from encryptCookies(except: [...]) immediately so Laravel encrypts and signs it."
                        : "Confirm \"$name\" holds only non-sensitive UI preference data (such as theme or locale).",
                    $file,
                    $line,
                    $name,
                );
            }
        }

        return $out;
    }
}
