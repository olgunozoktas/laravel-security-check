<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Database;

use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** Eloquent column security: privileged fields in $fillable, makeVisible() on secrets, and unencrypted secret casts. */
final class SensitiveColumnsExposure extends DatabaseCheck
{
    private const PRIVILEGED_FILLABLE = [
        'is_admin', 'is_super_admin', 'is_staff', 'is_superuser', 'admin',
        'role', 'roles', 'permission', 'permissions', 'email_verified_at',
        'balance', 'credit_balance', 'stripe_id', 'pm_type', 'pm_last_four',
        'two_factor_secret', 'two_factor_recovery_codes', 'api_token', 'secret_key', 'remember_token',
    ];

    private const SECRET_VISIBLE = '/->makeVisible\s*\([^;]*(?:password|remember_token|two_factor_secret|two_factor_recovery_codes|api_key|api_secret|private_key|access_token|refresh_token|webhook_secret|client_secret|\bsecret\b)/i';

    private const SECRET_PLAIN_CAST = '/[\'"](api_secret|private_key|two_factor_secret|two_factor_recovery_codes|access_token|refresh_token|webhook_secret|client_secret)[\'"]\s*=>\s*[\'"](string|array|json|object)[\'"]/i';

    public function run(Context $context): array
    {
        $out = [];
        $appFiles = $context->files->list(['app', 'routes'], ['.php']);

        foreach ($appFiles as $file) {
            if (preg_match('/makeVisible|\$fillable|\$casts|function\s+casts\s*\(/', $context->files->text($file)) !== 1) {
                continue;
            }
            $text = $context->files->phpText($file);
            $rawLines = $context->files->lines($file);

            // 1. makeVisible() exposing secret columns anywhere in app/ or routes/
            foreach ($context->files->phpLines($file) as $i => $line) {
                if (preg_match(self::SECRET_VISIBLE, $line) === 1) {
                    $out[] = $this->finding(
                        Severity::High,
                        'makeVisible() exposes a hidden password, token or secret attribute for serialization.',
                        'Never call makeVisible() on credentials or secrets; read the property in PHP without serializing it to JSON/views.',
                        $file,
                        $i + 1,
                        $rawLines[$i] ?? $line,
                    );
                }
            }

            // 2. Model-specific checks ($fillable and $casts)
            if (preg_match('/\bextends\s+(?:\\\\?Illuminate\\\\(?:Database\\\\Eloquent\\\\Model|Foundation\\\\Auth\\\\User)|Model|Authenticatable|Pivot)\b/', $text) !== 1) {
                continue;
            }

            if (preg_match('/\$fillable\s*=\s*\[(.*?)\]/s', $text, $m, PREG_OFFSET_CAPTURE) === 1) {
                $blockOffset = (int) $m[1][1];
                if (preg_match_all('/[\'"]([a-zA-Z0-9_]+)[\'"]/', $m[1][0], $cols, PREG_OFFSET_CAPTURE) > 0) {
                    foreach ($cols[1] as [$col, $colOffset]) {
                        if (in_array(strtolower($col), self::PRIVILEGED_FILLABLE, true)) {
                            $line = substr_count($text, "\n", 0, $blockOffset + $colOffset) + 1;
                            $out[] = $this->finding(
                                Severity::Medium,
                                "Sensitive/privileged column \"$col\" is listed in \$fillable: mass assignment can overwrite privileges, billing fields or secrets.",
                                "Remove \"$col\" from \$fillable and assign it explicitly on the model after authorization.",
                                $file,
                                $line,
                                $rawLines[$line - 1] ?? $col,
                            );
                        }
                    }
                }
            }

            if (preg_match_all(self::SECRET_PLAIN_CAST, $text, $casts, PREG_SET_ORDER | PREG_OFFSET_CAPTURE) > 0) {
                foreach ($casts as $c) {
                    $line = substr_count($text, "\n", 0, (int) $c[0][1]) + 1;
                    $col = $c[1][0];
                    $type = $c[2][0];
                    $suggested = $type === 'string' ? 'encrypted' : 'encrypted:array';
                    $out[] = $this->finding(
                        Severity::Low,
                        "Secret column \"$col\" is cast as plain \"$type\" instead of encrypted at rest.",
                        "Use '$col' => '$suggested' in casts() (with a TEXT column) and list \"$col\" in \$hidden.",
                        $file,
                        $line,
                        $rawLines[$line - 1] ?? $c[0][0],
                    );
                }
            }
        }

        return $out;
    }
}
