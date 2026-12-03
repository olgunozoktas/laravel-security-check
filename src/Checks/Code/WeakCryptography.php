<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Code;

use Olgun\SecurityCheck\BaseCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** Weak password hashes (md5/sha1), non-CSPRNG randomness for secrets, ECB/DES/RC4 ciphers, loose comparisons on secrets and non-constant-time HMAC checks. */
final class WeakCryptography extends BaseCheck
{
    private const SECRET_VAR = '(?:password|passwd|pwd|token|secret|api_?key|otp|pin|nonce|salt|reset_?code|verify_?code|session_?id|csrf|auth_?code|recovery|signature|hmac)';

    public function group(): string { return 'code'; }

    public function run(Context $context): array
    {
        $out = [];
        $files = $context->files->list(['app', 'routes'], ['.php']);

        foreach ($files as $file) {
            if (preg_match('/md5|sha1|hash\(|rand|uniqid|str_shuffle|openssl_encrypt|hash_hmac|password|token|secret|signature|hmac|otp|api_?key/i', $context->files->text($file)) !== 1) {
                continue;
            }
            $masked = $context->files->phpLines($file);
            $raw = $context->files->lines($file);

            foreach ($masked as $i => $line) {
                $ln = $i + 1;
                $code = $raw[$i] ?? $line;

                // 1. md5/sha1 used on a password variable
                if (preg_match('/(?:(?<![\w>:$])(?:md5|sha1)\s*\([^;]*\$\w*(?:password|passwd|pwd)\w*|hash\s*\(\s*[\'"](?:md5|sha1)[\'"]\s*,[^;]*\$\w*(?:password|passwd|pwd)\w*)/i', $line) === 1) {
                    $out[] = $this->finding(
                        Severity::High,
                        'A password is hashed with md5/sha1: fast unsalted hashes can be cracked offline at billions per second.',
                        'Use Hash::make() / Hash::check() (bcrypt or Argon2id).',
                        $file,
                        $ln,
                        $code,
                    );
                }

                // 2. Weak PRNG (rand/mt_rand/uniqid/str_shuffle) used to generate secrets/tokens/OTPs
                if (preg_match('/\$\w*'.self::SECRET_VAR.'\w*|[\'"]\w*'.self::SECRET_VAR.'\w*[\'"]/i', $line) === 1
                    && preg_match('/(?<![\w>:$])(?:rand|mt_rand|srand|mt_srand|uniqid|str_shuffle|array_rand)\s*\(/', $line) === 1) {
                    $out[] = $this->finding(
                        Severity::High,
                        'A predictable non-cryptographic RNG (rand/mt_rand/uniqid/str_shuffle) is used for a security-sensitive token, secret or code.',
                        'Use random_bytes(), random_int(), Str::random() or Str::uuid().',
                        $file,
                        $ln,
                        $code,
                    );
                }

                // 3. Broken/weak symmetric cipher in openssl_encrypt()
                if (preg_match('/(?<![\w>:$])openssl_encrypt\s*\([^;]*[\'"](?:[^\'"]*-ecb|des(?:-[a-z0-9]+)?|rc4(?:-[a-z0-9]+)?|bf-[a-z0-9]+)[\'"]/i', $line) === 1) {
                    $out[] = $this->finding(
                        Severity::High,
                        'openssl_encrypt() uses a broken or unauthenticated cipher mode (ECB, DES, RC4 or Blowfish).',
                        'Use Laravel\'s Crypt facade (AES-256-CBC/GCM with HMAC) or aes-256-gcm with a random IV.',
                        $file,
                        $ln,
                        $code,
                    );
                }

                // 4. Loose comparison (== / !=) on passwords, tokens, hashes or signatures (PHP type juggling)
                if (preg_match('/\$\w*(?:password|passwd|token|secret|signature|hmac|digest|otp|api_?key)\w*\s*(?:==|!=)(?!=)/i', $line) === 1
                    && preg_match('/(?:==|!=)\s*(?:null|false|true|\'\'|"")/i', $line) !== 1) {
                    $out[] = $this->finding(
                        Severity::High,
                        'Loose comparison (== / !=) on a password, token, secret or signature is vulnerable to PHP type juggling and timing attacks.',
                        'Use hash_equals($expected, $provided) for tokens/signatures and Hash::check() for passwords.',
                        $file,
                        $ln,
                        $code,
                    );
                } elseif (preg_match('/(?:hash_hmac\s*\([^)]+\)\s*(?:===|!==)|\$\w*(?:signature|hmac|webhook_?sig|expected_?sig)\w*\s*(?:===|!==))/i', $line) === 1
                    && preg_match('/(?:===|!==)\s*(?:null|false|true|\'\'|"")/i', $line) !== 1) {
                    $out[] = $this->finding(
                        Severity::Medium,
                        'HMAC or signature comparison uses === / !== instead of constant-time hash_equals(): timing side channels can leak valid bytes.',
                        'Compare cryptographic signatures and tokens with hash_equals($expected, (string) $provided).',
                        $file,
                        $ln,
                        $code,
                    );
                }
            }
        }

        return $out;
    }
}
