<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Code;

use Olgun\SecurityCheck\BaseFileCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\SecretName;
use Olgun\SecurityCheck\Severity;

/** Weak password hashes (md5/sha1), non-CSPRNG randomness for secrets, ECB/DES/RC4 ciphers, loose comparisons on secrets and non-constant-time HMAC checks. */
final class WeakCryptography extends BaseFileCheck
{
    /** Name words of a value that must be unpredictable: matched as whole word parts by SecretName. */
    private const SECRET_WORDS = ['password', 'passwd', 'pwd', 'token', 'secret', 'api key', 'otp', 'pin', 'pincode', 'passcode',
        'nonce', 'salt', 'reset code', 'verify code', 'verification code', 'session id', 'csrf', 'auth code', 'recovery', 'signature', 'hmac'];

    /**
     * Word pairs that make a secret word harmless: a version nonce (`versionNonce`) only orders the edits of a drawing
     * or a document, so a predictable value is safe. Each pair is matched by whole word parts (SecretName::parts()).
     */
    private const NOT_SECRET = [['version', 'nonce']];

    /** Name words of a value that a loose == must never compare. */
    private const COMPARE_WORDS = ['password', 'passwd', 'token', 'secret', 'signature', 'hmac', 'digest', 'otp', 'api key'];

    /**
     * One gate on the raw text for each rule below. A rule can match a masked line only when its gate matches the raw
     * file, so a file with no open gate is never tokenized. `/*` stands for a comment that the mask turns into spaces.
     */
    private const GATES = [
        'password-hash' => '/md5|sha1/i',
        'weak-random' => '~(?:rand|uniqid|str_shuffle)\s*(?:\(|/\*)~i',
        'weak-cipher' => '/openssl_encrypt/i',
        'loose-compare' => '~(?:password|passwd|token|secret|signature|hmac|digest|otp|api_?key)\w*\s*(?:[!=]=|/\*)~i',
        'timing-compare' => '~hash_hmac|(?:sig|hmac)\w*\s*(?:[!=]==|/\*)~i',
    ];

    public function group(): string { return 'code'; }

    public function files(Context $context): array
    {
        return $context->files->list(['app', 'routes'], ['.php']);
    }

    public function checkFile(string $file, Context $context): array
    {
        $text = $context->files->text($file);
        $open = [];
        foreach (self::GATES as $rule => $gate) {
            $open[$rule] = preg_match($gate, $text) === 1;
        }
        if (! in_array(true, $open, true)) {
            return [];
        }
        $masked = $context->files->phpLines($file);
        $raw = $context->files->lines($file);
        $out = [];

        foreach ($masked as $i => $line) {
            $ln = $i + 1;
            $code = $raw[$i] ?? $line;

            if ($open['password-hash'] && preg_match('/(?:(?<![\w>:$])(?:md5|sha1)\s*\([^;]*\$\w*(?:password|passwd|pwd)\w*|hash\s*\(\s*[\'"](?:md5|sha1)[\'"]\s*,[^;]*\$\w*(?:password|passwd|pwd)\w*)/i', $line) === 1) {
                $out[] = $this->finding(Severity::High, 'A password is hashed with md5/sha1: fast unsalted hashes can be cracked offline at billions per second.', 'Use Hash::make() / Hash::check() (bcrypt or Argon2id).', $file, $ln, $code);
            }
            if ($open['weak-random'] && preg_match('/(?<![\w>:$])(?:rand|mt_rand|srand|mt_srand|uniqid|str_shuffle|array_rand)\s*\(/', $line) === 1
                && preg_match_all('/\$(\w+)|[\'"](\w+)[\'"]/', $line, $names) > 0
                && SecretName::any(self::withoutNotSecret(array_filter([...$names[1], ...$names[2]])), self::SECRET_WORDS)) {
                $out[] = $this->finding(Severity::High, 'A predictable non-cryptographic RNG (rand/mt_rand/uniqid/str_shuffle) is used for a security-sensitive token, secret or code.', 'Use random_bytes(), random_int(), Str::random() or Str::uuid().', $file, $ln, $code);
            }
            if ($open['weak-cipher'] && preg_match('/(?<![\w>:$])openssl_encrypt\s*\([^;]*[\'"](?:[^\'"]*-ecb|des(?:-[a-z0-9]+)?|rc4(?:-[a-z0-9]+)?|bf-[a-z0-9]+)[\'"]/i', $line) === 1) {
                $out[] = $this->finding(Severity::High, 'openssl_encrypt() uses a broken or unauthenticated cipher mode (ECB, DES, RC4 or Blowfish).', 'Use Laravel\'s Crypt facade (AES-256-CBC/GCM with HMAC) or aes-256-gcm with a random IV.', $file, $ln, $code);
            }
            if ($open['loose-compare'] && preg_match_all('/\$(\w+)\s*(?:==|!=)(?!=)/', $line, $compared) > 0
                && SecretName::any($compared[1], self::COMPARE_WORDS)
                && preg_match('/(?:==|!=)\s*(?:null|false|true|\'\'|"")/i', $line) !== 1) {
                $out[] = $this->finding(Severity::High, 'Loose comparison (== / !=) on a password, token, secret or signature is vulnerable to PHP type juggling and timing attacks.', 'Use hash_equals($expected, $provided) for tokens/signatures and Hash::check() for passwords.', $file, $ln, $code);
            } elseif ($open['timing-compare'] && preg_match('/(?:hash_hmac\s*\([^)]+\)\s*(?:===|!==)|\$\w*(?:signature|hmac|webhook_?sig|expected_?sig)\w*\s*(?:===|!==))/i', $line) === 1
                && preg_match('/(?:===|!==)\s*(?:null|false|true|\'\'|"")/i', $line) !== 1) {
                $out[] = $this->finding(Severity::Medium, 'HMAC or signature comparison uses === / !== instead of constant-time hash_equals(): timing side channels can leak valid bytes.', 'Compare cryptographic signatures and tokens with hash_equals($expected, (string) $provided).', $file, $ln, $code);
            }
        }

        return $out;
    }

    /** @param array<string> $names @return list<string> the names whose word parts hold no NOT_SECRET pair */
    private static function withoutNotSecret(array $names): array
    {
        return array_values(array_filter($names, static function (string $name): bool {
            $parts = SecretName::parts($name);
            foreach (self::NOT_SECRET as $pair) {
                if (array_diff($pair, $parts) === []) {
                    return false;
                }
            }

            return true;
        }));
    }
}
