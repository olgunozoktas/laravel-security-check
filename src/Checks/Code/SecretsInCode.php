<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Code;

use Olgun\SecurityCheck\BaseCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\PostFileCheck;
use Olgun\SecurityCheck\Severity;

/** A live secret written into the source, or a .env or key file committed to git. */
final class SecretsInCode extends BaseCheck implements PostFileCheck
{
    // Shapes of real secrets: Stripe, AWS, private keys, GitHub, Slack, Google/Firebase, OpenAI, Anthropic, SendGrid, Mailgun, npm.
    private const SECRET = '/(sk_live_[0-9A-Za-z]{16,}|rk_live_[0-9A-Za-z]{16,}|whsec_[0-9A-Za-z]{20,}|(?:AKIA|ASIA)[0-9A-Z]{16}|-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----|gh[pous]_[0-9A-Za-z]{30,}|github_pat_[0-9A-Za-z_]{40,}|xox[bpas]-[0-9A-Za-z-]{20,}|AIza[0-9A-Za-z\-_]{35}|sk-proj-[0-9A-Za-z\-_]{20,}|sk-ant-api03-[0-9A-Za-z\-_]{20,}|SG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43}|key-[0-9a-f]{32}|npm_[0-9A-Za-z]{36})/';

    // Connection strings with embedded credentials (non-local host, non-placeholder password).
    private const DB_URI = '/\b(?:mysql|pgsql|postgres|postgresql|mongodb(?:\+srv)?|redis|amqp):\/\/[^\s:@\/"\']+:(?P<pw>[^\s@\/"\']{6,})@(?P<host>[^\s:\/"\']+)/i';

    private const PLACEHOLDER_PW = '/^(?:password|secret|pass|changeme|example|placeholder|your[_-]|xxx+|\*+|<[^>]+>|\$\{?|\{\{)/i';

    private const LOCAL_HOST = '/^(?:localhost|127\.0\.0\.1|::1|mysql|postgres|pgsql|redis|db|database|host\.docker\.internal)$/i';

    public function group(): string { return 'code'; }

    public function files(Context $context): array
    {
        return $context->files->list(
            ['app', 'config', 'routes', 'database', 'resources'],
            ['.php', '.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.vue', '.svelte', '.json', '.yml', '.yaml'],
            true,
        );
    }

    public function run(Context $context): array
    {
        $out = [];
        foreach ($this->files($context) as $file) {
            array_push($out, ...$this->checkFile($file, $context));
        }
        array_push($out, ...$this->runGlobal($context));

        return $out;
    }

    public function checkFile(string $file, Context $context): array
    {
        $raw = $context->files->text($file);
        $hasSecret = preg_match(self::SECRET, $raw) === 1;
        $hasDbUri = str_contains($raw, '://') && preg_match(self::DB_URI, $raw) === 1;
        if (! $hasSecret && ! $hasDbUri) {
            return [];
        }

        $out = [];
        foreach ($context->files->lines($file) as $i => $code) {
            $ln = $i + 1;
            if ($hasSecret && preg_match(self::SECRET, $code, $m) === 1) {
                $out[] = $this->finding(
                    Severity::High,
                    'A secret is written into the source ('.substr($m[1], 0, 8).'…).',
                    'Revoke it now at its provider (it is in git history), then put the new one in .env and read it through config().',
                    $file,
                    $ln,
                    substr($m[1], 0, 8).'…',
                );
            }
            if ($hasDbUri && preg_match(self::DB_URI, $code, $m) === 1) {
                if (preg_match(self::LOCAL_HOST, $m['host']) === 1 || preg_match(self::PLACEHOLDER_PW, $m['pw']) === 1) {
                    continue;
                }
                $out[] = $this->finding(
                    Severity::High,
                    "A database or broker URI with an embedded password for {$m['host']} is written into the source.",
                    'Rotate the password, move the connection URI to .env and read it through config().',
                    $file,
                    $ln,
                    '***@'.$m['host'],
                );
            }
        }

        return $out;
    }

    public function runGlobal(Context $context): array
    {
        $out = [];
        $tracked = @shell_exec('cd '.escapeshellarg($context->base()).' && git ls-files .env .env.local .env.production .env.staging .env.backup auth.json "*.pem" "*.key" "*.p12" "*.pfx" 2>/dev/null');
        foreach (array_filter(explode("\n", (string) $tracked)) as $env) {
            if ($context->onlyFiles !== null && ! in_array($env, $context->onlyFiles, true)) {
                continue;
            }
            $out[] = $this->finding(
                Severity::High,
                "$env is committed to git: every secret in it is in the repository's history.",
                "Run git rm --cached $env, add it to .gitignore, and rotate every secret that it holds.",
                $env,
            );
        }

        return $out;
    }
}
