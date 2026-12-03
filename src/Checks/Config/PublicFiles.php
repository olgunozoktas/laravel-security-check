<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Config;

use Olgun\SecurityCheck\BaseCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** Files under public/ that the web server gives to anyone: secrets, a repository, dumps, backups, phpinfo. */
final class PublicFiles extends BaseCheck
{
    private const NAMES = [
        '.env', '.env.backup', '.env.production', '.env.local', '.git', '.DS_Store',
        'phpinfo.php', 'info.php', 'adminer.php', 'composer.json', 'composer.lock', 'auth.json',
    ];

    private const SUFFIXES = ['.sql', '.sql.gz', '.bak', '.old', '.orig', '.swp', '.zip', '.tar.gz', '.log', '.sqlite', '.sqlite3', '.pem', '.key'];

    public function group(): string { return 'config'; }

    public function run(Context $context): array
    {
        $public = $context->base().'/public';
        if (! is_dir($public)) {
            return [];
        }
        $out = [];
        foreach (self::NAMES as $name) {
            if (file_exists("$public/$name")) {
                $severity = $name === '.DS_Store' ? Severity::Low : Severity::High;
                $out[] = $this->finding($severity, "public/$name can be downloaded by anyone.", "Move public/$name out of public/ (or delete it), and check the web server's logs for downloads of it.", "public/$name");
            }
        }
        // `npm run dev` writes public/hot; while it exists, @vite loads every script from the dev server URL in it.
        if ($context->production() && is_file("$public/hot")) {
            $out[] = $this->finding(Severity::Medium, 'public/hot exists in production: @vite loads the scripts of every page from the Vite dev server URL in that file, not from the built assets.', 'Delete public/hot on the server, run npm run build, and keep public/hot out of the deploy (it is in the default .gitignore).', 'public/hot');
        }
        foreach ((array) @scandir($public) as $name) {
            if (! is_string($name) || in_array($name, self::NAMES, true)) {
                continue;
            }
            foreach (self::SUFFIXES as $suffix) {
                if (str_ends_with(strtolower($name), $suffix) && is_file("$public/$name")) {
                    $out[] = $this->finding(Severity::High, "public/$name looks like a dump, key, backup or log, and anyone can download it.", "Move public/$name out of public/.", "public/$name");
                    break;
                }
            }
        }

        return $out;
    }
}
