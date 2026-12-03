<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Code;

use Olgun\SecurityCheck\BaseFileCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** Horizon, Telescope, and Pulse dashboard gates that unconditionally return true expose queues, jobs, requests, and metrics to every user. */
final class HorizonTelescopeAuth extends BaseFileCheck
{
    public function group(): string { return 'code'; }

    public function files(Context $context): array
    {
        return $context->files->list(['app/Providers'], ['.php']);
    }

    public function checkFile(string $file, Context $context): array
    {
        $raw = $context->files->text($file);
        if (preg_match('/Horizon|Telescope|viewHorizon|viewTelescope|viewPulse/i', $raw) !== 1) {
            return [];
        }
        $text = $context->files->phpText($file);
        $out = [];

        $patterns = [
            '/(?:Horizon|Telescope)::auth\s*\(\s*(?:fn\s*\([^)]*\)(?:\s*:\s*\??[\w\\\\]+)?\s*=>\s*true\b|function\s*\([^)]*\)[^{]*\{\s*return\s+true\s*;\s*\})/is' => 'Dashboard ::auth() callback unconditionally returns true',
            '/Gate::define\s*\(\s*[\'"](viewHorizon|viewTelescope|viewPulse)[\'"]\s*,\s*(?:fn\s*\([^)]*\)(?:\s*:\s*\??[\w\\\\]+)?\s*=>\s*true\b|function\s*\([^)]*\)[^{]*\{\s*return\s+true\s*;\s*\})/is' => 'Dashboard Gate::define() unconditionally returns true',
        ];

        foreach ($patterns as $rx => $label) {
            if (preg_match_all($rx, $text, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE) === 0) {
                continue;
            }
            foreach ($matches as $m) {
                $line = substr_count(substr($text, 0, (int) $m[0][1]), "\n") + 1;
                $out[] = $this->finding(
                    Severity::High,
                    "{$label}: any user can open internal Horizon, Telescope, or Pulse dashboards in production.",
                    'Restrict dashboard access to explicit admin emails, roles, or permissions (e.g. in_array($user->email, config(\'app.admin_emails\'), true)).',
                    $file,
                    $line,
                    $context->files->line($file, $line),
                );
            }
        }

        return $out;
    }
}
