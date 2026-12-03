<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Code;

use Olgun\SecurityCheck\BaseFileCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** Broadcast private/presence channels returning unconditional true allow any authenticated user to eavesdrop on other users' events. */
final class BroadcastChannels extends BaseFileCheck
{
    public function group(): string { return 'code'; }

    public function files(Context $context): array
    {
        return $context->files->exists('routes/channels.php') ? ['routes/channels.php'] : [];
    }

    public function checkFile(string $file, Context $context): array
    {
        $text = $context->files->phpText($file);
        if (! str_contains($text, 'Broadcast::channel')) {
            return [];
        }
        $rawLines = $context->files->lines($file);
        $out = [];

        $rx = '/Broadcast::channel\s*\(\s*[\'"]([^\'"]+)[\'"]\s*,\s*(?:static\s+)?(?:fn\s*\([^)]*\)(?:\s*:\s*\??[\w\\\\]+)?\s*=>\s*true\b|function\s*\([^)]*\)(?:\s*:\s*\w+)?\s*\{\s*return\s+true\s*;\s*\})/s';
        if (preg_match_all($rx, $text, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE) > 0) {
            foreach ($matches as $m) {
                $channel = $m[1][0];
                $line = substr_count($text, "\n", 0, (int) $m[0][1]) + 1;
                $out[] = $this->finding(
                    Severity::High,
                    "Broadcast channel \"{$channel}\" unconditionally returns true: any authenticated user can subscribe and receive private WebSocket events.",
                    'Verify ownership or membership inside the channel callback (e.g. return (int) $user->id === (int) $id;).',
                    $file,
                    $line,
                    $rawLines[$line - 1] ?? $channel,
                );
            }
        }

        return $out;
    }
}
