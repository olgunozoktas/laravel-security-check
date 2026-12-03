<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Livewire;

use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Livewire\Components;
use Olgun\SecurityCheck\Severity;

/** A Livewire #[On] event listener that changes a record without authorization: browsers can invoke it via __dispatch. */
final class EventListenerAuth extends LivewireCheck
{
    public function run(Context $context): array
    {
        $out = [];
        foreach (Components::files($context) as $file) {
            $lines = Components::lines($context, $file);
            $bodies = Components::bodies($lines);

            foreach ($lines as $i => $line) {
                if (preg_match('/^\s*public\s+function\s+(\w+)\s*\(/', $line, $m) !== 1) {
                    continue;
                }
                $above = ($i > 0 ? $lines[$i - 1] : '')."\n".($i > 1 ? $lines[$i - 2] : '')."\n".($i > 2 ? $lines[$i - 3] : '');
                if (! preg_match('/#\[On\s*\(/', $above)) {
                    continue;
                }
                $body = $above."\n".implode("\n", array_slice($lines, $i, 45));
                if (Components::persists($body, $bodies) && ! Components::guarded($body, $bodies)) {
                    $out[] = $this->finding(
                        Severity::High,
                        "#[On] listener {$m[1]}() changes a record without authorization: any browser can dispatch the event with arbitrary arguments.",
                        'Authorize inside the listener ($this->authorize(...) or #[Authorize(...)]) against the resolved record.',
                        $file,
                        $i + 1,
                        $context->files->line($file, $i + 1),
                    );
                }
            }
        }

        return $out;
    }
}
