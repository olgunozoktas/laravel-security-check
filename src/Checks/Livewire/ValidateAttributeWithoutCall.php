<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Livewire;

use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Livewire\Components;
use Olgun\SecurityCheck\Severity;

/** Real-time #[Validate] swallows validation exceptions on update; persisting actions still run unless $this->validate() is called. */
final class ValidateAttributeWithoutCall extends LivewireFileCheck
{
    private const ACTION = '/^\s*public\s+function\s+(save|store|create|update|submit|confirm|checkout|pay|publish|register)\w*\s*\(/i';

    private const LIFECYCLE = '/^\s*public\s+function\s+(updated|updating|mount|boot|booted|hydrate|dehydrate|rendering|rendered)/i';

    protected function checkComponent(string $file, Context $context): array
    {
        if (! str_contains($context->files->text($file), '#[Validate(')) {
            return [];
        }
        $out = [];
        $lines = Components::lines($context, $file);
        $bodies = Components::bodies($lines);

        foreach ($lines as $i => $line) {
            if (preg_match(self::LIFECYCLE, $line) === 1 || preg_match(self::ACTION, $line, $m) !== 1) {
                continue;
            }
            $body = implode("\n", array_slice($lines, $i, 45));
            if (Components::persists($body, $bodies) && ! Components::validates($body, $bodies)) {
                $out[] = $this->finding(
                    Severity::Medium,
                    "{$m[1]}() writes to the database in a component using #[Validate], without calling \$this->validate(): real-time #[Validate] does not block the action when a client submits invalid data in the same request.",
                    'Call $this->validate() (or $this->form->validate()) at the start of the action before persisting.',
                    $file,
                    $i + 1,
                    $context->files->line($file, $i + 1),
                );
            }
        }

        return $out;
    }
}
