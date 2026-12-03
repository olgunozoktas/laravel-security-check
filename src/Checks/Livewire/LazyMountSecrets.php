<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Livewire;

use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\FileCheck;
use Olgun\SecurityCheck\Severity;

/** A lazy Livewire component base64-encodes (not encrypts) its mount parameters into the page HTML. */
final class LazyMountSecrets extends LivewireCheck implements FileCheck
{
    private const SECRET_PROP = '/(?<![\w-]):?(?:token|secret|password|api[-_]?key|signed[-_]?url|private[-_]?key|access[-_]?token|auth[-_]?token|webhook[-_]?secret|credentials)\s*=/i';

    private const TAG_RX = '/<livewire:[\w.-]+\b(?P<attrs>(?:[^>"\']|"[^"]*"|\'[^\']*\')*?)>/is';

    public function files(Context $context): array
    {
        return $context->bladeFiles();
    }

    public function run(Context $context): array
    {
        $out = [];
        foreach ($this->files($context) as $file) {
            array_push($out, ...$this->checkFile($file, $context));
        }

        return $out;
    }

    public function checkFile(string $file, Context $context): array
    {
        if (! str_contains($context->files->text($file), '<livewire:')) {
            return [];
        }
        $text = $context->files->bladeText($file);
        if (! str_contains($text, '<livewire:')) {
            return [];
        }
        if (preg_match_all(self::TAG_RX, $text, $tags, PREG_SET_ORDER | PREG_OFFSET_CAPTURE) === 0) {
            return [];
        }
        $out = [];
        foreach ($tags as $tag) {
            $attrs = $tag['attrs'][0];
            if (preg_match('/\blazy(?:\s*=|\b)/i', $attrs) !== 1) {
                continue;
            }
            if (preg_match(self::SECRET_PROP, $attrs, $prop) === 1) {
                $line = substr_count($text, "\n", 0, (int) $tag[0][1]) + 1;
                $out[] = $this->finding(
                    Severity::High,
                    'A lazy Livewire component receives a sensitive mount parameter ('.trim($prop[0], '=').'): Livewire base64-encodes lazy mount parameters into the page HTML.',
                    'Pass only an authorized record ID to a lazy component and resolve secrets or signed URLs inside mount().',
                    $file,
                    $line,
                    $context->files->line($file, $line),
                );
            }
        }

        return $out;
    }
}
