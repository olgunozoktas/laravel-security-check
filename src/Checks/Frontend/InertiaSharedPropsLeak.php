<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Frontend;

use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\FileCheck;
use Olgun\SecurityCheck\Severity;

/** Inertia shared props or render props leaking full User models (all columns & loaded relations) or secret config values into page HTML. */
final class InertiaSharedPropsLeak extends FrontendCheck implements FileCheck
{
    public function applies(Context $context): bool
    {
        return $context->hasInertia();
    }

    public function files(Context $context): array
    {
        return $context->files->list(['app'], ['.php']);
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
        $rawText = $context->files->text($file);
        if (! str_contains($rawText, 'Inertia') && ! str_contains($file, 'HandleInertiaRequests')) {
            return [];
        }
        $masked = $context->files->phpLines($file);
        $raw = $context->files->lines($file);
        $out = [];

        foreach ($masked as $i => $line) {
            $ln = $i + 1;
            $code = $raw[$i] ?? $line;

            // Sharing raw $request->user() or Auth::user() without ->only() / Resource / Data DTO
            if (preg_match('/[\'"](?:user|auth|currentUser|me)[\'"]\s*=>\s*(?:fn\s*\([^)]*\)\s*=>\s*)?(?:\$request->user\(\)|auth\(\)->user\(\)|Auth::user\(\))\s*(?:,|\])/', $line) === 1) {
                $out[] = $this->finding(
                    Severity::Medium,
                    'The full Eloquent User model is shared directly into Inertia props: every non-hidden column and loaded relation is serialized into data-page HTML on every response.',
                    'Project only the fields the frontend needs: $request->user()?->only(\'id\', \'name\', \'email\') or a dedicated UserResource.',
                    $file,
                    $ln,
                    $code,
                );
            }

            // Sharing secret config keys or env() inside Inertia middleware/props
            if (preg_match('/=>\s*(?:config\s*\(\s*[\'"](?:app\.key|database\.|mail\.mailers|services\.[^\'"]*(?:secret|token|password|key)|jwt\.|cashier\.secret)[^\'"]*[\'"]\s*\)|env\s*\(\s*[\'"][^\'"]*(?:SECRET|KEY|PASSWORD|TOKEN)[^\'"]*[\'"])/i', $line) === 1) {
                $out[] = $this->finding(
                    Severity::High,
                    'A server-side secret config or env value is passed into Inertia props, exposing it in the browser HTML payload.',
                    'Never pass server secrets into Inertia::share() or Inertia::render().',
                    $file,
                    $ln,
                    $code,
                );
            }
        }

        return $out;
    }
}
