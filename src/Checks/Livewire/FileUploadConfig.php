<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Livewire;

use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Livewire\Components;
use Olgun\SecurityCheck\Severity;

/** Livewire temporary_file_upload defaults accept any file type up to 12 MB without auth before component validation runs. */
final class FileUploadConfig extends LivewireCheck
{
    public function run(Context $context): array
    {
        $usesUploads = false;
        foreach (Components::files($context) as $file) {
            if (str_contains($context->files->phpText($file), 'WithFileUploads')) {
                $usesUploads = true;
                break;
            }
        }
        if (! $usesUploads) {
            return [];
        }

        $upload = $context->config('livewire.temporary_file_upload');
        if (! is_array($upload)) {
            return [];
        }

        $out = [];
        if (array_key_exists('middleware', $upload) && $upload['middleware'] === []) {
            $out[] = $this->finding(
                Severity::Medium,
                'livewire.temporary_file_upload.middleware is empty: the upload endpoint has neither auth nor rate limiting.',
                'Set temporary_file_upload.middleware to include throttle (and auth if only signed-in users may upload).',
                'config/livewire.php',
            );
        }
        if (($upload['rules'] ?? null) === null) {
            $out[] = $this->finding(
                Severity::Low,
                'livewire.temporary_file_upload.rules is null: Livewire accepts any file type up to 12 MB onto the temporary disk before component #[Validate] rules run.',
                'Restrict temporary_file_upload.rules in config/livewire.php (for example [\'required\', \'file\', \'mimes:jpg,png,pdf\', \'max:5120\']).',
                'config/livewire.php',
            );
        }

        return $out;
    }
}
