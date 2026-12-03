<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Code;

use Olgun\SecurityCheck\BaseFileCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** A stored upload in a file that never checks the file's type: a user can upload a .php or an .html file. */
final class UnvalidatedUploads extends BaseFileCheck
{
    private const STORE = '/->(?:store|storeAs|storePublicly|storePubliclyAs|move)\s*\(/';

    private const UPLOAD = '/->file\(|UploadedFile|WithFileUploads|TemporaryUploadedFile|->hasFile\(/';

    private const TYPE_RULE = '/mimes:|mimetypes:|[\'"|]image[\'"|]|extensions:|File::types|File::image|Rule::imageFile|->extensions\(|->types\(/';

    public function group(): string { return 'code'; }

    public function files(Context $context): array
    {
        return $context->files->list(['app'], ['.php']);
    }

    public function checkFile(string $file, Context $context): array
    {
        $raw = $context->files->text($file);
        if (preg_match(self::UPLOAD, $raw) !== 1 || preg_match(self::STORE, $raw) !== 1) {
            return [];
        }
        $text = $context->files->phpText($file);
        if (preg_match(self::UPLOAD, $text) !== 1 || preg_match(self::TYPE_RULE, $text) === 1) {
            return [];
        }
        $out = [];
        foreach ($context->files->grepPhp([$file], self::STORE) as [, $line, $code]) {
            $out[] = $this->finding(Severity::Low, 'An upload is stored, and this file checks no file type (mimes, mimetypes, image, File::types).',
                'Validate the upload\'s type and size first: [\'file\' => [\'required\', \'file\', \'mimes:pdf,jpg,png\', \'max:10240\']]; never store it under public/ with its own name. (The rules may live in a Form Request: then this is a false finding.)', $file, $line, $code);
        }

        return $out;
    }
}
