<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Code;

use Olgun\SecurityCheck\BaseCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** XML parsing flags LIBXML_NOENT / LIBXML_DTDLOAD or libxml_disable_entity_loader(false) enable XXE file read and SSRF. */
final class XxeInjection extends BaseCheck
{
    public function group(): string { return 'code'; }

    public function run(Context $context): array
    {
        $out = [];
        $files = $context->files->list(['app', 'routes'], ['.php']);

        foreach ($files as $file) {
            if (preg_match('/LIBXML_NOENT|LIBXML_DTDLOAD|libxml_disable_entity_loader/i', $context->files->text($file)) !== 1) {
                continue;
            }
            $masked = $context->files->phpLines($file);
            $raw = $context->files->lines($file);

            foreach ($masked as $i => $line) {
                if (preg_match('/\b(?:LIBXML_NOENT|LIBXML_DTDLOAD)\b|libxml_disable_entity_loader\s*\(\s*false\s*\)/i', $line) === 1) {
                    $out[] = $this->finding(
                        Severity::High,
                        'External XML entity resolution is enabled (LIBXML_NOENT / LIBXML_DTDLOAD / libxml_disable_entity_loader(false)): parsing untrusted XML can read local files or trigger SSRF.',
                        'Remove LIBXML_NOENT and LIBXML_DTDLOAD flags so libxml2 never resolves external entities.',
                        $file,
                        $i + 1,
                        $raw[$i] ?? $line,
                    );
                }
            }
        }

        return $out;
    }
}
