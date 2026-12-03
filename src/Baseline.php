<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck;

/**
 * Fingerprints accepted findings so legacy apps can fail CI only on NEW security findings.
 *
 * Fingerprints intentionally exclude line numbers so unrelated edits above an existing finding do not break the
 * baseline; duplicate identical lines in the same file are tracked by occurrence count.
 */
final class Baseline
{
    /** @param array<string, int> $counts fingerprint => accepted occurrence count */
    public function __construct(private readonly array $counts = []) {}

    public static function load(string $path): self
    {
        if (! is_file($path)) {
            return new self([]);
        }
        $data = json_decode((string) @file_get_contents($path), true);
        if (! is_array($data) || ! is_array($data['entries'] ?? null)) {
            return new self([]);
        }
        $counts = [];
        foreach ($data['entries'] as $hash => $entry) {
            if (is_string($hash) && is_array($entry)) {
                $counts[$hash] = max(1, (int) ($entry['count'] ?? 1));
            }
        }

        return new self($counts);
    }

    /** @param list<Finding> $findings */
    public static function write(string $path, array $findings): void
    {
        $entries = [];
        foreach ($findings as $f) {
            $hash = self::fingerprint($f);
            if (! isset($entries[$hash])) {
                $entries[$hash] = [
                    'check' => $f->check,
                    'file' => $f->file,
                    'code' => $f->code ?? $f->message,
                    'count' => 1,
                ];
            } else {
                $entries[$hash]['count']++;
            }
        }
        ksort($entries);

        $dir = dirname($path);
        if (! is_dir($dir)) {
            @mkdir($dir, 0777, true);
        }
        file_put_contents($path, (string) json_encode([
            'version' => 1,
            'generated_at' => gmdate('Y-m-d\TH:i:s\Z'),
            'entries' => $entries,
        ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE)."\n");
    }

    public static function fingerprint(Finding $finding): string
    {
        $snippet = preg_replace('/\s+/', ' ', trim((string) ($finding->code ?? $finding->message)));

        return hash('sha256', $finding->check.'|'.($finding->file ?? '').'|'.$snippet);
    }

    /**
     * Filters out baselined findings: [kept findings, baselined count, stale baseline entries].
     *
     * @param  list<Finding>  $findings
     * @return array{0: list<Finding>, 1: int, 2: int}
     */
    public function filter(array $findings): array
    {
        if ($this->counts === []) {
            return [$findings, 0, 0];
        }

        $remaining = $this->counts;
        $kept = [];
        $baselined = 0;

        foreach ($findings as $f) {
            $hash = self::fingerprint($f);
            if (($remaining[$hash] ?? 0) > 0) {
                $remaining[$hash]--;
                $baselined++;

                continue;
            }
            $kept[] = $f;
        }

        $stale = 0;
        foreach ($remaining as $left) {
            $stale += max(0, $left);
        }

        return [$kept, $baselined, $stale];
    }
}
