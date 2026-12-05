<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck;

/**
 * Content-hash result cache for FileCheck findings.
 *
 * Unchanged files reuse cached findings across repeated local and CI runs; any change to a file's SHA-1, the enabled
 * check list, strict mode or security-check config invalidates affected entries automatically.
 */
final class ResultCache
{
    private const FORMAT_VERSION = 1;

    /** @var array<string, array{hash: string, checks: string, findings: list<array<string, mixed>>}> */
    private array $files = [];

    private bool $dirty = false;

    private int $hits = 0;

    private int $misses = 0;

    public function __construct(
        private readonly string $path,
        private readonly string $contextFingerprint,
    ) {
        $this->load();
    }

    public function hits(): int
    {
        return $this->hits;
    }

    public function misses(): int
    {
        return $this->misses;
    }

    /** @return list<Finding>|null null on cache miss */
    public function get(string $relative, string $fileHash, string $checksKey): ?array
    {
        $entry = $this->files[$relative] ?? null;
        if (! is_array($entry) || ($entry['hash'] ?? '') !== $fileHash || ($entry['checks'] ?? '') !== $checksKey) {
            $this->misses++;

            return null;
        }
        $findings = [];
        foreach ((array) ($entry['findings'] ?? []) as $row) {
            if (! is_array($row)) {
                $this->misses++;

                return null;
            }
            $sev = Severity::tryFrom((string) ($row['severity'] ?? ''));
            if ($sev === null) {
                $this->misses++;

                return null;
            }
            $findings[] = new Finding(
                (string) ($row['check'] ?? ''),
                $sev,
                (string) ($row['message'] ?? ''),
                (string) ($row['remedy'] ?? ''),
                isset($row['file']) ? (string) $row['file'] : null,
                isset($row['line']) ? (int) $row['line'] : null,
                isset($row['code']) ? (string) $row['code'] : null,
            );
        }
        $this->hits++;

        return $findings;
    }

    /** @param list<Finding> $findings */
    public function put(string $relative, string $fileHash, string $checksKey, array $findings): void
    {
        $this->files[$relative] = [
            'hash' => $fileHash,
            'checks' => $checksKey,
            'findings' => array_map(static fn (Finding $f): array => $f->toArray(), $findings),
        ];
        $this->dirty = true;
    }

    public function persist(): void
    {
        if (! $this->dirty) {
            return;
        }
        $dir = dirname($this->path);
        if (! is_dir($dir)) {
            @mkdir($dir, 0777, true);
        }
        @file_put_contents($this->path, (string) json_encode([
            'version' => self::FORMAT_VERSION,
            'context' => $this->contextFingerprint,
            'files' => $this->files,
        ], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE));
        $this->dirty = false;
    }

    private function load(): void
    {
        if (! is_file($this->path)) {
            return;
        }
        $data = json_decode((string) @file_get_contents($this->path), true);
        if (! is_array($data)
            || ($data['version'] ?? null) !== self::FORMAT_VERSION
            || ($data['context'] ?? null) !== $this->contextFingerprint
            || ! is_array($data['files'] ?? null)) {
            return;
        }
        $this->files = $data['files'];
    }
}
