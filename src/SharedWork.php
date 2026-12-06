<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck;

/**
 * The shared work of a scan: the file reads and the parsed views (the PHP tokenizer pass, the Blade and JS comment
 * masks, the taint map, the comments). The first check that asks for a view pays for it, and later checks get it from
 * the cache. So this object keeps the time of that work apart from the checks, and counts for each check how many reads
 * and views it was the first to ask for. `SourceViews` reports each read and view; `CheckRegistry` names the check
 * that runs and reads the totals; `--profile` prints them.
 */
final class SharedWork
{
    /** The asker before the first check runs: the file lists and `applies()`. */
    public const LISTS = '(file lists)';

    /** The asker outside a run of the checks (for example the ignore filter after the run). */
    public const OUTSIDE = '(no check)';

    private int $readNs = 0;

    private int $viewNs = 0;

    private string $asker = self::OUTSIDE;

    /** @var array<string, int> asker => files read */
    private array $readsBy = [];

    /** @var array<string, int> asker => views built */
    private array $viewsBy = [];

    /** The check (or LISTS, OUTSIDE) that gets the reads and views from now on. */
    public function asking(string $asker): void
    {
        $this->asker = $asker;
    }

    /** One file was read; it started at `$startNs` (hrtime). */
    public function read(int $startNs): void
    {
        $this->readNs += hrtime(true) - $startNs;
        $this->readsBy[$this->asker] = ($this->readsBy[$this->asker] ?? 0) + 1;
    }

    /** One parsed view was built; it started at `$startNs` (hrtime). */
    public function view(int $startNs): void
    {
        $this->viewNs += hrtime(true) - $startNs;
        $this->viewsBy[$this->asker] = ($this->viewsBy[$this->asker] ?? 0) + 1;
    }

    /** All shared nanoseconds so far: `CheckRegistry` subtracts their growth from a check's time. */
    public function totalNs(): int
    {
        return $this->readNs + $this->viewNs;
    }

    /** @return array{reads: int, tokenizer: int} shared nanoseconds so far, by kind */
    public function times(): array
    {
        return ['reads' => $this->readNs, 'tokenizer' => $this->viewNs];
    }

    /** @return array{reads: array<string, int>, tokenizer: array<string, int>} asker => count so far, by kind */
    public function counts(): array
    {
        return ['reads' => $this->readsBy, 'tokenizer' => $this->viewsBy];
    }
}
