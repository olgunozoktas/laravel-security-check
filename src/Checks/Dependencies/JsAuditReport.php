<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Dependencies;

/**
 * Reads the JSON answer of a JavaScript package manager's audit command into one list of vulnerable packages.
 *
 * Each reader returns null when the output is not an audit answer (no network, an error), else a list of
 * `['package' => string, 'severity' => string, 'titles' => list<string>, 'range' => string]`, one entry per package.
 */
final class JsAuditReport
{
    /** npm 7+: `{"vulnerabilities": {"<package>": {"severity", "range", "via": [...]}}}`; npm 6: the `advisories` shape. */
    public static function npm(string $output): ?array
    {
        $json = json_decode($output, true);
        if (! is_array($json)) {
            return null;
        }
        if (! isset($json['vulnerabilities'])) {
            return isset($json['advisories']) ? self::advisories($json['advisories']) : null;
        }

        $out = [];
        foreach ((array) $json['vulnerabilities'] as $package => $vuln) {
            if (! is_array($vuln)) {
                continue;
            }
            $titles = [];
            foreach ((array) ($vuln['via'] ?? []) as $v) {
                if (is_array($v) && isset($v['title'])) {
                    $titles[] = $v['title'].(isset($v['url']) ? ' ('.$v['url'].')' : '');
                } elseif (is_string($v)) {
                    $titles[] = $v;
                }
            }
            $out[] = ['package' => (string) $package, 'severity' => (string) ($vuln['severity'] ?? ''), 'titles' => $titles, 'range' => (string) ($vuln['range'] ?? '*')];
        }

        return $out;
    }

    /** pnpm (and Yarn 3): the npm 6 shape `{"advisories": {"<id>": {"module_name", "severity", "title", "url", "vulnerable_versions"}}}`. */
    public static function pnpm(string $output): ?array
    {
        $json = json_decode($output, true);

        return is_array($json) && isset($json['advisories']) ? self::advisories($json['advisories']) : null;
    }

    /**
     * Yarn, one JSON object per line. Yarn 1: `{"type": "auditAdvisory", "data": {"advisory": {...}}}` and an
     * `auditSummary` line. Yarn 4: `{"value": "<package>", "children": {"Severity", "Issue", "URL", "Vulnerable Versions"}}`.
     * Yarn 3 prints the npm 6 shape in one object. An `error` line means no answer; an empty output or an `info` line
     * means no advisory only when the command succeeded.
     */
    public static function yarn(string $output, bool $succeeded): ?array
    {
        $whole = json_decode($output, true);
        if (is_array($whole) && isset($whole['advisories'])) {
            return self::advisories($whole['advisories']);
        }
        if (trim($output) === '') {
            return $succeeded ? [] : null;
        }

        $advisories = [];
        $summary = false;
        $info = false;
        foreach (preg_split('/\R/', $output) ?: [] as $line) {
            $row = json_decode($line, true);
            if (! is_array($row)) {
                continue;
            }
            $type = $row['type'] ?? null;
            if ($type === 'error') {
                return null;
            }
            $summary = $summary || $type === 'auditSummary';
            $info = $info || $type === 'info';
            if ($type === 'auditAdvisory' && is_array($row['data']['advisory'] ?? null)) {
                $advisories[] = $row['data']['advisory'];
            } elseif (isset($row['value'], $row['children']) && is_array($row['children'])) {
                $c = $row['children'];
                $advisories[] = ['module_name' => $row['value'], 'severity' => $c['Severity'] ?? '', 'title' => $c['Issue'] ?? '', 'url' => $c['URL'] ?? null, 'vulnerable_versions' => $c['Vulnerable Versions'] ?? '*'];
            }
        }

        // Yarn exits with an error code when it finds advisories. With none, only Yarn 1's summary line, or an info
        // line of a command that succeeded ("No audit suggestions"), is an answer.
        if ($advisories !== [] || $summary || ($info && $succeeded)) {
            return self::advisories($advisories);
        }

        return null;
    }

    /** Bun: `{"<package>": [{"title", "url", "severity", "vulnerable_versions"}]}`; `{}` when no package has an advisory. */
    public static function bun(string $output): ?array
    {
        $json = json_decode($output, true);
        if (! is_array($json) || ($json !== [] && array_is_list($json))) {
            return null;
        }
        $advisories = [];
        foreach ($json as $package => $list) {
            if (! is_array($list) || ! array_is_list($list)) {
                return null;
            }
            foreach ($list as $advisory) {
                if (is_array($advisory)) {
                    $advisories[] = ['module_name' => (string) $package] + $advisory;
                }
            }
        }

        return self::advisories($advisories);
    }

    /**
     * Advisories in the npm 6 shape, merged into one entry per package: the highest severity, each title once, each
     * range once.
     *
     * @param  iterable<mixed>  $advisories
     */
    private static function advisories(mixed $advisories): array
    {
        $rank = ['info' => 0, 'low' => 1, 'moderate' => 2, 'medium' => 2, 'high' => 3, 'critical' => 4];
        $byPackage = [];
        foreach ((array) $advisories as $a) {
            if (! is_array($a) || ! isset($a['module_name'])) {
                continue;
            }
            $package = (string) $a['module_name'];
            $entry = $byPackage[$package] ?? ['package' => $package, 'severity' => '', 'titles' => [], 'ranges' => []];
            $severity = strtolower((string) ($a['severity'] ?? ''));
            if (($rank[$severity] ?? 2) > ($rank[$entry['severity']] ?? -1)) {
                $entry['severity'] = $severity;
            }
            $title = (string) ($a['title'] ?? '');
            if ($title !== '') {
                $entry['titles'][] = $title.(isset($a['url']) && is_string($a['url']) && $a['url'] !== '' ? ' ('.$a['url'].')' : '');
            }
            $entry['ranges'][] = (string) ($a['vulnerable_versions'] ?? '*');
            $byPackage[$package] = $entry;
        }

        return array_values(array_map(static fn (array $e): array => [
            'package' => $e['package'],
            'severity' => $e['severity'],
            'titles' => array_values(array_unique($e['titles'])),
            'range' => implode(' || ', array_unique($e['ranges'])),
        ], $byPackage));
    }
}
