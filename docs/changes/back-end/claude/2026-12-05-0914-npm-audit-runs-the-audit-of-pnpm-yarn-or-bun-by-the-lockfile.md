# npm-audit runs the audit of pnpm, Yarn or Bun by the lockfile

Date: 2026-12-05 09:14 +0200. Agent: claude.

- **What changed:** `npm-audit` (issue #26) chooses the audit command by the app's lockfile, in this order: `package-lock.json` -> `npm audit --omit=dev --json`; `pnpm-lock.yaml` -> `pnpm audit --prod --json`; `yarn.lock` -> `yarn audit --groups dependencies --json` (Yarn 1: `# yarn lockfile v1` in the file head) or `yarn npm audit --environment production --json` (Yarn 2+); `bun.lock` or `bun.lockb` -> `bun audit --production --json`. `src/Checks/Dependencies/JsAuditReport.php` reads each JSON shape (npm 7+, the npm 6 `advisories` shape of pnpm and Yarn 3, Yarn 1 and Yarn 4 NDJSON, Bun's package map) into one entry per package: the highest severity, each title once.
- **The command:** `php artisan security:check --only=dependencies` (not with `--offline`: the audit needs the network).
- **When to run it:** after an update to v0.4.2, in an app with `pnpm-lock.yaml`, `yarn.lock`, `bun.lock` or `bun.lockb`. The package manager must be on the PATH; else the check gives one Info finding.
- **What it must never do:** never treat an `error` line or a failed empty answer as "no advisory" (that gives an Info finding), and never audit development packages.
