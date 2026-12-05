# JSON writers keep invalid UTF-8; --diff refuses a ref that starts with a dash

Date: 2026-12-06 01:28 +0200. Agent: claude.

- **What changed:** JsonFormatter, SarifFormatter, Baseline and ResultCache encode with JSON_INVALID_UTF8_SUBSTITUTE: a byte that is not UTF-8 becomes U+FFFD, so --format=json, --format=sarif, --generate-baseline and --cache no longer write an empty file. GitDiff::changedFiles() gives null for a --diff ref that starts with '-', so git cannot read it as an option such as --output=<file>; the command then exits 2.
- **The command:** `vendor/bin/pest tests/FormattersTest.php tests/NonUtf8SourceTest.php tests/GitDiffTest.php tests/SecurityStandardsMapTest.php`
- **When to run it:** After a change to a formatter, to Baseline, to ResultCache or to GitDiff.
- **What it must never do:** Never pass a user ref to git without the dash check; never remove JSON_INVALID_UTF8_SUBSTITUTE from a JSON writer.
