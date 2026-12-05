# SourceFiles split into SourceViews and SourceGrep (Facade)

Date: 2026-12-05 09:35 +0200. Agent: claude.

- **What changed:** src/SourceFiles.php keeps the file list of a scan (list, listAll, exists, isFiltered, largeCount) and each public method of before. The cached views of one file (text, lines, phpText, phpCodeText, phpLines, phpCodeLines, phpBacktickLines, phpTaint, commentsByLine, bladeText, bladeLines, jsText, jsLines, markSeen, count) are in src/SourceViews.php, with the one-pass tokenizer cache. The grep helpers (grep, grepPhp, grepBlade, grepJs) are in src/SourceGrep.php. SourceFiles calls them (Facade). No check changes.
- **The command:** `vendor/bin/pest tests/SourceFilesFacadeTest.php tests/EnginePerformanceTest.php`
- **When to run it:** after a change to a public method of SourceFiles, SourceViews or SourceGrep
- **What it must never do:** never call SourceViews or SourceGrep from a check: a check reaches files only through $context->files; never add a public method to SourceViews or SourceGrep without its delegator in SourceFiles (the Facade test fails)
