# The profile prints the shared file lists, reads and tokenizer time as their own lines

Date: 2026-12-06 02:01 +0200. Agent: claude.

- **What changed:** CheckRegistry subtracts the shared work (file lists, file reads, parsed views) from each check's time. SourceViews counts the reads and the views. The profile option prints (file lists), (file reads) and (tokenizer) lines; the JSON format gets shared_ms.
- **The command:** `php bin/security-check <app folder> --offline --profile`
- **When to run it:** To find the check that makes a scan slow.
- **What it must never do:** Never add a shared view to SourceViews without its time counter: its cost goes back onto the first check that asks for it.
