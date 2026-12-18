# Changelog

All notable changes to this project are documented in this file.

## [0.3.0] - 2026-12-17

### Added

- Reads GNU property notes and reports `ibt` and `shstk` (`yes`, `no`, or
  `unknown` without a note), with a build recommendation when a note exists
  but does not advertise both CET features.
- Shared the improved ELF parser with GNU property support.
- New regression tests for CET fields, recommendations and report output.

## [0.2.0] - 2026-12-17

### Added

- `pie_kind` (`pie`, `shared`, `exec`, `other`) in text and JSON reports.
- `textrel` detection with a `-fPIC` recommendation, and broader canary symbol
  detection (`__stack_chk_fail_local`, `__stack_chk_guard`).
- FORTIFY detection now matches any `_chk` symbol except stack-check symbols.
- Extended ELF numbering support (`PN_XNUM`, extended section counts,
  `SHN_XINDEX` section-name table index) through the shared parser.
- Multi-file and directory checks (directory scan selects files starting
  with the ELF magic), stdin input with `-`, `--min-score N`, and combined
  JSON output with `file_count`, `score_total`, `max_score_total` and `files`.

### Changed

- Per-input errors no longer stop the run; exit code is 1 when any input
  fails or when a score is below the `--strict`/`--min-score` threshold.

### Tests

- Added tests for extended numbering, PIE kinds, canary and FORTIFY symbol
  variants, TEXTREL, multi-file/directory/stdin/min-score runs and a 250-case
  mutated-ELF fuzz loop.

## [0.1.0] - 2026-12-16

### Added

- Static ELF protection report for RELRO, PIE, NX, stack canary and FORTIFY
  with a 0-5 score and build recommendations, `--json`, `--strict`, tests,
  CI, release workflow and MIT license.
