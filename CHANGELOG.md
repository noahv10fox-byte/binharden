# Changelog

All notable changes to this project are documented in this file.

## [0.1.0] - 2026-12-16

### Added

- Static ELF32/ELF64 checker for RELRO (`none`/`partial`/`full`), PIE, NX,
  stack canary and FORTIFY (`__*_chk` symbols).
- Human-readable report with score and compilation/linker recommendations.
- `--json` structured output and `--strict` exit code for CI use.
- Pure-Python ELF parser with little- and big-endian support and symbol-table
  uncertainty handling (`unknown` when tables are missing).
- Tests with synthetic ELF fixtures, CI, tag-driven release workflow and MIT
  license.
