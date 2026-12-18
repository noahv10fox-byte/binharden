# binharden

[![CI](https://github.com/noahv10fox-byte/binharden/actions/workflows/ci.yml/badge.svg)](https://github.com/noahv10fox-byte/binharden/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)

_Version: 0.3.0_

`binharden` checks five protections on compiled ELF binaries — RELRO, PIE, NX,
stack canary and FORTIFY — and prints a short report with concrete compiler
and linker flags for anything missing. It is a static, read-only triage tool
for build pipelines, labs and authorized security review.

## Installation

```sh
python -m pip install -e .
binharden --version
```

Development dependencies:

```sh
python -m pip install -e ".[dev]"
```

## Example

```text
$ binharden /bin/true
file: /bin/true
format: ELF64 little-endian x86-64 (DYN)
protections:
  relro: full
  pie: yes (pie)
  nx: yes
  canary: yes
  fortify: yes
  textrel: no
fortified_functions: __fprintf_chk, __printf_chk
score: 5/5
recommendations:
  - All five checked protections are enabled; no build changes required.
```

When protections are missing, the report lists the matching flags:

```text
protections:
  relro: none
  pie: no (exec)
  nx: unknown
  canary: no
  fortify: no
  textrel: no
score: 0/5
recommendations:
  - Build and link with -Wl,-z,relro,-z,now for full RELRO.
  - Rebuild or link as PIE with -fPIE -pie.
  - Link with -Wl,-z,noexecstack to require a non-executable stack.
  - Rebuild with -fstack-protector-strong (or -fstack-protector-all).
  - Build with -O2 -D_FORTIFY_SOURCE=3 so fortified libc calls are linked.
```

JSON output and CI-friendly exit codes are available:

```sh
binharden ./a.out --json
binharden ./a.out --strict
binharden build/bin/ --min-score 4
cat ./a.out | binharden - --json
```

- Multiple files and directories are accepted. A directory is scanned
  recursively for regular files that start with the ELF magic (`\x7fELF`);
  symlinks and non-ELF files are skipped. An explicit file is always parsed.
- `--strict` exits with code 1 when any binary scores below 5/5.
  `--min-score N` (0-5) exits with code 1 when any binary scores below `N`.
  Without either option, a valid report exits with code 0.
- One input uses the single-file report shape. Multiple inputs or a directory
  print `== path` sections and `total files: N, score total: S/5N`; `--json`
  returns `file_count`, `score_total`, `max_score_total` and `files`.
- Read and parse errors are printed per input to stderr; the other inputs are
  still processed and the exit code is 1.

## Showcase

The weak-binary sample from the tests (32-bit-free fixture ELF64 with
`ET_EXEC`, no RELRO, no `PT_GNU_STACK`, no bind-now and only `puts`) yields:

```console
$ binharden weak.elf
file: weak.elf
format: ELF64 little-endian x86-64 (EXEC)
protections:
  relro: none
  pie: no (exec)
  nx: unknown
  canary: no
  fortify: no
  textrel: no
fortified_functions: none
score: 0/5
recommendations:
  - Build and link with -Wl,-z,relro,-z,now for full RELRO.
  - Rebuild or link as PIE with -fPIE -pie.
  - Link with -Wl,-z,noexecstack to require a non-executable stack.
  - Rebuild with -fstack-protector-strong (or -fstack-protector-all).
  - Build with -O2 -D_FORTIFY_SOURCE=3 so fortified libc calls are linked.
```

A `TEXTREL` dynamic tag adds a recommendation even when all five protections
score:

```text
  - Rebuild with -fPIC and avoid text relocations (DT_TEXTREL is present).
```

Tests include a 250-case mutated-ELF fuzz loop that must either raise
`ELFError` or return a score between 0 and `max_score`.

## What is checked

- **RELRO**: `none` without `PT_GNU_RELRO`; `partial` with `PT_GNU_RELRO`;
  `full` when bind-now is requested through `DT_BIND_NOW`, `DF_BIND_NOW` or
  `DF_1_NOW`.
- **PIE**: `yes` for `ET_DYN`, `no` for `ET_EXEC`, `unknown` for other ELF
  types. The `pie_kind` field distinguishes a real PIE executable (`PT_INTERP`
  or `DF_1_PIE`), a `shared` object without those markers, `exec`, `rel` and
  `other`.
- **NX**: `yes` when `PT_GNU_STACK` exists and is not executable, `no` when
  it requests execute permission, `unknown` when the segment is missing.
- **Canary**: `yes` when `__stack_chk_fail`, `__stack_chk_fail_local` or
  `__stack_chk_guard` appears in a symbol table, `no` when symbol tables
  exist but no such symbol is present, and `unknown` when no symbol tables
  are present.
- **FORTIFY**: `yes` when any symbol ends in `_chk` and is not one of the
  stack-check symbols (for example `__memcpy_chk`, `__printf_chk`), with the
  matching names listed. `no` when symbol tables exist without such symbols,
  `unknown` when symbol tables are missing.
- **TEXTREL**: `DT_TEXTREL` or `DF_TEXTREL` sets `textrel: true` and adds a
  `-fPIC` recommendation.
- **Score**: one point for full RELRO, PIE, NX, canary and FORTIFY, out of 5.

The JSON report has `file`, `format`, `protections` (including `pie_kind`),
`fortified_functions`, `textrel`, `score`, `max_score` and `recommendations`.
Extended ELF numbering (`PN_XNUM`, `e_shnum == 0` with section 0 counts, and
`SHN_XINDEX` for the section-name table) is resolved like in the ELF
specification.

## CET reporting (0.3.0)

`binharden` reads the `.note.gnu.property` note (or `PT_GNU_PROPERTY` segment)
and adds `ibt` and `shstk` strings to the report (`yes`, `no`, or `unknown` when
no property note is present). When a note exists but does not advertise both
features, the recommendations include the `-fcf-protection` and
`-Wl,-z,ibt,-z,shstk` build flags. The 0-5 score still covers RELRO, PIE, NX,
canary and FORTIFY; CET is reported next to the score.

## Limits

- Only ELF is supported (32/64-bit, little or big endian). PE, Mach-O and
  other formats are rejected.
- Checks are static metadata heuristics. RELRO, PIE and NX at runtime also
  depend on the loader and system configuration.
- Canary and FORTIFY detection depend on symbol names in `.symtab` or
  `.dynsym`. Stripped binaries without section headers report `unknown`.
  Compilers can inline or optimize calls, so `fortify: no` is not proof that
  `_FORTIFY_SOURCE` was disabled at build time, and `canary: no` can be a
  false negative for unusual builds.
- FORTIFY requires optimization in typical GCC/Clang builds; the reported
  recommendation uses `-O2 -D_FORTIFY_SOURCE=3` (use `=2` on older toolchains).
- Shared libraries (`ET_DYN` without an interpreter) count as PIE `yes` in
  the score because the file is position independent; `pie_kind: shared`
  shows that it is not a PIE executable.
- Extended numbering is resolved for `PN_XNUM`, `e_shnum == 0` and the
  section-name table `SHN_XINDEX`. Per-symbol `SHN_XINDEX` entries that index
  `SHT_SYMTAB_SHNDX` are not resolved. Sectionless binaries report `unknown`
  for canary and FORTIFY.
- The score counts only the five checked protections; warnings such as an
  executable stack or missing symbols affect NX, canary or FORTIFY values, but
  there is no separate penalty for `TEXTREL` beyond its recommendation.
- A passing score is a quick check, not a complete security audit. The tool
  does not check CET/IBT/SHSTK, CFI, glibc version requirements or kernel
  hardening.

- - `ibt`/`shstk` are `unknown` for files without a GNU property note and are not
  part of the 0-5 score. The tool does not check runtime enforcement by the
  kernel or CPU.

## Development

```sh
python -m ruff check .
python -m ruff format --check .
python -m mypy src
python -m pytest --cov --cov-fail-under=85
```

## License

MIT. See [LICENSE](LICENSE).
