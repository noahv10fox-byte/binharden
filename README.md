# binharden

[![CI](https://github.com/noahv10fox-byte/binharden/actions/workflows/ci.yml/badge.svg)](https://github.com/noahv10fox-byte/binharden/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)

_Version: 0.1.0_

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
  pie: yes
  nx: yes
  canary: yes
  fortify: yes
fortified_functions: __fprintf_chk, __printf_chk
score: 5/5
recommendations:
  - All five checked protections are enabled; no build changes required.
```

When protections are missing, the report lists the matching flags:

```text
protections:
  relro: none
  pie: no
  nx: unknown
  canary: no
  fortify: no
score: 0/5
recommendations:
  - Build and link with -Wl,-z,relro,-z,now for full RELRO.
  - Rebuild or link as PIE with -fPIE -pie.
  - Link with -Wl,-z,noexecstack to require a non-executable stack.
  - Rebuild with -fstack-protector-strong (or -fstack-protector-all).
  - Build with -O2 -D_FORTIFY_SOURCE=3 so fortified libc calls are linked.
```

JSON output and a CI-friendly exit code are available:

```sh
binharden ./a.out --json
binharden ./a.out --strict
```

`--strict` exits with code 1 when the score is below 5/5. Without `--strict`,
a valid ELF report exits with code 0.

## What is checked

- **RELRO**: `none` without `PT_GNU_RELRO`; `partial` with `PT_GNU_RELRO`;
  `full` when bind-now is requested through `DT_BIND_NOW`, `DF_BIND_NOW` or
  `DF_1_NOW`.
- **PIE**: `yes` for `ET_DYN`, `no` for `ET_EXEC`, `unknown` for other ELF
  types.
- **NX**: `yes` when `PT_GNU_STACK` exists and is not executable, `no` when
  it requests execute permission, `unknown` when the segment is missing.
- **Canary**: `yes` when `__stack_chk_fail` appears in a symbol table,
  `no` when symbol tables exist but the symbol is absent, and `unknown` when
  no symbol tables are present.
- **FORTIFY**: `yes` when any imported/defined symbol matches
  `__*_chk`, with the matching names listed. `no` when symbol tables exist
  without such symbols, `unknown` when symbol tables are missing.
- **Score**: one point for full RELRO, PIE, NX, canary and FORTIFY, out of 5.

The JSON report has `file`, `format`, `protections`, `fortified_functions`,
`score`, `max_score` and `recommendations`.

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
- Shared libraries (`ET_DYN` without an interpreter) count as PIE `yes`
  because the file is position independent.
- Extended section numbering (`PN_XNUM`/`SHN_XINDEX`) is not supported.
- A passing score is a quick check, not a complete security audit.

## Development

```sh
python -m ruff check .
python -m ruff format --check .
python -m mypy src
python -m pytest --cov --cov-fail-under=85
```

## License

MIT. See [LICENSE](LICENSE).
