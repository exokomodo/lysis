# Behavioral Specification: `lysis-bench-ini` (Tier 1)

Dedicated to the public domain under **CC0-1.0** by ExoKomodo (2026).

## Overview

`lysis-bench-ini` parses UTF-8 INI configuration files containing top-level keys, `[section]` blocks, `#`/`;` comments, quoted strings, booleans (`true`/`false`), and signed base-10 integers, emitting canonical JSON or queried scalar values.

## Exit Codes

- `0`: Operation succeeded.
- `2`: Invalid CLI usage or `--strict` INI syntax error.
- `3`: Input I/O error or queried key not found (`ERR_KEY_NOT_FOUND`).
