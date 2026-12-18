# `lysis-bench-ini` (Tier 1 Benchmark Target)

Dedicated to the public domain under **CC0-1.0** by ExoKomodo (2026). (Go source code is dedicated under **MIT-0**, `Copyright 2026 ExoKomodo`.)

`lysis-bench-ini` is a small, zero-dependency INI-to-JSON and key-query CLI + file-format parser exercising Tier 1 clean-room analysis (`cli_tui` + `file_format_protocol`), differential conformance verification, and Stage 5 Room B re-implementation.

## Capabilities

- Parses `[section]` headers, top-level keys, `#` and `;` comments, and quoted strings.
- Coerces scalar values into JSON booleans (`true`/`false`), integers, and strings.
- Supports `--strict`, `--get section.key`, `--format json|raw`, plus `convert`, `query`, and `validate` subcommands.
- Deterministic exit codes: `0` (success), `2` (usage or strict syntax error), `3` (missing file or missing key).
