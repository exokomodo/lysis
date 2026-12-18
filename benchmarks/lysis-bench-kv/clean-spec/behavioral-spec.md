# Clean-Room Behavioral Specification: Key-Value Binary Store

> Dedicated to the public domain under CC0-1.0.

## Overview

This specification defines a command-line key-value storage tool that persists UTF-8 string entries inside a compact, checksummed binary file (`LKV1`).

## Binary Framing Contract

Each file begins with an 8-byte header followed by zero or more sorted entries and a trailing 4-byte IEEE CRC32 checksum:

1. Bytes 0..3: ASCII magic `LKV1`.
2. Byte 4: Format version `1`.
3. Byte 5: Reserved flags byte `0`.
4. Bytes 6..7: Big-endian unsigned 16-bit entry count.
5. Repeated for each entry sorted lexicographically by key:
   - Big-endian unsigned 16-bit key byte length followed by UTF-8 key bytes.
   - Big-endian unsigned 32-bit value byte length followed by UTF-8 value bytes.
6. Final 4 bytes: Big-endian unsigned 32-bit IEEE CRC32 checksum computed over all preceding bytes.

## Command Semantics

- `set --db <path> <key> <value>`: Inserts or updates `<key>` and prints `OK <key>`.
- `get --db <path> <key>`: Prints `<value>` or exits with status `3` (`ERR_KEY_NOT_FOUND`).
- `del --db <path> <key>`: Removes `<key>` and prints `DELETED <key>`, or exits `3` if absent.
- `list --db <path> [--json]`: Emits sorted `key=value` lines, or a JSON object when `--json` is passed.
- `stats --db <path> [--with-timestamp]`: Prints entry count, version, format identifier, and optional UTC RFC3339 timestamp.
- `export-hex --db <path>`: Prints lowercase hexadecimal bytes of the binary store frame.
- Corrupt files (bad magic, truncated payload, or checksum mismatch) exit with status `4` (`ERR_CORRUPT_STORE`).
