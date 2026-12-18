# Lysis

**AI reverse-engineering, clean-room analysis, and re-implementation toolkit built on [Organon](https://github.com/exokomodo/organon).**

Lysis orchestrates multi-agent target inspection, enforces a legally clean Room A / Firewall / Room B separation boundary, scaffolds public-domain ExoKomodo repositories from [`exokomodo/templates`](https://github.com/exokomodo/templates), compiles behavioral specifications into atomic internal issues, and drives cyclic differential verification via an isolated Black-Box Oracle Proxy—all expressed as declarative [`Organon`](https://github.com/exokomodo/organon) work graphs.

## Architecture & Planning

- Proposal: [`exokomodo/workspace` — Proposal 0003](https://github.com/exokomodo/workspace/blob/main/planning/proposals/0003-lysis.md)
- Technical Design: [`exokomodo/workspace` — Design 0003](https://github.com/exokomodo/workspace/blob/main/planning/designs/0003-lysis.md)

## Quick Start (M0 Foundation)

Install directly with Go:

```sh
go install github.com/exokomodo/lysis/cmd/lysis@latest
```

Or build, test, and lint locally from source:

```sh
make build
make test
make check
./build/lysis version --json
./build/lysis doctor --json
```

## M0 Foundation Components

- **`internal/schemas/`:** Embedded `CC0-1.0` v1 JSON Schemas (`feature-inventory.v1.json`, `behavioral-spec.v1.json`, `conformance-manifest.v1.json`, `issue.v1.json`, `provenance-audit.v1.json`) and Go artifact types.
- **`internal/adapters/`:** `AnalyzerAdapter` interface, `lysis-adapter.v1` JSON-over-stdio subprocess runner (`SubprocessAdapter`), and runtime capability probing for `organon` and optional external RE tools (`ghidra`/`analyzeHeadless`, `radare2`/`rizin`, `playwright`, `mitmproxy`, `wasm-tools`, `python3`).
- **`cmd/lysis/`:** `lysis version`, `lysis doctor`, `lysis help`, and milestone-tracked stubs for M1–M4 commands (`init`, `run`, `analyze`, `audit`, `scaffold`, `compile-issues`, `verify`, `oracle-serve`, `mcp`).

## License

- All source code, adapters, and scripts are dedicated to the public domain under [`MIT No Attribution (MIT-0)`](./LICENSE) (`Copyright 2026 ExoKomodo`).
- All documentation and embedded v1 JSON Schemas under [`docs/`](./docs/README.md) and `internal/schemas/v1/` are dedicated to the public domain under `CC0-1.0`.
