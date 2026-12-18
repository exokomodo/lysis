# Lysis

**Public-domain AI reverse-engineering, clean-room analysis, and re-implementation toolkit built on [Organon](https://github.com/exokomodo/organon).**

Lysis orchestrates multi-agent target inspection, enforces a legally defensible **Room A / Firewall / Room B** clean-room boundary, scaffolds public-domain ExoKomodo target repositories from [`exokomodo/templates`](https://github.com/exokomodo/templates), compiles behavioral specifications into dependency-ordered internal issues, and drives autonomous Stage 5 workers through cyclic differential verification via an isolated Black-Box Oracle Proxy—all expressed as declarative [`Organon`](https://github.com/exokomodo/organon) work graphs.

---

## Installation

### 1. Single Static Binary (`go install` — Recommended)

```sh
GOTOOLCHAIN=go1.25.0+auto go install github.com/exokomodo/lysis/cmd/lysis@latest
lysis version --json
lysis doctor --json
```

### 2. Prebuilt Static GitHub Releases (SHA-256 Verified)

Tagged releases (`v*`) publish `CGO_ENABLED=0` static archives and a `checksums.txt` manifest on [GitHub Releases](https://github.com/exokomodo/lysis/releases) for five platforms:

| Platform | Archive Filename |
| --- | --- |
| macOS (Apple Silicon) | `lysis_<version>_darwin_arm64.tar.gz` |
| macOS (Intel) | `lysis_<version>_darwin_amd64.tar.gz` |
| Linux (ARM64) | `lysis_<version>_linux_arm64.tar.gz` |
| Linux (x86_64) | `lysis_<version>_linux_amd64.tar.gz` |
| Windows (x86_64) | `lysis_<version>_windows_amd64.zip` |

Each archive contains the `lysis` (or `lysis.exe`) executable, `LICENSE` (`MIT-0`), and `README.md`.

### 3. Companion AI Agent Skill (`exokomodo/skills`)

Install the Lysis agent skill (which composes with `Organon` and includes a zero-dependency Python 3.11+ `bootstrap.py` installer):

```sh
npx skills add https://github.com/exokomodo/skills -s lysis -g
```

### 4. Build From Source

```sh
CGO_ENABLED=0 make build
make test
make check
./build/lysis version --json
./build/lysis doctor --json
```

---

## Clean-Room Architecture (`room-a` / `firewall` / `room-b`)

Every Lysis workspace initializes an immutable operating mode (`clean-room` by default; `standard` explicit opt-in) and physically partitions tainted analysis artifacts from clean implementation workspaces:

```text
<run-dir>/
├── lysis.toml                          # Run manifest (immutable mode, target ref, Organon graph_id, scanner thresholds)
├── room-a/                             # [TAINTED] chmod 0700 — target binaries, captures, adapter fragments, draft specs
│   ├── target/
│   ├── captures/
│   ├── fragments/
│   └── candidate-spec/
├── firewall/                           # [BOUNDARY] Sanitizer, 5-stage Contamination Scanner, hash-chained audit ledger
│   ├── sanitized-bundle/
│   ├── contamination-report.json
│   └── provenance-audit.v1.jsonl       # Append-only SHA-256 hash-chained audit log
└── room-b/                             # [CLEAN] Sole root visible to Room B architect/implementer/verifier sessions
    ├── specs/                          # Verified SHA-256 promoted specs & golden fixtures (CC0-1.0)
    │   ├── feature-inventory.v1.json
    │   ├── behavioral-spec.v1.json
    │   ├── behavioral-spec.md
    │   ├── conformance-manifest.v1.json
    │   └── fixtures/
    ├── issues/                         # Compiled ISS-XXXX.json, index.json, and stage5-expand.json
    ├── target-repo/                    # Scaffolded MIT-0 repo (exokomodo/templates, git commit -s)
    └── worktrees/                      # Isolated per-issue Git worktrees (lysis/iss-XXXX -> lysis/integration)
```

### 5-Stage Contamination Scanner (`lysis audit`)

Before any Room A artifact can be promoted into `room-b/specs/`, `lysis audit` runs five deterministic checks:

1. **Structural Schema Validation:** Validates JSON artifacts against embedded `CC0-1.0` v1 schemas (`feature-inventory.v1.json`, `behavioral-spec.v1.json`, `conformance-manifest.v1.json`) and rejects banned source/disassembly fields (`source_code`, `decompiled`, `disassembly`, `pseudocode`, etc.).
2. **Code, Pseudocode & Disassembly Leak Detection:** Blocks Ghidra (`FUN_`/`DAT_`/`param_`), radare2 (`fcn.`/`sym.`), x86/ARM/Wasm assembly, fenced code blocks, C/Python AST dumps, minified JS, `file:line` references, and `room-a/` path leaks.
3. **Rolling K-gram & Exact Inverted-Index Similarity Scan:** Detects planted Room A canaries (`CANARY_LEAK`, never bypassed by allowlists), consecutive token copying (`NGRAM_OVERLAP`, default `>= 12` tokens), and segment-level Jaccard overlap (`JACCARD_SIMILARITY`, default `>= 0.35`).
4. **Wire-Interoperability Constant Allowlist:** Validates explicitly tagged `wire_interoperability_constants` (magic bytes, CLI flags, wire error tokens) within strict byte/token caps while rejecting prose abuse.
5. **Asset & Trademark Hygiene:** Blocks copied media/font/SVG/binary assets (by extension and file magic), embedded SVGs/data URIs, third-party copyright or proprietary notices, and flags configured trademark terms.

Promotion requires `0` errors plus explicit human approval (`--approver @exokomodo/admins`), or `--auto-approve-clean-audit` strictly when the workspace was initialized with `--synthetic-benchmark`.

---

## CLI Reference

| Command | Stage | Description |
| --- | --- | --- |
| `lysis init` | Setup | Initialize a partitioned `room-a/` (`0700`), `firewall/`, `room-b/` workspace, `lysis.toml`, and genesis `provenance-audit.v1.jsonl` (`--mode clean-room\|standard`, `--target`, `--synthetic-benchmark`, `--trademarks`, `--json`). |
| `lysis run` | Stages 1–4 | Compile and submit the declarative Stages 1–4 `Organon` work graph (`--dry-run` emits JSON without `organon`, `--target-kinds`, `--lang`, `--organon-bin`, `--organon-db`, `--json`). |
| `lysis analyze` | Stages 1–2 | Run selected built-in Go and/or external `lysis-adapter.v1` analyzers (`--adapters auto\|...`, `--adapters-dir`, `--target`, `--url`, `--corpus`), execute deterministic Stage 2 reducers, and write `firewall/sanitized-bundle/`. |
| `lysis audit` | Firewall | Execute the 5-stage Contamination Scanner, append to `provenance-audit.v1.jsonl`, and optionally promote verified SHA-256 specs into `room-b/specs/` (`--promote`, `--approver`, `--auto-approve-clean-audit`, `--json`). |
| `lysis verify-audit` | Audit | Cryptographically verify every link and payload byte of `firewall/provenance-audit.v1.jsonl` (`--dir`, `--file`, `--json`). |
| `lysis scaffold` | Stage 3 | Invoke `exokomodo/templates` (`c`, `golang`, `python`, `rust`, `typescript`), enforce `MIT-0`/`CC0-1.0`/`.github/CODEOWNERS`, generate `cuj-design` layouts (`--with-cuj`, zero Git submodules), and create a signed initial commit (`git commit -s`). |
| `lysis compile-issues` | Stage 4 | Compile promoted specs into validated, conflict-free `room-b/issues/ISS-XXXX.json`, `index.json`, and `stage5-expand.json`, with optional `--expand` (`Organon` `graph_expand`) and opt-in `--sync-github --github-repo owner/repo`. |
| `lysis verify` | Stage 5 | Run differential conformance verification (`--candidate`, `--issue`, `--test`, `--oracle-url`, `--oracle-socket`) and/or final clean-room & ExoKomodo license/CODEOWNERS/DCO/provenance compliance audit (`--compliance`, `--json`). |
| `lysis oracle-serve` | Stage 5 | Run the isolated Black-Box Oracle Proxy over loopback HTTP (`127.0.0.1:8787`) or Unix domain socket (`unix:///path/to/oracle.sock`), applying normalizers (`strip_iso_timestamps`, `normalize_temp_paths`, `canonical_json`, `dom_a11y_projection`) and scrubbing target stderr/stack traces. |
| `lysis mcp` | Helpers | Start the thin `github.com/modelcontextprotocol/go-sdk` MCP helper server over `stdio` (default) or Streamable HTTP (`--http 127.0.0.1:8788`, `--workspace <dir>`). |
| `lysis version` | Utility | Print binary version, commit SHA, and Go runtime metadata (`--json`). |
| `lysis doctor` | Utility | Probe `organon`, optional external RE tools, adapter protocol version, and embedded `v1` schemas (`--json`). |

---

## Analyzer Adapters

Lysis ships **6 built-in zero-external-tool Go adapters** alongside **4 optional `lysis-adapter.v1` JSON-over-stdio external bridges** under [`adapters/`](./adapters/):

### Built-In Go Baseline Adapters

| Adapter | Target Kinds | Capabilities |
| --- | --- | --- |
| `cli-probe` | `cli_tui`, `native_binary` | `--help`/`-h` parsing, subcommand/flag discovery, safe exit-code probing without copying raw help prose |
| `format-corpus` | `file_format_protocol` | Magic bytes, `LKV1`/ZIP/SQLite/TLV framing, JSON/TOML/YAML/CSV/INI schema inference |
| `binary-static` | `native_binary` | Pure-Go `debug/elf`, `debug/pe`, `debug/macho` headers, sections, imports/exports, sanitized string-class inspection |
| `bytecode-bundle` | `bytecode_vm` | WebAssembly binary section/export parser, `.zip`/`.jar`/`.whl` JS/Python/JVM archive & source-map locator |
| `web-cuj-playwright` | `web_app_api`, `desktop_gui` | Native `net/http` semantic ARIA/HTML route, form, and Critical User Journey (CUJ) extractor |
| `protocol-net` | `file_format_protocol`, `web_app_api` | HTTP/OpenAPI/REST endpoint discovery, JSON schema inference, and HAR v1.2 transcript analysis |

### Optional External Bridges (`lysis-adapter.v1`)

Pass `--adapters-dir ./adapters` to `lysis analyze` (or `adapters_dir` to `lysis_adapter_probe`). Each bridge degrades gracefully (`available: false` + clear diagnostic notes) when external suites are absent:

| Script | Adapter Name | External Tools Bridged |
| --- | --- | --- |
| [`adapters/lysis-adapter-binary-re.py`](./adapters/lysis-adapter-binary-re.py) | `binary-re-external` | Ghidra Headless (`analyzeHeadless`), `radare2`, `rizin`, `nm`, `objdump` |
| [`adapters/lysis-adapter-bytecode.py`](./adapters/lysis-adapter-bytecode.py) | `bytecode-external` | `wasm-tools`, `javap`, `cfr`, `ilspycmd`, `tree-sitter` |
| [`adapters/lysis-adapter-web-playwright.py`](./adapters/lysis-adapter-web-playwright.py) | `web-playwright-external` | Playwright Chromium/WebKit dynamic accessibility-tree & CUJ crawler |
| [`adapters/lysis-adapter-protocol.py`](./adapters/lysis-adapter-protocol.py) | `protocol-external` | `mitmproxy`/`mitmdump`, `tshark`, HAR v1.2 transcript analyzer |

---

## Organon Integration

Lysis treats [`Organon`](https://github.com/exokomodo/organon) as its authoritative orchestration engine rather than re-implementing a workflow engine:

1. **Compartment & Taint Enforcement:** Master blueprints emitted by `lysis run` declare `compartments: ["room_a", "firewall", "room_b"]`, disjoint state slices (`room_a_raw.*` vs `room_b_clean.*`), and `required_cut_set_nodes: ["firewall_audit", "firewall_signoff"]`. Any `worker_session_id` that claims a `room_a` node is permanently tainted and hard-rejected from `room_b` with `ERR_CLEAN_ROOM_TAINT_VIOLATION`.
2. **Dynamic Stage 5 Expansion (`graph_expand`):** `lysis compile-issues --expand` attaches bounded per-issue subgraphs (`implement` -> `unit_test` -> `behavioral_verify` -> `review_and_merge` with `on_fail` back-edges and `escalation_gate`), `integration_join`, `full_conformance_verify`, `clean_room_and_license_audit`, and `release_gate`.
3. **Human Gates & Live Visualizer:** Operators review contamination reports, architecture parity matrices, and final compliance sign-offs in `Organon`'s live web visualizer.

---

## MCP Helper Server (`lysis mcp`)

`lysis mcp` exposes 5 focused helper tools that complement (never duplicate) `Organon`:

- `lysis_adapter_probe` — lists built-in Go analyzers, `organon` availability, external RE tools, and discovered `lysis-adapter.v1` plugins.
- `lysis_contamination_scan` — runs the 5-stage Contamination Scanner against `sanitized_bundle` or `target_repo`.
- `lysis_oracle_diff` — runs `conformance-manifest.v1.json` differential checks via golden fixtures or Black-Box Oracle Proxy.
- `lysis_scaffold_target` — invokes `exokomodo/templates`, enforces ExoKomodo compliance, and generates `cuj-design` layouts.
- `lysis_issue_query` — lists, fetches, and schema-validates updates to `room-b/issues/ISS-*.json` and `index.json`.

### MCP Client Configuration (`stdio`)

```json
{
  "mcpServers": {
    "organon": {
      "command": "organon",
      "args": ["mcp", "--db", "/path/to/run/organon.db"]
    },
    "lysis": {
      "command": "lysis",
      "args": ["mcp", "--workspace", "/path/to/run"]
    }
  }
}
```

Or serve over Streamable HTTP:

```sh
lysis mcp --workspace /path/to/run --http 127.0.0.1:8788
```

---

## End-to-End Clean-Room Workflow Example

```sh
# 1. Initialize isolated clean-room workspace
lysis init --dir /tmp/my-run --target ./path/to/target-bin --trademarks "VendorBrand"

# 2. Submit Stages 1-4 Organon work graph (or --dry-run to inspect JSON)
lysis run --dir /tmp/my-run --target-kinds cli_tui,file_format_protocol

# 3. Stage 1-2 analysis (Room A session) -> Stage 2 reducers -> firewall/sanitized-bundle/
lysis analyze --dir /tmp/my-run --target ./path/to/target-bin --adapters auto

# 4. Run 5-stage Contamination Scanner & promote verified specs to room-b/specs/
lysis audit --dir /tmp/my-run --promote --approver "@exokomodo/admins"
lysis verify-audit --dir /tmp/my-run

# 5. Stage 3 scaffolding (fresh Room B session)
lysis scaffold --dir /tmp/my-run --lang golang --name clean-target --with-cuj

# 6. Stage 4 issue compilation & Stage 5 Organon graph_expand
lysis compile-issues --dir /tmp/my-run --lang golang --organon-run-id <RUN_ID> --expand

# 7. Stage 5 differential verification via Black-Box Oracle Proxy & final compliance audit
lysis oracle-serve --dir /tmp/my-run --target-cmd ./path/to/target-bin --listen unix:///tmp/my-run/oracle.sock &
lysis verify --dir /tmp/my-run --candidate ./room-b/target-repo/build/clean-target --oracle-socket /tmp/my-run/oracle.sock
lysis verify --dir /tmp/my-run --compliance
```

---

## Documentation & Benchmarks

- [Documentation Index (`docs/README.md`)](./docs/README.md)
- [End-to-End Clean-Room Dogfooding Case Study (`docs/case-study-dogfooding.md`)](./docs/case-study-dogfooding.md)
- [Proposal 0003 (`exokomodo/workspace`)](https://github.com/exokomodo/workspace/blob/main/planning/proposals/0003-lysis.md)
- [Design 0003 (`exokomodo/workspace`)](https://github.com/exokomodo/workspace/blob/main/planning/designs/0003-lysis.md)

## License

- All source code, adapters, and scripts are dedicated to the public domain under [`MIT No Attribution (MIT-0)`](./LICENSE) (`Copyright 2026 ExoKomodo`).
- All documentation and embedded v1 JSON Schemas under [`docs/`](./docs/README.md) and `internal/schemas/v1/` are dedicated to the public domain under `CC0-1.0`.
