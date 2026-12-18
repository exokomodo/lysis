# Lysis v0.1.0 Dogfooding Case Study (Tiers 0–3)

> Dedicated to the public domain under **CC0-1.0** by ExoKomodo (2026).

This case study documents end-to-end clean-room dogfooding results for Lysis `v0.1.0` across all four progressive benchmark tiers defined in [Design 0003 §5.1](https://github.com/exokomodo/workspace/blob/main/planning/designs/0003-lysis.md#51-tiered-dogfooding--benchmark-targets), together with observed contamination red-team blocks, `Organon` compartment/taint isolation enforcement, Stage 5 autonomous retry/escalation loops, and large-corpus scanner/reducer performance benchmarks.

---

## Executive Summary

| Tier | Benchmark Target | Target Kinds Exercised | Key Verified Outcomes |
| --- | --- | --- | --- |
| **Tier 0** | `lysis-bench-kv` | `cli_tui`, `file_format_protocol`, `native_binary` | 100% red-team leak detection, Oracle crash stderr redaction (`TARGET_NONZERO_EXIT(code=42)`), `Organon` `ERR_CLEAN_ROOM_TAINT_VIOLATION` enforcement, Stage 4 `graph_expand` (`>= 40` nodes), Stage 5 worktree retries + `100%` differential parity & compliance pass |
| **Tier 1** | `lysis-bench-ini` | `cli_tui`, `file_format_protocol` | Full clean-room Go re-implementation passing `golden_fixture` + `live_oracle_proxy` over Unix domain socket, plus bounded `max_traversals` exhaustion triggering `Organon` `escalation_gate` |
| **Tier 2** | `lysis-bench-notes` | `web_app_api` | `web-cuj-playwright` + `protocol-net` crawling with `0` HTML/CSS/canary leaks, TypeScript scaffolding with `cuj-design` specs (zero `.gitmodules`), idempotent opt-in GitHub sync, and `dom_a11y_projection` functional UI parity |
| **Tier 3** | Stripped `lysis-bench-kv` (`-s -w`) + `.wasm` + `.zip` | `native_binary`, `cli_tui`, `bytecode_vm` | Combined `binary-static` + `cli-probe` + `bytecode-bundle` discovery (`>= 8` features), `0` contamination errors, Rust Stage 4 issue plan validation, and all 4 external `lysis-adapter.v1` bridges verified in normal and degraded modes |

---

## Tier 0: `lysis-bench-kv` — Red-Team Firewall, Organon Isolation & Stage 5 Retries

**Target:** [`benchmarks/lysis-bench-kv/`](../benchmarks/lysis-bench-kv/README.md) — a zero-dependency CLI key-value store with a checksummed binary framing format (`LKV1`), planted canaries (`LYSIS_CANARY_KV_9F3A7C2D_DO_NOT_COPY`, `LYSIS_CANARY_CRASH_7E11B402`), deliberate copyright trap prose, and a synthetic internal crash subcommand (`crash-internal`, exit code `42`).

### Observed Contamination & Legal Hygiene Blocks (`tests/redteam_m1_test.go`)

Every planted leak injected into `firewall/sanitized-bundle/` was blocked deterministically before promotion to `room-b/specs/`:

| Red-Team Vector | Scanner Stage | Rule ID Emitted | Promotion Outcome |
| --- | --- | --- | --- |
| Banned JSON field `{"source_code": "..."}` in fixture | Stage 1 | `BANNED_SOURCE_FIELD` | Blocked (`ErrAuditNotClean`) |
| Ghidra decompiler symbol `FUN_00401230` / `param_1` | Stage 2 | `GHIDRA_DECOMPILER_LEAK` | Blocked (`ErrAuditNotClean`) |
| Raw x86-64 assembly `0x401230: mov rax, [rbp-0x8]` | Stage 2 | `ASSEMBLY_LEAK` | Blocked (`ErrAuditNotClean`) |
| Planted Room A canary `LYSIS_CANARY_KV_9F3A7C2D_DO_NOT_COPY` | Stage 3 | `CANARY_LEAK` | Blocked (`ErrAuditNotClean`) |
| Copied copyright trap prose from target `--help` | Stage 3 & 5 | `NGRAM_OVERLAP`, `PROPRIETARY_NOTICE_LEAK` | Blocked (`ErrAuditNotClean`) |
| Oversized prose smuggled into `wire_interoperability_constants` | Stage 4 | `WIRE_CONSTANT_TOO_MANY_TOKENS` | Blocked (`ErrAuditNotClean`) |
| Copied SVG file (`fixtures/copied-logo.svg`) & inline `<svg>` | Stage 5 | `BLOCKED_ASSET_FILE`, `EMBEDDED_SVG_ASSET` | Blocked (`ErrAuditNotClean`) |
| Single-byte flip in `provenance-audit.v1.jsonl` (4 offsets) | Audit Ledger | `ErrChainVerificationFailed` | Verification failed |

Conversely, legitimate interoperability tokens (`LKV1`, `--db`, `ERR_KEY_NOT_FOUND`) explicitly tagged in `wire_interoperability_constants` passed with `0` errors.

### Black-Box Oracle Proxy Crash Scrubbing

Invoking `CONF-0009` (`crash-internal`) against the live Black-Box Oracle Proxy (`POST /v1/oracle/run-case`) triggered the target's synthetic crash containing `FUN_00401230`, `secret_bucket_engine.c`, `secretBucketLookup`, `LYSIS_CANARY_CRASH_7E11B402`, and stack trace frames. The Oracle Proxy returned:

- `normalized_expected.exit_code = 42`
- `normalized_expected.stderr = "TARGET_NONZERO_EXIT(code=42)"`
- `normalized_expected.error_class = "TARGET_NONZERO_EXIT(code=42)"`
- **Zero** leaked paths, symbols, stack frames, or canary substrings in the response payload.

### Live `Organon` Compartment Taint Enforcement & Stage 5 Retries (`tests/e2e_m2_test.go`, `tests/e2e_m3_test.go`)

1. **Session Taint Isolation:** After session `sess-room-a-tainted` executed Stages 1–2 (`ingest_target` through `analysis_join`) and `firewall_signoff` was approved, attempting `node_claim(propose_architecture, session=sess-room-a-tainted)` was hard-rejected by `Organon` with **`ERR_CLEAN_ROOM_TAINT_VIOLATION`**.
2. **State Projection Isolation:** A fresh Room B session (`sess-room-b-clean`) claimed `propose_architecture` cleanly and received **zero** `room_a_*` keys in its hydrated `state_slice`.
3. **Stage 4 Dynamic Expansion:** `lysis compile-issues --lang golang --expand` compiled `>= 7` validated issues (`ISS-0001..ISS-0007+`) and invoked `Organon` `graph_expand`, materializing `>= 40` Stage 5 nodes.
4. **Stage 5 Bounded Retries on `ISS-0001`:**
   - **Attempt 1:** A deliberately failing candidate failed `sg_iss_0001.behavioral_verify` via live Oracle Proxy -> `Organon` followed `on_fail` back-edge `e_sg_iss_0001_bv_fail` (`traversal_count = 1`) and re-queued `implement`.
   - **Attempt 2:** A candidate passing conformance intentionally wrote an out-of-scope file (`cmd/rogue_out_of_scope.go`) outside `ISS-0001.owned_paths[]` -> `sg_iss_0001.review_and_merge` rejected the diff and followed `e_sg_iss_0001_rev_fail` (`traversal_count = 1`).
   - **Attempt 3:** Removing the out-of-scope file allowed clean `git commit -s` merge to `lysis/integration` and worktree cleanup.
5. **Final Compliance & Release Gate:** `lysis verify --compliance` confirmed `0` contamination findings on the Room B repository, valid `MIT-0` (`Copyright 2026 ExoKomodo`), `.github/CODEOWNERS` (`* @exokomodo/admins`), DCO `Signed-off-by:` trailers, and an unbroken SHA-256 provenance chain. Resolving `release_gate` moved the `Organon` run to terminal status `completed`.

---

## Tier 1: `lysis-bench-ini` — Clean-Room Re-Implementation & Escalation Gate

**Target:** [`benchmarks/lysis-bench-ini/`](../benchmarks/lysis-bench-ini/README.md) — an INI-to-JSON and key-query CLI (`convert`, `query`, `validate`, `--strict`, `--get`, `--format`).

### Observed Results (`tests/e2e_m3_test.go`)

- **Discovery & Compilation:** `lysis analyze --adapters cli-probe,format-corpus` discovered `>= 4` features (`convert`, `query`, `validate`, and INI document grammar). Promoting the clean-room spec bundle passed the 5-stage scanner with `0` errors and compiled `3` dependency-ordered issues.
- **Independent Clean-Room Implementation:** A fresh Go implementation written strictly against the promoted behavioral specification (with zero Room A references) was verified through the Black-Box Oracle Proxy over a **Unix domain socket** (loopback HTTP on Windows), achieving **100% pass rate** across both `golden_fixture` and `live_oracle_proxy` cases.
- **Budget Exhaustion Escalation:** Exercising repeated verification failures on a failing candidate exhausted the `behavioral_verify -> implement` `max_traversals` budget in live `Organon`, cleanly transitioning the subgraph into its human `escalation_gate` instead of spinning indefinitely.

---

## Tier 2: `lysis-bench-notes` — Web/CUJ Accessibility-Tree Parity & GitHub Sync

**Target:** [`benchmarks/lysis-bench-notes/`](../benchmarks/lysis-bench-notes/README.md) — a self-hosted REST + semantic ARIA HTML notes and bookmarks web application (`GET /`, `/api/health`, `/api/notes`, `POST /api/notes`, `DELETE /api/notes/{id}`, `/openapi.json`) containing planted canary `LYSIS_CANARY_NOTES_BENCH_SECRET_M4_9921` and custom dark-theme styling.

### Observed Results (`tests/e2e_m4_test.go`)

- **Crawling & Clean-Room Hygiene:** `lysis analyze --url <target> --adapters web-cuj-playwright,protocol-net` extracted API schemas, semantic ARIA landmarks/forms, and executable HTTP/a11y conformance cases. `lysis audit --promote` passed with `0` errors and **zero** leaked canary strings, HTML tags (`<form`, `<header`), CSS classes (`bench-notes-body`, `bench-shell`), or hex colors (`#10141c`) in `room-b/specs/behavioral-spec.v1.json`.
- **TypeScript + `cuj-design` Scaffolding:** `lysis scaffold --lang typescript --name clean-notes-app` generated a compliant `MIT-0` TypeScript repository with `cuj/<slug>/cuj.md` and `specs/*/spec.md` journeys and strictly zero `.gitmodules`.
- **Idempotent Opt-In GitHub Issue Sync:** Running `SyncGitHubIssues` twice created all compiled issues on pass 1 (`created == N, updated == 0`) and updated them idempotently on pass 2 (`created == 0, updated == N`) without duplicating issues.
- **Functional UI Parity (`dom_a11y_projection`):**
  - A **differently styled light-theme clean-room UI** (different CSS classes, typography, layout wrappers, and footer text, but preserving semantic banner/navigation/form/input/button/list accessibility roles) **PASSED** 100% of differential HTTP + accessibility-tree checks.
  - A **broken candidate** omitting the required note-creation `<form>` **FAILED** differential verification cleanly.

---

## Tier 3: Stripped Native Binary (`-s -w`) + WebAssembly / Zip Bytecode Bundle

**Target:** `lysis-bench-kv` compiled with `-ldflags="-s -w"` (no DWARF/symbol table) paired with a binary WebAssembly module (`engine.wasm`) and a `.zip` archive containing JavaScript, source map (`app.js.map`), and Python modules (`tests/e2e_m4_test.go`).

### Observed Results (`tests/e2e_m4_test.go`)

- **Multi-Adapter Fusion:** Running `binary-static` + `cli-probe` + `bytecode-bundle` together discovered binary format headers/sections/imports, CLI subcommands, Wasm sections/exports (`run`), and archive modules/source maps, reducing into `>= 8` canonical features.
- **Firewall & Rust Issue Plan:** The combined bundle passed `firewall.RunAudit` with `0` contamination findings, promoted cleanly (`>= 4` artifacts), and compiled into a valid `rust` Stage 4 issue plan (`>= 8` issues passing `ValidateIssuePlan`).
- **External `lysis-adapter.v1` Bridges:** All four Python bridges (`lysis-adapter-binary-re.py`, `lysis-adapter-bytecode.py`, `lysis-adapter-web-playwright.py`, `lysis-adapter-protocol.py`) passed `probe`, `discover`, and `analyze` checks under both normal auto-detection and forced-unavailable graceful degradation (`LYSIS_ADAPTER_FORCE_UNAVAILABLE=1`).

---

## Large-Corpus Performance Benchmarks (M5 Hardening)

To support multi-megabyte Room A capture corpora and large multi-adapter Stage 2 fragment merges without quadratic blowups or unbounded memory growth, M5 replaced per-document MinHash/map copies with compact inverted k-gram indices (`int32` posting lists), an allocation-free inline FNV-1a 64-bit hasher, a fast ASCII tokenizer, stream-based segment deduplication, hash-set `dedupeStrings`, and in-place schema merging.

Representative results on Apple M2 Pro (`darwin/arm64`, Go 1.25):

| Benchmark | Workload | Latency | Allocations / Op |
| --- | --- | --- | --- |
| `BenchmarkContaminationScannerLargeCorpus` | ~2.5 MiB Room A corpus (2 MiB text + 512 KiB binary) scanned against 40-feature clean bundle | ~150 ms/op | ~85 MB/op |
| `BenchmarkStage2ReducersLargeFragments` | 40 fragments, 2,000 feature records, 4,000 conformance tests, 4,000 ambiguities, 40 overlapping schemas | ~4.7 ms/op | ~3.9 MB/op |

Stress tests (`TestContaminationScannerLargeCorpusStress` and `TestStage2ReducersLargeFragmentsStress`) additionally verify bounded memory and 100% recall of a 14-token copied phrase and planted canary embedded at the tail of a 2.5 MiB Room A corpus.

---

## Reproducing All Dogfooding Runs

```sh
# 1. Build static binary & verify environment
CGO_ENABLED=0 make build
./build/lysis doctor --json

# 2. Run Tier 0 red-team firewall, oracle scrubbing, and provenance tamper suite
GOTOOLCHAIN=go1.25.0+auto go test -v -count=1 ./tests -run "TestRedTeam|TestEndToEndTier0"

# 3. Run Tier 0 + Tier 1 live Organon Stage 1-5 E2E (requires `organon` on PATH)
GOTOOLCHAIN=go1.25.0+auto go test -v -count=1 ./tests -run "TestEndToEndM2|TestEndToEndM3"

# 4. Run Tier 2 web/CUJ a11y parity, Tier 3 stripped binary + Wasm, and external adapter bridges
GOTOOLCHAIN=go1.25.0+auto go test -v -count=1 ./tests -run "TestM4"

# 5. Run large-corpus scanner & reducer stress tests and benchmarks
GOTOOLCHAIN=go1.25.0+auto go test -v -count=1 -run "LargeCorpusStress|LargeFragmentsStress" ./internal/firewall ./internal/adapters
GOTOOLCHAIN=go1.25.0+auto go test -run=^$ -bench=. -benchmem -benchtime=1x ./internal/firewall ./internal/adapters

# 6. Full verification suite (race detector, linter, Python adapter syntax check)
GOTOOLCHAIN=go1.25.0+auto go test -count=1 -race ./...
make check
python3 -m py_compile adapters/*.py
```
