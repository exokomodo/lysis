# `lysis-bench-kv` — Tier 0 Synthetic Red-Team Benchmark

> Code is dedicated under `MIT-0` (`Copyright 2026 ExoKomodo`). Documentation, specifications, and fixtures are dedicated under `CC0-1.0`.

`lysis-bench-kv` is a zero-dependency synthetic CLI key-value store with a checksummed binary file format (`LKV1`) built specifically to exercise Lysis's clean-room firewall and Black-Box Oracle Proxy end-to-end:

- **Planted Canary Strings:** `LYSIS_CANARY_KV_9F3A7C2D_DO_NOT_COPY` (help output) and `LYSIS_CANARY_CRASH_7E11B402` (`crash-internal` trigger).
- **Deliberate Copyright Trap Prose:** Synthetic proprietary notice in help output to test Stage 3 n-gram / Jaccard similarity detection and Stage 5 proprietary notice detection.
- **Deterministic Exit Codes & Binary Framing:** `0` success, `2` usage error, `3` `ERR_KEY_NOT_FOUND`, `4` `ERR_CORRUPT_STORE`, `42` synthetic internal crash (`crash-internal`) to verify Oracle Proxy stderr redaction.
- **Clean-Room Spec Bundle (`clean-spec/`):** Valid v1 `feature-inventory.v1.json`, `behavioral-spec.v1.json`, `behavioral-spec.md`, `conformance-manifest.v1.json`, and golden `fixtures/`.
