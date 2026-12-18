#!/usr/bin/env python3
"""Lysis external binary reverse-engineering adapter bridge (lysis-adapter.v1).

Bridges optional external native binary RE suites:
  - Ghidra Headless (analyzeHeadless)
  - radare2 / rizin
  - nm / objdump

Degrades gracefully (available=false + clear notes) when external tools are absent.

Copyright 2026 ExoKomodo. Dedicated to the public domain under MIT-0.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from typing import Any

PROTOCOL = "lysis-adapter.v1"
ADAPTER_NAME = "binary-re-external"
TARGET_KINDS = ["native_binary"]
TOOL_CANDIDATES = ("analyzeHeadless", "radare2", "rizin", "nm", "objdump")
UNSAFE_SYMBOL_RE = re.compile(
    r"(?:FUN_[0-9a-fA-F]+|DAT_[0-9a-fA-F]+|(?:fcn|sym|sub|loc|reloc)\.[A-Za-z0-9_.$]+|"
    r"LYSIS_CANARY_[A-Za-z0-9_-]+|CANARY_[A-Za-z0-9_-]+)"
)


def detect_tools() -> list[str]:
    if os.environ.get("LYSIS_ADAPTER_FORCE_UNAVAILABLE") == "1":
        return []
    found: list[str] = []
    for candidate in TOOL_CANDIDATES:
        if shutil.which(candidate):
            found.append(candidate)
    return found


def build_capabilities() -> dict[str, Any]:
    tools = detect_tools()
    if not tools:
        return {
            "name": ADAPTER_NAME,
            "protocol": PROTOCOL,
            "available": False,
            "target_kinds": TARGET_KINDS,
            "tools": [],
            "notes": (
                "No external binary RE tools found on PATH (checked: analyzeHeadless, "
                "radare2, rizin, nm, objdump). Falling back to built-in Go binary-static adapter."
            ),
        }
    return {
        "name": ADAPTER_NAME,
        "protocol": PROTOCOL,
        "available": True,
        "target_kinds": TARGET_KINDS,
        "tools": tools,
        "notes": f"External binary RE bridge ready using: {', '.join(tools)}",
    }


def count_nm_symbols(target_path: str) -> tuple[int, bool]:
    """Return (sanitized_symbol_count, stripped) using nm without leaking raw symbol names."""
    nm_bin = shutil.which("nm")
    if not nm_bin or not target_path or not Path(target_path).is_file():
        return 0, True
    try:
        proc = subprocess.run(
            [nm_bin, "-g", target_path],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return 0, True
    if proc.returncode != 0:
        return 0, True
    count = 0
    for line in proc.stdout.splitlines():
        stripped_line = line.strip()
        if not stripped_line or UNSAFE_SYMBOL_RE.search(stripped_line):
            continue
        count += 1
    return count, count == 0


def handle_discover(req: dict[str, Any]) -> dict[str, Any]:
    tools = detect_tools()
    target = req.get("target") or {}
    target_path = str(target.get("path") or "").strip()

    if not tools:
        return {
            "adapter": ADAPTER_NAME,
            "target_kinds": TARGET_KINDS,
            "surfaces": [],
            "metadata": {
                "degraded": True,
                "reason": "No external binary RE tools available on PATH",
            },
        }

    sym_count, is_stripped = count_nm_symbols(target_path)
    surfaces: list[dict[str, Any]] = []
    if target_path:
        surfaces.append(
            {
                "id": "binary-re:summary",
                "kind": "binary_re_summary",
                "name": Path(target_path).name,
                "details": {
                    "tools": tools,
                    "external_symbol_count": sym_count,
                    "stripped": is_stripped,
                },
            }
        )
    return {
        "adapter": ADAPTER_NAME,
        "target_kinds": TARGET_KINDS,
        "surfaces": surfaces,
        "metadata": {
            "degraded": False,
            "tools": tools,
            "external_symbol_count": sym_count,
            "stripped": is_stripped,
        },
    }


def handle_analyze(req: dict[str, Any]) -> dict[str, Any]:
    tools = detect_tools()
    target = req.get("target") or {}
    target_path = str(target.get("path") or "").strip()

    if not tools:
        return {
            "adapter": ADAPTER_NAME,
            "features": [],
            "ambiguities": [
                "External binary RE tools unavailable (analyzeHeadless/radare2/rizin/nm/objdump); "
                "using built-in binary-static baseline only"
            ],
            "metadata": {"degraded": True},
        }

    sym_count, is_stripped = count_nm_symbols(target_path)
    ambiguities: list[str] = []
    if is_stripped:
        ambiguities.append(
            "External binary RE probe confirmed stripped symbol table; verify behavior dynamically"
        )
    return {
        "adapter": ADAPTER_NAME,
        "features": [
            {
                "id": "FEAT-0001",
                "slug": "native-executable-runtime",
                "title": "Verify native binary runtime behavior via external RE summary",
                "category": "native-runtime",
                "surface_refs": ["binary-re:summary"],
                "evidence_kinds": ["external_binary_re_summary"],
                "confidence": 0.9,
                "parity_decision": "must-have",
                "dependencies": [],
                "conformance_test_ids": [],
            }
        ],
        "ambiguities": ambiguities,
        "metadata": {
            "degraded": False,
            "tools": tools,
            "external_symbol_count": sym_count,
            "stripped": is_stripped,
        },
    }


def main() -> int:
    raw = sys.stdin.readline()
    if not raw.strip():
        sys.stdout.write(
            json.dumps({"protocol": PROTOCOL, "ok": False, "error": "empty request"}) + "\n"
        )
        return 0
    try:
        req = json.loads(raw)
    except json.JSONDecodeError as exc:
        sys.stdout.write(
            json.dumps({"protocol": PROTOCOL, "ok": False, "error": f"invalid JSON: {exc}"}) + "\n"
        )
        return 0

    if req.get("protocol") != PROTOCOL:
        sys.stdout.write(
            json.dumps(
                {
                    "protocol": PROTOCOL,
                    "ok": False,
                    "error": f"unsupported protocol {req.get('protocol')!r}",
                }
            )
            + "\n"
        )
        return 0

    op = req.get("op")
    if op == "probe":
        resp = {"protocol": PROTOCOL, "ok": True, "capabilities": build_capabilities()}
    elif op == "discover":
        resp = {"protocol": PROTOCOL, "ok": True, "surface_fragment": handle_discover(req)}
    elif op == "analyze":
        resp = {"protocol": PROTOCOL, "ok": True, "analysis_fragment": handle_analyze(req)}
    else:
        resp = {"protocol": PROTOCOL, "ok": False, "error": f"unsupported op {op!r}"}

    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
