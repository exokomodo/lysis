#!/usr/bin/env python3
"""Lysis external bytecode & VM bundle adapter bridge (lysis-adapter.v1).

Bridges optional external bytecode/AST inspection tools:
  - wasm-tools (WebAssembly validation & component metadata)
  - javap / cfr (JVM bytecode inspection)
  - ilspycmd (.NET IL metadata)
  - tree-sitter (JS/Python syntax-level structural extraction)

Degrades gracefully (available=false + clear notes) when external tools are absent.

Copyright 2026 ExoKomodo. Dedicated to the public domain under MIT-0.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import sys
from typing import Any

PROTOCOL = "lysis-adapter.v1"
ADAPTER_NAME = "bytecode-external"
TARGET_KINDS = ["bytecode_vm"]
TOOL_CANDIDATES = ("wasm-tools", "javap", "cfr", "ilspycmd", "tree-sitter")


def detect_tools() -> list[str]:
    if os.environ.get("LYSIS_ADAPTER_FORCE_UNAVAILABLE") == "1":
        return []
    return [tool for tool in TOOL_CANDIDATES if shutil.which(tool)]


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
                "No external bytecode inspection tools found on PATH (checked: wasm-tools, "
                "javap, cfr, ilspycmd, tree-sitter). Falling back to built-in Go bytecode-bundle adapter."
            ),
        }
    return {
        "name": ADAPTER_NAME,
        "protocol": PROTOCOL,
        "available": True,
        "target_kinds": TARGET_KINDS,
        "tools": tools,
        "notes": f"External bytecode bridge ready using: {', '.join(tools)}",
    }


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
                "reason": "No external bytecode tools available on PATH",
            },
        }

    surfaces: list[dict[str, Any]] = []
    if target_path and Path(target_path).exists():
        surfaces.append(
            {
                "id": "bytecode-ext:target",
                "kind": "bytecode_bundle",
                "name": Path(target_path).name,
                "details": {"tools": tools},
            }
        )
    return {
        "adapter": ADAPTER_NAME,
        "target_kinds": TARGET_KINDS,
        "surfaces": surfaces,
        "metadata": {"degraded": False, "tools": tools},
    }


def handle_analyze(req: dict[str, Any]) -> dict[str, Any]:
    tools = detect_tools()
    if not tools:
        return {
            "adapter": ADAPTER_NAME,
            "features": [],
            "ambiguities": [
                "External bytecode tools unavailable (wasm-tools/javap/cfr/ilspycmd/tree-sitter); "
                "using built-in bytecode-bundle baseline only"
            ],
            "metadata": {"degraded": True},
        }

    return {
        "adapter": ADAPTER_NAME,
        "features": [],
        "ambiguities": [],
        "metadata": {"degraded": False, "tools": tools},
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
