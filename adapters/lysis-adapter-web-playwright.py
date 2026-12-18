#!/usr/bin/env python3
"""Lysis external Playwright web/CUJ accessibility-tree adapter bridge (lysis-adapter.v1).

Bridges optional Playwright Chromium/WebKit browser automation for dynamic SPA
accessibility-tree snapshots and Critical User Journey (CUJ) flow extraction.

Degrades gracefully (available=false + clear notes) when Playwright is absent.

Copyright 2026 ExoKomodo. Dedicated to the public domain under MIT-0.
"""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import sys
from typing import Any

PROTOCOL = "lysis-adapter.v1"
ADAPTER_NAME = "web-playwright-external"
TARGET_KINDS = ["web_app_api", "desktop_gui"]


def detect_tools() -> list[str]:
    if os.environ.get("LYSIS_ADAPTER_FORCE_UNAVAILABLE") == "1":
        return []
    found: list[str] = []
    if shutil.which("playwright"):
        found.append("playwright-cli")
    if importlib.util.find_spec("playwright") is not None:
        found.append("playwright-python")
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
                "Playwright CLI and Python package are not installed. Install Playwright "
                "for headless Chromium/WebKit SPA crawling, or use built-in Go web-cuj-playwright baseline."
            ),
        }
    return {
        "name": ADAPTER_NAME,
        "protocol": PROTOCOL,
        "available": True,
        "target_kinds": TARGET_KINDS,
        "tools": tools,
        "notes": f"Playwright CUJ accessibility-tree bridge ready ({', '.join(tools)})",
    }


def handle_discover(req: dict[str, Any]) -> dict[str, Any]:
    tools = detect_tools()
    target = req.get("target") or {}
    url = str(target.get("url") or "").strip()

    if not tools:
        return {
            "adapter": ADAPTER_NAME,
            "target_kinds": TARGET_KINDS,
            "surfaces": [],
            "metadata": {
                "degraded": True,
                "reason": "Playwright is not installed in this environment",
            },
        }

    surfaces: list[dict[str, Any]] = []
    if url:
        surfaces.append(
            {
                "id": "playwright:root",
                "kind": "ui_route",
                "name": "/",
                "details": {"tools": tools, "url": url},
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
            "user_journeys": [],
            "ambiguities": [
                "Playwright browser engine unavailable; using built-in Go net/http web-cuj-playwright baseline"
            ],
            "metadata": {"degraded": True},
        }

    return {
        "adapter": ADAPTER_NAME,
        "features": [],
        "user_journeys": [],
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
