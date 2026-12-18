#!/usr/bin/env python3
"""Lysis external network protocol & HAR/PCAP adapter bridge (lysis-adapter.v1).

Bridges optional external protocol capture & packet dissection tools:
  - mitmproxy / mitmdump
  - tshark (Wireshark CLI dissector)
  - HAR v1.2 HTTP transcript extraction

Degrades gracefully (available=false + clear notes) when external proxy/packet tools are absent.

Copyright 2026 ExoKomodo. Dedicated to the public domain under MIT-0.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import sys
from typing import Any
from urllib.parse import urlparse

PROTOCOL = "lysis-adapter.v1"
ADAPTER_NAME = "protocol-external"
TARGET_KINDS = ["file_format_protocol", "web_app_api"]
TOOL_CANDIDATES = ("mitmproxy", "mitmdump", "tshark")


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
                "No external protocol tools found on PATH (checked: mitmproxy, mitmdump, tshark). "
                "Falling back to built-in Go protocol-net baseline."
            ),
        }
    return {
        "name": ADAPTER_NAME,
        "protocol": PROTOCOL,
        "available": True,
        "target_kinds": TARGET_KINDS,
        "tools": tools,
        "notes": f"External protocol/packet bridge ready using: {', '.join(tools)}",
    }


def extract_har_surfaces(target_path: str) -> list[dict[str, Any]]:
    path = Path(target_path)
    if not target_path or not path.is_file() or path.suffix.lower() != ".har":
        return []
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    entries = (doc.get("log") or {}).get("entries") or []
    surfaces: list[dict[str, Any]] = []
    seen: set[str] = set()
    for entry in entries:
        req = entry.get("request") or {}
        resp = entry.get("response") or {}
        method = str(req.get("method") or "GET").upper()
        parsed = urlparse(str(req.get("url") or "/"))
        route = parsed.path or "/"
        key = f"{method}:{route}"
        if key in seen:
            continue
        seen.add(key)
        surfaces.append(
            {
                "id": f"http:{method.lower()}:{route.strip('/').replace('/', '-') or 'root'}",
                "kind": "http_endpoint",
                "name": f"{method} {route}",
                "details": {
                    "method": method,
                    "path": route,
                    "status_code": int(resp.get("status") or 0),
                },
            }
        )
    return surfaces


def handle_discover(req: dict[str, Any]) -> dict[str, Any]:
    tools = detect_tools()
    target = req.get("target") or {}
    target_path = str(target.get("path") or "").strip()
    har_surfaces = extract_har_surfaces(target_path)

    if not tools and not har_surfaces:
        return {
            "adapter": ADAPTER_NAME,
            "target_kinds": TARGET_KINDS,
            "surfaces": [],
            "metadata": {
                "degraded": True,
                "reason": "mitmproxy/tshark unavailable on PATH",
            },
        }
    return {
        "adapter": ADAPTER_NAME,
        "target_kinds": TARGET_KINDS,
        "surfaces": har_surfaces,
        "metadata": {"degraded": not bool(tools), "tools": tools},
    }


def handle_analyze(req: dict[str, Any]) -> dict[str, Any]:
    tools = detect_tools()
    if not tools:
        return {
            "adapter": ADAPTER_NAME,
            "features": [],
            "ambiguities": [
                "External packet/proxy capture tools unavailable (mitmproxy/tshark); "
                "using built-in Go protocol-net baseline"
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
