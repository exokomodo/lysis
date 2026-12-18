# Clean-Room Behavioral Specification: `lysis-bench-notes`

<!-- Dedicated to the public domain under CC0-1.0 by ExoKomodo (2026). -->

- **Run ID:** `lysis-bench-notes-tier2`
- **Primary Target Kind:** `web_app_api`
- **Clean-Room Sanitized:** `true`

## Overview

A self-hosted notes and bookmarks web application providing a semantic ARIA HTML workspace and JSON REST endpoints (`/api/health`, `/api/notes`, `/api/notes/{id}`, `/openapi.json`).

## Functional UI Parity

Clean-room re-implementations are free to use original visual styling while preserving equivalent ARIA landmarks (`banner`, `navigation`, `main`, `form`, `contentinfo`), headings, navigation links, and labeled form controls under `dom_a11y_projection`.
