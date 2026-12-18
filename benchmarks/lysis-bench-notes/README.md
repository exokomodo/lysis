# `lysis-bench-notes` (Tier 2 Web/CUJ Benchmark Target)

Dedicated to the public domain under **CC0-1.0** by ExoKomodo (2026). (Go source code is dedicated under **MIT-0**, `Copyright 2026 ExoKomodo`.)

`lysis-bench-notes` is a zero-dependency self-hosted REST + semantic ARIA HTML notes and bookmarks web application exercising Tier 2 clean-room analysis (`web_app_api`), `web-cuj-playwright` + `protocol-net` crawling, `cuj-design` scaffolding, and `dom_a11y_projection` functional UI parity verification.

## Endpoints

- `GET /` — Semantic ARIA HTML workspace with banner, navigation, note creation form (`POST /api/notes`), saved notes list, and contentinfo footer.
- `GET /api/health` — Returns JSON service health status and saved note count.
- `GET /api/notes` — Returns deterministically sorted JSON list of saved notes.
- `POST /api/notes` — Creates a note from JSON or URL-encoded form submission (`201 Created` or `400 Bad Request`).
- `DELETE /api/notes/{id}` — Removes a note by ID (`200 OK` or `404 Not Found`).
- `GET /openapi.json` — OpenAPI 3.1 service specification.
