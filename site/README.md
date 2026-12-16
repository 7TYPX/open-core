# 7TYPX Research — public site (prototype)

Design source of truth: DESIGN.md v1.0 (Quantum Aqua / The Invisible Layer).

- `index.html` — the whole page: semantic HTML, CSS tokens, Canvas 2D hash field (no build step, no dependencies).
- `data/block-840000-txids.json` — the 3,050 genuine transaction ids the field reveals; provenance in `data/SOURCE.md`.
- `fonts/` — Geist (text and headings) and Geist Mono (data), both by Vercel, SIL OFL 1.1, licences included,
  from the npm package `geist` 1.9.2. DESIGN.md names Neue Montreal (commercial); Geist replaces it at no cost.
- `_headers` — security headers for Cloudflare Pages; regenerate with `python3 build_headers.py` after each edit.

Open locally: `python3 -m http.server -d site 8000`, then http://localhost:8000 (opening the file directly
blocks the data fetch and the page falls back to labelled synthetic data).

Checked in Chromium: idle field invisible; reveal and decode under the pointer; trail fades; nothing visible after
the pointer leaves; inspection panel by click and by keyboard; reduced motion (reveal only on press, no animation);
widths 360–1920 without horizontal scroll; no console errors; works under the CSP in `_headers`.
