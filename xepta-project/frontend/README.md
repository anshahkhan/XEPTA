# XEPTA frontend

Next.js (App Router) desktop-style interface for the XEPTA backend.

- Chat thread with tool-result boxes and raw-output expansion
- Explainable-AI panel per plan (interpretation, confidence, reasoning,
  alternatives, risk notes)
- Sidebar with the tool allow-list
- Dry-run toggle (plan without executing)

## Run

```bash
pnpm install
pnpm dev        # http://localhost:3000
```

The UI expects the backend at http://127.0.0.1:8737.
Override via `NEXT_PUBLIC_XEPTA_API_BASE` in `.env.local`.

## Build

```bash
pnpm build   # production build (.next)
pnpm start   # serve the production build
```

## Layout

```
app/             page.tsx (chat UI), layout.tsx, globals.css, page.css,
                 error.tsx, not-found.tsx
lib/             api.ts (backend client), types.ts (shared types)
```