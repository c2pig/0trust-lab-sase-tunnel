# 0trust-lab-sase-tunnel

**Lab 5 — SASE & Browser-to-Origin Tunnel** for [`c2pig/0trust.dev`](https://0trust.dev) (`/sase-tunnel`, Archetype C).

Cloudflare Access device posture enforcement, outbound-only `cloudflared` tunnel with zero public ingress, and Gateway DNS Shadow-AI filtering.

- **Live Endpoint**: `https://lab.0trust.dev/sase-tunnel`
- **Local Dev URL**: `http://localhost:5180/sase-tunnel/`
- **API Prefix**: `/api/sase-tunnel`
- **Architecture & Diagrams**: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)

## Role-Play Seats

- **Samira Al-Mansoor** (`Remote Staff · Endpoint Client`) — *Browser & WARP Posture Simulator*
- **Carlos Mendez** (`Network Sec · Cloudflare One Admin`) — *Access, Tunnel & Gateway DNS Console*

## Quick Start (Local Development)

The sandbox runs out of the box with in-memory state (`KV_BACKEND=memory`) and no external cloud secrets required:

```bash
npm ci
cp .env.example .env
npm run dev
```

This starts both the Vite frontend (`http://localhost:5180/sase-tunnel/`) and the local Hono API server (`http://127.0.0.1:8080`, proxied via `/api`).

## Verification & Build

```bash
npm run typecheck
npm test
npm run build
npm run preview   # Preview built SPA on http://localhost:4180/sase-tunnel/
```

## API Surface

- `/api/sase-tunnel/evaluate-access`
- `/api/sase-tunnel/dns-resolve`

## Environment Variables

See [`.env.example`](.env.example) for all supported runtime, Firestore/KV, OTLP telemetry, and optional integration variables. Never commit `.env` or real credentials.
