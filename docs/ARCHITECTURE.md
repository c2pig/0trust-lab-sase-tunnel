# Architecture: Zero-Trust SASE & Browser-to-Origin Tunnel (`0trust-lab-sase-tunnel`)

> **Standalone Route**: `https://lab.0trust.dev/sase-tunnel`
> **Local Dev Port**: `5180` (`preview`: `4180`; local Hono API on `127.0.0.1:8080`)
> **Hosting Split**: Static SPA (`dist/`) on **Cloudflare Pages** + API (`/api/sase-tunnel/*`) on **GCP Cloud Run** (`0trust-lab-sase-tunnel`, `min_instance_count = 0`) fronted by `0trust-lab-router`
> **State Backend**: **Firestore Native** (`kv_state` collection, doc ID `sase-tunnel:<encodeURIComponent(key)>`, `lab5:sase:` prefix, 1-hour TTL with synchronous `expireAt` enforcement; `MemoryKvAdapter` local fallback)

![SASE Tunnel Architecture](diagrams/sase_tunnel_architecture.svg)

> Interactive Device Posture & Tunnel Flow: [`docs/diagrams/device_profile_flow.html`](diagrams/device_profile_flow.html)

## System Overview

Lab 5 models a Cloudflare One Zero-Trust SASE deployment that eliminates legacy VPNs and public origin IP exposure:

1. **AppShell Header, `driver.js` Orientation & Dropdown Role Switcher (`remote-employee` ↔ `net-admin`)**:
   - Compact sticky `56px` AppShell header with `All Labs`, lab title, live status pill, dropdown `RoleSwitcherBar` (with notification dots for pending policy hardening or verification), `Lab Tour` (`driver.js` orientation overlay), and `Reset`.
   - **Remote Staff (`Samira Al-Mansoor`)**: Corporate Browser & Internal App Portal simulating 3 endpoint posture profiles (`managed-corp`, `unmanaged-byod`, `stale-os`), internal app tunnel launches (`Internal ERP`, `Finance Ledger`, `SSH Bastion`), and Gateway DNS lookups with strict role isolation.
   - **Network Security (`Carlos Mendez`)**: Access & Tunnel Policy console managing Cloudflare Access posture rules, Gateway DNS egress sinkholes, active `cloudflared` connector telemetry, and recent DNS query logs.
   - Static SPA (`dist/`) is served from Cloudflare Pages via `0trust-lab-router` at `https://lab.0trust.dev/sase-tunnel`.
2. **Same-Origin Routing & Cloud Run API (`server/app.ts` → `@c2pig/lab-runtime`, BuildKit `Dockerfile`)**:
   - `server/app.ts` delegates to `createBaseLabApp` from `@c2pig/lab-runtime` (`server/index.ts` calls `startLabServer`), forwarding `SaseAdapterEnv` (`SASE_INTEGRATION_MODE`, `CLOUDFLARE_ACCOUNT_ID`, `CF_TUNNEL_ID`, `CLOUDFLARE_API_TOKEN`, `CF_ACCESS_TEAM_DOMAIN`, `CF_ACCESS_AUD`, `ORIGIN_DIRECT_PROBE_URL`) from `process.env` via `extraEnv`.
   - `0trust-lab-router` forwards `/api/sase-tunnel/*` and `/sase-tunnel/api/*` to the GCP Cloud Run origin with `X-Forwarded-Host`, `X-Forwarded-Proto`, and `X-Lab-Router-Secret`.
   - Cloud Run enforces fail-closed `LAB_ROUTER_SECRET` validation on all `/api/*` routes (`403 FORBIDDEN_DIRECT_ORIGIN` when unset or mismatched) via SHA-256 digest normalization + `crypto.timingSafeEqual`, restricts localhost origin fallback to dev-only (`resolvePublicOrigin`), uses bounded OTLP flush, and calls `closeIdleConnections()` on shutdown (`startLabServer`), while exposing `GET /healthz` (`200 { ok: true, lab: "sase-tunnel" }`) for Cloud Run probes.
   - `GET /api/sase-tunnel/health` (`server/routes/health.ts`): Returns service health, `integration_mode`, and live capability flags (`doh_live`, `cf_one_configured`).
   - `POST /api/sase-tunnel/evaluate-access` (`server/routes/evaluate-access.ts`): Enforces device posture gates (`require_warp`, `require_disk_encryption`, `require_min_os`), fails closed (`403 CF_ACCESS_POSTURE_DENIED`) on posture failure, probes direct-to-origin ingress (`403 ORIGIN_NO_PUBLIC_INGRESS`, optionally via `ORIGIN_DIRECT_PROBE_URL`), mints `cf-access-jwt-assertion` claims, and queries live Cloudflare Tunnel connector status via `server/lib/saseAdapter.ts` when `CLOUDFLARE_ACCOUNT_ID`, `CF_TUNNEL_ID`, and `CLOUDFLARE_API_TOKEN` are configured.
   - `POST /api/sase-tunnel/dns-resolve` (`server/routes/dns-resolve.ts`): Evaluates outbound DNS queries against an allowlisted preset catalog (`CORPORATE_INTERNAL`, `APPROVED_SAAS`, `SHADOW_AI_GENAI`, `COMMAND_AND_CONTROL`, `MALWARE`), queries live Cloudflare DNS-over-HTTPS (`https://cloudflare-dns.com/dns-query` or `https://security.cloudflare-dns.com/dns-query` `1.1.1.2`) with `sandbox` fallback via `server/lib/saseAdapter.ts`, and sinkholes blocked categories to `NXDOMAIN` (`0.0.0.0`, HTTP `403`).
3. **`cloudflared` Outbound-Only Tunnel & Private Origin**:
   - Connector `tun-cf-sase-sin-01` (or live `cloudflare_zero_trust_tunnel_cloudflared.sandbox` when `enable_cloudflare_zero_trust = true` in `infra/terraform/main.tf`) dials outbound QUIC to Cloudflare Edge (`SIN`), exposing `0` public inbound ports on private origin `10.24.0.14`.
4. **State, Observability & Reusable CI/CD (`@c2pig/lab-runtime`, `@c2pig/lab-shell`, `infra/terraform/backend.tf`)**:
   - `FirestoreKvAdapter` (`@c2pig/lab-runtime`) stores session state in Firestore Native (`kv_state`) with document IDs scoped to `sase-tunnel:<encodeURIComponent(key)>` and synchronous `expireAt?.toMillis()` guard (`<= Date.now()`) expiry checks; local `npm run dev` uses `MemoryKvAdapter` with zero GCP credentials required.
   - `@c2pig/lab-runtime` observability middleware propagates W3C `traceparent`, sanitizes `X-Session-Id`, applies auth/JWT redaction (never logging `X-Lab-Router-Secret` or `OTLP_AUTH_HEADER`), handles null-body responses, emits error telemetry, strips sensitive internal headers, sets `X-Edge-Latency-Ms`, injects `_telemetry` into JSON responses for `@c2pig/lab-shell` `XRayTelemetryDrawer` (including a `Global Live Dashboard ↗` link to `https://0trust.dev/observability`), and exports non-blocking OTLP `/v1/traces` + `/v1/logs` with `OTEL_SERVICE_NAME=zerotrust-lab-sase-tunnel` authenticated via GCP Secret Manager `grafana-otlp-auth-header` (`OTLP_AUTH_HEADER`).
   - `.github/workflows/{ci,deploy,diagram-check}.yml` delegate to `c2pig/0trust.dev/.github/workflows/reusable-lab-*.yml@main` with BuildKit `--mount=type=secret,id=npmrc,target=/root/.npmrc` in `Dockerfile`. Remote GCS state is declared in `infra/terraform/backend.tf` (`bucket = "0trust-dev-tfstate"`, `prefix = "labs/sase-tunnel"`).

---

## Turnstile & 5-Minute Single-Session Lease Gate
- **Frontend Guard (`@c2pig/lab-shell` `LabLeaseGuard`)**: `src/App.tsx` wraps `<SaseTunnelPage>` with `<LabLeaseGuard labSlug="sase-tunnel" labTitle="Zero-Trust SASE & Browser-to-Origin Tunnel">`.
- **Edge Enforcement (`0trust-lab-router` + `LabLeaseDO`)**: Queries `GET /api/lease/sase-tunnel/status`, renders the explicit Cloudflare Turnstile widget (`0x4AAAAAAGVF1oWC5CsFWn-J`) when available, acquires an `HttpOnly; Secure; SameSite=Lax` lease cookie (`lab_lease_sase-tunnel`) via `POST /api/lease/sase-tunnel/acquire` (300s hard cap, 25 calls/lease, 200 calls/UTC day), shows a countdown lock screen when occupied, and exposes a floating `MM:SS + End Lab` pill while active.
- **Zero Engine Changes**: All existing same-origin `/api/sase-tunnel/*` requests carry the `HttpOnly` lease cookie automatically; local development (`localhost` / `127.0.0.1`) and disabled lease configs pass through transparently.
- **Bounded Fallback & 3-Layer Unit Testing (`tsx --test`)**:
  - Unit-test / unbound-KV fallback maps in `server/routes/{dns-resolve,evaluate-access}.ts` are bounded (`MAX_EPHEMERAL_ENTRIES = 256`) with `1h` TTL eviction and are never written when `STATE_KV` is bound.
  - **Layer 1 (`tests/server.test.ts`)**: Cloud Run adapter security invariants, `MemoryKvAdapter` / `FirestoreKvAdapter` TTL expiry, `413 PAYLOAD_TOO_LARGE` (>64 KB), and `400 INVALID_JSON` / `INVALID_DOMAIN_PRESET` fail-closed checks.
  - **Layer 2 (`tests/api.test.ts`)**: Route handlers (`server/routes/{evaluate-access,dns-resolve,health}.ts`) with `MemoryKvAdapter` covering the Access posture matrix, Gateway DNS sinkhole policy toggles, negative payloads, and session isolation.
  - **Layer 3 (`tests/engine.test.ts`, `tests/selectors.test.ts`)**: Local WebCrypto fallback engine (`src/engine/saseTunnelEngine.ts`) and pure DOM-free UI selectors (`src/engine/saseTunnelSelectors.ts`).
