# smart-ppe-site-service

Construction sites, spatial zones, restricted-area polygons, **`SafetyRuleCatalog`**, and 3-tier safety policy inheritance (`:8891` · `ppe_site_db`) for **Smart PPE Monitoring**.

> Part of [`smart-ppe-monitoring`](https://github.com/smart-ppe-monitoring). See [`smart-ppe-infra`](https://github.com/smart-ppe-monitoring/smart-ppe-infra) ([Vietnamese overview](https://github.com/smart-ppe-monitoring/smart-ppe-infra/blob/develop/README.vi.md)) and [ADR-003: Data-Driven Safety Rule Catalog & 3-Tier Inheritance](https://github.com/smart-ppe-monitoring/smart-ppe-infra/blob/develop/docs/adr/003-data-driven-safety-rule-catalog-and-inheritance.md).

## Ownership & Responsibilities

- **Port / Database:** `:8891` · PostgreSQL 16 (`ppe_site_db`, Prisma ORM, native UUIDv7 PKs)
- **Site & Zone Management:** CRUD for construction sites, spatial zones, and polygon restricted areas (ROI).
- **Source of Truth for Safety Rules:** Owns `safety_rule_catalog` (idempotent startup seeding of the 7 baseline rules) and resolves effective camera policies via `Catalog -> Site -> Zone -> Camera` with `ruleConfigs[]` arrays, shift schedules, and `ModelCapability` checks.
- **Event Propagation:** Emits `ppe.catalog.updated` and `ppe.rules.updated` for selective AI Worker hot-reload; exposes internal M2M endpoints behind `requireInternalServiceToken`.
- **Auth & Architecture:** Offline RS256 JWKS verification + Redis revocation check; 5-layer module layout (`Route -> Validation (Zod) -> Controller -> Service -> Repository`).

## Local Setup & Verification

```bash
pnpm install
cp .env.example .env
pnpm run prisma:generate
pnpm run db:migrate:deploy
pnpm run db:seed
pnpm dev
```

```bash
pnpm exec tsc --noEmit
pnpm run build
pnpm test
```
